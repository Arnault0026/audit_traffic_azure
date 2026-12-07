#!/usr/bin/env python3
"""
Collecte du trafic reseau des ressources Azure (toutes les subscriptions visibles)
pour dimensionner un firewall centralise. Version 2 (corrigee).

LECTURE SEULE cote Azure : seules les commandes "az account list", "az resource list",
"az resource show" et "az monitor metrics list" sont lancees.

Usage (Azure Cloud Shell, Bash) :
    python3 collecte_trafic_azure_v2.py                       # novembre 2026 par defaut
    python3 collecte_trafic_azure_v2.py 2026-11-01 2026-12-01 # debut inclus, fin exclue (UTC)
    0 ou 2 dates ; la periode doit etre ecoulee et dans les 93 jours de retention.

Sorties (dossier courant, ecrites en fin de collecte) :
    detail_ressources.csv : 1 ligne par ressource (volumes, pics, statut, id)
    serie_par_type.csv    : trafic par tranche de 5 min et par type (pour le pic simultane)
    erreurs.csv           : appels en echec, ressources sans donnee, subscriptions illisibles
    + resume affiche a l'ecran

Reprise : l'etat est sauvegarde dans collecte.checkpoint toutes les 25 ressources.
Apres une coupure de session (Cloud Shell coupe apres 20 min sans interaction) ou un
Ctrl+C, relancer la MEME commande : seules les ressources manquantes sont collectees.
"""
import csv
import json
import os
import signal
import subprocess
import sys
import threading
import time
from array import array
from collections import defaultdict
from concurrent.futures import ThreadPoolExecutor, as_completed
from datetime import datetime, timedelta, timezone

DEFAULT_START, DEFAULT_END = "2026-11-01", "2026-12-01"
INTERVAL, INTERVAL_S = "PT5M", 300  # tranches de 5 minutes (minimum des metriques de tunnel VPN)
WORKERS = 8
MAX_WINDOW_DAYS = 30                # duree maximale par appel ; reduite toute seule si l'API tronque
RETENTION_DAYS = 93                 # retention des metriques Azure Monitor
AZ_TIMEOUT_S = 300                  # delai maximal d'un appel az
AZ_TRIES = 3                        # tentatives par appel (erreurs passageres, throttling)
CHECKPOINT_FILE = "collecte.checkpoint"
CHECKPOINT_EVERY = 25
DECIMAL_SEP = "."                   # mettre "," pour ouvrir les CSV dans Excel en francais
TO_MBPS = 8 / INTERVAL_S / 1e6      # octets par tranche -> Mbit/s moyens sur la tranche
STOP = []                           # rempli quand un arret est demande (Ctrl+C, fin de session)

# type Azure -> (libelle, mode, metrique_entree, metrique_sortie, dimensions_a_ventiler)
#   bytes : deux metriques en octets (agregation Total)
#   dir   : une metrique en octets avec la dimension Direction (In/Out)
#   bits  : debit en bits/s (agregation Average), converti en octets par tranche.
#           Les dimensions sont ventilees puis SOMMEES : sans cela Azure renvoie la
#           moyenne des liens ou des instances, et non leur somme.
TYPES = {
    "microsoft.compute/virtualmachines":         ("VM", "bytes", "Network In Total", "Network Out Total", ()),
    "microsoft.compute/virtualmachinescalesets": ("VMSS", "bytes", "Network In Total", "Network Out Total", ()),
    "microsoft.web/sites":                       ("App Service / Functions", "bytes", "BytesReceived", "BytesSent", ()),
    "microsoft.web/sites/slots":                 ("App Service (slot)", "bytes", "BytesReceived", "BytesSent", ()),
    "microsoft.app/containerapps":               ("Container Apps", "bytes", "RxBytes", "TxBytes", ()),
    "microsoft.storage/storageaccounts":         ("Storage", "bytes", "Ingress", "Egress", ()),
    "microsoft.dbforpostgresql/flexibleservers": ("PostgreSQL", "bytes", "network_bytes_ingress", "network_bytes_egress", ()),
    "microsoft.dbformysql/flexibleservers":      ("MySQL", "bytes", "network_bytes_ingress", "network_bytes_egress", ()),
    "microsoft.eventhub/namespaces":             ("Event Hubs", "bytes", "IncomingBytes", "OutgoingBytes", ()),
    "microsoft.network/privateendpoints":        ("Private Endpoint", "bytes", "PEBytesIn", "PEBytesOut", ()),
    "microsoft.network/applicationgateways":     ("Application Gateway", "bytes", "BytesReceived", "BytesSent", ()),
    "microsoft.network/virtualnetworkgateways":  ("VPN Gateway", "bytes", "TunnelIngressBytes", "TunnelEgressBytes", ()),
    "microsoft.network/vpngateways":             ("VPN Gateway vWAN", "bytes", "TunnelIngressBytes", "TunnelEgressBytes", ()),
    "microsoft.network/expressroutecircuits":    ("ExpressRoute", "bits", "BitsInPerSecond", "BitsOutPerSecond",
                                                  ("PeeringType", "DeviceRole")),
    "microsoft.network/publicipaddresses":       ("IP publique", "dir", "ByteCount", None, ()),
    "microsoft.network/natgateways":             ("NAT Gateway", "dir", "ByteCount", None, ()),
    "microsoft.network/loadbalancers":           ("Load Balancer", "dir", "ByteCount", None, ()),
}
GATEWAY_TYPE = "microsoft.network/virtualnetworkgateways"
# Une passerelle de type ExpressRoute n'a pas de metriques de tunnel : seul le debit
# qu'elle RECOIT est publie (le trafic complet du lien est mesure sur le circuit).
ER_GATEWAY = ("ExpressRoute Gateway", "bits", "ExpressRouteGatewayBitsPerSecond", None, ("roleInstance",))
# Erreurs pour lesquelles une nouvelle tentative est inutile.
PERMANENT = ("badrequest", "authorizationfailed", "forbidden", "notfound", "not found")


def parse_period(argv):
    if len(argv) not in (0, 2):
        sys.exit("Usage : python3 collecte_trafic_azure_v2.py [AAAA-MM-JJ AAAA-MM-JJ]  (debut inclus, fin exclue)")
    start, end = argv if argv else (DEFAULT_START, DEFAULT_END)
    try:
        t0, t1 = datetime.strptime(start, "%Y-%m-%d"), datetime.strptime(end, "%Y-%m-%d")
    except ValueError:
        sys.exit("Dates attendues au format AAAA-MM-JJ, par exemple : 2026-11-01 2026-12-01")
    now = datetime.now(timezone.utc).replace(tzinfo=None)
    if t1 <= t0:
        sys.exit("La date de fin doit etre posterieure a la date de debut.")
    if t1 > now:
        sys.exit(f"La fin ({end}) est dans le futur : la periode doit etre entierement ecoulee.")
    if t0 < now - timedelta(days=RETENTION_DAYS):
        sys.exit(f"Le debut ({start}) sort de la retention Azure Monitor ({RETENTION_DAYS} jours).")
    return t0, t1


T0, T1 = parse_period(sys.argv[1:])
N_BUCKETS = int((T1 - T0).total_seconds()) // INTERVAL_S
_BUCKETS = {}                           # cache horodatage -> indice de tranche
_window_s = MAX_WINDOW_DAYS * 86400     # fenetre courante par appel, en secondes
_LOCK = threading.Lock()


class Truncated(Exception):
    """L'API n'a pas renvoye toute la fenetre demandee."""


def iso(dt):
    return dt.strftime("%Y-%m-%dT%H:%M:%SZ")


def zeros():
    return array("d", bytes(8 * N_BUCKETS))


def az(args):
    """Lance une commande az de lecture, avec delai maximal et nouvelles tentatives."""
    msg = "erreur az"
    for attempt in range(1, AZ_TRIES + 1):
        if STOP:
            raise RuntimeError("arret demande")
        try:
            r = subprocess.run(["az"] + args + ["-o", "json"], capture_output=True, text=True, timeout=AZ_TIMEOUT_S)
            if r.returncode == 0:
                return json.loads(r.stdout or "null")
            lines = [line.strip() for line in (r.stderr or "").splitlines() if line.strip()]
            msg = next((x for x in lines if x.upper().startswith("ERROR")), lines[-1] if lines else "erreur az")
            if any(p in (r.stderr or "").lower() for p in PERMANENT):
                break
        except subprocess.TimeoutExpired:
            msg = f"delai depasse ({AZ_TIMEOUT_S} s)"
        except ValueError:
            msg = "reponse JSON illisible"
        if attempt < AZ_TRIES and not STOP:
            time.sleep(5 * attempt)
    raise RuntimeError(msg)


def bucket(ts):
    """Horodatage renvoye par l'API -> indice de tranche dans la periode (-1 si hors periode)."""
    i = _BUCKETS.get(ts)
    if i is None:
        delta = datetime.strptime(ts[:19], "%Y-%m-%dT%H:%M:%S") - T0
        i = int(delta.total_seconds()) // INTERVAL_S
        if not 0 <= i < N_BUCKETS:
            i = -1
        _BUCKETS[ts] = i
    return i


def fetch(rid, metrics, aggregation, flt, a, b):
    """Un appel sur la fenetre [a, b) ; leve Truncated si l'API en renvoie moins."""
    args = ["monitor", "metrics", "list", "--resource", rid, "--interval", INTERVAL,
            "--start-time", iso(a), "--end-time", iso(b), "--metric"] + metrics + ["--aggregation", aggregation]
    if flt:
        args += ["--filter", flt, "--top", "100"]
    data = az(args)
    if not isinstance(data, dict):
        raise RuntimeError("reponse vide")
    try:
        got_a, got_b = (datetime.strptime(x[:19], "%Y-%m-%dT%H:%M:%S") for x in data["timespan"].split("/"))
    except (KeyError, ValueError, AttributeError, TypeError):
        return data  # champ absent ou format inattendu : controle impossible
    tolerance = timedelta(seconds=INTERVAL_S)
    if got_a - a > tolerance or b - got_b > tolerance:
        raise Truncated(data)
    return data


def query(rid, metrics, aggregation, flt, partial):
    """Parcourt la periode par fenetres. Si l'API tronque une fenetre, elle est redemandee en
    deux fois plus court ; si cela suffit, la duree reduite sert aux ressources suivantes.
    Si meme une fenetre d'un jour revient tronquee, les donnees sont gardees et signalees."""
    global _window_s
    win, a, retried = _window_s, T0, False
    while a < T1:
        b = min(a + timedelta(seconds=win), T1)
        try:
            data = fetch(rid, metrics, aggregation, flt, a, b)
            if retried:
                with _LOCK:
                    changed = win < _window_s
                    if changed:
                        _window_s = win
                if changed:
                    print(f"  ! l'API tronque les fenetres longues : passage a {win / 86400:g} j par appel")
        except Truncated as e:
            if win > 86400:
                win = max(86400, win // 2 // INTERVAL_S * INTERVAL_S)
                retried = True
                continue
            data = e.args[0]
            partial.append(1)
        retried = False
        yield data
        a = b


def dim_value(ts, name):
    for m in ts.get("metadatavalues", []):
        if m.get("name", {}).get("value", "").lower() == name:
            return str(m.get("value", "")).lower()
    return ""


def add_points(target, ts, field, factor=1.0):
    """Ajoute une serie de l'API au tableau cible ; renvoie le nombre de points lus."""
    n = 0
    for p in ts.get("data", []):
        v = p.get(field)
        if v is not None:
            i = bucket(p["timeStamp"])
            if i >= 0:
                target[i] += v * factor
                n += 1
    return n


def collect(res):
    rid, rtype = res["id"], res["type"].lower()
    spec = TYPES[rtype]
    if rtype == GATEWAY_TYPE:
        kind = az(["resource", "show", "--ids", rid, "--query", "properties.gatewayType"])
        if str(kind).lower() == "expressroute":
            spec = ER_GATEWAY
    label, mode, m_in, m_out, split = spec
    s_in, s_out = zeros(), zeros()
    points, partial = 0, []

    if mode == "dir":
        for data in query(rid, [m_in], "Total", "Direction eq '*'", partial):
            for metric in data.get("value", []):
                for ts in metric.get("timeseries", []):
                    target = {"in": s_in, "out": s_out}.get(dim_value(ts, "direction"))
                    if target is not None:
                        points += add_points(target, ts, "total")
    else:
        if mode == "bits":
            aggregation, field, factor = "Average", "average", INTERVAL_S / 8
        else:
            aggregation, field, factor = "Total", "total", 1.0
        targets = {m.lower(): s for m, s in ((m_in, s_in), (m_out, s_out)) if m}
        flt = " and ".join(f"{d} eq '*'" for d in split) or None
        for data in query(rid, [m for m in (m_in, m_out) if m], aggregation, flt, partial):
            for metric in data.get("value", []):
                target = targets.get(metric.get("name", {}).get("value", "").lower())
                if target is not None:
                    for ts in metric.get("timeseries", []):  # une serie par lien ou instance : on somme
                        points += add_points(target, ts, field, factor)

    if not points:
        statut = "aucune donnee"
    elif partial:
        statut = "ok (periode partielle)"
    else:
        statut = "ok" if (m_out or mode == "dir") else "ok (entrant seulement)"
    tot_in, tot_out = sum(s_in), sum(s_out)
    row = {
        "subscription": res["sub_name"], "groupe": res["resourceGroup"], "nom": res["name"], "type": label,
        "in_go": tot_in / 1e9, "out_go": tot_out / 1e9, "total_go": (tot_in + tot_out) / 1e9,
        "pic_in_mbps": max(s_in) * TO_MBPS, "pic_out_mbps": max(s_out) * TO_MBPS,
        "pic_total_mbps": max(map(sum, zip(s_in, s_out))) * TO_MBPS,
        "statut": statut, "id": rid,
    }
    return row, s_in, s_out


def load_checkpoint(sub_ids):
    key = [2, iso(T0), iso(T1), INTERVAL, sub_ids]
    try:
        with open(CHECKPOINT_FILE, encoding="utf-8") as fh:
            saved = json.load(fh)
        if saved.get("key") == key:
            series = {t: [array("d", a), array("d", b)] for t, (a, b) in saved["series"].items()}
            return {"key": key, "rows": saved["rows"], "series": series}
        print("Checkpoint d'une autre periode ou d'un autre perimetre : ignore.")
    except FileNotFoundError:
        pass
    except (ValueError, KeyError, TypeError, AttributeError):
        print("Checkpoint illisible : ignore.")
    return {"key": key, "rows": [], "series": {}}


def save_checkpoint(st):
    tmp = CHECKPOINT_FILE + ".tmp"
    with open(tmp, "w", encoding="utf-8") as fh:
        json.dump({"key": st["key"], "rows": st["rows"],
                   "series": {t: [list(a), list(b)] for t, (a, b) in st["series"].items()}}, fh)
    os.replace(tmp, CHECKPOINT_FILE)


def num(v):
    return f"{v:.2f}".replace(".", DECIMAL_SEP) if isinstance(v, float) else v


def write_csv(path, header, rows):
    tmp = path + ".tmp"
    with open(tmp, "w", newline="", encoding="utf-8") as fh:
        w = csv.writer(fh, delimiter=";")
        w.writerow(header)
        w.writerows(rows)
    os.replace(tmp, path)


def request_stop(*_):
    """Ctrl+C ou fin de session : on sauvegarde l'etat des que possible, sans rien corrompre."""
    STOP.append(1)
    try:
        print("\nArret demande : sauvegarde de l'etat...", flush=True)
    except Exception:  # noqa: BLE001 - la sortie peut deja etre fermee
        pass


def main():
    print(f"Periode : {iso(T0)} -> {iso(T1)} (UTC, fin exclue)")
    subs = az(["account", "list", "--query", "[?state=='Enabled'].{id:id, name:name}"]) or []
    print(f"{len(subs)} subscription(s)")

    failures, resources = [], []  # failures : [subscription, nom, type, erreur]
    for s in subs:
        try:
            lst = az(["resource", "list", "--subscription", s["id"],
                      "--query", "[].{id:id, name:name, type:type, resourceGroup:resourceGroup}"]) or []
        except RuntimeError as e:
            print(f"  ! {s['name']} : inventaire impossible ({e})")
            failures.append([s["name"], "", "subscription", f"inventaire impossible : {e}"[:300]])
            continue
        found = [dict(r, sub_name=s["name"]) for r in lst if r["type"].lower() in TYPES]
        resources += found
        print(f"  - {s['name']} : {len(found)} ressource(s) a analyser")

    st = load_checkpoint(sorted(s["id"] for s in subs))
    done = {r["id"].lower() for r in st["rows"]}
    todo = [r for r in resources if r["id"].lower() not in done]
    if done:
        print(f"Reprise : {len(done)} ressource(s) deja collectee(s).")
    print(f"Collecte des metriques sur {len(todo)} ressource(s)...")
    print("(En cas de coupure de session ou de Ctrl+C : relancer la meme commande pour reprendre.)")

    for name in ("SIGINT", "SIGTERM", "SIGHUP"):
        if hasattr(signal, name):
            signal.signal(getattr(signal, name), request_stop)

    pool = ThreadPoolExecutor(WORKERS)
    futures = {pool.submit(collect, r): r for r in todo}
    for i, f in enumerate(as_completed(futures), 1):
        r = futures.pop(f)  # on ne garde pas les series de chaque ressource en memoire
        try:
            row, s_in, s_out = f.result()
        except Exception as e:  # noqa: BLE001
            failures.append([r["sub_name"], r["name"], TYPES[r["type"].lower()][0], str(e)[:300]])
        else:
            serie = st["series"].setdefault(row["type"], [zeros(), zeros()])
            for dst, src in zip(serie, (s_in, s_out)):
                for k, v in enumerate(src):
                    if v:
                        dst[k] += v
            st["rows"].append(row)
        if STOP:
            save_checkpoint(st)
            try:
                print("Etat sauvegarde : relancer la meme commande pour reprendre.", flush=True)
            except Exception:  # noqa: BLE001
                pass
            os._exit(130)
        if i % CHECKPOINT_EVERY == 0:
            save_checkpoint(st)
        if i % 20 == 0:
            print(f"  {i}/{len(todo)}")
    pool.shutdown()

    rows = sorted(st["rows"], key=lambda x: -x["total_go"])
    cols = ["subscription", "groupe", "nom", "type", "in_go", "out_go", "total_go",
            "pic_in_mbps", "pic_out_mbps", "pic_total_mbps", "statut", "id"]
    write_csv("detail_ressources.csv", cols, ([num(r[c]) for c in cols] for r in rows))
    write_csv("serie_par_type.csv", ["timestamp", "type", "in_octets", "out_octets"],
              ([iso(T0 + timedelta(seconds=k * INTERVAL_S)), typ, int(a[k]), int(b[k])]
               for typ, (a, b) in sorted(st["series"].items()) for k in range(N_BUCKETS)))
    notes = {"aucune donnee": "aucune donnee sur la periode (ressource arretee ou metrique absente)",
             "ok (periode partielle)": "periode renvoyee incomplete par l'API : volumes sous-estimes"}
    flagged = [[r["subscription"], r["nom"], r["type"], notes[r["statut"]]] for r in rows if r["statut"] in notes]
    empty = [r for r in rows if r["statut"] == "aucune donnee"]
    write_csv("erreurs.csv", ["subscription", "nom", "type", "erreur"], failures + flagged)

    if failures:
        save_checkpoint(st)  # une relance ne retentera que les echecs
    elif os.path.exists(CHECKPOINT_FILE):
        os.remove(CHECKPOINT_FILE)

    # Resume par type
    agg = defaultdict(lambda: {"n": 0, "vide": 0, "err": 0, "in": 0.0, "out": 0.0})
    for r in rows:
        a = agg[r["type"]]
        a["n"] += 1
        a["vide"] += r["statut"] == "aucune donnee"
        a["in"] += r["in_go"]
        a["out"] += r["out_go"]
    for f in failures:
        if f[2] != "subscription":  # deja signalee plus haut, ce n'est pas un type de ressource
            agg[f[2]]["err"] += 1
    print("\n=== RESUME PAR TYPE (pics SIMULTANES de toutes les ressources du type, moyennes sur 5 min) ===")
    print(f"{'Type':<25}{'Nb':>5}{'Vides':>6}{'Err.':>5}{'In (Go)':>11}{'Out (Go)':>11}{'Pic bas':>10}{'Pic haut':>10}  (Mbps)")
    for typ, a in sorted(agg.items(), key=lambda kv: -(kv[1]["in"] + kv[1]["out"])):
        s = st["series"].get(typ)
        low = max(map(max, zip(*s))) * TO_MBPS if s else 0.0
        high = max(map(sum, zip(*s))) * TO_MBPS if s else 0.0
        print(f"{typ:<25}{a['n']:>5}{a['vide']:>6}{a['err']:>5}{a['in']:>11.1f}{a['out']:>11.1f}{low:>10.1f}{high:>10.1f}")

    print("\n=== TOP 15 RESSOURCES ===")
    print(f"{'Nom':<42}{'Type':<24}{'Total (Go)':>12}{'Pic (Mbps)':>12}")
    for r in rows[:15]:
        print(f"{r['nom'][:41]:<42}{r['type'][:23]:<24}{r['total_go']:>12.1f}{r['pic_total_mbps']:>12.1f}")

    print(f"\n{len(rows)} ressources collectees (dont {len(empty)} sans donnee, {len(flagged) - len(empty)} a periode "
          f"partielle), {len(failures)} echec(s) : voir erreurs.csv.")
    if failures:
        print("Relancer la meme commande ne retente que les echecs (etat conserve dans collecte.checkpoint ;")
        print("supprimer ce fichier pour repartir de zero).")
    print("LECTURE DES PICS :")
    print(" - 'Pic haut' = entrant + sortant ; 'Pic bas' = max(entrant, sortant). Un flux entre deux ressources")
    print("   du meme type est compte deux fois dans 'Pic haut' : le trafic reel du type est entre les deux.")
    print(" - Ce sont des moyennes sur 5 minutes : prevoir une marge pour les rafales plus courtes.")
    print("ATTENTION : ne pas additionner les types entre eux (un meme flux peut etre compte sur la VM,")
    print("le Private Endpoint ET le Storage). Ces metriques incluent aussi du trafic qui ne traverserait")
    print("pas le firewall (intra-VNet, sauvegardes, acces Internet directs). Envoyez detail_ressources.csv")
    print("et serie_par_type.csv pour la consolidation.")


if __name__ == "__main__":
    main()
