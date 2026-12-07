# audit_traffic_azure
Collecte total Azure metrics IN/OUT

Ce qu'il couvre en plus des VM
	• Les scale sets (VMSS), les App Services et Functions, et les Container Apps ;
	• Les comptes de stockage et les bases PostgreSQL et MySQL ;
	• Event Hubs et les Private Endpoints ;
	• Application Gateway, les passerelles VPN et ExpressRoute ;
	• Les IP publiques, les NAT Gateways et les Load Balancers.


Non traité
	• Un éventuel Azure Firewall existant et le VPN point-à-site ne sont toujours pas mesurés.
	• Les pics restent des moyennes sur 5 minutes.
	• Les métriques incluent toujours du trafic qui ne traverserait pas le firewall.

# Upload file to Azure Cloud Shell (Bash)
Lauch command : 

python3 collecte_trafic_azure_v2.py

