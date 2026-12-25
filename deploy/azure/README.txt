Hawk AI on Azure (https://docs.cyquake.com/t/install-azure)
==========================================================

A. One VM (up to about 200 people): vm.bicep
   az group create -n hawk-ai -l westeurope
   az deployment group create -g hawk-ai -f deploy/azure/vm.bicep \
     -p hawkHost=hawk.example.com adminSshPublicKey="$(cat ~/.ssh/id_ed25519.pub)" \
     -p allowedSourceAddressPrefixes='["203.0.113.0/24"]'
   Point the DNS name at the output publicIp. Sign-in:
   az ssh vm -g hawk-ai -n hawk-ai -- sudo journalctl -u hawk-ai --no-pager | grep -B2 -A8 '======'
   HTTPS: Settings → HTTPS (Let's Encrypt for hawkHost, or upload your certificate).
   Update: Settings → Updates shows the command; or on the VM:
     sudo sed -i 's/hk-appliance:.*/hk-appliance:<version>/' /etc/containers/systemd/hawk-ai.container
     sudo systemctl daemon-reload && sudo systemctl restart hawk-ai

B. AKS + Azure Database for PostgreSQL + Azure Cache for Redis (200 people and more): aks.bicep
   az group create -n hawk-ai -l westeurope
   az deployment group create -g hawk-ai -f deploy/azure/aks.bicep -n hawk \
     -p postgresAdminPassword="$(openssl rand -hex 32)" deployerObjectId="$(az ad signed-in-user show --query id -o tsv)"
   out() { az deployment group show -g hawk-ai -n hawk --query "properties.outputs.$1.value" -o tsv; }
   az aks get-credentials -g hawk-ai -n "$(out aksName)" && kubelogin convert-kubeconfig -l azurecli
   kubectl create namespace hawk
   kv="$(out keyVaultName)"; s() { az keyvault secret show --vault-name "$kv" -n "$1" --query value -o tsv; }
   kubectl -n hawk create secret generic hawk-connections \
     --from-literal=database_url="$(s database-url)" --from-literal=redis_url="$(s redis-url)" \
     --from-literal=celery_broker_url="$(s celery-broker-url)" --from-literal=celery_result_backend="$(s celery-result-backend)"
   kubectl -n hawk create secret tls hawk-tls --cert=hawk.crt --key=hawk.key
   helm install hawk deploy/helm/hawk-ai -n hawk --set host=hawk.example.com \
     --set ingress.className=webapprouting.kubernetes.azure.com --set ingress.tls.secretName=hawk-tls \
     --set persistence.storageClass=azurefile-csi-premium \
     --set postgresql.bundled=false --set redis.bundled=false --set externalConnections.existingSecret=hawk-connections
   kubectl -n app-routing-system get svc nginx     # the public address to point the DNS name at

   Instead of kubectl create secret you can sync the Key Vault secrets with the cluster's Key Vault secrets provider
   (SecretProviderClass with secretObjects); the provider's identity already has read access.
   Azure Cache for Redis is being replaced by Azure Managed Redis: a Managed Redis instance works the same way (rediss://,
   port 10000).
