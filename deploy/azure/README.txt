Hawk AI on Azure (https://docs.cyquake.com/t/install-azure)
==========================================================

A. One VM (up to about 200 people): vm.bicep
   az group create -n hawk-ai -l westeurope
   az deployment group create -g hawk-ai -f deploy/azure/vm.bicep \
     -p hawkHost=hawk.example.com adminSshPublicKey="$(cat ~/.ssh/id_ed25519.pub)" \
     -p allowedSourceAddressPrefixes='["203.0.113.0/24"]'
   Point the DNS name at the output publicIp. The first administrator's sign-in (no SSH, no open port: Run Command):
   az vm run-command invoke -g hawk-ai -n hawk-ai --command-id RunShellScript \
     --scripts "journalctl -u hawk-ai --no-pager | grep -B2 -A8 '======'" --query 'value[0].message' -o tsv
   Port 22 stays closed. For a shell, use Azure Bastion (Entra ID sign-in through the AADSSHLoginForLinux extension).
   HTTPS: Settings → HTTPS (Let's Encrypt for hawkHost, or upload your certificate).
   Update: Settings → Updates shows the command; or with Run Command:
     sudo sed -i 's/hk-appliance:.*/hk-appliance:<version>/' /etc/containers/systemd/hawk-ai.container
     sudo systemctl daemon-reload && sudo systemctl restart hawk-ai
   If the data disk is missing, Hawk AI does not start (systemctl status hawk-ai says why); its data never goes to
   the system disk by mistake.

B. AKS + Azure Database for PostgreSQL + Azure Cache for Redis (200 people and more): aks.bicep
   Give your own address (where you run az, kubectl and Helm) for the AKS API server and the Key Vault; both refuse
   every other address. Hawk AI's data services have no public address at all.
   me=203.0.113.10/32
   az group create -n hawk-ai -l westeurope
   az deployment group create -g hawk-ai -f deploy/azure/aks.bicep -n hawk \
     -p postgresAdminPassword="$(openssl rand -hex 32)" deployerObjectId="$(az ad signed-in-user show --query id -o tsv)" \
     -p apiServerAuthorizedIpRanges="[\"$me\"]" keyVaultAllowedIpRanges="[\"$me\"]"
   out() { az deployment group show -g hawk-ai -n hawk --query "properties.outputs.$1.value" -o tsv; }
   az aks get-credentials -g hawk-ai -n "$(out aksName)" && kubelogin convert-kubeconfig -l azurecli
   kubectl create namespace hawk

   1. A least-privilege database role for Hawk AI (it never connects as the server administrator). From a one-off pod
      inside the cluster (the server has no public address); the passwords go in files, never on a command line here:
      umask 077; work="$(mktemp -d)"
      kv="$(out keyVaultName)"
      az keyvault secret show --vault-name "$kv" -n database-admin-url --query value -o tsv > "$work/admin_url"
      openssl rand -hex 32 > "$work/app_password"
      kubectl -n hawk create secret generic hawk-db-setup --from-file="$work/admin_url" --from-file="$work/app_password"
      kubectl -n hawk apply -f - <<'YAML'
      apiVersion: v1
      kind: Pod
      metadata: { name: hawk-db-setup }
      spec:
        restartPolicy: Never
        containers:
          - name: psql
            image: postgres:16
            command: ["sh", "-c"]
            args:
              - |
                psql "$(sed 's/+psycopg2//' /s/admin_url)" -v ON_ERROR_STOP=1 <<'SQL'
                \set pw `cat /s/app_password`
                CREATE ROLE hawk_app LOGIN PASSWORD :'pw';
                GRANT hawk_app TO CURRENT_USER;
                ALTER DATABASE hawk OWNER TO hawk_app;
                SQL
            volumeMounts: [{ name: s, mountPath: /s, readOnly: true }]
        volumes: [{ name: s, secret: { secretName: hawk-db-setup } }]
      YAML
      kubectl -n hawk wait --for=jsonpath='{.status.phase}'=Succeeded pod/hawk-db-setup --timeout=5m
      kubectl -n hawk delete pod hawk-db-setup
      kubectl -n hawk delete secret hawk-db-setup
      (Or run the same SQL statements from any machine inside the virtual network.) Hawk AI then owns its own database
      and nothing else; the administrator's connection string stays in the Key Vault for emergencies.
   2. The connection strings, as files (never on a command line):
      pg_host="$(out postgresHost)"
      printf 'postgresql+psycopg2://hawk_app:%s@%s:5432/hawk?sslmode=verify-full&sslrootcert=/run/secrets/postgres_ca.pem' \
        "$(cat "$work/app_password")" "$pg_host" > "$work/database_url"
      for n in redis-url celery-broker-url celery-result-backend; do
        az keyvault secret show --vault-name "$kv" -n "$n" --query value -o tsv > "$work/$(echo "$n" | tr - _)"
      done
      # Azure Database for PostgreSQL's server certificate chains to these roots:
      curl -fsSL https://cacerts.digicert.com/DigiCertGlobalRootG2.crt.pem > "$work/postgres_ca.pem"
      curl -fsSL https://www.microsoft.com/pkiops/certs/Microsoft%20RSA%20Root%20Certificate%20Authority%202017.crt \
        | openssl x509 -inform DER >> "$work/postgres_ca.pem"
      kubectl -n hawk create secret generic hawk-connections --from-file="$work/database_url" \
        --from-file="$work/redis_url" --from-file="$work/celery_broker_url" --from-file="$work/celery_result_backend" \
        --from-file="$work/postgres_ca.pem"
      rm -rf "$work"
   3. Install:
      kubectl -n hawk create secret tls hawk-tls --cert=hawk.crt --key=hawk.key
      helm install hawk deploy/helm/hawk-ai -n hawk --set host=hawk.example.com \
        --set ingress.className=webapprouting.kubernetes.azure.com --set ingress.tls.secretName=hawk-tls \
        --set persistence.storageClass=azurefile-csi-premium \
        --set postgresql.bundled=false --set redis.bundled=false --set externalConnections.existingSecret=hawk-connections \
        --set 'externalConnections.extraKeys={postgres_ca.pem}' \
        --set serviceAccount.annotations."azure\.workload\.identity/client-id"="$(out workloadIdentityClientId)"
      kubectl -n app-routing-system get svc nginx     # the public address to point the DNS name at
   4. The first administrator's password is never printed in a log (cluster logs are collected centrally):
      kubectl -n hawk exec deploy/hawk-hawk-ai-api -c api -- cat /data/first-admin-password.txt   (admin@hawk.local)

   The visitor's address: the managed NGINX ingress keeps it when its Service uses externalTrafficPolicy Local (the
   default for application routing's public NGINX); the chart's proxy believes X-Forwarded-For only from private
   addresses (proxy.trustedProxies). Behind Application Gateway (AGIC), add its subnet to
   networkPolicy.ingressFromCIDRs.

   Instead of copying the connection strings with kubectl, a SecretProviderClass (Key Vault secrets provider) can sync
   them: use the workload identity (clientID = output workloadIdentityClientId, federated to
   system:serviceaccount:hawk:hawk-hawk-ai). The nodes' identities have no access to the Key Vault, on purpose.
   Azure Cache for Redis is being replaced by Azure Managed Redis: a Managed Redis instance works the same way (rediss://,
   port 10000).
