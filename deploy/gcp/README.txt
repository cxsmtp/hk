Hawk AI on Google Cloud (https://docs.cyquake.com/t/install-gcp)
===============================================================

Keep Terraform's state in a GCS bucket with versioning (it holds generated passwords for the GKE option).

A. One Compute Engine VM (up to about 200 people): appliance/
   terraform -chdir=deploy/gcp/appliance init
   terraform -chdir=deploy/gcp/appliance apply -var project=my-project -var hawk_host=hawk.example.com
   Point the DNS name at the output public_ip. Sign-in (SSH through IAP only):
   gcloud compute ssh hawk-ai --zone europe-west1-b --tunnel-through-iap -- sudo journalctl -u hawk-ai --no-pager | grep -B2 -A8 '======'
   With -var public_ip=false the VM goes out through Cloud NAT. If the data disk is missing, Hawk AI does not start
   (systemctl status hawk-ai says why) rather than keep its data on the system disk.

B. GKE Autopilot + Cloud SQL + Memorystore + Filestore (200 people and more): gke/
   terraform -chdir=deploy/gcp/gke init
   terraform -chdir=deploy/gcp/gke apply -var project=my-project -var 'master_authorized_cidrs=["203.0.113.10/32"]'
   o() { terraform -chdir=deploy/gcp/gke output -raw "$1"; }
   gcloud container clusters get-credentials "$(o cluster_name)" --region "$(o region)"
   kubectl create namespace hawk
   # The connection strings, as files only you can read (never on a command line):
   umask 077; d="$(mktemp -d)"
   gcloud secrets versions access latest --secret "$(o connections_secret)" \
     | python3 -c 'import json,sys,os; [open(os.path.join(sys.argv[1], k), "w").write(v) for k, v in json.load(sys.stdin).items()]' "$d"
   kubectl -n hawk create secret generic hawk-connections --from-file="$d"
   rm -rf "$d"
   kubectl -n hawk create secret tls hawk-tls --cert=hawk.crt --key=hawk.key     # or a Google-managed certificate
   # Google's load balancer reaches the pods directly (container-native): its ranges are allowed to the proxy, and its
   # health check is the proxy's readiness probe (/.hawk/healthz on the serving port).
   helm install hawk deploy/helm/hawk-ai -n hawk --set host=hawk.example.com --set ingress.className=gce \
     --set ingress.tls.secretName=hawk-tls --set persistence.storageClass=standard-rwx --set persistence.size=1Ti \
     --set postgresql.bundled=false --set redis.bundled=false --set externalConnections.existingSecret=hawk-connections \
     --set 'externalConnections.extraKeys={redis_ca.pem}' \
     --set 'networkPolicy.ingressFromCIDRs={130.211.0.0/22,35.191.0.0/16}'
   (Filestore's smallest basic HDD share is 1 TiB. If the pods cannot write it, add --set fixSharedVolumePermissions=true.)
   The first administrator (admin@hawk.local); the password is never printed in a log (GKE sends pod logs to Cloud
   Logging):
   kubectl -n hawk exec deploy/hawk-hawk-ai-api -c api -- cat /data/first-admin-password.txt
   Verifying Cloud SQL's certificate: add its CA (gcloud sql instances describe <instance>
   --format='value(serverCaCert.cert)') to the Secret as postgres_ca.pem, use
   sslmode=verify-ca&sslrootcert=/run/secrets/postgres_ca.pem in database_url (verify-ca: the certificate names the
   instance, not its private address) and list postgres_ca.pem in externalConnections.extraKeys.
   Least privilege: Terraform's connection string uses the built-in user "hawk" (cloudsqlsuperuser). You can create a
   role that owns only Hawk AI's database (the SQL in deploy/azure/README.txt step 1) and use it in database_url.
