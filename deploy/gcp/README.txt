Hawk AI on Google Cloud (https://docs.cyquake.com/t/install-gcp)
===============================================================

Keep Terraform's state in a GCS bucket with versioning (it holds generated passwords for the GKE option).

A. One Compute Engine VM (up to about 200 people): appliance/
   terraform -chdir=deploy/gcp/appliance init
   terraform -chdir=deploy/gcp/appliance apply -var project=my-project -var hawk_host=hawk.example.com
   Point the DNS name at the output public_ip. Sign-in (SSH through IAP only):
   gcloud compute ssh hawk-ai --zone europe-west1-b --tunnel-through-iap -- sudo journalctl -u hawk-ai --no-pager | grep -B2 -A8 '======'

B. GKE Autopilot + Cloud SQL + Memorystore + Filestore (200 people and more): gke/
   terraform -chdir=deploy/gcp/gke init
   terraform -chdir=deploy/gcp/gke apply -var project=my-project -var 'master_authorized_cidrs=["203.0.113.10/32"]'
   o() { terraform -chdir=deploy/gcp/gke output -raw "$1"; }
   gcloud container clusters get-credentials "$(o cluster_name)" --region "$(o region)"
   kubectl create namespace hawk
   gcloud secrets versions access latest --secret "$(o connections_secret)" > /tmp/c.json
   python3 - <<PY
   import json, subprocess
   d = json.load(open("/tmp/c.json"))
   subprocess.run(["kubectl", "-n", "hawk", "create", "secret", "generic", "hawk-connections"] + [f"--from-literal={k}={v}" for k, v in d.items()], check=True)
   PY
   rm /tmp/c.json
   kubectl -n hawk create secret tls hawk-tls --cert=hawk.crt --key=hawk.key     # or a Google-managed certificate
   helm install hawk deploy/helm/hawk-ai -n hawk --set host=hawk.example.com --set ingress.className=gce \
     --set ingress.tls.secretName=hawk-tls --set persistence.storageClass=standard-rwx --set persistence.size=1Ti \
     --set postgresql.bundled=false --set redis.bundled=false --set externalConnections.existingSecret=hawk-connections \
     --set 'externalConnections.extraKeys={redis_ca.pem}'
   (Filestore's smallest basic HDD share is 1 TiB.)
