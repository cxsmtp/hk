Hawk AI Helm chart (https://docs.cyquake.com/t/install-kubernetes)
==================================================================

Any Kubernetes 1.27+ (AKS, EKS, GKE, OpenShift, Rancher, on-premises). Services: proxy (one origin for the console and
/api), web, api, worker, beat (exactly one), a migrate Job per release, and, unless you bring your own, PostgreSQL 16 and
Redis 7 as StatefulSets. HTTPS ends at your ingress.

Needs: an ingress controller (or a Route / Gateway), a TLS certificate for the host (cert-manager or a Secret), a
ReadWriteMany storage class (Azure Files, EFS, Filestore, NFS, ODF) or colocate=true with ReadWriteOnce, and a CNI that
enforces NetworkPolicy.

Smallest install (bundled PostgreSQL and Redis):

  kubectl create namespace hawk
  kubectl -n hawk create secret tls hawk-tls --cert=hawk.crt --key=hawk.key
  helm install hawk deploy/helm/hawk-ai -n hawk \
    --set host=hawk.example.com --set ingress.className=nginx --set ingress.tls.secretName=hawk-tls \
    --set persistence.storageClass=<rwx-class>

Your own PostgreSQL and Redis (recommended above 200 people). Connect as a role that owns only Hawk AI's database, not
as the server administrator, and verify the server's certificate. Write each value to a file (umask 077) and create the
Secret from the files, so no password is on a command line:

  umask 077; d="$(mktemp -d)"
  printf '%s' 'postgresql+psycopg2://hawk_app:<password>@<host>:5432/hawk?sslmode=verify-full&sslrootcert=/run/secrets/postgres_ca.pem' > "$d/database_url"
  printf '%s' 'rediss://:<password>@<host>:6380/0?ssl_cert_reqs=required' > "$d/redis_url"
  printf '%s' 'rediss://:<password>@<host>:6380/1?ssl_cert_reqs=required' > "$d/celery_broker_url"
  printf '%s' 'rediss://:<password>@<host>:6380/2?ssl_cert_reqs=required' > "$d/celery_result_backend"
  cp <your provider's CA bundle> "$d/postgres_ca.pem"
  kubectl -n hawk create secret generic hawk-connections --from-file="$d/database_url" --from-file="$d/redis_url" \
    --from-file="$d/celery_broker_url" --from-file="$d/celery_result_backend" --from-file="$d/postgres_ca.pem"
  rm -rf "$d"
  helm install hawk deploy/helm/hawk-ai -n hawk -f my-values.yaml \
    --set postgresql.bundled=false --set redis.bundled=false --set externalConnections.existingSecret=hawk-connections \
    --set 'externalConnections.extraKeys={postgres_ca.pem}'
  (CA bundles: Amazon RDS https://truststore.pki.rds.amazonaws.com/global/global-bundle.pem; Azure: DigiCert Global
  Root G2 and Microsoft RSA Root CA 2017, deploy/azure/README.txt; Cloud SQL: gcloud sql instances describe <instance>
  --format='value(serverCaCert.cert)', with sslmode=verify-ca, as its certificate names the instance, not the private
  address.)

First sign-in: the password is never printed in a log (cluster logs are often collected centrally; whoever reads them
could sign in first). Email admin@hawk.local; password:
  kubectl -n hawk exec deploy/hawk-hawk-ai-api -c api -- cat /data/first-admin-password.txt
Update:          helm upgrade hawk deploy/helm/hawk-ai -n hawk --reuse-values --set image.tag=<version>
                 Forward only: never helm rollback across versions (an older migrate Job cannot use a newer database).
Back up:         the database (your provider's backups, or Settings → Backups & health) AND the Secret hawk-hawk-ai-app.
Restore:         copy the .hkbackup into the data volume's backups folder, then
                   helm upgrade hawk deploy/helm/hawk-ai -n hawk --reuse-values --set restore.file=/backups/<file>.hkbackup
                 (api, worker and beat stop; the migrate Job restores and migrates), then bring them back:
                   helm upgrade hawk deploy/helm/hawk-ai -n hawk --reuse-values --set restore.file=

The visitor's address (the sign-in limits count per address, and the audit log records it): the proxy believes
X-Forwarded-For only from proxy.trustedProxies (private ranges by default), reading it from the right, and passes the
API one address. Keep the address all the way to the ingress controller:
  - ingress-nginx behind a cloud load balancer: controller.service.externalTrafficPolicy=Local (or proxy protocol);
  - proxyService.type=LoadBalancer: externalTrafficPolicy Local is the chart's default;
  - visitors on private addresses (internal load balancer, VPN): set proxy.trustedProxies to the ingress controller's
    pod or subnet range only.
Load balancers that send traffic straight to pod addresses are outside the network policy's pods: list their ranges in
networkPolicy.ingressFromCIDRs (Google Cloud: 130.211.0.0/22 and 35.191.0.0/16; ALB in IP mode: the VPC range;
Application Gateway: its subnet). Their health check is the proxy's readiness probe, /.hawk/healthz on the serving port.

Pods cannot reach the cloud's instance metadata service (networkPolicy.denyMetadataEgress), no Kubernetes API token is
mounted in any pod, and every pod runs as non-root with a read-only root file system and no capabilities.

Filestore and other NFS shares may ignore fsGroup: if the pods cannot write the shared volume, set
fixSharedVolumePermissions=true (a short init container, as root with only CHOWN and FOWNER, gives uid 1000 the folders).

OpenShift: --set ingress.enabled=false, then expose the proxy Service with an edge Route:
  oc -n hawk create route edge hawk --service=hawk-hawk-ai-proxy --hostname=hawk.example.com --insecure-policy=Redirect
The pods run as uid 1000; on OpenShift give the release's service account the nonroot-v2 SCC:
  oc -n hawk adm policy add-scc-to-user nonroot-v2 -z hawk-hawk-ai

Sizing (per pod): api 1 vCPU / 2-3 GB per 3 processes (about 200 browsers); add api replicas for more.
