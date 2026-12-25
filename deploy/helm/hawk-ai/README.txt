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

Your own PostgreSQL and Redis (recommended above 200 people):

  kubectl -n hawk create secret generic hawk-connections \
    --from-literal=database_url='postgresql+psycopg2://hawk:<password>@<host>:5432/hawk?sslmode=require' \
    --from-literal=redis_url='rediss://:<password>@<host>:6380/0?ssl_cert_reqs=required' \
    --from-literal=celery_broker_url='rediss://:<password>@<host>:6380/1?ssl_cert_reqs=required' \
    --from-literal=celery_result_backend='rediss://:<password>@<host>:6380/2?ssl_cert_reqs=required'
  helm install hawk deploy/helm/hawk-ai -n hawk -f my-values.yaml \
    --set postgresql.bundled=false --set redis.bundled=false --set externalConnections.existingSecret=hawk-connections

First sign-in:   kubectl -n hawk logs -l app.kubernetes.io/component=api --tail=-1 | grep -B2 -A8 '======'
Update:          helm upgrade hawk deploy/helm/hawk-ai -n hawk --reuse-values --set image.tag=<version>
Back up:         the database (your provider's backups, or Settings → Backups & health) AND the Secret hawk-hawk-ai-app.

OpenShift: --set ingress.enabled=false, then expose the proxy Service with an edge Route:
  oc -n hawk create route edge hawk --service=hawk-hawk-ai-proxy --hostname=hawk.example.com --insecure-policy=Redirect
The pods run as uid 1000; on OpenShift give the release's service account the nonroot-v2 SCC:
  oc -n hawk adm policy add-scc-to-user nonroot-v2 -z default

Sizing (per pod): api 1 vCPU / 2-3 GB per 3 processes (about 200 browsers); add api replicas for more.
