Hawk AI on AWS (https://docs.cyquake.com/t/install-aws)
======================================================

Keep Terraform's state in an encrypted S3 backend (it holds generated passwords for the EKS option).

A. One EC2 instance (up to about 200 people): appliance/
   terraform -chdir=deploy/aws/appliance init
   terraform -chdir=deploy/aws/appliance apply -var hawk_host=hawk.example.com -var 'allowed_cidrs=["203.0.113.0/24"]'
   Point the DNS name at the output public_ip. Sign-in (Session Manager, no SSH):
   aws ssm start-session --target "$(terraform -chdir=deploy/aws/appliance output -raw instance_id)"
   sudo journalctl -u hawk-ai --no-pager | grep -B2 -A8 '======'
   The instance reaches the internet from its first boot (a public address at launch; with -var public_ip=false, a NAT
   gateway). If the data volume is not attached within 10 minutes, Hawk AI does not start (systemctl status hawk-ai
   says why) rather than keep its data on the system disk.

B. EKS + RDS PostgreSQL + ElastiCache + EFS (200 people and more): eks/
   terraform -chdir=deploy/aws/eks init && terraform -chdir=deploy/aws/eks apply -var 'api_public_cidrs=["203.0.113.10/32"]'
   o() { terraform -chdir=deploy/aws/eks output -raw "$1"; }
   aws eks update-kubeconfig --region "$(o region)" --name "$(o cluster_name)"
   kubectl apply -f - <<YAML
   apiVersion: storage.k8s.io/v1
   kind: StorageClass
   metadata: { name: efs }
   provisioner: efs.csi.aws.com
   parameters: { provisioningMode: efs-ap, fileSystemId: "$(o efs_file_system_id)", directoryPerms: "700", uid: "1000", gid: "1000" }
   YAML
   kubectl create namespace hawk
   # The connection strings, as files only you can read (never on a command line), plus RDS's CA to verify the server:
   umask 077; d="$(mktemp -d)"
   aws secretsmanager get-secret-value --secret-id "$(o connections_secret)" --query SecretString --output text \
     | python3 -c 'import json,sys,os; [open(os.path.join(sys.argv[1], k), "w").write(v) for k, v in json.load(sys.stdin).items()]' "$d"
   curl -fsSL https://truststore.pki.rds.amazonaws.com/global/global-bundle.pem > "$d/postgres_ca.pem"
   sed -i 's/sslmode=require/sslmode=verify-full\&sslrootcert=\/run\/secrets\/postgres_ca.pem/' "$d/database_url"
   kubectl -n hawk create secret generic hawk-connections --from-file="$d"
   rm -rf "$d"
   # An ingress controller with an AWS Network Load Balancer that keeps the visitor's address (Local), and certificates
   # from Let's Encrypt:
   helm install ingress-nginx ingress-nginx --repo https://kubernetes.github.io/ingress-nginx -n ingress-nginx --create-namespace \
     --set controller.service.annotations."service\.beta\.kubernetes\.io/aws-load-balancer-type"=nlb \
     --set controller.service.externalTrafficPolicy=Local
   helm install cert-manager cert-manager --repo https://charts.jetstack.io -n cert-manager --create-namespace --set crds.enabled=true
   (create a ClusterIssuer "letsencrypt" for your email: https://cert-manager.io/docs/configuration/acme/)
   helm install hawk deploy/helm/hawk-ai -n hawk --set host=hawk.example.com --set ingress.className=nginx \
     --set ingress.annotations."cert-manager\.io/cluster-issuer"=letsencrypt --set persistence.storageClass=efs \
     --set postgresql.bundled=false --set redis.bundled=false --set externalConnections.existingSecret=hawk-connections \
     --set 'externalConnections.extraKeys={postgres_ca.pem}' --set networkPolicy.ingressFromNamespaceLabels."kubernetes\.io/metadata\.name"=ingress-nginx
   The first administrator (admin@hawk.local); the password is never printed in a log:
   kubectl -n hawk exec deploy/hawk-hawk-ai-api -c api -- cat /data/first-admin-password.txt
   Or the AWS Load Balancer Controller with an ACM certificate: --set ingress.className=alb and its annotations; in IP
   mode, add the VPC's range to networkPolicy.ingressFromCIDRs (the load balancer reaches the pods directly).
   Least privilege: Terraform's connection string uses RDS's master user "hawk". Before installing, you can create a
   role that owns only Hawk AI's database and use it in database_url instead (the same SQL as deploy/azure/README.txt
   step 1, from a pod in the cluster: CREATE ROLE hawk_app LOGIN PASSWORD …; GRANT hawk_app TO CURRENT_USER;
   ALTER DATABASE hawk OWNER TO hawk_app;), keeping the master user for emergencies.
