Hawk AI on AWS (https://docs.cyquake.com/t/install-aws)
======================================================

Keep Terraform's state in an encrypted S3 backend (it holds generated passwords for the EKS option).

A. One EC2 instance (up to about 200 people): appliance/
   terraform -chdir=deploy/aws/appliance init
   terraform -chdir=deploy/aws/appliance apply -var hawk_host=hawk.example.com -var 'allowed_cidrs=["203.0.113.0/24"]'
   Point the DNS name at the output public_ip. Sign-in (Session Manager, no SSH):
   aws ssm start-session --target "$(terraform -chdir=deploy/aws/appliance output -raw instance_id)"
   sudo journalctl -u hawk-ai --no-pager | grep -B2 -A8 '======'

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
   aws secretsmanager get-secret-value --secret-id "$(o connections_secret)" --query SecretString --output text > /tmp/c.json
   kubectl -n hawk create secret generic hawk-connections --from-env-file=<(python3 -c 'import json;[print(f"{k}={v}") for k,v in json.load(open("/tmp/c.json")).items()]') && rm /tmp/c.json
   # An ingress controller with an AWS Network Load Balancer, and certificates from Let's Encrypt:
   helm install ingress-nginx ingress-nginx --repo https://kubernetes.github.io/ingress-nginx -n ingress-nginx --create-namespace \
     --set controller.service.annotations."service\.beta\.kubernetes\.io/aws-load-balancer-type"=nlb
   helm install cert-manager cert-manager --repo https://charts.jetstack.io -n cert-manager --create-namespace --set crds.enabled=true
   (create a ClusterIssuer "letsencrypt" for your email: https://cert-manager.io/docs/configuration/acme/)
   helm install hawk deploy/helm/hawk-ai -n hawk --set host=hawk.example.com --set ingress.className=nginx \
     --set ingress.annotations."cert-manager\.io/cluster-issuer"=letsencrypt --set persistence.storageClass=efs \
     --set postgresql.bundled=false --set redis.bundled=false --set externalConnections.existingSecret=hawk-connections
   Or the AWS Load Balancer Controller with an ACM certificate: --set ingress.className=alb and its annotations.
