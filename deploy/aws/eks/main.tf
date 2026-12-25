# Hawk AI on Amazon EKS with Amazon RDS for PostgreSQL, ElastiCache (Redis OSS) and Amazon EFS, for 200 people and more
# (https://docs.cyquake.com/t/install-aws). Creates a VPC (two zones, private subnets for everything, a NAT gateway), the
# EKS cluster (access entries, private nodes, VPC CNI network policy, EFS CSI driver with Pod Identity), RDS PostgreSQL 16
# (private, encrypted, TLS required, 14 days of backups), ElastiCache with TLS and an AUTH token, an encrypted EFS file
# system for the shared files, and one Secrets Manager secret with the four connection strings the Helm chart needs.
# Then install deploy/helm/hawk-ai on it (deploy/aws/README.txt has every command).
#
# The generated passwords are in Terraform's state: keep the state in an encrypted, access-controlled backend (an S3
# bucket with encryption and versioning), never in a repository.
#
#   terraform -chdir=deploy/aws/eks init
#   terraform -chdir=deploy/aws/eks apply

data "aws_availability_zones" "available" {
  state = "available"
}

locals {
  azs     = slice(data.aws_availability_zones.available.names, 0, 2)
  private = [for i, _ in local.azs : cidrsubnet(var.vpc_cidr, 4, i)]
  public  = [for i, _ in local.azs : cidrsubnet(var.vpc_cidr, 8, 200 + i)]
}

# ---- Network ---------------------------------------------------------------------------------------------------------

resource "aws_vpc" "hawk" {
  cidr_block           = var.vpc_cidr
  enable_dns_hostnames = true
  enable_dns_support   = true
  tags                 = { Name = var.name }
}

resource "aws_default_security_group" "default" {
  vpc_id = aws_vpc.hawk.id
}

resource "aws_internet_gateway" "hawk" {
  vpc_id = aws_vpc.hawk.id
}

resource "aws_subnet" "public" {
  count             = length(local.azs)
  vpc_id            = aws_vpc.hawk.id
  cidr_block        = local.public[count.index]
  availability_zone = local.azs[count.index]
  tags              = { Name = "${var.name}-public-${count.index}", "kubernetes.io/role/elb" = "1" }
}

resource "aws_subnet" "private" {
  count             = length(local.azs)
  vpc_id            = aws_vpc.hawk.id
  cidr_block        = local.private[count.index]
  availability_zone = local.azs[count.index]
  tags              = { Name = "${var.name}-private-${count.index}", "kubernetes.io/role/internal-elb" = "1" }
}

resource "aws_eip" "nat" {
  domain = "vpc"
}

resource "aws_nat_gateway" "hawk" {
  allocation_id = aws_eip.nat.id
  subnet_id     = aws_subnet.public[0].id
  depends_on    = [aws_internet_gateway.hawk]
}

resource "aws_route_table" "public" {
  vpc_id = aws_vpc.hawk.id
  route {
    cidr_block = "0.0.0.0/0"
    gateway_id = aws_internet_gateway.hawk.id
  }
}

resource "aws_route_table" "private" {
  vpc_id = aws_vpc.hawk.id
  route {
    cidr_block     = "0.0.0.0/0"
    nat_gateway_id = aws_nat_gateway.hawk.id
  }
}

resource "aws_route_table_association" "public" {
  count          = length(local.azs)
  subnet_id      = aws_subnet.public[count.index].id
  route_table_id = aws_route_table.public.id
}

resource "aws_route_table_association" "private" {
  count          = length(local.azs)
  subnet_id      = aws_subnet.private[count.index].id
  route_table_id = aws_route_table.private.id
}

# ---- EKS -------------------------------------------------------------------------------------------------------------

data "aws_iam_policy_document" "assume_eks" {
  statement {
    actions = ["sts:AssumeRole", "sts:TagSession"]
    principals {
      type        = "Service"
      identifiers = ["eks.amazonaws.com"]
    }
  }
}

resource "aws_iam_role" "cluster" {
  name               = "${var.name}-cluster"
  assume_role_policy = data.aws_iam_policy_document.assume_eks.json
}

resource "aws_iam_role_policy_attachment" "cluster" {
  role       = aws_iam_role.cluster.name
  policy_arn = "arn:aws:iam::aws:policy/AmazonEKSClusterPolicy"
}

resource "aws_kms_key" "eks" {
  description         = "${var.name}: Kubernetes Secrets encryption"
  enable_key_rotation = true
}

resource "aws_eks_cluster" "hawk" {
  name     = var.name
  version  = var.kubernetes_version
  role_arn = aws_iam_role.cluster.arn

  access_config {
    authentication_mode                         = "API"
    bootstrap_cluster_creator_admin_permissions = true
  }

  vpc_config {
    subnet_ids              = aws_subnet.private[*].id
    endpoint_private_access = true
    endpoint_public_access  = length(var.api_public_cidrs) > 0
    public_access_cidrs     = length(var.api_public_cidrs) > 0 ? var.api_public_cidrs : null
  }

  encryption_config {
    resources = ["secrets"]
    provider {
      key_arn = aws_kms_key.eks.arn
    }
  }

  enabled_cluster_log_types = ["api", "audit", "authenticator"]

  depends_on = [aws_iam_role_policy_attachment.cluster]
}

data "aws_iam_policy_document" "assume_ec2" {
  statement {
    actions = ["sts:AssumeRole"]
    principals {
      type        = "Service"
      identifiers = ["ec2.amazonaws.com"]
    }
  }
}

resource "aws_iam_role" "nodes" {
  name               = "${var.name}-nodes"
  assume_role_policy = data.aws_iam_policy_document.assume_ec2.json
}

resource "aws_iam_role_policy_attachment" "nodes" {
  for_each = toset([
    "arn:aws:iam::aws:policy/AmazonEKSWorkerNodePolicy",
    "arn:aws:iam::aws:policy/AmazonEC2ContainerRegistryReadOnly",
    "arn:aws:iam::aws:policy/AmazonEKS_CNI_Policy",
    "arn:aws:iam::aws:policy/AmazonSSMManagedInstanceCore",
  ])
  role       = aws_iam_role.nodes.name
  policy_arn = each.value
}

resource "aws_launch_template" "nodes" {
  name_prefix = "${var.name}-nodes-"
  metadata_options {
    http_tokens                 = "required"
    http_put_response_hop_limit = 1 # pods cannot use the node's credentials
  }
  block_device_mappings {
    device_name = "/dev/xvda"
    ebs {
      volume_size = 80
      volume_type = "gp3"
      encrypted   = true
    }
  }
}

resource "aws_eks_node_group" "hawk" {
  cluster_name    = aws_eks_cluster.hawk.name
  node_group_name = "hawk"
  node_role_arn   = aws_iam_role.nodes.arn
  subnet_ids      = aws_subnet.private[*].id
  instance_types  = [var.node_instance_type]
  ami_type        = "AL2023_x86_64_STANDARD"

  launch_template {
    id      = aws_launch_template.nodes.id
    version = aws_launch_template.nodes.latest_version
  }

  scaling_config {
    desired_size = var.node_count
    min_size     = 2
    max_size     = max(var.node_count * 2, 4)
  }

  update_config {
    max_unavailable = 1
  }

  depends_on = [aws_iam_role_policy_attachment.nodes]
}

resource "aws_eks_addon" "pod_identity" {
  cluster_name = aws_eks_cluster.hawk.name
  addon_name   = "eks-pod-identity-agent"
}

resource "aws_eks_addon" "vpc_cni" {
  cluster_name = aws_eks_cluster.hawk.name
  addon_name   = "vpc-cni"
  # Enforces the chart's NetworkPolicies.
  configuration_values = jsonencode({ enableNetworkPolicy = "true" })
}

data "aws_iam_policy_document" "assume_pod_identity" {
  statement {
    actions = ["sts:AssumeRole", "sts:TagSession"]
    principals {
      type        = "Service"
      identifiers = ["pods.eks.amazonaws.com"]
    }
  }
}

resource "aws_iam_role" "efs_csi" {
  name               = "${var.name}-efs-csi"
  assume_role_policy = data.aws_iam_policy_document.assume_pod_identity.json
}

resource "aws_iam_role_policy_attachment" "efs_csi" {
  role       = aws_iam_role.efs_csi.name
  policy_arn = "arn:aws:iam::aws:policy/service-role/AmazonEFSCSIDriverPolicy"
}

resource "aws_eks_addon" "efs_csi" {
  cluster_name = aws_eks_cluster.hawk.name
  addon_name   = "aws-efs-csi-driver"
  pod_identity_association {
    role_arn        = aws_iam_role.efs_csi.arn
    service_account = "efs-csi-controller-sa"
  }
  depends_on = [aws_eks_node_group.hawk, aws_eks_addon.pod_identity]
}

# ---- Shared files: EFS -----------------------------------------------------------------------------------------------

resource "aws_security_group" "efs" {
  name        = "${var.name}-efs"
  description = "NFS from the EKS nodes"
  vpc_id      = aws_vpc.hawk.id
}

resource "aws_vpc_security_group_ingress_rule" "efs" {
  security_group_id            = aws_security_group.efs.id
  description                  = "NFS from the cluster"
  ip_protocol                  = "tcp"
  from_port                    = 2049
  to_port                      = 2049
  referenced_security_group_id = aws_eks_cluster.hawk.vpc_config[0].cluster_security_group_id
}

resource "aws_efs_file_system" "hawk" {
  encrypted        = true
  performance_mode = "generalPurpose"
  throughput_mode  = "elastic"
  tags             = { Name = "${var.name}-shared" }
}

resource "aws_efs_mount_target" "hawk" {
  count           = length(local.azs)
  file_system_id  = aws_efs_file_system.hawk.id
  subnet_id       = aws_subnet.private[count.index].id
  security_groups = [aws_security_group.efs.id]
}

# ---- PostgreSQL: RDS -------------------------------------------------------------------------------------------------

resource "random_password" "db" {
  length  = 40
  special = false # it goes into a URL
}

resource "aws_db_subnet_group" "hawk" {
  name       = var.name
  subnet_ids = aws_subnet.private[*].id
}

resource "aws_security_group" "db" {
  name        = "${var.name}-db"
  description = "PostgreSQL and Redis from the EKS cluster only"
  vpc_id      = aws_vpc.hawk.id
}

resource "aws_vpc_security_group_ingress_rule" "db" {
  for_each                     = { postgres = 5432, redis = 6379 }
  security_group_id            = aws_security_group.db.id
  description                  = each.key
  ip_protocol                  = "tcp"
  from_port                    = each.value
  to_port                      = each.value
  referenced_security_group_id = aws_eks_cluster.hawk.vpc_config[0].cluster_security_group_id
}

resource "aws_db_parameter_group" "hawk" {
  name   = "${var.name}-pg16"
  family = "postgres16"
  parameter {
    name  = "rds.force_ssl"
    value = "1"
  }
}

resource "aws_db_instance" "hawk" {
  identifier                          = var.name
  engine                              = "postgres"
  engine_version                      = "16"
  instance_class                      = var.db_instance_class
  allocated_storage                   = var.db_storage_gb
  max_allocated_storage               = var.db_storage_gb * 4
  storage_type                        = "gp3"
  storage_encrypted                   = true
  db_name                             = "hawk"
  username                            = "hawk"
  password                            = random_password.db.result
  db_subnet_group_name                = aws_db_subnet_group.hawk.name
  vpc_security_group_ids              = [aws_security_group.db.id]
  parameter_group_name                = aws_db_parameter_group.hawk.name
  publicly_accessible                 = false
  multi_az                            = var.db_multi_az
  backup_retention_period             = 14
  deletion_protection                 = true
  skip_final_snapshot                 = false
  final_snapshot_identifier           = "${var.name}-final"
  copy_tags_to_snapshot               = true
  auto_minor_version_upgrade          = true
  performance_insights_enabled        = true
  iam_database_authentication_enabled = false
  enabled_cloudwatch_logs_exports     = ["postgresql"]
}

# ---- Redis: ElastiCache ----------------------------------------------------------------------------------------------

resource "random_password" "redis" {
  length  = 48
  special = false
}

resource "aws_elasticache_subnet_group" "hawk" {
  name       = var.name
  subnet_ids = aws_subnet.private[*].id
}

resource "aws_elasticache_replication_group" "hawk" {
  replication_group_id       = var.name
  description                = "Hawk AI"
  engine                     = "redis"
  engine_version             = "7.1"
  node_type                  = var.redis_node_type
  num_cache_clusters         = 2
  automatic_failover_enabled = true
  multi_az_enabled           = true
  port                       = 6379
  subnet_group_name          = aws_elasticache_subnet_group.hawk.name
  security_group_ids         = [aws_security_group.db.id]
  at_rest_encryption_enabled = true
  transit_encryption_enabled = true
  auth_token                 = random_password.redis.result
  snapshot_retention_limit   = 3
}

# ---- The connection strings, for the Helm chart ----------------------------------------------------------------------

locals {
  redis_base = "rediss://:${random_password.redis.result}@${aws_elasticache_replication_group.hawk.primary_endpoint_address}:6379"
}

resource "aws_secretsmanager_secret" "connections" {
  name                    = "${var.name}/connections"
  description             = "Hawk AI: database_url, redis_url, celery_broker_url, celery_result_backend"
  recovery_window_in_days = 7
}

resource "aws_secretsmanager_secret_version" "connections" {
  secret_id = aws_secretsmanager_secret.connections.id
  secret_string = jsonencode({
    database_url          = "postgresql+psycopg2://hawk:${random_password.db.result}@${aws_db_instance.hawk.address}:5432/hawk?sslmode=require"
    redis_url             = "${local.redis_base}/0?ssl_cert_reqs=required"
    celery_broker_url     = "${local.redis_base}/1?ssl_cert_reqs=required"
    celery_result_backend = "${local.redis_base}/2?ssl_cert_reqs=required"
  })
}
