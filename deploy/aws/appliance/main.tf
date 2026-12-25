# Hawk AI on one EC2 instance (Ubuntu 24.04 LTS, Podman, the one-container image), for up to about 200 people
# (https://docs.cyquake.com/t/install-aws). Creates: a VPC with one public subnet, a security group that lets in only HTTPS
# (443) and Let's Encrypt's check (80) from allowed_cidrs, the instance (IMDSv2 only, encrypted volumes, no SSH key:
# reach it with Systems Manager Session Manager), an encrypted gp3 data volume kept when the instance is replaced, and an
# Elastic IP.
#
#   terraform -chdir=deploy/aws/appliance init
#   terraform -chdir=deploy/aws/appliance apply -var hawk_host=hawk.example.com
#   aws ssm start-session --target "$(terraform -chdir=deploy/aws/appliance output -raw instance_id)"
#   sudo journalctl -u hawk-ai --no-pager | grep -B2 -A8 '======'      # the first administrator's sign-in

data "aws_availability_zones" "available" {
  state = "available"
}

data "aws_ami" "ubuntu" {
  most_recent = true
  owners      = ["099720109477"] # Canonical
  filter {
    name   = "name"
    values = ["ubuntu/images/hvm-ssd-gp3/ubuntu-noble-24.04-amd64-server-*"]
  }
  filter {
    name   = "virtualization-type"
    values = ["hvm"]
  }
}

locals {
  az = data.aws_availability_zones.available.names[0]
  cloud_init = replace(replace(replace(file("${path.module}/../../cloud-init/hawk-appliance.yaml"),
    "@@HAWK_HOST@@", var.hawk_host),
    "@@HAWK_IMAGE@@", "ghcr.io/cxsmtp/hk-appliance:${var.hawk_version}"),
  "@@DATA_DEVICE@@", "/dev/disk/by-id/nvme-Amazon_Elastic_Block_Store_${replace(aws_ebs_volume.data.id, "-", "")}")
}

resource "aws_vpc" "hawk" {
  cidr_block           = var.vpc_cidr
  enable_dns_hostnames = true
  tags                 = { Name = var.name }
}

resource "aws_internet_gateway" "hawk" {
  vpc_id = aws_vpc.hawk.id
}

resource "aws_subnet" "hawk" {
  vpc_id            = aws_vpc.hawk.id
  cidr_block        = var.vpc_cidr
  availability_zone = local.az
  tags              = { Name = var.name }
}

resource "aws_route_table" "hawk" {
  vpc_id = aws_vpc.hawk.id
  route {
    cidr_block = "0.0.0.0/0"
    gateway_id = aws_internet_gateway.hawk.id
  }
}

resource "aws_route_table_association" "hawk" {
  subnet_id      = aws_subnet.hawk.id
  route_table_id = aws_route_table.hawk.id
}

# The VPC's default security group allows nothing.
resource "aws_default_security_group" "default" {
  vpc_id = aws_vpc.hawk.id
}

resource "aws_security_group" "hawk" {
  name        = "${var.name}-web"
  description = "Hawk AI: HTTPS, and HTTP for the redirect and Let's Encrypt"
  vpc_id      = aws_vpc.hawk.id
}

resource "aws_vpc_security_group_ingress_rule" "https" {
  for_each          = toset(var.allowed_cidrs)
  security_group_id = aws_security_group.hawk.id
  description       = "HTTPS"
  ip_protocol       = "tcp"
  from_port         = 443
  to_port           = 443
  cidr_ipv4         = each.value
}

resource "aws_vpc_security_group_ingress_rule" "http" {
  for_each          = toset(var.allowed_cidrs)
  security_group_id = aws_security_group.hawk.id
  description       = "HTTP redirect to HTTPS and Let's Encrypt's check"
  ip_protocol       = "tcp"
  from_port         = 80
  to_port           = 80
  cidr_ipv4         = each.value
}

# Out: image pulls, updates, connectors, mail (Hawk AI only calls what is configured in it).
resource "aws_vpc_security_group_egress_rule" "all" {
  security_group_id = aws_security_group.hawk.id
  description       = "Outbound"
  ip_protocol       = "-1"
  cidr_ipv4         = "0.0.0.0/0"
}

# Session Manager instead of SSH: no port 22, no key to lose.
data "aws_iam_policy_document" "assume_ec2" {
  statement {
    actions = ["sts:AssumeRole"]
    principals {
      type        = "Service"
      identifiers = ["ec2.amazonaws.com"]
    }
  }
}

resource "aws_iam_role" "hawk" {
  name               = "${var.name}-instance"
  assume_role_policy = data.aws_iam_policy_document.assume_ec2.json
}

resource "aws_iam_role_policy_attachment" "ssm" {
  role       = aws_iam_role.hawk.name
  policy_arn = "arn:aws:iam::aws:policy/AmazonSSMManagedInstanceCore"
}

resource "aws_iam_instance_profile" "hawk" {
  name = "${var.name}-instance"
  role = aws_iam_role.hawk.name
}

resource "aws_ebs_volume" "data" {
  availability_zone = local.az
  size              = var.data_volume_gb
  type              = "gp3"
  encrypted         = true
  tags              = { Name = "${var.name}-data" }
  lifecycle {
    prevent_destroy = true
  }
}

resource "aws_instance" "hawk" {
  ami                    = data.aws_ami.ubuntu.id
  instance_type          = var.instance_type
  subnet_id              = aws_subnet.hawk.id
  vpc_security_group_ids = [aws_security_group.hawk.id]
  iam_instance_profile   = aws_iam_instance_profile.hawk.name
  user_data              = local.cloud_init
  ebs_optimized          = true
  monitoring             = true

  metadata_options {
    http_tokens                 = "required" # IMDSv2 only
    http_put_response_hop_limit = 1          # containers cannot reach the instance's credentials
    http_endpoint               = "enabled"
  }

  root_block_device {
    volume_type = "gp3"
    volume_size = 40
    encrypted   = true
  }

  tags = { Name = var.name }

  lifecycle {
    ignore_changes = [ami, user_data]
  }
}

resource "aws_volume_attachment" "data" {
  device_name = "/dev/sdf"
  volume_id   = aws_ebs_volume.data.id
  instance_id = aws_instance.hawk.id
}

resource "aws_eip" "hawk" {
  count    = var.public_ip ? 1 : 0
  domain   = "vpc"
  instance = aws_instance.hawk.id
}
