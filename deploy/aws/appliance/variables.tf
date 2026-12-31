variable "region" {
  description = "AWS region."
  type        = string
  default     = "eu-west-1"
}

variable "name" {
  description = "Name prefix of the resources."
  type        = string
  default     = "hawk-ai"
}

variable "hawk_host" {
  description = "The name people use to reach Hawk AI (DNS points at the instance's Elastic IP)."
  type        = string
  validation {
    condition     = can(regex("^([a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?\\.)+[a-z]([a-z0-9-]{0,61}[a-z0-9])?$", var.hawk_host))
    error_message = "hawk_host must be a lower-case DNS name such as hawk.example.com."
  }
}

variable "private_gate" {
  description = "Only devices you approve reach Hawk AI at all (the private access gate, before its own sign-in). For an installation only its administrators should reach."
  type        = bool
  default     = false
}

variable "hawk_version" {
  description = "Hawk AI version (a tag of ghcr.io/cxsmtp/hk-appliance)."
  type        = string
  default     = "0.3.85"
}

variable "instance_type" {
  description = "m7i.xlarge (4 vCPU, 16 GB) for up to 200 people; m7i.large for a 20-50 person pilot."
  type        = string
  default     = "m7i.xlarge"
}

variable "data_volume_gb" {
  description = "Data volume (database, backups, evidence), gp3, encrypted."
  type        = number
  default     = 256
}

variable "allowed_cidrs" {
  description = "Address ranges allowed to reach HTTPS (443) and the HTTP-to-HTTPS redirect (80). Narrow to your offices and VPN when you can."
  type        = list(string)
  default     = ["0.0.0.0/0"]
}

variable "public_ip" {
  description = "An Elastic IP. Without one, Hawk AI is reached on its private address (VPN, Direct Connect, or a load balancer you add) and goes out through a NAT gateway."
  type        = bool
  default     = true
}

variable "vpc_cidr" {
  type    = string
  default = "10.60.0.0/24"
}
