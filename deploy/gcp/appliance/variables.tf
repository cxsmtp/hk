variable "project" {
  description = "Google Cloud project id."
  type        = string
}

variable "region" {
  type    = string
  default = "europe-west1"
}

variable "zone" {
  type    = string
  default = "europe-west1-b"
}

variable "name" {
  type    = string
  default = "hawk-ai"
}

variable "hawk_host" {
  description = "The name people use to reach Hawk AI (DNS points at the static address)."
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
  type    = string
  default = "0.3.83"
}

variable "machine_type" {
  description = "n2-standard-4 (4 vCPU, 16 GB) for up to 200 people; n2-standard-2 for a 20-50 person pilot."
  type        = string
  default     = "n2-standard-4"
}

variable "data_disk_gb" {
  type    = number
  default = 256
}

variable "allowed_cidrs" {
  description = "Address ranges allowed to reach HTTPS (443) and the HTTP-to-HTTPS redirect (80)."
  type        = list(string)
  default     = ["0.0.0.0/0"]
}

variable "public_ip" {
  description = "A static public address. Without one, Hawk AI is reached on its private address (VPN, Interconnect, or a load balancer you add) and goes out through Cloud NAT."
  type        = bool
  default     = true
}
