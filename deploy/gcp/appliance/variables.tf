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
}

variable "hawk_version" {
  type    = string
  default = "0.3.80"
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
  type    = bool
  default = true
}
