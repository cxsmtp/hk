variable "project" {
  description = "Google Cloud project id."
  type        = string
}

variable "region" {
  type    = string
  default = "europe-west1"
}

variable "name" {
  type    = string
  default = "hawk-ai"
}

variable "db_tier" {
  description = "db-custom-2-8192 up to 500 people, db-custom-4-16384 to 1000, db-custom-8-32768 beyond."
  type        = string
  default     = "db-custom-2-8192"
}

variable "db_high_availability" {
  description = "A standby in another zone (REGIONAL; doubles the database's cost)."
  type        = bool
  default     = false
}

variable "redis_memory_gb" {
  type    = number
  default = 5
}

variable "master_authorized_cidrs" {
  description = "Who may reach the Kubernetes API (it still needs IAM), e.g. your office or VPN address. Empty: nobody from outside the VPC."
  type        = list(string)
  default     = []
}
