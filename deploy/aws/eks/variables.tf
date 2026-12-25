variable "region" {
  type    = string
  default = "eu-west-1"
}

variable "name" {
  description = "Name prefix of the resources."
  type        = string
  default     = "hawk-ai"
}

variable "kubernetes_version" {
  type    = string
  default = "1.33"
}

variable "node_instance_type" {
  description = "3 × m7i.xlarge serve about 500 people; 4-6 × m7i.2xlarge about 1000."
  type        = string
  default     = "m7i.xlarge"
}

variable "node_count" {
  type    = number
  default = 3
}

variable "db_instance_class" {
  description = "db.m7g.large up to 500 people, db.m7g.xlarge to 1000, db.m7g.2xlarge beyond."
  type        = string
  default     = "db.m7g.large"
}

variable "db_storage_gb" {
  type    = number
  default = 128
}

variable "db_multi_az" {
  description = "A standby in another zone (doubles the database's cost)."
  type        = bool
  default     = false
}

variable "redis_node_type" {
  type    = string
  default = "cache.m7g.large"
}

variable "api_public_cidrs" {
  description = "Who may reach the Kubernetes API from the internet (it still needs IAM). Empty: private endpoint only."
  type        = list(string)
  default     = []
}

variable "vpc_cidr" {
  type    = string
  default = "10.70.0.0/16"
}
