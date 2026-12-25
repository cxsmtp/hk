# Hawk AI on GKE Autopilot with Cloud SQL for PostgreSQL, Memorystore for Redis and Filestore, for 200 people and more
# (https://docs.cyquake.com/t/install-gcp). Creates a VPC with private Google access and Cloud NAT, a private GKE Autopilot
# cluster (Dataplane V2 enforces the chart's NetworkPolicies; Filestore CSI for the shared files), Cloud SQL PostgreSQL 16
# on a private address only (TLS required, 14 days of backups, point-in-time recovery), Memorystore Redis (Standard HA,
# AUTH, TLS) and one Secret Manager secret with the four connection strings and Memorystore's CA the Helm chart needs.
# Then install deploy/helm/hawk-ai on it (deploy/gcp/README.txt has every command).
#
# The generated passwords are in Terraform's state: keep the state in an encrypted, access-controlled backend (a GCS
# bucket with versioning), never in a repository.
#
#   terraform -chdir=deploy/gcp/gke init
#   terraform -chdir=deploy/gcp/gke apply -var project=my-project

resource "google_project_service" "apis" {
  for_each = toset([
    "container.googleapis.com",
    "sqladmin.googleapis.com",
    "redis.googleapis.com",
    "servicenetworking.googleapis.com",
    "secretmanager.googleapis.com",
    "file.googleapis.com",
  ])
  service            = each.value
  disable_on_destroy = false
}

resource "google_compute_network" "hawk" {
  name                    = var.name
  auto_create_subnetworks = false
}

resource "google_compute_subnetwork" "hawk" {
  name                     = var.name
  network                  = google_compute_network.hawk.id
  region                   = var.region
  ip_cidr_range            = "10.70.0.0/20"
  private_ip_google_access = true
  secondary_ip_range {
    range_name    = "pods"
    ip_cidr_range = "10.72.0.0/14"
  }
  secondary_ip_range {
    range_name    = "services"
    ip_cidr_range = "10.76.0.0/20"
  }
}

resource "google_compute_router" "hawk" {
  name    = var.name
  network = google_compute_network.hawk.id
  region  = var.region
}

resource "google_compute_router_nat" "hawk" {
  name                               = var.name
  router                             = google_compute_router.hawk.name
  region                             = var.region
  nat_ip_allocate_option             = "AUTO_ONLY"
  source_subnetwork_ip_ranges_to_nat = "ALL_SUBNETWORKS_ALL_IP_RANGES"
}

# Private services access: Cloud SQL and Memorystore get addresses inside this VPC, none on the internet.
resource "google_compute_global_address" "services" {
  name          = "${var.name}-services"
  purpose       = "VPC_PEERING"
  address_type  = "INTERNAL"
  prefix_length = 20
  network       = google_compute_network.hawk.id
}

resource "google_service_networking_connection" "services" {
  network                 = google_compute_network.hawk.id
  service                 = "servicenetworking.googleapis.com"
  reserved_peering_ranges = [google_compute_global_address.services.name]
  depends_on              = [google_project_service.apis]
}

# ---- GKE Autopilot ---------------------------------------------------------------------------------------------------

resource "google_container_cluster" "hawk" {
  name                = var.name
  location            = var.region
  enable_autopilot    = true
  network             = google_compute_network.hawk.id
  subnetwork          = google_compute_subnetwork.hawk.id
  deletion_protection = true

  ip_allocation_policy {
    cluster_secondary_range_name  = "pods"
    services_secondary_range_name = "services"
  }

  private_cluster_config {
    enable_private_nodes    = true
    enable_private_endpoint = false
  }

  master_authorized_networks_config {
    gcp_public_cidrs_access_enabled = false
    dynamic "cidr_blocks" {
      for_each = var.master_authorized_cidrs
      content {
        cidr_block = cidr_blocks.value
      }
    }
  }

  release_channel {
    channel = "REGULAR"
  }

  addons_config {
    gcp_filestore_csi_driver_config {
      enabled = true
    }
  }

  depends_on = [google_project_service.apis]
}

# ---- PostgreSQL: Cloud SQL -------------------------------------------------------------------------------------------

resource "random_password" "db" {
  length  = 40
  special = false
}

resource "google_sql_database_instance" "hawk" {
  name                = var.name
  database_version    = "POSTGRES_16"
  region              = var.region
  deletion_protection = true

  settings {
    tier              = var.db_tier
    edition           = "ENTERPRISE"
    availability_type = var.db_high_availability ? "REGIONAL" : "ZONAL"
    disk_type         = "PD_SSD"
    disk_autoresize   = true

    ip_configuration {
      ipv4_enabled    = false
      private_network = google_compute_network.hawk.id
      ssl_mode        = "ENCRYPTED_ONLY"
    }

    backup_configuration {
      enabled                        = true
      point_in_time_recovery_enabled = true
      backup_retention_settings {
        retained_backups = 14
      }
    }

    database_flags {
      name  = "log_connections"
      value = "on"
    }
  }

  depends_on = [google_service_networking_connection.services]
}

resource "google_sql_database" "hawk" {
  name     = "hawk"
  instance = google_sql_database_instance.hawk.name
}

resource "google_sql_user" "hawk" {
  name     = "hawk"
  instance = google_sql_database_instance.hawk.name
  password = random_password.db.result
}

# ---- Redis: Memorystore ----------------------------------------------------------------------------------------------

resource "google_redis_instance" "hawk" {
  name                    = var.name
  tier                    = "STANDARD_HA"
  memory_size_gb          = var.redis_memory_gb
  region                  = var.region
  redis_version           = "REDIS_7_2"
  authorized_network      = google_compute_network.hawk.id
  connect_mode            = "PRIVATE_SERVICE_ACCESS"
  auth_enabled            = true
  transit_encryption_mode = "SERVER_AUTHENTICATION"
  depends_on              = [google_service_networking_connection.services]
}

# ---- The connection strings, for the Helm chart ----------------------------------------------------------------------

locals {
  redis_base = "rediss://:${google_redis_instance.hawk.auth_string}@${google_redis_instance.hawk.host}:${google_redis_instance.hawk.port}"
  # Memorystore's certificate is signed by its own CA: given to the pods as /run/secrets/redis_ca.pem.
  redis_tls = "ssl_cert_reqs=required&ssl_ca_certs=/run/secrets/redis_ca.pem"
}

resource "google_secret_manager_secret" "connections" {
  secret_id = "${var.name}-connections"
  replication {
    auto {}
  }
  depends_on = [google_project_service.apis]
}

resource "google_secret_manager_secret_version" "connections" {
  secret = google_secret_manager_secret.connections.id
  secret_data = jsonencode({
    database_url          = "postgresql+psycopg2://hawk:${random_password.db.result}@${google_sql_database_instance.hawk.private_ip_address}:5432/hawk?sslmode=require"
    redis_url             = "${local.redis_base}/0?${local.redis_tls}"
    celery_broker_url     = "${local.redis_base}/1?${local.redis_tls}"
    celery_result_backend = "${local.redis_base}/2?${local.redis_tls}"
    "redis_ca.pem"        = google_redis_instance.hawk.server_ca_certs[0].cert
  })
}
