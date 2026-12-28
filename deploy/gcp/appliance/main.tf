# Hawk AI on one Compute Engine VM (Ubuntu 24.04 LTS, Podman, the one-container image), for up to about 200 people
# (https://docs.cyquake.com/t/install-gcp). Creates: a VPC and subnet, firewall rules that let in only HTTPS (443) and
# Let's Encrypt's check (80) from allowed_cidrs (and SSH from Identity-Aware Proxy only), a Shielded VM with OS Login and
# no service account key, a balanced persistent data disk kept when the VM is replaced, and a static address.
#
#   terraform -chdir=deploy/gcp/appliance init
#   terraform -chdir=deploy/gcp/appliance apply -var project=my-project -var hawk_host=hawk.example.com
#   gcloud compute ssh hawk-ai --tunnel-through-iap --zone europe-west1-b -- sudo journalctl -u hawk-ai --no-pager | grep -B2 -A8 '======'

locals {
  cloud_init = replace(replace(replace(replace(file("${path.module}/../../cloud-init/hawk-appliance.yaml"),
    "@@HAWK_HOST@@", var.hawk_host),
    "@@PRIVATE_GATE@@", var.private_gate ? "on" : "off"),
    "@@HAWK_IMAGE@@", "ghcr.io/cxsmtp/hk-appliance:${var.hawk_version}"),
  "@@DATA_DEVICE@@", "/dev/disk/by-id/google-hawk-data")
}

resource "google_compute_network" "hawk" {
  name                    = var.name
  auto_create_subnetworks = false
}

resource "google_compute_subnetwork" "hawk" {
  name                     = var.name
  network                  = google_compute_network.hawk.id
  ip_cidr_range            = "10.60.0.0/24"
  region                   = var.region
  private_ip_google_access = true
}

# Without a public address (public_ip = false) the VM goes out through Cloud NAT: it installs Podman and pulls the
# image at first boot, and reaches connectors and mail later.
resource "google_compute_router" "hawk" {
  count   = var.public_ip ? 0 : 1
  name    = var.name
  network = google_compute_network.hawk.id
  region  = var.region
}

resource "google_compute_router_nat" "hawk" {
  count                              = var.public_ip ? 0 : 1
  name                               = var.name
  router                             = google_compute_router.hawk[0].name
  region                             = var.region
  nat_ip_allocate_option             = "AUTO_ONLY"
  source_subnetwork_ip_ranges_to_nat = "ALL_SUBNETWORKS_ALL_IP_RANGES"
  log_config {
    enable = true
    filter = "ERRORS_ONLY"
  }
}

resource "google_compute_firewall" "web" {
  name          = "${var.name}-web"
  network       = google_compute_network.hawk.id
  direction     = "INGRESS"
  source_ranges = var.allowed_cidrs
  target_tags   = ["hawk-ai"]
  allow {
    protocol = "tcp"
    ports    = ["443", "80"]
  }
}

# SSH only through Identity-Aware Proxy (gcloud compute ssh --tunnel-through-iap), never from the internet.
resource "google_compute_firewall" "iap_ssh" {
  name          = "${var.name}-iap-ssh"
  network       = google_compute_network.hawk.id
  direction     = "INGRESS"
  source_ranges = ["35.235.240.0/20"]
  target_tags   = ["hawk-ai"]
  allow {
    protocol = "tcp"
    ports    = ["22"]
  }
}

resource "google_compute_address" "hawk" {
  count  = var.public_ip ? 1 : 0
  name   = var.name
  region = var.region
}

resource "google_compute_disk" "data" {
  name = "${var.name}-data"
  type = "pd-balanced"
  zone = var.zone
  size = var.data_disk_gb
  lifecycle {
    prevent_destroy = true
  }
}

# Its own identity with no roles: the VM needs nothing from Google Cloud's APIs.
resource "google_service_account" "hawk" {
  account_id   = "${var.name}-vm"
  display_name = "Hawk AI VM (no roles)"
}

resource "google_compute_instance" "hawk" {
  name         = var.name
  machine_type = var.machine_type
  zone         = var.zone
  tags         = ["hawk-ai"]

  boot_disk {
    initialize_params {
      image = "ubuntu-os-cloud/ubuntu-2404-lts-amd64"
      size  = 40
      type  = "pd-balanced"
    }
  }

  attached_disk {
    source      = google_compute_disk.data.id
    device_name = "hawk-data"
  }

  network_interface {
    subnetwork = google_compute_subnetwork.hawk.id
    dynamic "access_config" {
      for_each = var.public_ip ? [1] : []
      content {
        nat_ip = google_compute_address.hawk[0].address
      }
    }
  }

  metadata = {
    user-data              = local.cloud_init
    enable-oslogin         = "TRUE"
    block-project-ssh-keys = "TRUE"
  }

  shielded_instance_config {
    enable_secure_boot          = true
    enable_vtpm                 = true
    enable_integrity_monitoring = true
  }

  service_account {
    email  = google_service_account.hawk.email
    scopes = ["https://www.googleapis.com/auth/logging.write", "https://www.googleapis.com/auth/monitoring.write"]
  }

  allow_stopping_for_update = true

  lifecycle {
    ignore_changes = [metadata["user-data"], boot_disk[0].initialize_params[0].image]
  }
}
