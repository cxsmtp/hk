output "public_ip" {
  value = var.public_ip ? google_compute_address.hawk[0].address : ""
}

output "private_ip" {
  value = google_compute_instance.hawk.network_interface[0].network_ip
}

output "url" {
  value = "https://${var.hawk_host}"
}
