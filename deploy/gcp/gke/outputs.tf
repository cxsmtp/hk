output "cluster_name" {
  value = google_container_cluster.hawk.name
}

output "region" {
  value = var.region
}

output "connections_secret" {
  description = "Secret Manager secret with the four connection strings and redis_ca.pem."
  value       = google_secret_manager_secret.connections.secret_id
}
