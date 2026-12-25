output "cluster_name" {
  value = aws_eks_cluster.hawk.name
}

output "efs_file_system_id" {
  value = aws_efs_file_system.hawk.id
}

output "connections_secret" {
  description = "Secrets Manager secret with the four connection strings."
  value       = aws_secretsmanager_secret.connections.name
}

output "region" {
  value = var.region
}
