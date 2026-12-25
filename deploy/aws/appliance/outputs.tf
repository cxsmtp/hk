output "instance_id" {
  value = aws_instance.hawk.id
}

output "public_ip" {
  value = var.public_ip ? aws_eip.hawk[0].public_ip : ""
}

output "private_ip" {
  value = aws_instance.hawk.private_ip
}

output "url" {
  value = "https://${var.hawk_host}"
}
