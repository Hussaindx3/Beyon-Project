output "public_ip" {
  description = "The VM's public address (VM_ADDRESS in DEPLOYMENT.md)"
  value       = oci_core_instance.lab.public_ip
}

output "image" {
  description = "The Ubuntu image used"
  value       = data.oci_core_images.ubuntu.images[0].display_name
}

output "next_step" {
  description = "Phase D, step 3"
  value       = "scp infra\\cloud\\setup_server.sh ubuntu@${oci_core_instance.lab.public_ip}:/home/ubuntu/  then  ssh ubuntu@${oci_core_instance.lab.public_ip} sudo bash /home/ubuntu/setup_server.sh"
}
