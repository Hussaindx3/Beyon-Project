# Resource Manager fills tenancy_ocid, compartment_ocid and region by itself; you give ssh_public_key.

variable "tenancy_ocid" {
  type        = string
  description = "The tenancy (filled in by Resource Manager)"
}

variable "compartment_ocid" {
  type        = string
  description = "Where the lab's resources go (filled in by Resource Manager; the root compartment is fine)"
}

variable "region" {
  type        = string
  description = "The home region approved by Information Security (filled in by Resource Manager)"
}

variable "ssh_public_key" {
  type        = string
  description = "The PUBLIC key from the laptop: the content of %USERPROFILE%\\.ssh\\id_ed25519.pub (never the private file)"
  validation {
    condition     = can(regex("^(ssh-ed25519|ecdsa-sha2-nistp256|ssh-rsa) [A-Za-z0-9+/=]+( .*)?$", trimspace(var.ssh_public_key)))
    error_message = "Paste the one line of the .pub file (it starts with ssh-ed25519)."
  }
}

variable "ssh_source_cidr" {
  type        = string
  default     = "0.0.0.0/0"
  description = "Who may reach SSH: your home address as x.x.x.x/32 if it is fixed; otherwise anywhere (keys only)"
}

variable "availability_domain_index" {
  type        = number
  default     = 0
  description = "Which availability domain (0 = the first); Middle East regions have one"
}

# Always Free: Ampere A1 up to 2 OCPUs and 12 GB in all. 1 OCPU and 6 GB keeps the lab's memory use above the
# 20% under which Oracle may reclaim an idle VM (DEPLOYMENT.md, section 3).
variable "ocpus" {
  type    = number
  default = 1
  validation {
    condition     = var.ocpus >= 1 && var.ocpus <= 2
    error_message = "Always Free allows at most 2 OCPUs of Ampere A1."
  }
}

variable "memory_in_gbs" {
  type    = number
  default = 6
  validation {
    condition     = var.memory_in_gbs >= 4 && var.memory_in_gbs <= 12
    error_message = "Between 4 GB (ClamAV needs 3) and 12 GB (the Always Free limit)."
  }
}

variable "boot_volume_size_in_gbs" {
  type    = number
  default = 50
  validation {
    condition     = var.boot_volume_size_in_gbs >= 50 && var.boot_volume_size_in_gbs <= 200
    error_message = "Between 50 GB and the 200 GB Always Free limit."
  }
}
