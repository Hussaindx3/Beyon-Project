# The lab's Oracle Cloud network and VM, as code (DEPLOYMENT.md, phase D). Only Always Free resources:
# one VCN with a public subnet and an internet gateway (no NAT gateway), a security list that lets in SSH only,
# and one Ampere A1 (ARM) VM with Ubuntu 24.04. Applying it again changes nothing that already matches.
#
# Run it from Oracle's own Resource Manager (free; no key or password leaves Oracle): infra/oracle/README.md.

terraform {
  required_version = ">= 1.5"
  required_providers {
    oci = {
      source  = "oracle/oci"
      version = ">= 6.0.0"
    }
  }
}

provider "oci" {
  region = var.region
}

data "oci_identity_availability_domains" "all" {
  compartment_id = var.tenancy_ocid
}

# Oracle's newest Ubuntu 24.04 image for ARM; "24.04" exactly, so never the Minimal image (Oracle: use Ubuntu, not
# Minimal Ubuntu, on Arm shapes)
data "oci_core_images" "ubuntu" {
  compartment_id           = var.compartment_ocid
  operating_system         = "Canonical Ubuntu"
  operating_system_version = "24.04"
  shape                    = "VM.Standard.A1.Flex"
  sort_by                  = "TIMECREATED"
  sort_order               = "DESC"
}

locals {
  availability_domain = data.oci_identity_availability_domains.all.availability_domains[var.availability_domain_index].name
  tags                = { "project" = "ran-lab" }
}

resource "oci_core_vcn" "lab" {
  compartment_id = var.compartment_ocid
  cidr_blocks    = ["10.0.0.0/16"]
  display_name   = "ran-lab-vcn"
  dns_label      = "ranlab"
  freeform_tags  = local.tags
}

resource "oci_core_internet_gateway" "lab" {
  compartment_id = var.compartment_ocid
  vcn_id         = oci_core_vcn.lab.id
  display_name   = "ran-lab-internet"
  enabled        = true
  freeform_tags  = local.tags
}

resource "oci_core_route_table" "lab" {
  compartment_id = var.compartment_ocid
  vcn_id         = oci_core_vcn.lab.id
  display_name   = "ran-lab-routes"
  freeform_tags  = local.tags

  route_rules {
    destination       = "0.0.0.0/0"
    destination_type  = "CIDR_BLOCK"
    network_entity_id = oci_core_internet_gateway.lab.id
  }
}

# In: SSH only (keys only on the VM), and the ICMP messages the network needs. Out: anything (updates, GitHub,
# Docker images, ClamAV signatures, Cloudflare's tunnel). The web never comes in: cloudflared dials out.
resource "oci_core_security_list" "lab" {
  compartment_id = var.compartment_ocid
  vcn_id         = oci_core_vcn.lab.id
  display_name   = "ran-lab-ssh-only"
  freeform_tags  = local.tags

  egress_security_rules {
    destination = "0.0.0.0/0"
    protocol    = "all"
  }

  ingress_security_rules {
    source      = var.ssh_source_cidr
    protocol    = "6" # TCP
    description = "SSH (keys only); remove after set-up and use Bastion (DEPLOYMENT.md, phase G)"
    tcp_options {
      min = 22
      max = 22
    }
  }

  ingress_security_rules {
    source      = "0.0.0.0/0"
    protocol    = "1" # ICMP: "fragmentation needed", so large packets still get through
    description = "Path MTU discovery"
    icmp_options {
      type = 3
      code = 4
    }
  }

  ingress_security_rules {
    source      = "10.0.0.0/16"
    protocol    = "1"
    description = "Unreachable messages inside the VCN"
    icmp_options {
      type = 3
    }
  }
}

resource "oci_core_subnet" "lab" {
  compartment_id             = var.compartment_ocid
  vcn_id                     = oci_core_vcn.lab.id
  cidr_block                 = "10.0.0.0/24"
  display_name               = "ran-lab-public"
  dns_label                  = "lab"
  route_table_id             = oci_core_route_table.lab.id
  security_list_ids          = [oci_core_security_list.lab.id]
  prohibit_public_ip_on_vnic = false
  freeform_tags              = local.tags
}

resource "oci_core_instance" "lab" {
  compartment_id      = var.compartment_ocid
  availability_domain = local.availability_domain
  display_name        = "ran-lab"
  shape               = "VM.Standard.A1.Flex"
  freeform_tags       = local.tags

  shape_config {
    ocpus         = var.ocpus
    memory_in_gbs = var.memory_in_gbs
  }

  source_details {
    source_type             = "image"
    source_id               = data.oci_core_images.ubuntu.images[0].id
    boot_volume_size_in_gbs = var.boot_volume_size_in_gbs
  }

  create_vnic_details {
    subnet_id        = oci_core_subnet.lab.id
    assign_public_ip = true
    display_name     = "ran-lab-vnic"
    hostname_label   = "ran-lab"
  }

  metadata = {
    ssh_authorized_keys = var.ssh_public_key
  }

  agent_config {
    plugins_config {
      name          = "Compute Instance Monitoring" # the memory metric used against idle reclaim (section 3)
      desired_state = "ENABLED"
    }
    plugins_config {
      name          = "Bastion" # SSH without an open port 22 later (phase G)
      desired_state = "ENABLED"
    }
  }

  lifecycle {
    # A newer Ubuntu image must not replace the running VM (and its data) when the stack is applied again
    ignore_changes = [source_details[0].source_id, metadata]
  }
}
