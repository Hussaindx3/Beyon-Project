# The Oracle network and VM, created by Oracle Resource Manager (phase D, steps 1 and 2)

Replaces the console clicks of phase D steps 1 and 2 with one stack, so the result is the same every time. It
creates **only Always Free resources**: a VCN, an internet gateway, a route table, a security list (SSH in only),
a public subnet and one Ampere A1 VM (Ubuntu 24.04, 1 OCPU, 6 GB, 50 GB boot volume). **No NAT gateway.**
Checked with `terraform validate` against Oracle's provider (oracle/oci 9.12.1) on 7 Nov 2026; never applied yet.

Resource Manager runs Terraform inside Oracle with your console login: no API key is created, nothing secret is
typed anywhere but the console.

## Steps (you, about 10 minutes, after phase C)

1. On the laptop, make the zip of the three `.tf` files (PowerShell, in `C:\Projects\Beyon-Project-`):
   `Compress-Archive -Force infra\oracle\*.tf ran-lab-stack.zip`
2. Console: *Developer Services > Resource Manager > Stacks > Create stack* > *My configuration* > upload
   `ran-lab-stack.zip` > *Next*.
3. Variables: paste the one line of `%USERPROFILE%\.ssh\id_ed25519.pub` into **ssh_public_key**. Leave the rest
   (1 OCPU, 6 GB, 50 GB; SSH from anywhere, keys only; or your fixed home address as `x.x.x.x/32`). *Next* >
   tick *Run apply* > *Create*.
4. The job ends *Succeeded*; its *Outputs* show **public_ip** and the next command. Delete `ran-lab-stack.zip`.
5. If it fails with **"Out of host capacity"**: no free ARM capacity in the region at that moment. Run *Apply*
   again later (it continues where it stopped). Never upgrade the account to get round it.

## Changing or removing

* *Apply* again after changing a variable (for example `ssh_source_cidr`): only that changes. A newer Ubuntu image
  never replaces the running VM.
* Closing SSH to the internet (phase G): set `ssh_source_cidr` to an unused address such as `127.0.0.1/32` and
  *Apply*; reach the VM through *Bastion* (its plugin is already on).
* End of the pilot: *Destroy* deletes everything the stack made, **including the VM and its disk**. Take the last
  backup first (`DEPLOYMENT.md`, section 11).
