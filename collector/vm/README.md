# Proxmox VMs: what the collector needs inside

LXC containers need nothing. A VM is entered only when it carries the Proxmox tag of `vm_tag` (default
`veltrix`) and runs the QEMU guest agent (`qemu-guest-agent`, option *QEMU Guest Agent* enabled in Proxmox):
the agent lists the containers.

The guest agent can't carry a whole image, so for SBOMs the host connects over SSH with a key that can run one
command only, `save <image id>`:

1. On the host: `ssh-keygen -t ed25519 -N '' -f /root/.ssh/veltrix-vm` (once for all VMs).
2. In the VM:
   - `useradd --system --create-home --shell /bin/sh veltrix`
   - `/usr/local/sbin/veltrix-export` = `veltrix-export` here, `chmod 755`, owned by root.
   - `/etc/sudoers.d/veltrix` = `sudoers-veltrix` here, `chmod 440` (check with `visudo -c`).
   - `/home/veltrix/.ssh/authorized_keys`, one line:
     `command="sudo /usr/local/sbin/veltrix-export",from="<host address>",restrict <content of /root/.ssh/veltrix-vm.pub>`
3. On the host, accept the VM's key once: `ssh -i /root/.ssh/veltrix-vm veltrix@<vm> save` must answer
   "command not allowed".

What the key allows: reading the Docker images of the VM. Nothing else (no shell, no forwarding, only from
the host).
