# Roadmap

Ideas, not commitments, roughly in order:

- A published image, built by the CI with the same security gate (today the CI builds and tests it, and each
  installation builds its own).
- More collector drivers: libvirt and Incus guests, Podman containers (the inventory format already names them).
- System packages of hosts and guests (an LXC container is a whole system, like a VM): a separate analysis.
- Proxmox clusters: one app for every node (today the collector lists its own node's guests and reports the
  cluster as an error of the round; one app reads one inventory).
- Suggestions for the exposure declarations (e.g. from a reverse proxy's configuration), always to be confirmed.
- An API with tokens, for scripts and agents taking decisions.
