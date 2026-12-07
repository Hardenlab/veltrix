"""veltrix collector: measures guests and containers on a host and writes the inventory the app reads.

Python standard library only: it runs on the host as root, next to the hypervisor, and installs nothing else.
See docs/inventory-format.md for what it writes and docs/collector.md for how it is installed.
"""

NAME = "veltrix-collector"
VERSION = "0.2.0"
