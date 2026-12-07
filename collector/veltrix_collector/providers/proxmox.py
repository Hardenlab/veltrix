"""Provider "proxmox": the VMs (QEMU/KVM) and system containers (LXC) of the local Proxmox VE node.

- Guests and their settings from the API (pvesh), on the local node only: pct exec and qm guest exec work there.
  On a cluster, each node needs its own collector; the round reports it.
- System containers: entered with `pct exec` when running. Addresses read from their network namespace with the
  host's own `ip` (nothing of the guest runs).
- VMs: entered through the QEMU guest agent only when they carry the configured tag; images taken out over SSH
  with a key the VM accepts only for `save <image id>` (collector/vm/veltrix-export).
"""

import json
import re
from collections.abc import Sequence
from typing import BinaryIO

from veltrix_collector.config import ProxmoxConfig
from veltrix_collector.providers.base import SKIP_INTERFACES, Guest, Provider, addresses_from_ip_json, useful_address
from veltrix_collector.util import CommandError, describe, run

STATES = {"running": "running", "stopped": "stopped", "paused": "paused", "suspended": "paused"}


def _tags(value) -> list[str]:
    return [t for t in re.split(r"[;,\s]+", value or "") if t]


class ProxmoxProvider(Provider):
    name = "proxmox"

    def __init__(self, config: ProxmoxConfig, runner=run):
        super().__init__(runner)
        self.config = config

    def _api(self, path: str):
        return json.loads(self.run(["pvesh", "get", path, "--output-format", "json"], timeout=30))

    def local_node(self) -> str:
        nodes = [n for n in self._api("/cluster/status") if n.get("type") == "node"]
        local = next((n for n in nodes if n.get("local")), None)
        if local is None:
            raise CommandError("pvesh: the local node is not in /cluster/status")
        if len(nodes) > 1:
            self.errors.append(
                f"cluster of {len(nodes)} nodes: only the guests of node {local['name']} are listed "
                "(each node needs its own collector)"
            )
        return local["name"]

    def guests(self) -> list[Guest]:
        node = self.local_node()
        found = []
        for kind, path in (("system-container", "lxc"), ("vm", "qemu")):
            for r in self._api(f"/nodes/{node}/{path}"):
                found.append(self._guest(node, kind, path, r))
        return sorted(found, key=lambda g: g.details["vmid"])

    def _guest(self, node: str, kind: str, path: str, r: dict) -> Guest:
        vmid = int(r["vmid"])
        prefix = "ct" if kind == "system-container" else "vm"
        state = STATES.get(r.get("qmpstatus") or r.get("status"), "unknown")
        guest = Guest(
            id=f"{prefix}{vmid}",
            name=r.get("name") or f"{prefix}{vmid}",
            kind=kind,
            state=state,
            tags=_tags(r.get("tags")),
            details={"vmid": vmid, "node": node, "memory_max_mb": int(r.get("maxmem") or 0) // 2**20},
        )
        try:
            cfg = self._api(f"/nodes/{node}/{path}/{vmid}/config")
            guest.autostart = bool(cfg.get("onboot"))
            guest.tags = guest.tags or _tags(cfg.get("tags"))
            if kind == "system-container":
                guest.details["unprivileged"] = bool(cfg.get("unprivileged"))
            else:
                guest.details["agent"] = str(cfg.get("agent", "0")).split(",")[0] in ("1", "enabled=1")
        except (CommandError, ValueError) as exc:
            self.errors.append(f"{guest.id} settings: {exc}")
        if state == "running":
            try:
                guest.addresses = self._ct_addresses(vmid) if prefix == "ct" else self._vm_addresses(vmid)
            except (CommandError, ValueError) as exc:
                self.errors.append(f"{guest.id} addresses: {exc}")
        guest.enter = state == "running" and (prefix == "ct" or self.config.vm_tag in guest.tags)
        return guest

    def _ct_addresses(self, vmid: int) -> list[str]:
        pid = self.run(["lxc-info", "-n", str(vmid), "-p", "-H"], timeout=10).strip()
        if not pid.isdigit():
            raise CommandError(f"lxc-info: no process for CT {vmid}")
        return addresses_from_ip_json(self.run(["nsenter", "-t", pid, "-n", "ip", "-j", "addr", "show"], timeout=10))

    def _vm_addresses(self, vmid: int) -> list[str]:
        try:
            data = json.loads(self.run(["qm", "guest", "cmd", str(vmid), "network-get-interfaces"], timeout=15))
        except CommandError:
            return []  # no guest agent: addresses are informative only
        found = []
        for itf in data:
            if (itf.get("name") or "").startswith(SKIP_INTERFACES):
                continue
            for a in itf.get("ip-addresses", []):
                if useful_address(a.get("ip-address", "")):
                    found.append(a["ip-address"])
        return found

    def exec(self, guest: Guest, cmd: Sequence[str], timeout: float = 60) -> str:
        vmid = str(guest.details["vmid"])
        if guest.kind == "system-container":
            return self.run(["pct", "exec", vmid, "--", *cmd], timeout=timeout)
        answer = json.loads(
            self.run(["qm", "guest", "exec", vmid, "--timeout", str(int(timeout)), "--", *cmd], timeout=timeout + 15)
        )
        if answer.get("exitcode") != 0 or answer.get("out-truncated"):
            problem = "output truncated" if answer.get("out-truncated") else (answer.get("err-data") or "")
            raise CommandError(f"{describe(cmd)} in {guest.id}: exit {answer.get('exitcode')}: {problem[-300:]}")
        return answer.get("out-data", "")

    def save_image(self, guest: Guest, image_id: str, out: BinaryIO, timeout: float) -> None:
        if guest.kind == "system-container":
            cmd = ["pct", "exec", str(guest.details["vmid"]), "--", "docker", "save", image_id]
        else:
            host = self.config.vm_ssh_hosts.get(guest.id) or next((a for a in guest.addresses if ":" not in a), None)
            if not host:
                raise CommandError(f"{guest.id}: no address to reach it (set [proxmox] vm_ssh_hosts)")
            cmd = [
                "ssh", "-o", "BatchMode=yes", "-o", "ConnectTimeout=10", "-i", self.config.vm_ssh_key,
                f"{self.config.vm_ssh_user}@{host}", f"save {image_id}",
            ]  # fmt: skip
        self.run(cmd, timeout=timeout, stdout=out)
