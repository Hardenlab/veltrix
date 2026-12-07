"""Runtime "docker": `docker inspect`, filtered to the facts of the inventory format.

Never exported: the environment, the command, labels whose name suggests a secret. Containers are inspected
together, images one at a time: during a deploy (after the build, before the containers are recreated) Docker no
longer has the image of an old container, which is normal for a few minutes. It is an error only when the image
is still missing at the next round.
"""

import json
import re
from collections.abc import Callable

from veltrix_collector.util import CommandError

NAME = "docker"
SECRET_LABEL = re.compile(r"password|secret|token|key", re.I)

Exec = Callable[..., str]


def present(exec_: Exec) -> bool:
    """Whether docker is installed. A guest that can't be reached raises CommandError: it is not "without
    docker", and keeps its last known containers."""
    return bool(exec_(["sh", "-c", "command -v docker || true"], timeout=20).strip())


def _repo(reference: str) -> str:
    """`registry/repo:tag@sha256:...` -> `registry/repo`."""
    name = reference.split("@", 1)[0]
    last = name.rsplit("/", 1)[-1]
    return name.rsplit(":", 1)[0] if ":" in last else name


def repo_digest(reference: str, digests: list[str]) -> str | None:
    """The digest the image was pulled with, for the container's own repository when it has several."""
    repo = _repo(reference)
    for d in digests:
        if d.split("@", 1)[0] in (repo, f"docker.io/{repo}", f"docker.io/library/{repo}"):
            return d
    return digests[0] if digests else None


def _ports(bindings: dict | None) -> list[dict]:
    ports = []
    for key, binds in sorted((bindings or {}).items()):
        number, _, protocol = key.partition("/")
        for b in binds or [{}]:
            ports.append(
                {
                    "container_port": int(number),
                    "protocol": protocol or "tcp",
                    "host_ip": b.get("HostIp") or None,
                    "host_port": b.get("HostPort") or None,
                }
            )
    return ports


def container(inspect: dict, images: dict[str, dict]) -> dict:
    cfg, host, state = inspect.get("Config") or {}, inspect.get("HostConfig") or {}, inspect.get("State") or {}
    image_id = inspect.get("Image")
    image = images.get(image_id)
    test = (cfg.get("Healthcheck") or {}).get("Test")
    return {
        "name": (inspect.get("Name") or "").lstrip("/"),
        "id": (inspect.get("Id") or "")[:12],
        "image": cfg.get("Image") or "",
        "image_id": image_id or None,
        "image_missing": bool(image_id) and image is None,
        "repo_digest": repo_digest(cfg.get("Image") or "", (image or {}).get("RepoDigests") or []),
        "image_created": (image or {}).get("Created"),
        "state": state.get("Status") or "unknown",
        "health": (state.get("Health") or {}).get("Status"),
        "healthcheck": bool(test) and test != ["NONE"],
        "user": cfg.get("User") or "",
        "labels": {k: v for k, v in (cfg.get("Labels") or {}).items() if not SECRET_LABEL.search(k)},
        "privileged": bool(host.get("Privileged")),
        "memory_limit": int(host.get("Memory") or 0),
        "memory_swap_limit": int(host.get("MemorySwap") or 0),
        "restart_policy": (host.get("RestartPolicy") or {}).get("Name") or None,
        "network_mode": host.get("NetworkMode"),
        "devices": [d.get("PathOnHost") for d in host.get("Devices") or [] if d.get("PathOnHost")],
        "cap_add": host.get("CapAdd") or [],
        "ports": _ports(host.get("PortBindings")),
        "mounts": [
            {
                "type": m.get("Type") or "",
                "source": m.get("Name") or m.get("Source") or None,
                "target": m.get("Destination") or "",
                "read_write": bool(m.get("RW")),
            }
            for m in inspect.get("Mounts") or []
        ],
    }


def containers(exec_: Exec) -> list[dict]:
    """Every container of the guest, running or not."""
    ids = exec_(["docker", "ps", "-aq", "--no-trunc"]).split()
    if not ids:
        return []
    inspected = json.loads(exec_(["docker", "inspect", *ids], timeout=120))
    images = {}
    for image_id in sorted({i.get("Image") for i in inspected if i.get("Image")}):
        try:
            data = json.loads(exec_(["docker", "image", "inspect", image_id], timeout=60))[0]
        except CommandError:
            continue  # missing: see the module docstring
        images[data["Id"]] = data
    return sorted((container(i, images) for i in inspected), key=lambda c: c["name"])
