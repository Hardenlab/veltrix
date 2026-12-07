"""Builders of inventories, Grype results and finding records for the domain tests."""

import json
import time
from dataclasses import dataclass
from datetime import UTC, datetime
from pathlib import Path

from app_veltrix.enums import ExposureLevel
from app_veltrix.schemas import FindingRecord, Guest, Inventory, PackageHit, Usage


def record(
    image="acme/web",
    cve="CVE-2026-0001",
    severity="high",
    kev=False,
    epss=0.0,
    level=ExposureLevel.LAN,
    tag=None,
    description="",
) -> FindingRecord:
    return FindingRecord(
        image=image,
        tag=tag or f"{image}:1.0",
        image_id="a" * 64,
        cve=cve,
        severity=severity,
        kev=[{"cve": cve, "product": "x", "dateAdded": "2026-11-01"}] if kev else [],
        epss=epss,
        description=description,
        packages=[PackageHit(name="libx", version="1.0", type="deb", fix_versions=["1.1"], fix_state="fixed")],
        usage=[
            Usage(
                guest="ct101",
                guest_name="docker",
                container=image.split("/")[-1],
                state="running",
                exposure="LAN only",
                level=level,
            )
        ],
    )


def records(*items: FindingRecord) -> dict:
    return {r.key: r for r in items}


def container(name="web", image="acme/web:1.0", **overrides) -> dict:
    data = {
        "name": name,
        "id": "0123456789ab",
        "image": image,
        "image_id": "sha256:" + "a" * 64,
        "state": "running",
        "health": "healthy",
        "healthcheck": True,
        "user": "1000",
        "labels": {"com.docker.compose.project.config_files": "/opt/x/compose.yaml"},
        "privileged": False,
        "memory_limit": 2**28,
        "memory_swap_limit": 2**28,
        "restart_policy": "unless-stopped",
        "devices": [],
        "cap_add": [],
        "ports": [],
        "mounts": [{"type": "volume", "source": "data", "target": "/data", "read_write": True}],
    }
    data.update(overrides)
    return data


def guest(guest_id="ct101", name="docker", containers=None, **overrides) -> dict:
    data = {
        "id": guest_id,
        "name": name,
        "kind": "vm" if guest_id.startswith("vm") else "system-container",
        "state": "running",
        "autostart": True,
        "addresses": [],
        "runtime": "docker",
        "inspected": True,
        "containers_at": datetime.now(UTC).isoformat(),
        "containers": [container()] if containers is None else containers,
    }
    data.update(overrides)
    return data


def inventory(containers=None, collected=None, guests=None) -> Inventory:
    """One running guest `ct101` with `containers` (default one container), or the given `guests`."""
    when = datetime.fromtimestamp(time.time() if collected is None else collected, UTC)
    return Inventory(
        collected_at=when,
        guests=[Guest.model_validate(g) for g in (guests or [guest(containers=containers)])],
    )


def inventory_file(guests=None, collected=None) -> dict:
    """The JSON of an inventory.json."""
    when = datetime.fromtimestamp(time.time() if collected is None else collected, UTC)
    return {
        "format": "veltrix-inventory",
        "version": 1,
        "collector": {"name": "test", "version": "0", "provider": "proxmox"},
        "collected_at": when.isoformat(),
        "errors": [],
        "guests": guests or [guest()],
    }


def sbom_index(images=None, generated=None) -> dict:
    """The JSON of a sboms/index.json; `images`: {image id hex: image reference}."""
    when = datetime.fromtimestamp(time.time() if generated is None else generated, UTC).isoformat()
    return {
        "format": "veltrix-sboms",
        "version": 1,
        "generated_at": when,
        "syft_version": "1.0.0",
        "created": [],
        "errors": [],
        "images": {
            k: {"image": v, "guests": ["ct101"], "packages": 10, "created_at": when, "syft_version": "1.0.0"}
            for k, v in (images or {}).items()
        },
    }


def grype_match(cve, severity="High", fix_state="fixed", kev=False, package="libx", epss=0.1, path="/usr/lib/x"):
    return {
        "vulnerability": {
            "id": cve,
            "severity": severity,
            "dataSource": f"https://example.org/{cve}",
            "description": "d",
            "fix": {"versions": ["9.9"] if fix_state == "fixed" else [], "state": fix_state},
            "knownExploited": [{"cve": cve, "product": "x", "dateAdded": "2026-01-01"}] if kev else None,
            "epss": [{"epss": epss}],
            "cwes": [{"cwe": "CWE-787"}],
            "risk": 1.5,
        },
        "artifact": {"name": package, "version": "1.0", "type": "deb", "locations": [{"path": path}]},
    }


def write_results(folder: Path, image_hex: str, matches: list[dict]) -> None:
    folder.mkdir(parents=True, exist_ok=True)
    (folder / f"{image_hex}.json").write_text(json.dumps({"matches": matches}))


#: Encrypts the notification targets in the tests (services.secret_box).
TEST_SECRETS_KEY = "wTUkuuQ2V6s4Zz0E1yH0B8m7tq6nAfYb1XWQAD0Sxdg="  # gitleaks:allow (test-only key)
ALL_EVENTS = ["morning_report", "monitoring", "versions"]
EMAIL_SETTINGS = {
    "host": "mail.example.org",
    "security": "starttls",
    "port": 587,
    "username": "ops",
    "password": "pa55word",
    "sender": "ops@example.org",
    "to": "ops@example.org",
}
#: One target receiving every event in full (HTML), as an email would: (kind, settings, events).
DEFAULT_TARGETS = [("email", EMAIL_SETTINGS, ALL_EVENTS)]


@dataclass
class Sent:
    """One sending of the fake Apprise: what one target received."""

    service: str
    title: str
    body: str
    body_format: str


def use_targets(test, targets=DEFAULT_TARGETS) -> list[Sent]:
    """Saves the notification `targets` ((kind, settings, events) each) and replaces Apprise's sending for the
    rest of `test`: returns the list the sendings are appended to (each succeeds)."""
    from unittest import mock

    from django.test import override_settings

    from app_veltrix.services.notifications import save_target

    key = override_settings(SECRETS_KEY=TEST_SECRETS_KEY)
    key.enable()
    test.addCleanup(key.disable)
    for kind, values, events in targets:
        save_target(None, name=kind.title(), kind=kind, values=values, events=events)
    sent: list[Sent] = []

    def record(service, *, title="", body="", body_format=None, **kwargs):
        (server,) = list(service)
        sent.append(Sent(server.service_name, title, body, getattr(body_format, "value", str(body_format))))
        return True

    patcher = mock.patch("apprise.Apprise.notify", autospec=True, side_effect=record)
    patcher.start()
    test.addCleanup(patcher.stop)
    return sent


def key_exchange(port=443, result="post-quantum", detail="X25519MLKEM768", container="web", guest_id="ct101") -> dict:
    """One measure of inventory.json's key_exchange (TLS on a container's port, or SSH when container is None)."""
    return {
        "service": "tls" if container else "ssh",
        "guest": guest_id,
        "container": container,
        "address": "10.0.0.5",
        "port": port,
        "result": result,
        "detail": detail,
        "measured_at": datetime.now(UTC).isoformat(),
    }
