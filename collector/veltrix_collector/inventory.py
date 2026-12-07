"""One round of the collector: inventory.json (docs/inventory-format.md, schema/inventory-v1.json)."""

import socket
from pathlib import Path

from veltrix_collector import NAME, VERSION, key_exchange
from veltrix_collector.config import KeyExchangeConfig
from veltrix_collector.providers import Guest, Provider
from veltrix_collector.runtimes import docker
from veltrix_collector.util import CommandError, now, read_json, write_json

FORMAT = "veltrix-inventory"
FILE = "inventory.json"


def _previous(output: Path) -> dict[str, dict]:
    data = read_json(output / FILE, FORMAT) or {}
    return {g["id"]: g for g in data.get("guests", []) if isinstance(g, dict) and "id" in g}


def _missing_errors(guest_id: str, containers: list[dict], before: dict | None) -> list[str]:
    """A container whose image was already missing in the previous round: no longer a deploy in progress."""
    missing_before = {c["id"] for c in (before or {}).get("containers", []) if c.get("image_missing")}
    return [
        f"{guest_id}: container {c['name']} uses an image that no longer exists ({c['image']}): recreate it "
        "(docker compose up -d --force-recreate)"
        for c in containers
        if c["image_missing"] and c["id"] in missing_before
    ]


def guest_entry(provider: Provider, guest: Guest, before: dict | None, errors: list[str]) -> dict:
    entry = {
        "id": guest.id,
        "name": guest.name,
        "kind": guest.kind,
        "state": guest.state,
        "autostart": guest.autostart,
        "addresses": guest.addresses,
        "tags": guest.tags,
        "runtime": (before or {}).get("runtime"),
        "inspected": False,
        # Not read this round (stopped, not entered, error): the last known state, with its old time.
        "containers_at": (before or {}).get("containers_at"),
        "containers": (before or {}).get("containers", []),
        "details": guest.details,
    }
    if not guest.enter:
        return entry
    try:

        def exec_(cmd, timeout=60):
            return provider.exec(guest, cmd, timeout=timeout)

        if not docker.present(exec_):
            entry.update(runtime=None, inspected=True, containers_at=now(), containers=[])
            return entry
        read_at = now()
        found = docker.containers(exec_)
        entry.update(runtime=docker.NAME, inspected=True, containers_at=read_at, containers=found)
        errors.extend(_missing_errors(guest.id, found, before))
    except (CommandError, ValueError, KeyError) as exc:
        errors.append(f"{guest.id} containers: {exc}")
    return entry


def collect(provider: Provider, output: Path, kex: KeyExchangeConfig | None = None) -> dict:
    """Writes inventory.json and returns it. Guests that no longer exist disappear with their containers."""
    started = now()
    before = read_json(output / FILE, FORMAT) or {}
    previous = _previous(output)
    errors: list[str] = []
    try:
        guests = provider.guests()
    except (CommandError, ValueError, KeyError) as exc:
        guests = []
        errors.append(f"guests: {exc}")
    entries = [guest_entry(provider, g, previous.get(g.id), errors) for g in guests]
    if not guests and previous and errors:
        # The provider itself failed (e.g. API down): keep the last guests rather than reporting them all gone.
        entries = list(previous.values())
    kex = kex or KeyExchangeConfig()
    measured: list[dict] = []
    if kex.enabled:
        measured, kex_errors = key_exchange.measure(
            entries,
            before.get("key_exchange") or [],
            server_names=kex.server_names,
            max_age_hours=kex.max_age_hours,
            timeout=kex.timeout_seconds,
        )
        errors.extend(kex_errors)
    data = {
        "format": FORMAT,
        "version": 1,
        "collector": {"name": NAME, "version": VERSION, "provider": provider.name, "hostname": socket.gethostname()},
        "collected_at": started,
        "errors": provider.errors + errors,
        "guests": entries,
    }
    if kex.enabled:  # absent: not measured, as opposed to nothing to measure
        data["key_exchange"] = measured
    write_json(output / FILE, data)
    return data
