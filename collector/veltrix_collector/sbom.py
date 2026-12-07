"""SBOMs of the images in use (sboms/index.json, schema/sboms-v1.json), one syft-json per image.

Run on request of the app (veltrix-collector-sbom.service, started through the request socket), right after a
fresh inventory round. An SBOM is made once per image id (the id is the content); images no longer used lose
theirs. The SBOMs are Syft's own output: adjustments decided by configuration happen in the app.

Image content is not trusted. The image is saved to a work directory, then Syft reads it as a throw-away
unprivileged user (systemd DynamicUser), without network, with a read-only view of the system, a memory limit
and a time limit. The archive is deleted right after.
"""

import json
from pathlib import Path

from veltrix_collector.config import Config
from veltrix_collector.inventory import FILE as INVENTORY_FILE
from veltrix_collector.inventory import FORMAT as INVENTORY_FORMAT
from veltrix_collector.providers import Guest, Provider
from veltrix_collector.util import CommandError, now, read_json, run, write_json

FORMAT = "veltrix-sboms"
DIR = "sboms"
INDEX = "index.json"


def syft_version(config: Config, runner=run) -> str | None:
    try:
        return json.loads(runner([str(config.syft), "version", "-o", "json"], timeout=30)).get("version")
    except (CommandError, ValueError):
        return None


def source_name(image: str) -> tuple[str, str]:
    """`repo:tag@sha256:...` -> (`repo`, `tag`), for Syft's description of the source."""
    name = image.split("@", 1)[0]
    if ":" in name.rsplit("/", 1)[-1]:
        repo, _, tag = name.rpartition(":")
        return repo, tag
    return name, "latest"


def syft_command(config: Config, archive: Path, image: str) -> list[str]:
    name, tag = source_name(image)
    limit = config.sbom.timeout_minutes * 60
    return [
        "systemd-run", "--quiet", "--pipe", "--wait", "--collect",
        "-p", "DynamicUser=yes", "-p", "PrivateNetwork=yes", "-p", "ProtectHome=yes",
        "-p", "NoNewPrivileges=yes", "-p", f"MemoryMax={config.sbom.memory_max}", "-p", "MemorySwapMax=0",
        "-p", "CPUWeight=20", "-p", "Nice=10", "-p", f"RuntimeMaxSec={limit}",
        # Syft's temporary files on disk: /tmp is often in RAM.
        "-p", "CacheDirectory=veltrix-syft",
        "-p", "Environment=HOME=/var/cache/veltrix-syft TMPDIR=/var/cache/veltrix-syft SYFT_CHECK_FOR_APP_UPDATE=false",
        str(config.syft), "scan", f"docker-archive:{archive}", "-o", "syft-json", "-q",
        "--source-name", name, "--source-version", tag,
    ]  # fmt: skip


def images_in_use(inventory: dict) -> dict[str, dict]:
    """image id hex -> {image, guests}, from the containers whose image exists."""
    used: dict[str, dict] = {}
    for guest in inventory.get("guests", []):
        for c in guest.get("containers", []):
            if not c.get("image_id") or c.get("image_missing"):
                continue  # a deploy in progress: the inventory reports it if it lasts
            entry = used.setdefault(c["image_id"].removeprefix("sha256:"), {"image": c["image"], "guests": []})
            if guest["id"] not in entry["guests"]:
                entry["guests"].append(guest["id"])
    return used


def make_sbom(config: Config, provider: Provider, guest: Guest, hex_id: str, image: str, runner=run) -> int:
    """Writes sboms/<hex>.json and returns the number of packages."""
    archive = config.work / f"{hex_id}.tar"
    limit = config.sbom.timeout_minutes * 60
    try:
        with open(archive, "wb") as out:
            provider.save_image(guest, f"sha256:{hex_id}", out, timeout=limit)
        archive.chmod(0o644)  # read by Syft's throw-away user; the work directory itself is not listable
        text = runner(syft_command(config, archive, image), timeout=limit + 120)
        data = json.loads(text)
        target = config.output / DIR / f"{hex_id}.json"
        tmp = target.with_name(f".tmp-{hex_id}.json")
        tmp.write_text(text)
        tmp.chmod(0o644)
        tmp.replace(target)
        return len(data.get("artifacts", []))
    finally:
        archive.unlink(missing_ok=True)


def make_sboms(config: Config, provider: Provider, runner=run) -> dict:
    sbom_dir = config.output / DIR
    sbom_dir.mkdir(mode=0o755, exist_ok=True)
    config.work.mkdir(mode=0o711, parents=True, exist_ok=True)
    for leftover in config.work.glob("*.tar"):  # from an interrupted round
        leftover.unlink()

    inventory = read_json(config.output / INVENTORY_FILE, INVENTORY_FORMAT)
    errors, created = [], []
    if inventory is None:
        errors.append(f"{INVENTORY_FILE}: missing or unreadable, no SBOMs made")
        inventory = {"guests": []}
    index = (read_json(sbom_dir / INDEX, FORMAT) or {}).get("images", {})
    version = syft_version(config, runner)
    guests = {g.id: g for g in provider.guests()} if inventory["guests"] else {}

    used = images_in_use(inventory)
    for hex_id, use in sorted(used.items(), key=lambda kv: kv[1]["image"]):
        if hex_id in index and (sbom_dir / f"{hex_id}.json").exists():
            index[hex_id]["guests"] = use["guests"]
            continue
        guest = guests.get(use["guests"][0])
        if guest is None:
            errors.append(f"SBOM {use['image']}: guest {use['guests'][0]} not found")
            continue
        try:
            packages = make_sbom(config, provider, guest, hex_id, use["image"], runner)
        except (CommandError, OSError, ValueError) as exc:
            errors.append(f"SBOM {use['image']} ({guest.id}): {exc}")
            continue
        index[hex_id] = {
            "image": use["image"],
            "guests": use["guests"],
            "packages": packages,
            "created_at": now(),
            "syft_version": version,
        }
        created.append(f"{use['image']} ({packages} packages)")

    for hex_id in list(index):
        if hex_id not in used:
            del index[hex_id]
            (sbom_dir / f"{hex_id}.json").unlink(missing_ok=True)
    data = {
        "format": FORMAT,
        "version": 1,
        "generated_at": now(),
        "syft_version": version,
        "created": created,
        "errors": errors,
        "images": index,
    }
    write_json(sbom_dir / INDEX, data)
    return data
