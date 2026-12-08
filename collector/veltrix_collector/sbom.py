"""SBOMs of the images in use (sboms/index.json, schema/sboms-v1.json), one syft-json per image.

Run on request of the app (veltrix-collector-sbom.service, started through the request socket), right after a
fresh inventory round. An SBOM is made once per image id (the id is the content); images no longer used lose
theirs. The SBOMs are Syft's own output: adjustments decided by configuration happen in the app.

Image content is not trusted. The image is saved to a work directory, then Syft reads it as a throw-away
unprivileged user (systemd DynamicUser), without network, with a read-only view of the system, a memory limit
and a time limit. sbom-enrich (https://github.com/Hardenlab/sbom-enrich) then reads the same archive, the same way:
it adds the native code Syft can't see (libraries bundled in Python wheels or linked into other libraries, programs
built from source) and lists the native files nothing identifies (coverage/<hex>.json, schema/coverage-v1.json).
It only reads files: nothing from the image is run. The archive is deleted right after.
"""

import json
import sys
from pathlib import Path

from veltrix_collector.config import Config
from veltrix_collector.inventory import FILE as INVENTORY_FILE
from veltrix_collector.inventory import FORMAT as INVENTORY_FORMAT
from veltrix_collector.providers import Guest, Provider
from veltrix_collector.util import CommandError, now, read_json, run, write_json

FORMAT = "veltrix-sboms"
DIR = "sboms"
INDEX = "index.json"
COVERAGE_DIR = "coverage"
COVERAGE_FORMAT = "veltrix-coverage"
#: Runs sbom-enrich from its wheel (a zip of pure Python): argv[1] is the wheel, the rest its own arguments.
ENRICH = "import sys; sys.path.insert(0, sys.argv.pop(1)); from sbom_enrich.__main__ import main; sys.exit(main())"


def syft_version(config: Config, runner=run) -> str | None:
    try:
        return json.loads(runner([str(config.syft), "version", "-o", "json"], timeout=30)).get("version")
    except (CommandError, ValueError):
        return None


def sbom_enrich_version(config: Config, runner=run) -> str | None:
    """The version of the installed sbom-enrich wheel, or None when it isn't installed."""
    if not config.sbom_enrich.is_file():
        return None
    try:
        return runner([sys.executable, "-I", "-c", ENRICH, str(config.sbom_enrich), "--version"], timeout=30).strip()
    except CommandError:
        return None


def source_name(image: str) -> tuple[str, str]:
    """`repo:tag@sha256:...` -> (`repo`, `tag`), for Syft's description of the source."""
    name = image.split("@", 1)[0]
    if ":" in name.rsplit("/", 1)[-1]:
        repo, _, tag = name.rpartition(":")
        return repo, tag
    return name, "latest"


def _sandbox(config: Config) -> list[str]:
    """systemd-run as a throw-away unprivileged user, without network, with limits."""
    limit = config.sbom.timeout_minutes * 60
    return [
        "systemd-run", "--quiet", "--pipe", "--wait", "--collect",
        "-p", "DynamicUser=yes", "-p", "PrivateNetwork=yes", "-p", "ProtectHome=yes",
        "-p", "NoNewPrivileges=yes", "-p", f"MemoryMax={config.sbom.memory_max}", "-p", "MemorySwapMax=0",
        "-p", "CPUWeight=20", "-p", "Nice=10", "-p", f"RuntimeMaxSec={limit}",
        # temporary files on disk: /tmp is often in RAM.
        "-p", "CacheDirectory=veltrix-syft",
        "-p", "Environment=HOME=/var/cache/veltrix-syft TMPDIR=/var/cache/veltrix-syft SYFT_CHECK_FOR_APP_UPDATE=false",
    ]  # fmt: skip


def syft_command(config: Config, archive: Path, image: str) -> list[str]:
    name, tag = source_name(image)
    return [
        *_sandbox(config),
        str(config.syft), "scan", f"docker-archive:{archive}", "-o", "syft-json", "-q",
        "--source-name", name, "--source-version", tag,
    ]  # fmt: skip


def enrich_command(config: Config, sbom: Path, archive: Path) -> list[str]:
    return [
        *_sandbox(config),
        sys.executable, "-I", "-c", ENRICH, str(config.sbom_enrich),
        "enrich", str(sbom), f"docker-archive:{archive}", "--stdout",
    ]  # fmt: skip


def coverage_document(image: str, coverage: dict) -> dict:
    """What the app needs of sbom-enrich's coverage: the native files nothing identifies."""
    unknown = [f for f in coverage.get("files", []) if f.get("status") == "unknown"]
    return {
        "format": COVERAGE_FORMAT,
        "version": 1,
        "image": image,
        "native_files": sum(coverage.get("summary", {}).values()),
        "unidentified": [
            {"path": f["path"], **({"package": f["owner"]} if f.get("vendored") and f.get("owner") else {})}
            for f in unknown
        ],
    }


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


def _write(target: Path, text: str) -> None:
    tmp = target.with_name(f".tmp-{target.name}")
    tmp.write_text(text)
    tmp.chmod(0o644)
    tmp.replace(target)


def make_sbom(
    config: Config, provider: Provider, guest: Guest, hex_id: str, image: str, runner=run
) -> tuple[int, int | None, str | None]:
    """Writes sboms/<hex>.json (and coverage/<hex>.json); returns the number of packages, of native files nothing
    identifies (None without sbom-enrich) and the error of sbom-enrich, if any (the SBOM is then Syft's alone)."""
    archive = config.work / f"{hex_id}.tar"
    syft_out = config.work / f"{hex_id}.syft.json"
    limit = config.sbom.timeout_minutes * 60
    try:
        with open(archive, "wb") as out:
            provider.save_image(guest, f"sha256:{hex_id}", out, timeout=limit)
        archive.chmod(0o644)  # read by the throw-away user; the work directory itself is not listable
        text = runner(syft_command(config, archive, image), timeout=limit + 120)
        data = json.loads(text)
        unidentified, error = None, None
        if config.sbom_enrich.is_file():
            syft_out.write_text(text)
            syft_out.chmod(0o644)
            try:
                result = json.loads(runner(enrich_command(config, syft_out, archive), timeout=limit + 120))
                data = result["sbom"]
                coverage = coverage_document(image, result["coverage"])
                unidentified = len(coverage["unidentified"])
                _write(config.output / COVERAGE_DIR / f"{hex_id}.json", json.dumps(coverage))
            except (CommandError, ValueError, KeyError, TypeError) as exc:
                error = f"sbom-enrich: {exc}"
        _write(config.output / DIR / f"{hex_id}.json", json.dumps(data) if unidentified is not None else text)
        return len(data.get("artifacts", [])), unidentified, error
    finally:
        archive.unlink(missing_ok=True)
        syft_out.unlink(missing_ok=True)


def make_sboms(config: Config, provider: Provider, runner=run) -> dict:
    sbom_dir = config.output / DIR
    sbom_dir.mkdir(mode=0o755, exist_ok=True)
    coverage_dir = config.output / COVERAGE_DIR
    coverage_dir.mkdir(mode=0o755, exist_ok=True)
    config.work.mkdir(mode=0o711, parents=True, exist_ok=True)
    for pattern in ("*.tar", "*.syft.json"):  # from an interrupted round
        for leftover in config.work.glob(pattern):
            leftover.unlink()

    inventory = read_json(config.output / INVENTORY_FILE, INVENTORY_FORMAT)
    errors, created = [], []
    if inventory is None:
        errors.append(f"{INVENTORY_FILE}: missing or unreadable, no SBOMs made")
        inventory = {"guests": []}
    index = (read_json(sbom_dir / INDEX, FORMAT) or {}).get("images", {})
    version = syft_version(config, runner)
    enrich_version = sbom_enrich_version(config, runner)
    guests = {g.id: g for g in provider.guests()} if inventory["guests"] else {}

    used = images_in_use(inventory)
    for hex_id, use in sorted(used.items(), key=lambda kv: kv[1]["image"]):
        if (
            hex_id in index
            and (sbom_dir / f"{hex_id}.json").exists()
            and index[hex_id].get("sbom_enrich_version") == enrich_version  # a new sbom-enrich: made again
        ):
            index[hex_id]["guests"] = use["guests"]
            continue
        guest = guests.get(use["guests"][0])
        if guest is None:
            errors.append(f"SBOM {use['image']}: guest {use['guests'][0]} not found")
            continue
        try:
            packages, unidentified, enrich_error = make_sbom(config, provider, guest, hex_id, use["image"], runner)
        except (CommandError, OSError, ValueError) as exc:
            errors.append(f"SBOM {use['image']} ({guest.id}): {exc}")
            continue
        if enrich_error:
            errors.append(f"SBOM {use['image']} ({guest.id}): {enrich_error}")
        index[hex_id] = {
            "image": use["image"],
            "guests": use["guests"],
            "packages": packages,
            "created_at": now(),
            "syft_version": version,
            "sbom_enrich_version": enrich_version if unidentified is not None else None,
            "unidentified": unidentified,
        }
        created.append(f"{use['image']} ({packages} packages)")

    for hex_id in list(index):
        if hex_id not in used:
            del index[hex_id]
            (sbom_dir / f"{hex_id}.json").unlink(missing_ok=True)
    for path in coverage_dir.glob("*.json"):
        if path.stem not in index or index[path.stem].get("unidentified") is None:
            path.unlink(missing_ok=True)
    data = {
        "format": FORMAT,
        "version": 1,
        "generated_at": now(),
        "syft_version": version,
        "sbom_enrich_version": enrich_version,
        "created": created,
        "errors": errors,
        "images": index,
    }
    write_json(sbom_dir / INDEX, data)
    return data
