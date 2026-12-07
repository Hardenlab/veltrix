"""Reading the inventory the collector writes into the read-only mount (settings.INVENTORY_DIR).

Layout and format: docs/inventory-format.md. Missing, broken or unknown-format files never stop a check: they
become errors listed in the report, and the check goes on with what could be read.
"""

import json
import logging
from pathlib import Path

from django.conf import settings
from django.utils.translation import gettext as _
from pydantic import BaseModel, ValidationError

from app_veltrix.schemas import FORMAT_VERSION, INVENTORY_FORMAT, SBOMS_FORMAT, Inventory, InventoryFile, SbomIndex

logger = logging.getLogger(__name__)

INVENTORY_FILE = "inventory.json"
SBOMS_DIR = "sboms"
SBOM_INDEX_FILE = "index.json"


def _read[T: BaseModel](path: Path, name: str, model: type[T], expected_format: str, errors: list[str]) -> T | None:
    try:
        raw = json.loads(path.read_text())
    except FileNotFoundError:
        errors.append(_("inventory: %(name)s is missing") % {"name": name})
        return None
    except (OSError, ValueError) as exc:
        errors.append(_("inventory: %(name)s unreadable (%(error)s)") % {"name": name, "error": exc})
        return None
    if not isinstance(raw, dict) or raw.get("format") != expected_format or raw.get("version") != FORMAT_VERSION:
        found = f"{raw.get('format')} {raw.get('version')}" if isinstance(raw, dict) else type(raw).__name__
        errors.append(
            _(
                "inventory: %(name)s is in a format this version of the app doesn't know (%(found)s; expected "
                "%(expected)s): update the collector or the app"
            )
            % {"name": name, "found": found, "expected": f"{expected_format} {FORMAT_VERSION}"}
        )
        return None
    try:
        return model.model_validate(raw)
    except ValidationError as exc:
        logger.warning("%s doesn't match its schema: %s", name, exc)
        where = ".".join(str(part) for part in exc.errors()[0]["loc"])
        errors.append(
            _("inventory: %(name)s doesn't match the schema (%(count)s errors, the first in %(where)s)")
            % {"name": name, "count": exc.error_count(), "where": where}
        )
        return None


def load_inventory(*, root: Path | None = None) -> Inventory:
    """The whole inventory under `root` (default settings.INVENTORY_DIR)."""
    root = Path(root or settings.INVENTORY_DIR)
    errors: list[str] = []
    data = _read(root / INVENTORY_FILE, INVENTORY_FILE, InventoryFile, INVENTORY_FORMAT, errors)
    index = f"{SBOMS_DIR}/{SBOM_INDEX_FILE}"
    sboms = _read(root / SBOMS_DIR / SBOM_INDEX_FILE, index, SbomIndex, SBOMS_FORMAT, errors)
    if data is None:
        return Inventory(sboms=sboms, errors=errors)
    _attach_key_exchange(data)
    return Inventory(
        collector=data.collector,
        collected_at=data.collected_at,
        collector_errors=data.errors,
        guests=data.guests,
        key_exchange=data.key_exchange,
        sboms=sboms,
        errors=errors,
    )


def _attach_key_exchange(data: InventoryFile) -> None:
    """Each measure to its guest (SSH) or container (TLS): the rules and pages read them from there."""
    by_guest = {g.id: g for g in data.guests}
    for m in data.key_exchange or []:
        if (g := by_guest.get(m.guest)) is None:
            continue
        if m.service == "ssh":
            g.ssh = m
        elif c := next((c for c in g.containers if c.name == m.container), None):
            c.key_exchange.append(m)
