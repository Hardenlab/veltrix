"""Grype on the SBOMs made by the host, and reading its results into FindingRecords.

Layout of settings.GRYPE_DIR (a volume of the worker):
    db/        Grype's vulnerability database (~3.5 GB), updated before every run
    results/   one `<image id>.json` per SBOM plus `errors.json`; replaced only when a run is complete
    tmp/       Grype's temporary files and the run in progress

The SBOMs are adjusted from the configured labels before Grype (services.sbom_adjust), on a copy, and the
components the host's sbom-enrich added get their NVD names from Grype's database. After Grype, findings on Debian
packages rebuilt from a newer Debian release that already include the fix are left out (Debian's security tracker,
cached in debian/): the scanner checks them against the older release's data.

Reported (SiteConfig): by default every KEV (actively exploited, CISA list) at any severity, plus the
high/critical vulnerabilities whose package already has a fix.

# MARK index: Running, Reading
"""

import json
import logging
import shutil
import subprocess  # nosec B404 # runs only the Grype binary, with a fixed argument list
import tempfile
from pathlib import Path

from django.conf import settings
from django.utils.translation import gettext as _
from sbom_enrich.debian import fixed_elsewhere, load_tracker
from sbom_enrich.enrich import resolve_cpes

from app_veltrix.enums import Severity
from app_veltrix.models import SiteConfig
from app_veltrix.schemas import FindingRecord, GrypeDocument, GrypeVulnerability, PackageHit, SbomEntry, Usage
from app_veltrix.services.sbom_adjust import Adjustment, apply

logger = logging.getLogger(__name__)

#: Files of the SBOM folder that aren't SBOMs.
SBOM_METADATA = {"index"}
ERRORS_FILE = "errors.json"
DESCRIPTION_LENGTH = 600
MAX_PATHS = 5

# MARK: Running


def _grype(args: list[str], *, env: dict[str, str], timeout: int) -> subprocess.CompletedProcess:
    return subprocess.run(  # noqa: S603  # nosec B603 # fixed binary from settings, arguments built here, no shell
        [settings.GRYPE_BIN, *args], env=env, capture_output=True, text=True, timeout=timeout, check=False
    )


def run_grype(
    *, sbom_dir: Path | None = None, work_dir: Path | None = None, adjust: dict[str, Adjustment] | None = None
) -> list[str]:
    """Updates Grype's database and checks every SBOM (adjusted by `adjust`, image ID -> Adjustment); returns the
    errors (also saved with the results)."""
    sbom_dir = Path(sbom_dir or Path(settings.INVENTORY_DIR) / "sboms")
    adjust = adjust or {}
    work_dir = Path(work_dir or settings.GRYPE_DIR)
    db_dir, tmp_dir, results_dir = work_dir / "db", work_dir / "tmp", work_dir / "results"
    for folder in (db_dir, tmp_dir, results_dir):
        folder.mkdir(parents=True, exist_ok=True)
    env = {
        "PATH": "/usr/local/bin:/usr/bin:/bin",
        "HOME": str(tmp_dir),
        "TMPDIR": str(tmp_dir),
        "GRYPE_DB_CACHE_DIR": str(db_dir),
        "GRYPE_CHECK_FOR_APP_UPDATE": "false",
    }
    errors: list[str] = []

    update = _grype(["db", "update", "-q"], env=env, timeout=1800)
    if update.returncode != 0:
        errors.append(_("Grype database update failed: %(error)s") % {"error": update.stderr[-300:]})
    env["GRYPE_DB_AUTO_UPDATE"] = "false"

    new_dir = Path(tempfile.mkdtemp(dir=tmp_dir, prefix="results-"))
    sboms = sorted(p for p in sbom_dir.glob("*.json") if p.stem not in SBOM_METADATA)
    grype_db = db_dir / "6" / "vulnerability.db"
    tracker: dict | None = None
    for sbom in sboms:
        out = new_dir / sbom.name
        source = tmp_dir / f"adjusted-{sbom.name}"
        try:
            data = json.loads(sbom.read_text())
        except (OSError, ValueError) as exc:
            errors.append(_("SBOM %(id)s unreadable: %(error)s") % {"id": sbom.stem[:12], "error": exc})
            continue
        if adjustment := adjust.get(sbom.stem):
            try:
                data = apply(data, adjustment)
            except ValueError as exc:
                errors.append(
                    _("SBOM %(id)s not adjusted from the labels: %(error)s") % {"id": sbom.stem[:12], "error": exc}
                )
        if grype_db.is_file():
            resolve_cpes(data, str(grype_db))
        source.write_text(json.dumps(data))
        result = _grype([f"sbom:{source}", "-o", "json", "--file", str(out), "-q"], env=env, timeout=1800)
        source.unlink(missing_ok=True)
        if result.returncode != 0:
            errors.append(_("grype on %(id)s: %(error)s") % {"id": sbom.stem[:12], "error": result.stderr[-300:]})
            out.unlink(missing_ok=True)
            continue
        tracker, error = _drop_fixed_elsewhere(out, tracker, work_dir / "debian")
        if error:
            errors.append(error)
    if not sboms:
        errors.append(_("no SBOM in %(dir)s") % {"dir": sbom_dir})
    (new_dir / ERRORS_FILE).write_text(json.dumps(errors, ensure_ascii=False))

    # Swap the whole folder: an analysis never reads half a run.
    old_dir = tmp_dir / f"old-{new_dir.name}"
    results_dir.rename(old_dir)
    new_dir.rename(results_dir)
    shutil.rmtree(old_dir, ignore_errors=True)
    logger.info("grype checked %d SBOMs, %d errors", len(sboms), len(errors))
    return errors


def _drop_fixed_elsewhere(result: Path, tracker: dict | None, cache: Path) -> tuple[dict | None, str | None]:
    """Removes from a Grype result the findings Debian's tracker shows fixed at the installed version (packages rebuilt
    from a newer Debian release). Loads the tracker the first time it is needed; returns it and an error, if any."""
    grype = json.loads(result.read_text())
    if not any(m["artifact"].get("type") == "deb" for m in grype.get("matches", [])):
        return tracker, None
    if tracker is None:
        try:
            cache.mkdir(parents=True, exist_ok=True)
            tracker = load_tracker(str(cache))
        except Exception as exc:  # network, a changed format: the findings stay, the error is reported
            return {}, _("Debian security tracker not read: %(error)s") % {"error": str(exc)[:200]}
    fixed = {(f["vulnerability"], f["package"], f["version"]) for f in fixed_elsewhere(grype, tracker)}
    if fixed:
        grype["matches"] = [
            m for m in grype["matches"]
            if (m["vulnerability"]["id"], m["artifact"]["name"], m["artifact"]["version"]) not in fixed
        ]  # fmt: skip
        result.write_text(json.dumps(grype))
    return tracker, None


# MARK: Reading


def result_errors(*, results_dir: Path) -> list[str]:
    """The errors saved by the run that produced `results_dir`."""
    try:
        return json.loads((results_dir / ERRORS_FILE).read_text())
    except FileNotFoundError:
        return []
    except (OSError, ValueError) as exc:
        return [_("unreadable Grype errors: %(error)s") % {"error": exc}]


def result_files(results_dir: Path) -> list[Path]:
    return sorted(p for p in results_dir.glob("*.json") if p.name != ERRORS_FILE)


def _image_without_tag(image: str) -> str:
    return image.rsplit(":", 1)[0] if ":" in image.split("/")[-1] else image


def is_reported(vuln: GrypeVulnerability, config: SiteConfig) -> bool:
    """The reporting criterion of the configuration (default: every KEV, plus high/critical with a fix)."""
    if config.report_kev and vuln.known_exploited:
        return True
    if vuln.severity == Severity.UNKNOWN or vuln.severity.rank > Severity(config.report_min_severity).rank:
        return False
    return vuln.fix.state == "fixed" or not config.report_fixed_only


def read_results(
    *,
    results_dir: Path,
    sbom_index: dict[str, SbomEntry],
    usage: dict[str, list[Usage]],
    config: SiteConfig | None = None,
) -> dict[tuple[str, str], FindingRecord]:
    """Grype's results filtered to what gets reported, one record per (image without tag, CVE).

    Only images some container still uses: those of removed containers (the host drops their SBOMs only at its
    next SBOM run) would otherwise stay open as noise; left out, their vulnerabilities are resolved.
    """
    config = config or SiteConfig.load()
    found: dict[tuple[str, str], FindingRecord] = {}
    for path in result_files(results_dir):
        image_hex = path.stem
        entry = sbom_index.get(image_hex)
        if entry is None or not usage.get(image_hex):
            continue
        image = _image_without_tag(entry.image)
        document = GrypeDocument.model_validate_json(path.read_bytes())
        for match in document.matches:
            vuln, artifact = match.vulnerability, match.artifact
            if not is_reported(vuln, config):
                continue
            record = found.get((image, vuln.id))
            if record is None:
                record = found[(image, vuln.id)] = FindingRecord(
                    image=image,
                    tag=entry.image,
                    image_id=image_hex,
                    cve=vuln.id,
                    severity=vuln.severity,
                    risk=vuln.risk,
                    description=(vuln.description or "")[:DESCRIPTION_LENGTH],
                    url=vuln.data_source,
                    cwe=[c.cwe for c in vuln.cwes],
                    usage=usage.get(image_hex, []),
                )
            if vuln.severity.rank < record.severity.rank:
                record.severity = vuln.severity
            for kev in vuln.known_exploited:
                if kev.cve not in {k.cve for k in record.kev}:
                    record.kev.append(kev)
            record.epss = max([record.epss] + [e.epss for e in vuln.epss])
            package = PackageHit(
                name=artifact.name,
                version=artifact.version,
                type=artifact.type,
                paths=sorted({loc.path for loc in artifact.locations})[:MAX_PATHS],
                fix_versions=vuln.fix.versions,
                fix_state=vuln.fix.state,
            )
            if package not in record.packages:
                record.packages.append(package)
    return found
