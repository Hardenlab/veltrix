"""Decisions on vulnerabilities: which one applies, taking and revoking them, the CSV export.

Precedence: a decision naming the CVE wins over one on `*`; among equals the most recent wins. An expired
decision, or one limited to another version of the image, no longer applies: the vulnerability goes back to
"to decide" and the report lists the decision.

# MARK index: Applying, Preview, Taking, Export, Import
"""

import csv
import fnmatch
import io
import logging
import re
from dataclasses import dataclass
from datetime import date, datetime

from django.db import transaction
from django.utils import timezone
from django.utils.translation import gettext as _

from app_veltrix.enums import DecisionStatus, FindingStatus
from app_veltrix.models import Decision, Finding, Scan, Vulnerability

logger = logging.getLogger(__name__)

CVE_PATTERN = re.compile(r"^[A-Z]+-[\w.:-]+$")
CSV_FIELDS = [
    "id",
    "image_pattern",
    "cve",
    "status",
    "reason",
    "decided_at",
    "expires_on",
    "version",
    "decided_by",
    "revoked_at",
    "revoked_by",
]


class DecisionError(ValueError):
    """A decision that can't be taken; the message is shown to the user."""


# MARK: Applying


def latest_scan() -> Scan | None:
    """The most recent check (its findings are the current state)."""
    return Scan.objects.order_by("-started_at", "-id").first()


def active_decisions() -> list[Decision]:
    """Decisions in force, in precedence order: CVE-specific first, then the most recent."""
    return sorted(Decision.objects.active(), key=lambda d: (d.covers_all, -d.decided_at.timestamp(), -d.pk))


def normalize_id(identifier: str) -> str:
    """A vulnerability ID as Grype writes it: `CVE-2026-1` in capitals, GHSA with the lower-case suffix
    (`GHSA-29pf-2h5f-8g72`), `*` as is.
    """
    identifier = identifier.strip()
    prefix, sep, rest = identifier.partition("-")
    if prefix.upper() == "GHSA" and sep:
        return f"GHSA-{rest.lower()}"
    return identifier.upper()


def image_tag(reference: str) -> str:
    """The tag of an image reference (`camera-local:0.18.3` -> `0.18.3`; none -> `latest`)."""
    last = reference.rsplit("/", 1)[-1]
    return last.rpartition(":")[2] if ":" in last else "latest"


@dataclass
class Resolution:
    status: FindingStatus
    decision: Decision | None
    #: The decision that would apply but expired (or holds only for another version).
    expired: Decision | None = None


def resolve(
    *,
    image: str,
    cve: str,
    kev: bool,
    first_seen: date,
    reported: bool,
    decisions: list[Decision],
    today: date,
    tag: str = "",
) -> Resolution:
    """The status of one vulnerability given the decisions in force (`decisions` from active_decisions);
    `tag` is the version of the image that has it now.
    """
    decision = next((d for d in decisions if d.covers(image=image, cve=cve, kev=kev, first_seen=first_seen)), None)
    if decision is not None and (decision.is_expired(today) or not decision.holds_for(tag)):
        return Resolution(FindingStatus.TO_DECIDE if reported else FindingStatus.NEW, None, expired=decision)
    if decision is not None:
        return Resolution(FindingStatus(decision.status), decision)
    return Resolution(FindingStatus.TO_DECIDE if reported else FindingStatus.NEW, None)


@transaction.atomic
def reclassify_latest_scan() -> int:
    """Applies the decisions in force to the latest check, so a decision shows at once; returns the changes."""
    scan = latest_scan()
    if scan is None:
        return 0
    decisions, today, changed = active_decisions(), timezone.localdate(), []
    for finding in scan.findings.select_related("vulnerability"):
        vuln = finding.vulnerability
        res = resolve(
            image=vuln.image,
            cve=vuln.cve,
            kev=finding.kev,
            first_seen=vuln.first_seen,
            reported=vuln.reported_on is not None,
            decisions=decisions,
            today=today,
            tag=image_tag(finding.context.get("tag", "")),
        )
        if (finding.status, finding.decision_id) != (res.status, res.decision and res.decision.pk):
            finding.status, finding.decision = res.status, res.decision
            changed.append(finding)
    Finding.objects.bulk_update(changed, ["status", "decision"])
    return len(changed)


# MARK: Preview


def covered_findings(*, image_pattern: str, cves: list[str]) -> list[Finding]:
    """Findings of the latest check a new decision on `image_pattern` + `cves` would cover."""
    scan = latest_scan()
    cves = [normalize_id(c) for c in cves if c.strip()]
    if scan is None or not image_pattern.strip() or not cves:
        return []
    probes = [Decision(image_pattern=image_pattern.strip(), cve=cve, decided_at=timezone.now()) for cve in cves]
    findings = scan.findings.select_related("vulnerability", "decision").order_by(
        "vulnerability__image", "vulnerability__cve"
    )
    return [
        f
        for f in findings
        if any(
            p.covers(
                image=f.vulnerability.image, cve=f.vulnerability.cve, kev=f.kev, first_seen=f.vulnerability.first_seen
            )
            for p in probes
        )
    ]


# MARK: Taking


@transaction.atomic
def decide(
    *,
    image_pattern: str,
    cves: list[str],
    status: DecisionStatus | str,
    reason: str,
    decided_by: str,
    expires_on: date | None = None,
    version: str = "",
    user=None,
) -> list[Decision]:
    """Records one decision per CVE (or one on `*`: every vulnerability already seen, KEVs excluded).

    `version` limits it to one tag of the image (e.g. "until we install the next version").
    """
    image_pattern, reason, version = image_pattern.strip(), reason.strip(), version.strip()
    if version and not re.match(r"^[\w][\w.+-]*$", version):
        raise DecisionError(_("invalid version: %(version)r (the tag only, e.g. 0.18.3)") % {"version": version})
    cves = list(dict.fromkeys(normalize_id(c) for c in cves if c.strip()))
    if status not in DecisionStatus.values:
        raise DecisionError(_("invalid status: %(status)s") % {"status": status})
    if not reason:
        raise DecisionError(_("a reason is needed"))
    if not cves:
        raise DecisionError(_("name at least one CVE, or * for all"))
    if Decision.ALL_CVES in cves and len(cves) > 1:
        raise DecisionError(_("* already covers every CVE: don't list others with it"))
    bad = [c for c in cves if c != Decision.ALL_CVES and not CVE_PATTERN.match(c.upper())]
    if bad:
        raise DecisionError(_("invalid identifiers: %(ids)s") % {"ids": ", ".join(bad)})
    if expires_on is not None and expires_on < timezone.localdate():
        raise DecisionError(_("the expiry date has already passed"))
    images = set(Vulnerability.objects.values_list("image", flat=True).distinct())
    if not any(fnmatch.fnmatchcase(image, image_pattern) for image in images):
        raise DecisionError(
            _("no vulnerability recorded for the image '%(image)s' (without tag)") % {"image": image_pattern}
        )
    created = Decision.objects.bulk_create(
        Decision(
            image_pattern=image_pattern,
            cve=cve,
            status=status,
            reason=reason,
            expires_on=expires_on,
            version=version,
            decided_by=decided_by,
            user=user,
        )
        for cve in cves
    )
    reclassify_latest_scan()
    logger.info("%s decided %s on %s %s", decided_by, status, image_pattern, ",".join(cves))
    return created


@transaction.atomic
def decide_targets(
    *,
    targets: list[tuple[str, str]],
    status: DecisionStatus | str,
    reason: str,
    decided_by: str,
    expires_on: date | None = None,
    version: str = "",
    user=None,
) -> list[Decision]:
    """One decision per (image, CVE) pair, e.g. a selection from the vulnerability list spanning several images."""
    if not targets:
        raise DecisionError(_("no vulnerability selected"))
    by_image: dict[str, list[str]] = {}
    for image, cve in targets:
        by_image.setdefault(image, []).append(cve)
    created = []
    for image, cves in by_image.items():
        created += decide(
            image_pattern=image,
            cves=cves,
            status=status,
            reason=reason,
            decided_by=decided_by,
            expires_on=expires_on,
            version=version,
            user=user,
        )
    return created


@transaction.atomic
def revoke(*, ids: list[int], revoked_by: str) -> int:
    """Revokes decisions (they stay in the history); returns how many were still in force."""
    count = Decision.objects.active().filter(pk__in=ids).update(revoked_at=timezone.now(), revoked_by=revoked_by)
    if count:
        reclassify_latest_scan()
    return count


@transaction.atomic
def move_decisions(*, from_image: str, to_image: str, moved_by: str) -> list[Decision]:
    """Carries the decisions in force on an image over to its new name (e.g. a local build now published elsewhere).

    Each one is copied with the same CVE, status, expiry, version and date (a `*` keeps covering what it covered),
    its reason noting where it comes from; the original is revoked, so it stays in the history.
    """
    from_image, to_image = from_image.strip(), to_image.strip()
    if not from_image or not to_image or from_image == to_image:
        raise DecisionError(_("two different images are needed"))
    old = list(Decision.objects.active().filter(image_pattern=from_image))
    if not old:
        raise DecisionError(_("no decision in force on '%(image)s'") % {"image": from_image})
    moved = Decision.objects.bulk_create(
        Decision(
            image_pattern=to_image,
            cve=d.cve,
            status=d.status,
            reason=d.reason + _(" (carried over from %(image)s, decision #%(pk)s)") % {"image": from_image, "pk": d.pk},
            decided_at=d.decided_at,
            expires_on=d.expires_on,
            version=d.version,
            decided_by=d.decided_by,
            user=d.user,
        )
        for d in old
    )
    Decision.objects.filter(pk__in=[d.pk for d in old]).update(
        revoked_at=timezone.now(),
        revoked_by=_("%(user)s: carried over to %(image)s") % {"user": moved_by, "image": to_image},
    )
    reclassify_latest_scan()
    logger.info("%s moved %d decisions from %s to %s", moved_by, len(moved), from_image, to_image)
    return moved


# MARK: Export


def export_csv(*, include_revoked: bool = False) -> str:
    """Decisions as CSV (readable copy kept in the server's repository)."""
    decisions = Decision.objects.order_by("pk")
    if not include_revoked:
        decisions = decisions.active()
    out = io.StringIO()
    writer = csv.DictWriter(out, CSV_FIELDS, lineterminator="\n")
    writer.writeheader()
    for d in decisions:
        writer.writerow(
            {
                "id": d.pk,
                "image_pattern": d.image_pattern,
                "cve": d.cve,
                "status": d.status,
                "reason": d.reason,
                "decided_at": timezone.localtime(d.decided_at).isoformat(timespec="seconds"),
                "expires_on": d.expires_on.isoformat() if d.expires_on else "",
                "version": d.version,
                "decided_by": d.decided_by,
                "revoked_at": timezone.localtime(d.revoked_at).isoformat(timespec="seconds") if d.revoked_at else "",
                "revoked_by": d.revoked_by,
            }
        )
    return out.getvalue()


# MARK: Import


@dataclass
class ImportResult:
    added: int
    skipped: int


def import_csv(text: str) -> ImportResult:
    """Decisions from the CSV of export_csv (e.g. from another installation), all or nothing.

    Dates, authors and revocations are kept as written. A row equal to a decision already here (same image, CVE,
    status, version and time) is skipped, so importing the same file twice adds nothing.
    """
    reader = csv.DictReader(io.StringIO(text))
    missing = set(CSV_FIELDS) - {"id"} - set(reader.fieldnames or [])
    if missing:
        raise DecisionError(_("missing columns: %(columns)s") % {"columns": ", ".join(sorted(missing))})
    rows = []
    for line, row in enumerate(reader, start=2):
        try:
            rows.append(_decision_from_row(row))
        except (ValueError, KeyError) as exc:
            raise DecisionError(_("line %(line)s: %(error)s") % {"line": line, "error": exc}) from exc
    existing = {_identity(d) for d in Decision.objects.all()}
    added = [d for d in rows if _identity(d) not in existing]
    with transaction.atomic():
        Decision.objects.bulk_create(added)
    if added:
        reclassify_latest_scan()
    logger.info("imported %d decisions, %d already present", len(added), len(rows) - len(added))
    return ImportResult(added=len(added), skipped=len(rows) - len(added))


def _identity(d: Decision) -> tuple:
    return (d.image_pattern, d.cve, d.status, d.version, d.decided_at.replace(microsecond=0))


def _datetime(value: str):
    parsed = datetime.fromisoformat(value)
    return parsed if timezone.is_aware(parsed) else timezone.make_aware(parsed)


def _decision_from_row(row: dict) -> Decision:
    status = row["status"]
    if status not in DecisionStatus.values:
        raise ValueError(_("unknown status %(status)r") % {"status": status})
    if not row["image_pattern"].strip() or not row["cve"].strip() or not row["reason"].strip():
        raise ValueError(_("image, CVE and reason are required"))
    return Decision(
        image_pattern=row["image_pattern"].strip(),
        cve=normalize_id(row["cve"]),
        status=status,
        reason=row["reason"],
        decided_at=_datetime(row["decided_at"]),
        expires_on=date.fromisoformat(row["expires_on"]) if row["expires_on"] else None,
        version=row["version"],
        decided_by=row["decided_by"] or "import",
        revoked_at=_datetime(row["revoked_at"]) if row["revoked_at"] else None,
        revoked_by=row["revoked_by"],
    )
