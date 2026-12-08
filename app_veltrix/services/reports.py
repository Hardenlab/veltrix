"""The morning report: the analysis grouped for reading, as plain text and as HTML (emails/morning_report.html).

Order of the sections: open KEVs, new (detailed), to decide (one line per image, every day until decided),
new versions of the images in use (services.versions), expired decisions, decided groups, resolved, compliance,
errors.

# MARK index: Grouping, Report, Plain text
"""

from dataclasses import dataclass, field
from datetime import date

from django.template.loader import render_to_string
from django.utils.translation import gettext as _
from django.utils.translation import gettext_lazy, ngettext, pgettext, pgettext_lazy

from app_veltrix.enums import DecisionStatus, ExposureLevel, FindingStatus, Severity
from app_veltrix.models import Decision, ImageUpdate, SiteConfig
from app_veltrix.services.vulnerabilities import Analysis, ClassifiedFinding
from core.dates import short_date

MAX_ROWS_PER_IMAGE = 25
MAX_RESOLVED = 40
MAX_UNIDENTIFIED = 30
SEVERITIES_FROM = {
    Severity.CRITICAL: gettext_lazy("critical"),
    Severity.HIGH: gettext_lazy("high/critical"),
    Severity.MEDIUM: gettext_lazy("of medium severity or above"),
    Severity.LOW: gettext_lazy("of any known severity"),
}


def report_note(config: SiteConfig) -> str:
    """The criterion and the limits of the check, as configured: at the end of every morning report."""
    fixed = _(" with a fix in the package") if config.report_fixed_only else ""
    criterion = _("Criterion: CVEs %(severities)s") % {
        "severities": SEVERITIES_FROM[Severity(config.report_min_severity)]
    }
    criterion += fixed
    if config.report_kev:
        criterion += _(" + KEVs of any severity")
    parts = [criterion + "."]
    if config.report_fixed_only:
        parts.append(_("A fix in the package doesn't mean an updated image exists yet."))
    system = _("system packages of host and guests")
    not_analyzed = "; ".join(x for x in [config.not_analyzed.strip(), system] if x)
    parts.append(_("Not analysed: %(what)s.") % {"what": not_analyzed})
    return " ".join(parts)


DECIDED_SECTIONS = (
    (DecisionStatus.TO_FIX, gettext_lazy("To fix (action planned)")),
    (DecisionStatus.ACCEPTED, pgettext_lazy("plural", "Accepted")),
    (DecisionStatus.NOT_AFFECTED, pgettext_lazy("plural", "Not affected")),
)

# MARK: Grouping


def order(findings: list[ClassifiedFinding]) -> list[ClassifiedFinding]:
    """KEVs first, then by severity, EPSS, CVE."""
    return sorted(findings, key=lambda f: (not f.record.is_kev, f.record.severity.rank, -f.record.epss, f.record.cve))


def count_label(findings: list[ClassifiedFinding]) -> str:
    critical = sum(f.record.severity == Severity.CRITICAL for f in findings)
    kev = sum(f.record.is_kev for f in findings)
    detail = ngettext("%(n)s critical", "%(n)s critical", critical) % {"n": critical}
    return f"{len(findings)} ({detail}{f', {kev} KEV' if kev else ''})"


@dataclass
class ImageGroup:
    """The findings of one image (without tag)."""

    findings: list[ClassifiedFinding]
    limit: int | None = None

    @property
    def first(self) -> ClassifiedFinding:
        return self.findings[0]

    @property
    def tag(self) -> str:
        return self.first.record.tag

    @property
    def level(self) -> ExposureLevel:
        return min(f.record.level for f in self.findings)

    @property
    def rows(self) -> list[ClassifiedFinding]:
        return order(self.findings)[: self.limit]

    @property
    def hidden(self) -> int:
        return max(0, len(self.findings) - self.limit) if self.limit else 0

    @property
    def since(self) -> date:
        return min(f.first_seen for f in self.findings)

    @property
    def critical(self) -> int:
        return sum(f.record.severity == Severity.CRITICAL for f in self.findings)

    @property
    def kev(self) -> int:
        return sum(f.record.is_kev for f in self.findings)

    @property
    def count_label(self) -> str:
        return count_label(self.findings)

    @property
    def where(self) -> str:
        """Containers running the image and why it's exposed (plain text)."""
        record = self.first.record
        usage = record.most_exposed
        return f"{record.containers} - {usage.exposure}" if usage else _("image no longer in use")

    @property
    def where_short(self) -> str:
        """For HTML, next to the exposure badge: the exposure reason only when it isn't plain LAN."""
        record = self.first.record
        usage = record.most_exposed
        if usage is None:
            return ""
        return record.containers if usage.level == ExposureLevel.LAN else f"{record.containers} - {usage.exposure}"


def by_image(findings: list[ClassifiedFinding], limit: int | None = None) -> list[ImageGroup]:
    """Groups by image, most exposed images first."""
    groups: dict[str, list[ClassifiedFinding]] = {}
    for f in findings:
        groups.setdefault(f.record.image, []).append(f)
    result = [ImageGroup(items, limit) for items in groups.values()]
    return sorted(result, key=lambda g: (g.level, g.first.record.image))


@dataclass
class DecisionGroup:
    decision: Decision
    findings: list[ClassifiedFinding]

    @property
    def count_label(self) -> str:
        return count_label(self.findings)


def by_decision(findings: list[ClassifiedFinding]) -> list[DecisionGroup]:
    groups: dict[int, DecisionGroup] = {}
    for f in findings:
        groups.setdefault(f.decision.pk, DecisionGroup(f.decision, [])).findings.append(f)
    return list(groups.values())


# MARK: Report


@dataclass
class DecidedSection:
    status: DecisionStatus
    title: str
    groups: list[DecisionGroup]
    total: int


@dataclass
class MorningReport:
    analysis: Analysis
    numbers: list[tuple[str, int]] = field(default_factory=list)
    kev_groups: list[ImageGroup] = field(default_factory=list)
    new_groups: list[ImageGroup] = field(default_factory=list)
    to_decide_groups: list[ImageGroup] = field(default_factory=list)
    decided: list[DecidedSection] = field(default_factory=list)
    resolved: list[tuple[str, str]] = field(default_factory=list)
    #: Open new versions of the images in use (never reported ones first).
    updates: list[ImageUpdate] = field(default_factory=list)
    note: str = ""

    @property
    def new_count(self) -> int:
        return len(self.analysis.with_status(FindingStatus.NEW))

    @property
    def to_decide_count(self) -> int:
        return len(self.analysis.with_status(FindingStatus.TO_DECIDE))


def build_report(analysis: Analysis, updates: list[ImageUpdate] | None = None) -> MorningReport:
    new = analysis.with_status(FindingStatus.NEW)
    to_decide = analysis.with_status(FindingStatus.TO_DECIDE)
    decided = [
        DecidedSection(status, title, by_decision(items), len(items))
        for status, title in DECIDED_SECTIONS
        if (items := analysis.with_status(FindingStatus(status.value)))
    ]
    counts = {s.status: s.total for s in decided}
    return MorningReport(
        analysis=analysis,
        numbers=[
            (pgettext("plural", "New"), len(new)),
            (pgettext("plural", "To decide"), len(to_decide)),
            (pgettext("plural", "To fix"), counts.get(DecisionStatus.TO_FIX, 0)),
            (pgettext("plural", "Accepted"), counts.get(DecisionStatus.ACCEPTED, 0)),
            (pgettext("plural", "Not affected"), counts.get(DecisionStatus.NOT_AFFECTED, 0)),
            (pgettext("plural", "Resolved"), len(analysis.resolved)),
        ],
        kev_groups=by_image(analysis.open_kevs),
        new_groups=by_image(new, MAX_ROWS_PER_IMAGE),
        to_decide_groups=by_image(to_decide),
        decided=decided,
        resolved=analysis.resolved[:MAX_RESOLVED],
        updates=updates or [],
        note=report_note(SiteConfig.load()),
    )


def render_html(report: MorningReport) -> str:
    return render_to_string(
        "emails/morning_report.html", {"report": report, "analysis": report.analysis, "updates": report.updates}
    )


def morning_email(analysis: Analysis, updates: list[ImageUpdate] | None = None) -> tuple[str, str, str]:
    """(subject, plain text, HTML) of the morning email."""
    report = build_report(analysis, updates)
    return analysis.subject, render_text(report), render_html(report)


# MARK: Plain text


def unidentified_text(u) -> str:
    package = "  " + _("(bundled by %(package)s)") % {"package": u.package} if u.package else ""
    return f"  {u.image}  {u.path}{package}"


def row_text(f: ClassifiedFinding) -> str:
    r = f.record
    package = r.packages[0]
    extra = _(" (+%(n)s packages)") % {"n": len(r.packages) - 1} if len(r.packages) > 1 else ""
    kev = "  " + _("[KEV: actively exploited]") if r.is_kev else ""
    epss = f"  EPSS {r.epss * 100:.0f}%" if r.epss >= 0.01 else ""
    severity = r.severity.label.upper() if r.severity.rank <= 1 else r.severity.label.lower()
    return f"    {r.cve:22} {severity:8} {package.name} {package.version} -> {package.fix_label}{extra}{kev}{epss}"


def render_text(report: MorningReport) -> str:
    a, lines = report.analysis, []
    if a.baseline:
        lines += [
            _("First check: starting point. The %(n)s vulnerabilities found are all 'to decide' (no detailed list).")
            % {"n": report.to_decide_count},
            "",
        ]
    lines += [" · ".join(f"{label} {n}" for label, n in report.numbers), ""]
    if report.kev_groups:
        lines.append("== " + _("KEVS WITHOUT A DECISION (actively exploited: to assess first)"))
        for g in report.kev_groups:
            lines.append(f"  {g.tag}  -  {g.where}")
            lines += [row_text(f) for f in g.rows]
        lines.append("")
    if report.new_groups:
        lines.append("== " + _("NEW (%(n)s)") % {"n": report.new_count})
        for g in report.new_groups:
            lines.append(f"  {g.tag}: {g.count_label}  -  {g.where}")
            lines += [row_text(f) for f in g.rows]
            if g.hidden:
                lines.append("    " + _("... and %(n)s more (full list in the web app)") % {"n": g.hidden})
        lines.append("")
    if report.to_decide_groups:
        lines.append("== " + _("TO DECIDE (%(n)s): summary by image") % {"n": report.to_decide_count})
        for g in report.to_decide_groups:
            since = _("since %(date)s") % {"date": short_date(g.since)}
            lines.append(f"  {g.tag}: {g.count_label}, {since}  -  {g.where}")
        lines.append("")
    if report.updates:
        lines.append("== " + _("NEW VERSIONS AVAILABLE (%(n)s)") % {"n": len(report.updates)})
        for u in report.updates:
            new = "  " + _("[new]") if u.reported_at is None else ""
            lines.append(f"  {u.reference} -> {u.available_label}{new}  -  {u.get_level_display()}: {u.containers}")
            lines.append(f"    {u.action}")
        lines.append("")
    if a.expired:
        lines.append("== " + _("DECISIONS EXPIRED OR OVERTAKEN BY A NEW VERSION (back to decide)"))
        lines += [
            f"  {d.image_pattern} {d.cve}: {d.get_status_display()}, {d.end_label} - {d.reason}" for d in a.expired
        ]
        lines.append("")
    for section in report.decided:
        lines.append(f"== {str(section.title).upper()} ({section.total})")
        for g in section.groups:
            until = _(", until %(date)s") % {"date": short_date(g.decision.expires_on)} if g.decision.expires_on else ""
            lines.append(f"  {g.decision.image_pattern}: {g.count_label}{until} - {g.decision.reason}")
        lines.append("")
    if report.resolved:
        lines.append("== " + _("RESOLVED since the last check (%(n)s)") % {"n": len(a.resolved)})
        lines += [f"  {image}  {cve}" for image, cve in report.resolved]
        lines.append("")
    lines.append("== " + _("COMPLIANCE WITH THE RULES: %(n)s violations") % {"n": len(a.compliance)})
    lines += [f"  {v}" for v in a.compliance]
    lines += ["  " + _("Attention: %(note)s") % {"note": d} for d in a.disabled_rules] + [""]
    if a.unidentified_total:
        lines.append(
            "== "
            + _("NATIVE FILES NOT IDENTIFIED: %(n)s, %(new)s new (their vulnerabilities can't be checked)")
            % {"n": a.unidentified_total, "new": len(a.unidentified_new)}
        )
        lines += [unidentified_text(u) for u in a.unidentified_new[:MAX_UNIDENTIFIED]]
        if len(a.unidentified_new) > MAX_UNIDENTIFIED:
            lines.append(
                "  "
                + _("... and %(n)s more (full list in the web app)") % {"n": len(a.unidentified_new) - MAX_UNIDENTIFIED}
            )
        lines.append("")
    if a.errors:
        lines.append("== " + _("ERRORS OF THE CHECK (the results may be incomplete)"))
        lines += [f"  {e}" for e in a.errors] + [""]
    lines.append(report.note)
    return "\n".join(lines)
