"""Compliance of the running containers with the deploy rules the user turned on.

The rules are those of RULES; each one can be turned off and tuned (ComplianceRule). A rule may be waived on purpose
for some containers: a ComplianceException, or a label `<prefix><key>` on the container
(`<prefix>.exception.<rule>`, services.labels), always with a reason.

# MARK index: Rules, Settings, Report
"""

import logging
from collections.abc import Callable
from dataclasses import dataclass, field

from django.utils import timezone
from django.utils.translation import gettext as _
from django.utils.translation import gettext_lazy

from app_veltrix.enums import ExposureLevel
from app_veltrix.models import ComplianceException, ComplianceRule, SiteConfig
from app_veltrix.schemas import (
    KEX_CLASSIC,
    KEX_NO_TLS,
    KEX_POST_QUANTUM,
    KEX_UNREACHABLE,
    Container,
    Guest,
    Inventory,
    KeyExchange,
)
from app_veltrix.services.exposure import Ignored, container_key, exposures
from app_veltrix.services.kex_hints import ssh_hint, tls_hints
from app_veltrix.services.labels import Labels
from core.dates import short_date, short_datetime

logger = logging.getLogger(__name__)

OK, NO, WARNING, INFO = "ok", "NO", "warning", "info"
MIB = 2**20
#: How each outcome is written in the report lines.
OUTCOME_LABELS = {OK: lambda: "OK", NO: lambda: "NO", WARNING: lambda: _("WARNING"), INFO: lambda: "INFO"}

# MARK: Rules


@dataclass(frozen=True)
class Param:
    """A setting of a rule, as the page shows it: a box (bool) or boxes to tick (choices)."""

    name: str
    label: str  # lazy translation
    default: bool | list
    choices: tuple = ()
    help: str = ""


@dataclass(frozen=True)
class Rule:
    key: str
    title: str  # lazy translation
    check: Callable[[Container, dict], tuple[str, str]]
    #: Why it matters, in a sentence.
    why: str = ""
    #: How the report lines name it: one or two words.
    short: str = ""
    params: tuple[Param, ...] = ()
    #: The check also takes the container's exposure level (None: unknown, read as exposed).
    by_exposure: bool = False

    @property
    def defaults(self) -> dict:
        """Parameters and their defaults (ComplianceRule.params overrides them)."""
        return {p.name: p.default for p in self.params}

    def evaluate(self, c: Container, params: dict, level: ExposureLevel | None) -> tuple[str, str]:
        return self.check(c, params, level) if self.by_exposure else self.check(c, params)


def _compose(c: Container, params: dict) -> tuple[str, str]:
    if c.labels.get("com.docker.compose.project.config_files"):
        return OK, _("started by Docker Compose")
    return NO, _("not started from a compose file")


def _pinned_tag(c: Container, params: dict) -> tuple[str, str]:
    last = c.image.split("/")[-1]
    tag = c.image.rsplit(":", 1)[1] if ":" in last else ""
    detail = _("tag '%(tag)s'") % {"tag": tag or _("none")} + (_(", pinned by digest") if c.pinned_digest else "")
    if not tag or tag == "latest":
        return NO, detail
    if params.get("require_digest") and not c.pinned_digest:
        return NO, detail + _(", not pinned by digest")
    return OK, detail


def _memory_limit(c: Container, params: dict) -> tuple[str, str]:
    if c.memory_limit <= 0:
        return NO, _("no memory limit")
    swap = f"{c.memory_swap_limit // MIB}" if c.memory_swap_limit > 0 else _("unlimited")
    detail = f"mem_limit {c.memory_limit // MIB} MB, memswap {swap}"
    if params.get("no_extra_swap", True) and c.memory_swap_limit != c.memory_limit:
        return NO, detail
    return OK, detail


def _healthcheck(c: Container, params: dict) -> tuple[str, str]:
    return (OK, f"healthcheck ({c.health})") if c.healthcheck else (NO, _("no healthcheck"))


def _unprivileged(c: Container, params: dict) -> tuple[str, str]:
    socket = any("docker.sock" in (m.target or "") or "docker.sock" in (m.source or "") for m in c.mounts)
    privileges = ", ".join(
        x for x in ["privileged" if c.privileged else "", _("Docker socket mounted") if socket else ""] if x
    )
    return (NO, privileges) if privileges else (OK, _("unprivileged, user %(user)s") % {"user": c.user or "root"})


def _persistent_data(c: Container, params: dict) -> tuple[str, str]:
    if c.mounts:
        return OK, f"{len(c.mounts)} mount"
    return WARNING, _("no mounts: check that it keeps no data")


def _restart_policy(c: Container, params: dict) -> tuple[str, str]:
    allowed = params.get("allowed") or ["unless-stopped", "always"]
    return (OK if c.restart_policy in allowed else NO), f"restart: {c.restart_policy}"


def kex_text(m: KeyExchange) -> str:
    """One measure in words: the group or methods agreed, or why there are none."""
    match m.result:
        case "post-quantum":
            return m.detail
        case "classic":
            return _("%(group)s, classic only") % {"group": m.detail}
        case "no-tls":
            return _("not TLS")
        case "unreachable":
            return _("not reachable from the host")
        case "needs-name":
            return _("answers only to a server name: give it in the collector's server_names")
        case _:
            return _("not measured (%(error)s)") % {"error": m.detail}


def _key_exchange(c: Container, params: dict, level: ExposureLevel | None) -> tuple[str, str]:
    exposed = level in (None, ExposureLevel.INTERNET)
    if not any(p.protocol == "tcp" and p.host_port for p in c.ports):
        return OK, _("no published port")
    if not c.key_exchange:
        if c.state != "running":
            return OK, _("not running")
        return (WARNING if exposed else OK), _("not measured yet: the collector measures it every day")
    measured = sorted(c.key_exchange, key=lambda m: m.port)
    detail = "; ".join(f"{m.port}: {kex_text(m)}" for m in measured)
    if any(m.result == KEX_CLASSIC for m in measured):
        if exposed:
            return NO, detail
        return (WARNING if params.get("warn_lan", True) else OK), detail
    known = (KEX_POST_QUANTUM, KEX_NO_TLS, KEX_UNREACHABLE)
    if exposed and any(m.result not in known for m in measured):
        return WARNING, detail
    return OK, detail


RESTART_POLICIES = (
    ("always", "always"),
    ("unless-stopped", "unless-stopped"),
    ("on-failure", "on-failure"),
    ("no", "no"),
)

RULES: list[Rule] = [
    Rule(
        "compose",
        gettext_lazy("Started by Docker Compose"),
        _compose,
        gettext_lazy("A compose file says how the container is made: it can be rebuilt the same way, and reviewed."),
        gettext_lazy("compose"),
    ),
    Rule(
        "pinned-tag",
        gettext_lazy("Image with a version tag, not latest"),
        _pinned_tag,
        gettext_lazy("With latest you don't know which version runs, and an update can arrive without you deciding."),
        gettext_lazy("tag"),
        (
            Param(
                "require_digest",
                gettext_lazy("Also require the digest (image:tag@sha256:…)"),
                False,
                help=gettext_lazy("The strictest: even a tag moved by its publisher can't change the image."),
            ),
        ),
    ),
    Rule(
        "memory-limit",
        gettext_lazy("Memory limit"),
        _memory_limit,
        gettext_lazy("A container without a limit can take all the memory of its guest and stop the others."),
        gettext_lazy("memory"),
        (
            Param(
                "no_extra_swap",
                gettext_lazy("No swap beyond the limit (memswap_limit equal to mem_limit)"),
                True,
                help=gettext_lazy("Otherwise the container keeps going on the disk, slowly, instead of stopping."),
            ),
        ),
    ),
    Rule(
        "healthcheck",
        gettext_lazy("Health check"),
        _healthcheck,
        gettext_lazy("Docker knows if the service inside really works, and the monitoring tells you when it doesn't."),
        gettext_lazy("healthcheck"),
    ),
    Rule(
        "unprivileged",
        gettext_lazy("Unprivileged, without the Docker socket"),
        _unprivileged,
        gettext_lazy("A privileged container, or one with the Docker socket, can take over its whole guest."),
        gettext_lazy("privileges"),
    ),
    Rule(
        "persistent-data",
        gettext_lazy("Data in volumes or mounted folders"),
        _persistent_data,
        gettext_lazy("Only a warning: what a container keeps inside itself is lost when it is recreated."),
        gettext_lazy("data"),
    ),
    Rule(
        "restart-policy",
        gettext_lazy("Automatic restart"),
        _restart_policy,
        gettext_lazy("After a crash or a reboot the service comes back by itself."),
        gettext_lazy("restart"),
        (
            Param(
                "allowed",
                gettext_lazy("Restart policies that count as fine"),
                ["always", "unless-stopped"],
                RESTART_POLICIES,
            ),
        ),
    ),
    Rule(
        "pq-key-exchange",
        gettext_lazy("Post-quantum key exchange"),
        _key_exchange,
        gettext_lazy(
            "Traffic recorded today can be decrypted tomorrow by a quantum computer, unless the keys were agreed "
            "with a post-quantum hybrid (ML-KEM). Required on what the internet reaches."
        ),
        gettext_lazy("post-quantum"),
        (
            Param(
                "warn_lan",
                gettext_lazy("Also warn about classic key exchange on the local network"),
                True,
                help=gettext_lazy("Only a warning there: a violation only for what the internet reaches."),
            ),
        ),
        by_exposure=True,
    ),
]
RULES_BY_KEY = {r.key: r for r in RULES}

# MARK: Settings


@dataclass
class RuleSetting:
    rule: Rule
    enabled: bool
    params: dict
    row: ComplianceRule | None = None

    @property
    def disabled_note(self) -> str:
        note = _("rule “%(title)s” turned off") % {"title": self.rule.title}
        if self.row and self.row.updated_by:
            note += _(" by %(user)s") % {"user": self.row.updated_by}
        if self.row:
            note += _(" on %(date)s") % {"date": short_date(self.row.updated_at)}
        return note


def rule_settings() -> list[RuleSetting]:
    """Every rule with its settings (the defaults for a rule never configured)."""
    rows = {r.key: r for r in ComplianceRule.objects.all()}
    settings = []
    for rule in RULES:
        row = rows.get(rule.key)
        settings.append(
            RuleSetting(
                rule=rule,
                enabled=row.enabled if row else True,
                params={**rule.defaults, **(row.params if row else {})},
                row=row,
            )
        )
    return settings


def exception_reason(
    *, guest: str, container: Container, setting: RuleSetting, exceptions: list[ComplianceException], config: SiteConfig
) -> str | None:
    """The reason the rule is waived for this container, or None."""
    if reason := Labels.of(container.labels, config).exception(setting.rule.key):
        return reason
    today, names = timezone.localdate(), (container_key(container), container.name)
    for e in exceptions:
        if not e.ignore and setting.rule.key in e.rules and e.in_force(today) and e.covers(guest, names):
            return e.reason
    return None


# MARK: Report


def hint_lines(hints, indent: int = 23) -> list[str]:
    """What to do, one short line per kind of fix (the Services page has the details)."""
    shorts = dict.fromkeys(h.short for h in hints if h.fix and h.short)
    return [" " * indent + "→ " + short for short in shorts]


def ssh_line(g: Guest) -> str | None:
    """The report line for the guest's SSH server, when it isn't post-quantum."""
    if g.ssh is None or g.ssh.result == KEX_POST_QUANTUM or g.ssh.result == KEX_UNREACHABLE:
        return None
    outcome = WARNING if g.ssh.result == KEX_CLASSIC else INFO
    return f"   ssh {g.ssh.port:<7} {OUTCOME_LABELS[outcome]():9} {kex_text(g.ssh)}"


@dataclass
class ComplianceReport:
    violations: list[str] = field(default_factory=list)
    lines: list[str] = field(default_factory=list)
    waived: int = 0
    #: Rules turned off, said in every report so nothing is skipped silently.
    disabled: list[str] = field(default_factory=list)

    @property
    def summary(self) -> str:
        return _("%(violations)s violations, %(waived)s declared exceptions") % {
            "violations": len(self.violations),
            "waived": self.waived,
        }


def compliance_report(
    *,
    inventory: Inventory,
    settings: list[RuleSetting] | None = None,
    exceptions: list[ComplianceException] | None = None,
    config: SiteConfig | None = None,
) -> ComplianceReport:
    """Every container of the running guests against the rules turned on."""
    settings = rule_settings() if settings is None else settings
    exceptions = list(ComplianceException.objects.active()) if exceptions is None else exceptions
    config = config or SiteConfig.load()
    levels = exposures(inventory, config=config)
    ignored = Ignored(config)
    report = ComplianceReport(disabled=[s.disabled_note for s in settings if not s.enabled])
    active = [s for s in settings if s.enabled]
    kex = any(s.rule.key == "pq-key-exchange" for s in active)
    for g in inventory.guests:
        boot = {True: _("autostart"), False: _("no autostart")}.get(g.autostart, _("autostart unknown"))
        report.lines.append(f"== {g.kind} {g.id} {g.name} ({g.state}, {boot})")
        if not g.running:
            report.lines.append("   " + _("stopped: content not analysed"))
            continue
        if kex and (line := ssh_line(g)):
            report.lines.append(line)
            report.lines += hint_lines([h] if (h := ssh_hint(g.ssh)) else [], indent=7)
        if not g.inspected:
            report.lines.append("   " + _("content not analysed"))
            continue
        if g.runtime is None:
            report.lines.append("   " + _("no container runtime"))
            continue
        for c in g.containers:
            if ignored(g.id, c):
                continue
            report.lines.append(f"   - {c.name}  [{c.image}]  {c.state}")
            waived: dict[str, list[str]] = {}
            exposure = levels.get((g.id, c.name))
            for s in active:
                outcome, detail = s.rule.evaluate(c, s.params, exposure.level if exposure else None)
                if outcome in (NO, WARNING):
                    reason = exception_reason(guest=g.id, container=c, setting=s, exceptions=exceptions, config=config)
                    if reason:
                        waived.setdefault(reason, []).append(str(s.rule.short))
                        report.waived += 1
                        continue
                    if outcome == NO:
                        report.violations.append(f"{g.id}/{c.name}: {s.rule.short} {detail}")
                if outcome != OK:
                    report.lines.append(f"       {s.rule.short!s:11} {OUTCOME_LABELS[outcome]():9} {detail}")
                    if s.rule.key == "pq-key-exchange":
                        report.lines += hint_lines(tls_hints(c))
            if exposure and exposure.level == ExposureLevel.INTERNET:
                report.lines.append(f"       {OUTCOME_LABELS[INFO]():11} {exposure.text}")
            for reason, codes in waived.items():
                report.lines.append(
                    "       " + _("exceptions %(codes)s: %(reason)s") % {"codes": ", ".join(codes), "reason": reason}
                )
    if kex and inventory.collected_at and inventory.key_exchange is None:
        report.lines.append(_("Key exchange not measured: the collector is older, or its [key_exchange] is off."))
    report.lines += [""] + [_("Attention: %(note)s") % {"note": note} for note in report.disabled]
    if inventory.collected_at:
        errors = inventory.collector_errors
        report.lines.append(
            _("Inventory collected on %(when)s.") % {"when": short_datetime(inventory.collected_at)}
            + (" " + _("Collector errors: %(errors)s") % {"errors": "; ".join(errors)} if errors else "")
        )
    return report
