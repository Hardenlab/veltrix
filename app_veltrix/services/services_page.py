"""The Services page: every guest of the inventory with its containers, and everything declared about them in one
place: how the guest is reached from the internet, the rules checked on each container, the exceptions, the ignored
containers.

A guest's exposure is one answer to "can the internet reach this guest?": no, yes through some of its containers
(the entry points, e.g. its reverse proxy), yes all of them, or not declared. It is stored as ExposureDeclaration
rows: the guest's own (LAN for "no" and "through", INTERNET for "all") and an INTERNET row per entry point.

# MARK index: Exposure modes, Rows and cards, Overview
"""

from dataclasses import dataclass, field
from enum import StrEnum

from django.utils import timezone

from app_veltrix.enums import ExposureLevel
from app_veltrix.models import ComplianceException, ExposureDeclaration, SiteConfig
from app_veltrix.schemas import Container, Guest, Inventory
from app_veltrix.services.compliance import NO, OK, WARNING, RuleSetting, rule_settings
from app_veltrix.services.exposure import Declarations, Exposure, active_declarations, container_key, exposures
from app_veltrix.services.kex_hints import Hint, not_measured, ssh_hint, tls_hints
from app_veltrix.services.labels import Labels

KEX_RULE = "pq-key-exchange"

# MARK: Exposure modes


class Mode(StrEnum):
    UNDECLARED = ""
    LAN = "lan"
    VIA = "via"
    ALL = "all"


def guest_mode(guest_id: str, keys: list[str], declarations: Declarations) -> tuple[Mode, list[str]]:
    """How the guest is reached, and its entry points (container keys), from the declarations in force.

    Without a declaration of its own, a guest whose containers are all declared one by one reads as "no" or
    "through" those declared internet; otherwise it is not declared."""
    own = declarations.get((guest_id, ""))
    entry = [k for k in keys if (d := declarations.get((guest_id, k))) and d.level == ExposureLevel.INTERNET]
    if own is not None:
        if own.level == ExposureLevel.INTERNET:
            return Mode.ALL, []
        return (Mode.VIA, entry) if entry else (Mode.LAN, [])
    if keys and all((guest_id, k) in declarations for k in keys):
        return (Mode.VIA, entry) if entry else (Mode.LAN, [])
    return Mode.UNDECLARED, entry


# MARK: Rows and cards


@dataclass
class Check:
    """One rule on one container."""

    setting: RuleSetting
    outcome: str
    detail: str
    #: Why the rule is waived here, if it is.
    waived: str | None = None
    by_label: bool = False
    #: What to do about it, or what it means (kex_hints).
    hints: list[Hint] = field(default_factory=list)

    @property
    def state(self) -> str:
        if self.outcome == OK:
            return "ok"
        return "waived" if self.waived else ("violation" if self.outcome == NO else "warning")


@dataclass
class Row:
    container: Container
    key: str
    #: None for an ignored container (left out of the analysis).
    exposure: Exposure | None
    entry_point: bool = False
    checks: list[Check] = field(default_factory=list)
    #: Exceptions of this container alone (in force or expired, not revoked).
    exceptions: list[ComplianceException] = field(default_factory=list)
    #: Why it is ignored: an exception's reason, or the label's.
    ignored: str | None = None
    ignored_by_label: bool = False

    @property
    def violations(self) -> list[Check]:
        return [c for c in self.checks if c.state == "violation"]

    @property
    def warnings(self) -> list[Check]:
        return [c for c in self.checks if c.state == "warning"]

    @property
    def waived(self) -> list[Check]:
        return [c for c in self.checks if c.state == "waived"]

    @property
    def declared(self) -> bool:
        return self.exposure is None or self.exposure.declared


@dataclass
class Card:
    guest: Guest
    mode: Mode
    entry_points: list[str]
    declaration: ExposureDeclaration | None
    rows: list[Row]
    #: Exceptions for every container of the guest.
    exceptions: list[ComplianceException] = field(default_factory=list)

    @property
    def undeclared(self) -> int:
        return sum(1 for r in self.rows if not r.declared)

    @property
    def reason(self) -> str:
        return self.declaration.reason if self.declaration else ""

    @property
    def entry_names(self) -> list[str]:
        return [r.container.name for r in self.rows if r.entry_point]

    @property
    def ssh_hint(self) -> Hint | None:
        return ssh_hint(self.guest.ssh)

    @property
    def keys(self) -> set[str]:
        """Every name its containers' declarations and exceptions may use."""
        return {r.key for r in self.rows} | {r.container.name for r in self.rows}


# MARK: Overview

FILTERS = ("undeclared", "violations", "exceptions", "ignored")


def row_matches(row: Row, filter_: str) -> bool:
    if filter_ == "undeclared":
        return not row.declared
    if filter_ == "violations":
        return bool(row.violations or row.warnings)
    if filter_ == "exceptions":
        return bool(row.exceptions or row.waived)
    if filter_ == "ignored":
        return row.ignored is not None
    return True


@dataclass
class Overview:
    cards: list[Card]
    #: Guests with no container (e.g. a VM with a closed system).
    empty: list[Guest]
    #: Declarations no guest or container of the inventory matches any more.
    stale: list[ExposureDeclaration]
    #: Why key exchange wasn't measured at all, when the rule is on.
    kex_missing: Hint | None = None

    @property
    def undeclared(self) -> int:
        return sum(c.undeclared for c in self.cards)

    def count(self, filter_: str) -> int:
        rows = sum(1 for c in self.cards for r in c.rows if row_matches(r, filter_))
        if filter_ == "exceptions":
            rows += sum(len(c.exceptions) for c in self.cards)
        return rows

    def filtered(self, filter_: str) -> list[Card]:
        """The cards with only the rows the filter keeps; for "exceptions", also the guests with exceptions of their
        own."""
        if filter_ not in FILTERS:
            return self.cards
        out = []
        for c in self.cards:
            rows = [r for r in c.rows if row_matches(r, filter_)]
            if rows or (filter_ == "exceptions" and c.exceptions):
                out.append(Card(c.guest, c.mode, c.entry_points, c.declaration, rows, c.exceptions))
        return out


def overview(inventory: Inventory, declarations: Declarations | None = None) -> Overview:
    """Every guest of the inventory with its containers; the guests with undeclared containers first."""
    declarations = active_declarations() if declarations is None else declarations
    config = SiteConfig.load()
    levels = exposures(inventory, declarations=declarations, config=config)
    settings = [s for s in rule_settings() if s.enabled]
    exceptions = list(ComplianceException.objects.active())
    today = timezone.localdate()
    cards, empty, used = [], [], set()
    for guest in inventory.guests:
        used.add((guest.id, ""))
        if not guest.containers:
            empty.append(guest)
            continue
        keys = [container_key(c) for c in guest.containers if (guest.id, c.name) in levels]
        mode, entry = guest_mode(guest.id, keys, declarations)
        rows = []
        for c in guest.containers:
            key = container_key(c)
            names = (key, c.name)
            used.update((guest.id, n) for n in names)
            own = [e for e in exceptions if e.guest == guest.id and e.container and e.container in names]
            row = Row(c, key, levels.get((guest.id, c.name)), entry_point=key in entry, exceptions=own)
            labels = Labels.of(c.labels, config)
            if labels.ignored:
                row.ignored, row.ignored_by_label = "", True
            elif ignore := next(
                (e for e in exceptions if e.ignore and e.covers(guest.id, names) and e.in_force(today)), None
            ):
                row.ignored = ignore.reason
            if row.ignored is None:
                level = row.exposure.level if row.exposure else None
                row.checks = [check(guest.id, c, s, exceptions, labels, today, level) for s in settings]
            rows.append(row)
        guest_exceptions = [e for e in exceptions if e.guest == guest.id and not e.container]
        cards.append(Card(guest, mode, entry, declarations.get((guest.id, "")), rows, guest_exceptions))
    cards.sort(key=lambda c: (c.undeclared == 0, c.guest.id))
    stale = sorted((d for k, d in declarations.items() if k not in used), key=lambda d: (d.guest, d.container))
    missing = None
    if inventory.collected_at and inventory.key_exchange is None and any(s.rule.key == KEX_RULE for s in settings):
        missing = not_measured()
    return Overview(cards, empty, stale, missing)


def check(guest_id, c: Container, setting: RuleSetting, exceptions, labels: Labels, today, level=None) -> Check:
    outcome, detail = setting.rule.evaluate(c, setting.params, level)
    result = Check(setting, outcome, detail)
    if setting.rule.key == KEX_RULE:
        result.hints = tls_hints(c)
    if outcome in (NO, WARNING):
        if reason := labels.exception(setting.rule.key):
            result.waived, result.by_label = reason, True
        else:
            names = (container_key(c), c.name)
            for e in exceptions:
                if not e.ignore and setting.rule.key in e.rules and e.in_force(today) and e.covers(guest_id, names):
                    result.waived = e.reason
                    break
    return result
