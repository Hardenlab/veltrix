"""Changing the configuration: every change is recorded (ConfigChange), declarations and exceptions are revoked,
never deleted. Export and import as YAML: backup, migration, or starting with a ready configuration.

# MARK index: History, Site, Exposure, Rules, Exceptions, Export and import
"""

import logging
import zoneinfo
from datetime import date, time
from typing import Any, Literal

import yaml
from django.conf import settings
from django.db import transaction
from django.forms.models import model_to_dict
from django.utils import timezone
from django.utils.translation import gettext as _
from pydantic import BaseModel, ConfigDict, Field, ValidationError, field_validator

from app_veltrix.enums import ExposureLevel, Severity
from app_veltrix.models import (
    ComplianceException,
    ComplianceRule,
    ConfigChange,
    ExposureDeclaration,
    ImageSetting,
    SiteConfig,
)
from app_veltrix.models.config import MONITORING_MINUTES
from app_veltrix.services.compliance import RULES, RULES_BY_KEY
from app_veltrix.services.labels import valid_prefix

logger = logging.getLogger(__name__)

FORMAT = "veltrix-config"
VERSION = 1
SITE_BLOCK = ("name", "language", "time_zone")
REPORT_BLOCK = ("report_kev", "report_min_severity", "report_fixed_only")
SCHEDULE_BLOCK = ("nightly_time", "versions_every_hours", "monitoring_every_minutes", "version_alerts")
LABELS_BLOCK = ("label_prefixes",)
SITE_FIELDS = [*SITE_BLOCK, "not_analyzed", *REPORT_BLOCK, *SCHEDULE_BLOCK, *LABELS_BLOCK]
LEVEL_NAMES = {ExposureLevel.INTERNET: "internet", ExposureLevel.LAN: "lan"}


class ConfigError(ValueError):
    """A configuration that can't be applied: nothing was changed."""


# MARK: History


def _json(value: Any) -> Any:
    if isinstance(value, time):
        return value.strftime("%H:%M")
    if isinstance(value, date):
        return value.isoformat()
    return value


def record(area: str, summary: str, *, before=None, after=None, user=None) -> ConfigChange:
    return ConfigChange.objects.create(
        area=area,
        summary=summary[:255],
        before={k: _json(v) for k, v in before.items()} if isinstance(before, dict) else before,
        after={k: _json(v) for k, v in after.items()} if isinstance(after, dict) else after,
        changed_by=user,
    )


# MARK: Site


@transaction.atomic
def update_site(values: dict, *, user=None) -> list[str]:
    """Saves the site settings in `values`; returns the names of the fields that changed."""
    config = SiteConfig.objects.select_for_update().get(pk=SiteConfig.load().pk)
    before, after = {}, {}
    for name in SITE_FIELDS:
        if name in values and values[name] != getattr(config, name):
            before[name], after[name] = getattr(config, name), values[name]
            setattr(config, name, values[name])
    if after:
        config.updated_at = timezone.now()
        config.save()
        record(
            ConfigChange.Area.SITE,
            _("General: %(fields)s") % {"fields": ", ".join(after)},
            before=before,
            after=after,
            user=user,
        )
    return list(after)


# MARK: Exposure


def _declaration_dict(d: ExposureDeclaration) -> dict:
    out = {"guest": d.guest}
    if d.container:
        out["container"] = d.container
    return out | {"level": LEVEL_NAMES[ExposureLevel(d.level)], "reason": d.reason}


@transaction.atomic
def declare_exposure(*, guest: str, container: str = "", level: int | None, reason: str = "", user=None):
    """Sets the exposure of a guest (container "") or of one of its containers; level None: not declared. The
    declaration in force for the same guest and container is revoked (kept in the history). Returns the new
    declaration, or None."""
    current = ExposureDeclaration.objects.active().filter(guest=guest, container=container).first()
    if current and level is not None and current.level == level and current.reason == reason.strip():
        return current
    if current:
        revoke_exposure(current, user=user)
    if level is None:
        return None
    d = ExposureDeclaration.objects.create(
        guest=guest, container=container, level=level, reason=reason.strip(), created_by=user
    )
    record(ConfigChange.Area.EXPOSURE, _("Declared: %(what)s") % {"what": d}, after=_declaration_dict(d), user=user)
    return d


@transaction.atomic
def declare_guest_exposure(*, guest: str, mode: str, entry_points=(), reason: str = "", keys=(), user=None) -> None:
    """How the internet reaches a guest (services.services_page.Mode): "" not declared, "lan" no, "via" through its
    `entry_points` (container keys), "all" every container. The containers' own declarations among `keys` (the
    names of the guest's containers in the inventory) become the entry points; those of containers no longer in the
    inventory stay, shown on the page as old."""
    levels = {
        "": None,
        "lan": ExposureLevel.LAN.value,
        "via": ExposureLevel.LAN.value,
        "all": ExposureLevel.INTERNET.value,
    }
    if mode not in levels:
        raise ConfigError(_("unknown exposure: %(mode)s") % {"mode": mode})
    wanted = set(entry_points) if mode == "via" else set()
    if mode == "via" and not wanted:
        raise ConfigError(_("choose the containers the internet reaches"))
    if unknown := wanted - set(keys):
        raise ConfigError(
            _("no container %(names)s on %(guest)s") % {"names": ", ".join(sorted(unknown)), "guest": guest}
        )
    declare_exposure(guest=guest, container="", level=levels[mode], reason=reason, user=user)
    for d in ExposureDeclaration.objects.active().filter(guest=guest, container__in=set(keys) - wanted):
        revoke_exposure(d, user=user)
    for key in sorted(wanted):
        declare_exposure(guest=guest, container=key, level=ExposureLevel.INTERNET.value, reason=reason, user=user)


@transaction.atomic
def revoke_exposure(declaration: ExposureDeclaration, *, user=None) -> None:
    if declaration.revoked_at is not None:
        return
    declaration.revoked_at, declaration.revoked_by = timezone.now(), user
    declaration.save(update_fields=["revoked_at", "revoked_by"])
    record(
        ConfigChange.Area.EXPOSURE,
        _("Revoked: %(what)s") % {"what": declaration},
        before=_declaration_dict(declaration),
        user=user,
    )


# MARK: Rules


def _rule_dict(row: ComplianceRule) -> dict:
    return {"enabled": row.enabled, "params": row.params}


def validate_params(key: str, params: dict) -> dict:
    """Only the rule's own parameters, of the type of their default, a list only with its choices; the values equal
    to the default are left out."""
    rule = RULES_BY_KEY[key]
    defaults = rule.defaults
    if not isinstance(params, dict):
        raise ConfigError(_("rule %(key)s: the parameters must be an object") % {"key": key})
    for name, value in params.items():
        if name not in defaults:
            raise ConfigError(
                _("rule %(key)s: unknown parameter %(name)r (allowed: %(allowed)s)")
                % {"key": key, "name": name, "allowed": ", ".join(defaults) or "-"}
            )
        expected = type(defaults[name])
        if not isinstance(value, expected) or (expected is list and not all(isinstance(v, str) for v in value)):
            raise ConfigError(
                _("rule %(key)s: %(name)s must be of type %(type)s")
                % {"key": key, "name": name, "type": expected.__name__}
            )
        choices = choices_of(rule, name)
        if choices and not set(value) <= set(choices):
            raise ConfigError(
                _("rule %(key)s: %(name)s allows only %(allowed)s")
                % {"key": key, "name": name, "allowed": ", ".join(choices)}
            )
    # Lists in the order of their choices, so the same boxes ticked are the same value.
    params = {n: [c for c in choices_of(rule, n) if c in v] if isinstance(v, list) else v for n, v in params.items()}
    return {name: value for name, value in params.items() if value != defaults[name]}


def choices_of(rule, name: str) -> list[str]:
    return [c for c, _label in next(p.choices for p in rule.params if p.name == name)]


@transaction.atomic
def set_rule(key: str, *, enabled: bool, params: dict, user=None) -> bool:
    """Saves one rule's settings; returns True if something changed."""
    if key not in RULES_BY_KEY:
        raise ConfigError(_("unknown rule: %(key)s") % {"key": key})
    params = validate_params(key, params)
    row, created = ComplianceRule.objects.select_for_update().get_or_create(key=key)
    before = None if created else _rule_dict(row)
    after = {"enabled": enabled, "params": params}
    if before == after or (created and after == {"enabled": True, "params": {}}):
        return False
    row.enabled, row.params = enabled, params
    row.updated_at, row.updated_by = timezone.now(), user
    row.save()
    record(ConfigChange.Area.RULE, _("Rule %(key)s") % {"key": key}, before=before, after=after, user=user)
    return True


# MARK: Images

SAME_MAJOR, ALL_VERSIONS = "same-major", "all"


@transaction.atomic
def set_image(image: str, *, same_major: bool, user=None) -> bool:
    """How the new versions of an image (registry/repository) are looked for; returns True if it changed."""
    image = image.strip()
    if not image or " " in image or ":" in image.rsplit("/", 1)[-1]:
        raise ConfigError(_("not an image name: %(image)s") % {"image": image})
    row = ImageSetting.objects.select_for_update().filter(image=image).first()
    if (row.same_major if row else False) == same_major:
        return False
    if row is None:
        row = ImageSetting(image=image)
    row.same_major, row.updated_at, row.updated_by = same_major, timezone.now(), user
    row.save()
    record(
        ConfigChange.Area.IMAGES,
        (_("%(image)s: only within the current major") if same_major else _("%(image)s: all new versions"))
        % {"image": image},
        before={"versions": ALL_VERSIONS if same_major else SAME_MAJOR},
        after={"versions": SAME_MAJOR if same_major else ALL_VERSIONS},
        user=user,
    )
    return True


# MARK: Exceptions


def _exception_dict(e: ComplianceException) -> dict:
    out = {"guest": e.guest}
    if e.container:
        out["container"] = e.container
    out |= {"ignore": True} if e.ignore else {"rules": e.rules}
    return out | {"reason": e.reason, "expires_on": e.expires_on.isoformat() if e.expires_on else None}


@transaction.atomic
def add_exception(*, guest, container="", ignore=False, rules=(), reason, expires_on=None, user=None):
    """An exception for a guest (container "") or one of its containers: some rules not checked, or (ignore) the
    container left out of everything."""
    unknown = [r for r in rules if r not in RULES_BY_KEY]
    if unknown:
        raise ConfigError(_("unknown rules: %(rules)s") % {"rules": ", ".join(unknown)})
    if not ignore and not rules:
        raise ConfigError(_("no rule given"))
    e = ComplianceException.objects.create(
        guest=guest,
        container=container,
        ignore=ignore,
        rules=[] if ignore else [r.key for r in RULES if r.key in rules],
        reason=reason.strip(),
        expires_on=expires_on,
        created_by=user,
    )
    record(ConfigChange.Area.EXCEPTION, _("Added: %(what)s") % {"what": e}, after=_exception_dict(e), user=user)
    return e


@transaction.atomic
def revoke_exception(exception: ComplianceException, *, user=None) -> None:
    if exception.revoked_at is not None:
        return
    exception.revoked_at, exception.revoked_by = timezone.now(), user
    exception.save(update_fields=["revoked_at", "revoked_by"])
    record(
        ConfigChange.Area.EXCEPTION,
        _("Revoked: %(what)s") % {"what": exception},
        before=_exception_dict(exception),
        user=user,
    )


# MARK: Export and import


class _Exposure(BaseModel):
    model_config = ConfigDict(extra="forbid")
    guest: str
    container: str = ""
    level: str
    reason: str = ""

    @field_validator("level")
    @classmethod
    def _level(cls, value: str) -> str:
        if value not in LEVEL_NAMES.values():
            raise ValueError(_("internet or lan"))
        return value


class _Rule(BaseModel):
    model_config = ConfigDict(extra="forbid")
    enabled: bool = True
    params: dict = Field(default_factory=dict)


class _Exception(BaseModel):
    model_config = ConfigDict(extra="forbid")
    guest: str
    container: str = ""
    ignore: bool = False
    rules: list[str] = Field(default_factory=list)
    reason: str
    expires_on: date | None = None


class _Site(BaseModel):
    model_config = ConfigDict(extra="forbid")
    name: str | None = None
    not_analyzed: str | None = None
    time_zone: str | None = None
    language: str | None = None
    report_kev: bool | None = None
    report_min_severity: str | None = None
    report_fixed_only: bool | None = None
    nightly_time: time | None = None
    versions_every_hours: int | None = Field(None, ge=1, le=168)
    monitoring_every_minutes: int | None = Field(None, ge=MONITORING_MINUTES[0], le=MONITORING_MINUTES[1])
    version_alerts: bool | None = None
    label_prefixes: list[str] | None = None

    @field_validator("nightly_time", mode="before")
    @classmethod
    def _time_as_text(cls, value):
        # parse_yaml keeps an unquoted 23:15 as text; a number here means seconds or minutes, never a time of day.
        if value is not None and not isinstance(value, (str, time)):
            raise ValueError(_('write the time in quotes, e.g. "05:00"'))
        return value

    @field_validator("label_prefixes")
    @classmethod
    def _prefixes(cls, value):
        if value is not None and (bad := [p for p in value if not valid_prefix(p)]):
            raise ValueError(_("not a label prefix: %(prefix)s") % {"prefix": bad[0]})
        return value

    @field_validator("time_zone")
    @classmethod
    def _zone(cls, value):
        if value is not None and value not in zoneinfo.available_timezones():
            raise ValueError(_("unknown time zone (e.g. Europe/Rome, UTC)"))
        return value

    @field_validator("language")
    @classmethod
    def _language(cls, value):
        codes = [code for code, _name in settings.LANGUAGES]
        if value is not None and value not in codes:
            raise ValueError(_("one of: %(values)s") % {"values": ", ".join(codes)})
        return value

    @field_validator("report_min_severity")
    @classmethod
    def _severity(cls, value):
        allowed = [Severity.CRITICAL, Severity.HIGH, Severity.MEDIUM, Severity.LOW]
        if value is not None and value not in allowed:
            raise ValueError(_("one of: %(values)s") % {"values": ", ".join(allowed)})
        return value


class ConfigFile(BaseModel):
    model_config = ConfigDict(extra="forbid")
    format: str
    version: int
    site: _Site = Field(default_factory=_Site)
    exposure: list[_Exposure] = Field(default_factory=list)
    rules: dict[str, _Rule] = Field(default_factory=dict)
    exceptions: list[_Exception] = Field(default_factory=list)
    #: Image (registry/repository) -> "same-major" or "all"; images not named: all.
    images: dict[str, Literal["same-major", "all"]] = Field(default_factory=dict)


def export_config() -> dict:
    """The whole configuration in force (no secrets: notification targets are not part of it)."""
    config = SiteConfig.load()
    rows = {r.key: r for r in ComplianceRule.objects.all()}
    return {
        "format": FORMAT,
        "version": VERSION,
        "site": {name: _json(getattr(config, name)) for name in SITE_FIELDS},
        "exposure": [_declaration_dict(d) for d in ExposureDeclaration.objects.active().order_by("created_at", "id")],
        "rules": {
            rule.key: _rule_dict(rows[rule.key]) if rule.key in rows else {"enabled": True, "params": {}}
            for rule in RULES
        },
        "exceptions": [_exception_dict(e) for e in ComplianceException.objects.active().order_by("created_at", "id")],
        "images": {row.image: SAME_MAJOR for row in ImageSetting.objects.filter(same_major=True)},
    }


def export_yaml() -> str:
    return yaml.safe_dump(export_config(), allow_unicode=True, sort_keys=False, width=110)


class _Loader(yaml.SafeLoader):
    """YAML 1.1 reads an unquoted 23:15 as the number 1395 (base 60): here it stays the text the user wrote."""


def _int_or_time(loader: yaml.SafeLoader, node: yaml.ScalarNode):
    value = loader.construct_scalar(node)
    return value if ":" in value else yaml.SafeLoader.construct_yaml_int(loader, node)


_Loader.add_constructor("tag:yaml.org,2002:int", _int_or_time)


def parse_yaml(text: str) -> ConfigFile:
    loader = _Loader(text)  # what yaml.safe_load does, with the loader above
    try:
        data = loader.get_single_data()
    except yaml.YAMLError as exc:
        raise ConfigError(_("Invalid YAML: %(error)s") % {"error": exc}) from exc
    finally:
        loader.dispose()
    if not isinstance(data, dict) or data.get("format") != FORMAT or data.get("version") != VERSION:
        raise ConfigError(
            _("not a %(format)s configuration, version %(version)s") % {"format": FORMAT, "version": VERSION}
        )
    try:
        parsed = ConfigFile.model_validate(data)
    except ValidationError as exc:
        first = exc.errors()[0]
        where = ".".join(str(p) for p in first["loc"])
        raise ConfigError(
            _("%(count)s errors, the first in %(where)s: %(message)s")
            % {"count": exc.error_count(), "where": where, "message": first["msg"]}
        ) from exc
    for key, rule in parsed.rules.items():
        if key not in RULES_BY_KEY:
            raise ConfigError(_("unknown rule: %(key)s") % {"key": key})
        validate_params(key, rule.params)
    for e in parsed.exceptions:
        if unknown := [r for r in e.rules if r not in RULES_BY_KEY]:
            raise ConfigError(
                _("exception %(container)s: unknown rules %(rules)s")
                % {"container": e.container, "rules": ", ".join(unknown)}
            )
        if not e.ignore and not e.rules:
            raise ConfigError(_("exception %(guest)s: rules or ignore: true needed") % {"guest": e.guest})
    return parsed


def _as_row(e: _Exception) -> ComplianceException:
    """The exception of the file as a row (unsaved), to compare it with those in force."""
    rules = [] if e.ignore else [r.key for r in RULES if r.key in e.rules]
    return ComplianceException(
        guest=e.guest,
        container=e.container,
        ignore=e.ignore,
        rules=rules,
        reason=e.reason.strip(),
        expires_on=e.expires_on,
    )


@transaction.atomic
def import_config(text: str, *, user=None) -> list[str]:
    """Makes the configuration equal to the file: site and rules set, declarations and exceptions not in the file
    revoked, the missing ones added. Returns what changed. All or nothing."""
    parsed = parse_yaml(text)
    changes: list[str] = []
    site = {k: v for k, v in parsed.site.model_dump().items() if v is not None}
    if changed := update_site(site, user=user):
        changes.append(_("general: %(fields)s") % {"fields": ", ".join(changed)})

    for key, rule in parsed.rules.items():
        if set_rule(key, enabled=rule.enabled, params=rule.params, user=user):
            changes.append(_("rule %(key)s") % {"key": key})

    wanted = {(e.guest, e.container): e for e in parsed.exposure}
    if len(wanted) < len(parsed.exposure):
        raise ConfigError(_("exposure: a guest or container is declared twice"))
    for d in ExposureDeclaration.objects.active():
        if (d.guest, d.container) not in wanted:
            revoke_exposure(d, user=user)
            changes.append(_("exposure revoked: %(what)s") % {"what": d})
    for (guest, container), w in wanted.items():
        level = next(k for k, v in LEVEL_NAMES.items() if v == w.level)
        before = ExposureDeclaration.objects.active().filter(guest=guest, container=container).first()
        d = declare_exposure(guest=guest, container=container, level=level, reason=w.reason, user=user)
        if d != before:
            changes.append(_("exposure declared: %(what)s") % {"what": d})

    wanted = [_exception_dict(_as_row(e)) for e in parsed.exceptions]
    for e in ComplianceException.objects.active():
        if _exception_dict(e) in wanted:
            wanted.remove(_exception_dict(e))
        else:
            revoke_exception(e, user=user)
            changes.append(_("exception revoked: %(what)s") % {"what": e})
    for w in wanted:
        e = add_exception(
            guest=w["guest"],
            container=w.get("container", ""),
            ignore=w.get("ignore", False),
            rules=w.get("rules", []),
            reason=w["reason"],
            expires_on=date.fromisoformat(w["expires_on"]) if w["expires_on"] else None,
            user=user,
        )
        changes.append(_("exception added: %(what)s") % {"what": e})

    same_major = {image for image, versions in parsed.images.items() if versions == SAME_MAJOR}
    for image in sorted(same_major | set(ImageSetting.objects.filter(same_major=True).values_list("image", flat=True))):
        if set_image(image, same_major=image in same_major, user=user):
            changes.append(_("image %(image)s") % {"image": image})

    record(
        ConfigChange.Area.IMPORT,
        _("Import: %(count)s changes") % {"count": len(changes)} if changes else _("Import: no changes"),
        after={"changes": changes},
        user=user,
    )
    logger.info("configuration imported: %d changes", len(changes))
    return changes


def site_snapshot() -> dict:
    """The site settings as a plain dict (for the history and the tests)."""
    return {k: _json(v) for k, v in model_to_dict(SiteConfig.load(), fields=SITE_FIELDS).items()}
