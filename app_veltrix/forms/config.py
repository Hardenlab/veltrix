"""Forms of the configuration pages (services.configuration applies and records them)."""

import zoneinfo
from dataclasses import dataclass

from django import forms
from django.utils.translation import gettext_lazy as _

from app_veltrix.enums import Severity
from app_veltrix.models import SiteConfig
from app_veltrix.services.compliance import RULES
from app_veltrix.services.configuration import (
    LABELS_BLOCK,
    REPORT_BLOCK,
    SCHEDULE_BLOCK,
    SITE_BLOCK,
    SITE_FIELDS,
    ConfigError,
    validate_params,
)
from app_veltrix.services.labels import valid_prefix

MAX_IMPORT_BYTES = 256 * 1024


@dataclass(frozen=True)
class Block:
    key: str
    title: str
    intro: str
    fields: tuple[str, ...]


#: The General page, one card each, saved on its own.
BLOCKS = {
    b.key: b
    for b in (
        Block("site", _("Site"), _("How the app calls itself, in which language and time zone."), SITE_BLOCK),
        Block(
            "report",
            _("What to report"),
            _("Which vulnerabilities the morning report lists for a decision. The others are kept, not shown."),
            REPORT_BLOCK,
        ),
        Block(
            "schedule",
            _("Schedule"),
            _("When the checks run. The defaults suit most installations."),
            SCHEDULE_BLOCK,
        ),
        Block(
            "not_analyzed",
            _("What isn't analysed"),
            _("Written at the end of every report, so nobody thinks it is covered. Optional."),
            ("not_analyzed",),
        ),
        Block(
            "labels",
            _("Labels (advanced)"),
            _("Who uses only official images can skip this card."),
            LABELS_BLOCK,
        ),
    )
}


class ListInput(forms.Widget):
    """Several inputs with the same name, one row each (the rows are added and removed by htmx)."""

    def value_from_datadict(self, data, files, name):
        return [v.strip() for v in data.getlist(name)] if hasattr(data, "getlist") else data.get(name, [])

    def value_omitted_from_data(self, data, files, name):
        return False


class PrefixListField(forms.Field):
    widget = ListInput

    def clean(self, value):
        prefixes = []
        for prefix in value or []:
            prefix = prefix.strip().strip(".").lower()
            if not prefix:
                continue
            if not valid_prefix(prefix):
                raise forms.ValidationError(
                    _("“%(prefix)s”: lowercase letters and numbers, separated by dots, e.g. org.example.")
                    % {"prefix": prefix}
                )
            if prefix not in prefixes:
                prefixes.append(prefix)
        return prefixes


CUSTOM = "custom"
#: (label, description, (report_kev, report_min_severity, report_fixed_only)); CUSTOM shows the three fields.
PRESETS = {
    "urgent": (
        _("Only the urgent"),
        _("The vulnerabilities attackers are already exploiting (KEV) and the critical ones a new version fixes."),
        (True, Severity.CRITICAL.value, True),
    ),
    "recommended": (
        _("Recommended"),
        _("Also the high ones a new version fixes: enough to act on, without noise."),
        (True, Severity.HIGH.value, True),
    ),
    "fixable": (
        _("Everything with a fix"),
        _("Every vulnerability a new version fixes, down to the low ones: more to decide."),
        (True, Severity.LOW.value, True),
    ),
    CUSTOM: (_("Custom"), _("Choose the criterion yourself."), None),
}
REPORT_FIELDS = ("report_kev", "report_min_severity", "report_fixed_only")


def preset_of(values) -> str:
    """The preset matching the criterion of `values` (a SiteConfig or a dict), or CUSTOM."""
    get = values.get if isinstance(values, dict) else lambda name: getattr(values, name)
    criterion = tuple(get(name) for name in REPORT_FIELDS)
    return next((key for key, (_l, _d, v) in PRESETS.items() if v == criterion), CUSTOM)


class SiteBlockForm(forms.ModelForm):
    """One card of the General page: only the fields of its block."""

    time_zone = forms.ChoiceField(
        label=_("Time zone"),
        choices=lambda: [(z, z) for z in sorted(zoneinfo.available_timezones())],
        help_text=SiteConfig._meta.get_field("time_zone").help_text,
    )

    class Meta:
        model = SiteConfig
        fields = SITE_FIELDS
        widgets = {
            "nightly_time": forms.TimeInput(attrs={"type": "time"}, format="%H:%M"),
            "not_analyzed": forms.Textarea(
                attrs={
                    "rows": 2,
                    "class": "form-control",
                    "placeholder": _("e.g. the VM with Home Assistant OS: a closed system"),
                }
            ),
        }

    def __init__(self, *args, block: str, **kwargs):
        self.block = BLOCKS[block]
        super().__init__(*args, **kwargs)
        for name in list(self.fields):
            if name not in self.block.fields:
                del self.fields[name]
        if block == "labels":
            self.fields["label_prefixes"] = PrefixListField(label=_("Prefixes"), required=False)
        if block == "report":
            self.fields["preset"] = forms.ChoiceField(
                label=_("Report"),
                choices=[(key, label) for key, (label, _d, _v) in PRESETS.items()],
                widget=forms.RadioSelect,
            )
            self.initial.setdefault("preset", preset_of(self.instance))
            self.fields["report_min_severity"].required = False  # a preset sets it; Custom checks it in clean()
            self.order_fields(["preset", *REPORT_FIELDS])

    @property
    def chosen_preset(self) -> str:
        """The preset shown: the one chosen in the data, else the saved one."""
        return (self["preset"].value() or CUSTOM) if "preset" in self.fields else ""

    def presets(self):
        """(key, label, description, input) for the radio buttons of the report card."""
        radios = {r.data["value"]: r for r in self["preset"]}
        return [(key, label, text, radios[key]) for key, (label, text, _v) in PRESETS.items()]

    @property
    def rule_keys(self) -> list[str]:
        return [r.key for r in RULES]

    def prefix_rows(self) -> list[str]:
        """The prefixes shown, one input each: those typed (bound), else the saved ones; always at least one row."""
        value = self["label_prefixes"].value()
        rows = list(value) if isinstance(value, (list, tuple)) else []
        return rows or [""]

    def clean_versions_every_hours(self):
        hours = self.cleaned_data["versions_every_hours"]
        if not 1 <= hours <= 168:
            raise forms.ValidationError(_("Between 1 and 168 hours."))
        return hours

    def clean(self):
        cleaned = super().clean()
        preset = cleaned.get("preset")
        if preset and preset != CUSTOM:
            cleaned.update(zip(REPORT_FIELDS, PRESETS[preset][2], strict=True))
        elif preset == CUSTOM and not cleaned.get("report_min_severity"):
            self.add_error("report_min_severity", forms.Field.default_error_messages["required"])
        return cleaned

    def values(self) -> dict:
        return {name: self.cleaned_data[name] for name in self.block.fields if name in self.cleaned_data}


class RuleForm(forms.Form):
    """One rule: on or off, and its parameters as boxes (services.compliance.Param)."""

    enabled = forms.BooleanField(
        label=_("Checked"),
        required=False,
        widget=forms.CheckboxInput(attrs={"class": "form-check-input", "role": "switch"}),
    )

    def __init__(self, *args, rule, **kwargs):
        self.rule = rule
        super().__init__(*args, **kwargs)
        for p in rule.params:
            if p.choices:
                self.fields[p.name] = forms.MultipleChoiceField(
                    label=p.label,
                    help_text=p.help,
                    choices=p.choices,
                    widget=forms.CheckboxSelectMultiple(attrs={"class": "form-check-input"}),
                    error_messages={"required": _("Choose at least one.")},
                )
            else:
                self.fields[p.name] = forms.BooleanField(
                    label=p.label,
                    help_text=p.help,
                    required=False,
                    widget=forms.CheckboxInput(attrs={"class": "form-check-input"}),
                )

    @property
    def param_fields(self):
        return [self[p.name] for p in self.rule.params]

    def params(self) -> dict:
        try:
            return validate_params(self.rule.key, {p.name: self.cleaned_data[p.name] for p in self.rule.params})
        except ConfigError as exc:
            raise forms.ValidationError(str(exc)) from exc

    def clean(self):
        cleaned = super().clean()
        if not self.errors:
            self.params()
        return cleaned


class GuestExposureForm(forms.Form):
    """How the internet reaches a guest (services.services_page.Mode); its entry points among its containers."""

    mode = forms.ChoiceField(
        label=_("Can the internet reach this guest?"),
        choices=[
            ("lan", _("No: only from the local network")),
            ("via", _("Yes, through some of its containers (e.g. its reverse proxy)")),
            ("all", _("Yes, all its containers")),
            ("", _("Not declared: everything counts as exposed")),
        ],
        required=False,
        widget=forms.RadioSelect,
    )
    entry_points = forms.MultipleChoiceField(
        label=_("The containers the internet reaches"),
        help_text=_("The others become “indirect”: reachable by whoever breaks into these."),
        required=False,
        widget=forms.CheckboxSelectMultiple,
    )
    reason = forms.CharField(
        label=_("How (optional)"),
        max_length=500,
        required=False,
        widget=forms.TextInput(attrs={"placeholder": _("e.g. the router forwards 443 to it, cloud.example.org")}),
    )

    def __init__(self, *args, containers: list[tuple[str, str]], **kwargs):
        """`containers`: (key, name) of the guest's containers."""
        super().__init__(*args, **kwargs)
        self.fields["entry_points"].choices = containers
        self.fields["entry_points"].widget.attrs["data-show-when"] = f"{self.add_prefix('mode')}=via"

    def clean(self):
        cleaned = super().clean()
        if cleaned.get("mode") == "via" and not cleaned.get("entry_points"):
            self.add_error("entry_points", _("Choose at least one."))
        return cleaned


class ExceptionForm(forms.Form):
    """An exception for one container, or for every container of a guest (the page says which, not the form)."""

    SOME_RULES, IGNORE = "rules", "ignore"

    what = forms.ChoiceField(
        label=_("What"),
        choices=[
            (SOME_RULES, _("Don't check some rules")),
            (IGNORE, _("Ignore it altogether: not monitored, not checked, no new versions (throw-away containers)")),
        ],
        initial=SOME_RULES,
        widget=forms.RadioSelect,
    )
    rules = forms.MultipleChoiceField(
        label=_("Rules not checked"),
        choices=[(r.key, r.title) for r in RULES],
        widget=forms.CheckboxSelectMultiple,
        required=False,
    )
    reason = forms.CharField(
        label=_("Why"),
        widget=forms.Textarea(attrs={"rows": 2}),
        max_length=2000,
        help_text=_("It is written in the report next to the container: say why it is fine."),
    )
    expires_on = forms.DateField(
        label=_("Until"),
        required=False,
        widget=forms.DateInput(attrs={"type": "date"}, format="%Y-%m-%d"),
        help_text=_("Optional: after this day the rules apply again, so the choice gets looked at again."),
    )

    def __init__(self, *args, **kwargs):
        super().__init__(*args, **kwargs)
        # Shown only while "Don't check some rules" is chosen (static/js/shell.js).
        self.fields["rules"].widget.attrs["data-show-when"] = f"{self.add_prefix('what')}={self.SOME_RULES}"

    def clean(self):
        cleaned = super().clean()
        if cleaned.get("what") == self.SOME_RULES and not cleaned.get("rules"):
            self.add_error("rules", _("Choose at least one."))
        return cleaned

    def exception(self) -> dict:
        ignore = self.cleaned_data["what"] == self.IGNORE
        return {
            "ignore": ignore,
            "rules": [] if ignore else self.cleaned_data["rules"],
            "reason": self.cleaned_data["reason"],
            "expires_on": self.cleaned_data["expires_on"],
        }


class ImportForm(forms.Form):
    file = forms.FileField(
        label=_("YAML file"), help_text=_("Exported from this page, or written by hand in the same format.")
    )

    def clean_file(self):
        upload = self.cleaned_data["file"]
        if upload.size > MAX_IMPORT_BYTES:
            raise forms.ValidationError(_("File too large."))
        try:
            return upload.read().decode("utf-8")
        except UnicodeDecodeError as exc:
            raise forms.ValidationError(_("The file is not UTF-8 text.")) from exc
