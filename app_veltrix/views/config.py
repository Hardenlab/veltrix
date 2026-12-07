"""Configuration pages: general settings, services (exposure and exceptions), rules, images, notifications, history,
export and import.

Every verified user sees the configuration; only staff users change it (every change is recorded).

# MARK index: Access, General, Services, Rules, Images, History, Export and import, Notifications
"""

from dataclasses import dataclass, field
from urllib.parse import urlencode

from django.conf import settings
from django.contrib import messages
from django.core.exceptions import PermissionDenied
from django.http import Http404, HttpResponse
from django.shortcuts import get_object_or_404, redirect
from django.template.loader import render_to_string
from django.urls import reverse
from django.utils import timezone
from django.utils.translation import gettext_lazy as _
from django.utils.translation import pgettext_lazy
from django.views import View
from django.views.generic import FormView, ListView, TemplateView
from django_htmx.http import HttpResponseClientRedirect

from app_veltrix.enums import NotificationKind
from app_veltrix.forms.config import (
    BLOCKS,
    CUSTOM,
    PRESETS,
    REPORT_FIELDS,
    ExceptionForm,
    GuestExposureForm,
    ImportForm,
    RuleForm,
    SiteBlockForm,
)
from app_veltrix.forms.notifications import NotificationTargetForm
from app_veltrix.models import (
    ComplianceException,
    ConfigChange,
    Delivery,
    ExposureDeclaration,
    ImageSetting,
    NotificationTarget,
    SiteConfig,
)
from app_veltrix.models.notifications import EVENTS
from app_veltrix.services import configuration
from app_veltrix.services.compliance import rule_settings
from app_veltrix.services.inventory import load_inventory
from app_veltrix.services.notification_kinds import KINDS
from app_veltrix.services.notifications import (
    TargetsError,
    delete_target,
    format_of,
    notify,
    save_target,
    settings_of,
    site_link,
    summary,
)
from app_veltrix.services.secret_box import SecretError
from app_veltrix.services.services_page import FILTERS, overview
from app_veltrix.services.setup import mark_rules_seen
from app_veltrix.services.versions import major_of, watched_images
from core.mixins import FormPageMixin, VerifiedLoginRequiredMixin

# MARK: Access


class ConfigMixin(VerifiedLoginRequiredMixin):
    """Viewing: any verified user. Changing (POST): staff only."""

    config_tab = ""

    def dispatch(self, request, *args, **kwargs):
        if request.method == "POST" and request.user.is_authenticated and not request.user.is_staff:
            raise PermissionDenied(_("Only administrators change the configuration."))
        return super().dispatch(request, *args, **kwargs)

    def get_context_data(self, **kwargs):
        context = super().get_context_data(**kwargs)
        context["config_tab"] = self.config_tab
        context["can_edit"] = self.request.user.is_staff
        return context


class StaffOnlyMixin:
    """Pages that only change something (forms): staff only, viewing included."""

    def dispatch(self, request, *args, **kwargs):
        if request.user.is_authenticated and not request.user.is_staff:
            raise PermissionDenied(_("Only administrators change the configuration."))
        return super().dispatch(request, *args, **kwargs)


class ConfigFormPage(ConfigMixin, FormPageMixin, FormView):
    section_title = _("Configuration")


# MARK: General


def block_card(block: str, form=None, saved=False) -> dict:
    return {"form": form or SiteBlockForm(block=block, instance=SiteConfig.load()), "saved": saved}


class SiteConfigView(ConfigMixin, TemplateView):
    """The General page: one card per block, each saved on its own."""

    template_name = "veltrix/config/site.html"
    config_tab = "site"

    def get_context_data(self, **kwargs):
        context = super().get_context_data(**kwargs)
        context["cards"] = [block_card(key) for key in BLOCKS]
        return context


class SiteBlockView(ConfigMixin, View):
    """POST saves one card: htmx answers with the card (saved, or with the errors), otherwise back to the page.
    GET (htmx) redraws the report card for the preset just chosen, without saving."""

    def render_card(self, request, card):
        context = {"card": card, "can_edit": request.user.is_staff}
        return HttpResponse(render_to_string("veltrix/config/_site_block.html", context, request))

    def get(self, request, block):
        if block != "report":
            raise Http404
        config = SiteConfig.load()
        preset = request.GET.get("preset")
        initial = {"preset": preset} if preset in PRESETS else {}
        if preset in PRESETS and preset != CUSTOM:
            initial |= dict(zip(REPORT_FIELDS, PRESETS[preset][2], strict=True))
        return self.render_card(
            request, block_card(block, SiteBlockForm(block=block, instance=config, initial=initial))
        )

    def post(self, request, block):
        if block not in BLOCKS:
            raise Http404
        if block == "labels" and ("add" in request.POST or "remove" in request.POST):
            return self.edit_rows(request)
        form = SiteBlockForm(request.POST, block=block, instance=SiteConfig.load())
        saved = False
        if form.is_valid():
            saved = bool(configuration.update_site(form.values(), user=request.user))
            form = SiteBlockForm(block=block, instance=SiteConfig.load())
        if not request.htmx:
            if form.errors:
                messages.error(request, " ".join(e for errors in form.errors.values() for e in errors))
            else:
                messages.success(request, _("Configuration saved.") if saved else _("No changes."))
            return redirect(f"{reverse('veltrix:config')}#block-{block}")
        return self.render_card(request, block_card(block, form, saved))

    def edit_rows(self, request):
        """ "+ Add" and "Remove" on the prefixes: the card again with one row more or less, nothing saved yet."""
        rows = [v.strip() for v in request.POST.getlist("label_prefixes")]
        if "add" in request.POST:
            rows.append("")
        elif (index := request.POST.get("remove", "")).isdigit() and int(index) < len(rows):
            del rows[int(index)]
        form = SiteBlockForm(block="labels", instance=SiteConfig.load(), initial={"label_prefixes": rows})
        card = block_card("labels", form) | {"editing": True}
        if request.htmx:
            return self.render_card(request, card)
        cards = [card if c["form"].block.key == "labels" else c for c in (block_card(key) for key in BLOCKS)]
        context = {"cards": cards, "config_tab": "site", "can_edit": request.user.is_staff}
        return HttpResponse(render_to_string("veltrix/config/site.html", context, request))


# MARK: Services

#: Which containers of the Services page to show.
FILTER_LABELS = {
    "": pgettext_lazy("containers", "All"),
    "undeclared": pgettext_lazy("containers", "Not declared"),
    "violations": pgettext_lazy("containers", "Not compliant"),
    "exceptions": pgettext_lazy("containers", "With exceptions"),
    "ignored": pgettext_lazy("containers", "Ignored"),
}


def services_url(guest: str | None = None, **query) -> str:
    query = {k: v for k, v in query.items() if v is not None and v != ""} | ({"guest": guest} if guest else {})
    anchor = f"#guest-{guest}" if guest else ""
    return reverse("veltrix:services") + (f"?{urlencode(query)}" if query else "") + anchor


def exposure_form(card, data=None) -> GuestExposureForm:
    initial = {"mode": card.mode.value, "entry_points": card.entry_points, "reason": card.reason}
    containers = [(r.key, r.container.name) for r in card.rows if r.exposure is not None]
    return GuestExposureForm(data, prefix=f"exp-{card.guest.id}", containers=containers, initial=initial)


def exception_form(card, key: str, data=None) -> ExceptionForm:
    row = next((r for r in card.rows if r.key == key), None)
    failing = [c.setting.rule.key for c in (row.violations + row.warnings)] if row else []
    return ExceptionForm(data, prefix=f"exc-{card.guest.id}", initial={"rules": failing})


def prepare(card, *, edit: str | None = None, key: str = "", form=None, open_key: str | None = None):
    """What the card template needs besides the card: the form open in it (`edit`: "exposure" or "exception", with
    the container `key`, "" for the whole guest) and the row left open."""
    card.edit, card.edit_key, card.open_key = edit, key, open_key if open_key is not None else key
    if edit == "exposure":
        card.form = form or exposure_form(card)
    elif edit == "exception":
        card.form = form or exception_form(card, key)
    return card


class ServicesView(ConfigMixin, TemplateView):
    """Every guest with its containers. `?guest=<id>&edit=exposure|exception&key=<container key>` opens a form in
    place: what the htmx buttons do without reloading, kept for browsers without JavaScript. `?filter=` keeps only
    some containers (services_page.FILTERS)."""

    template_name = "veltrix/config/services.html"
    config_tab = "services"

    def get_context_data(self, **kwargs):
        context = super().get_context_data(**kwargs)
        inventory = load_inventory()
        result = overview(inventory)
        get = self.request.GET
        filter_ = get.get("filter", "") if get.get("filter") in FILTERS else ""
        cards = result.filtered(filter_)
        for card in cards:
            editing = card.guest.id == get.get("guest") and context["can_edit"] and get.get("edit") in EDITS
            prepare(card, edit=get["edit"] if editing else None, key=get.get("key", ""))
        filters = [(f, label, result.count(f) if f else None) for f, label in FILTER_LABELS.items()]
        context.update(overview=result, cards=cards, filter=filter_, filters=filters, inventory_errors=inventory.errors)
        return context


EDITS = ("exposure", "exception")


class ServiceGuestView(ConfigMixin, View):
    """One guest's card. GET (htmx) opens a form in it; POST `action`: "exposure" (how the internet reaches it),
    "exception" (for a container `key`, or "" for every container), "revoke" (an exception `pk`). Answers with the
    updated card and summary (htmx) or a redirect."""

    def card(self, guest_id: str, filter_: str = ""):
        result = overview(load_inventory())
        card = next((c for c in result.cards if c.guest.id == guest_id), None)
        if card is None:
            raise Http404(_("No guest %(guest)s with containers in the inventory.") % {"guest": guest_id})
        if filter_ in FILTERS:
            card = next((c for c in result.filtered(filter_) if c.guest.id == guest_id), card)
        return result, card

    def render(self, result, card, filter_: str, **state):
        prepare(card, **state)
        context = {
            "card": card,
            "overview": result,
            "filter": filter_,
            "can_edit": self.request.user.is_staff,
            "oob": True,
        }
        return HttpResponse(render_to_string("veltrix/config/_service_card.html", context, self.request))

    def get(self, request, guest):
        edit, key, filter_ = request.GET.get("edit"), request.GET.get("key", ""), request.GET.get("filter", "")
        if not request.htmx:
            return redirect(services_url(guest, edit=edit, key=key, filter=filter_))
        result, card = self.card(guest, filter_)
        editing = edit if request.user.is_staff and edit in EDITS else None
        return self.render(result, card, filter_, edit=editing, key=key, open_key=key if edit != "exposure" else "")

    def post(self, request, guest):
        filter_ = request.POST.get("filter", "")
        result, card = self.card(guest)
        action, key = request.POST.get("action"), request.POST.get("key", "")
        if key and key not in card.keys:
            raise Http404(_("No container %(name)s on %(guest)s.") % {"name": key, "guest": guest})
        if action == "exposure":
            form = exposure_form(card, request.POST)
            if form.is_valid():
                configuration.declare_guest_exposure(
                    guest=guest,
                    mode=form.cleaned_data["mode"],
                    entry_points=form.cleaned_data["entry_points"],
                    reason=form.cleaned_data["reason"],
                    keys=card.keys,
                    user=request.user,
                )
                return self.done(request, guest, filter_, _("Exposure saved."), open_key="")
        elif action == "exception":
            form = exception_form(card, key, request.POST)
            if form.is_valid():
                e = configuration.add_exception(guest=guest, container=key, **form.exception(), user=request.user)
                return self.done(request, guest, filter_, _("Exception added: %(what)s.") % {"what": e}, open_key=key)
        elif action == "revoke":
            e = get_object_or_404(ComplianceException.objects.active(), pk=request.POST.get("pk"), guest=guest)
            configuration.revoke_exception(e, user=request.user)
            return self.done(request, guest, filter_, _("Exception revoked."), open_key=e.container)
        else:
            return HttpResponse(status=400)
        if not request.htmx:
            messages.error(request, " ".join(m for errors in form.errors.values() for m in errors))
            return redirect(services_url(guest, edit=action, key=key, filter=filter_))
        return self.render(result, card, filter_, edit=action, key=key, form=form)

    def done(self, request, guest, filter_, message, *, open_key):
        if not request.htmx:
            messages.success(request, message)
            return redirect(services_url(guest, filter=filter_))
        result, card = self.card(guest, filter_)
        return self.render(result, card, filter_, open_key=open_key)


class ExposureRevokeView(ConfigMixin, View):
    """Removes a declaration no guest or container of the inventory matches any more."""

    def post(self, request, pk):
        configuration.revoke_exposure(get_object_or_404(ExposureDeclaration, pk=pk), user=request.user)
        messages.success(request, _("Declaration removed."))
        return redirect("veltrix:services")


# MARK: Rules


def rule_form(setting, data=None) -> RuleForm:
    initial = {"enabled": setting.enabled} | setting.params
    return RuleForm(data, rule=setting.rule, prefix=setting.rule.key, initial=initial)


class RulesView(ConfigMixin, TemplateView):
    template_name = "veltrix/config/rules.html"
    config_tab = "rules"

    def get_context_data(self, **kwargs):
        context = super().get_context_data(**kwargs)
        if self.request.user.is_staff:
            mark_rules_seen()
        context["cards"] = [{"setting": s, "form": rule_form(s)} for s in rule_settings()]
        return context


class RuleView(ConfigMixin, View):
    """Saves one rule: htmx answers with its card (saved, or with the error), otherwise back to the page."""

    def post(self, request, key):
        setting = next((s for s in rule_settings() if s.rule.key == key), None)
        if setting is None:
            raise Http404
        form = rule_form(setting, request.POST)
        saved = False
        if form.is_valid():
            saved = configuration.set_rule(
                key, enabled=form.cleaned_data["enabled"], params=form.params(), user=request.user
            )
            setting = next(s for s in rule_settings() if s.rule.key == key)
            form = rule_form(setting)
        if not request.htmx:
            if form.errors:
                messages.error(request, " ".join(e for errors in form.errors.values() for e in errors))
            elif saved:
                messages.success(request, _("Saved: %(rule)s.") % {"rule": setting.rule.title})
            return redirect(f"{reverse('veltrix:rules')}#rule-{key}")
        context = {"card": {"setting": setting, "form": form, "saved": saved}, "can_edit": request.user.is_staff}
        return HttpResponse(render_to_string("veltrix/config/_rule_card.html", context, request))


# MARK: Images


@dataclass
class ImageRow:
    """An image (registry/repository) in use: its tags, the containers running it, how new versions are looked for."""

    key: str
    tags: list[str] = field(default_factory=list)
    containers: list[str] = field(default_factory=list)
    own_build: bool = False
    majors: list[str] = field(default_factory=list)
    same_major: bool = False
    saved: bool = False

    @property
    def versioned(self) -> bool:
        return bool(self.majors)


def image_rows() -> list[ImageRow]:
    rows: dict[str, ImageRow] = {}
    for w in watched_images(load_inventory()):
        row = rows.setdefault(w.key, ImageRow(w.key))
        row.tags.append(w.ref.tag)
        row.containers += w.containers
        row.own_build = row.own_build or w.own_build
        if (major := major_of(w.ref.tag)) and major not in row.majors:
            row.majors.append(major)
    same_major = set(ImageSetting.objects.filter(same_major=True).values_list("image", flat=True))
    for row in rows.values():
        row.same_major = row.key in same_major
    return sorted(rows.values(), key=lambda r: (not r.versioned, r.key))


class ImagesView(ConfigMixin, TemplateView):
    template_name = "veltrix/config/images.html"
    config_tab = "images"

    def get_context_data(self, **kwargs):
        context = super().get_context_data(**kwargs)
        context["rows"] = image_rows()
        return context


class ImageView(ConfigMixin, View):
    """Saves how the new versions of one image are looked for: htmx answers with its row."""

    def post(self, request):
        image = request.POST.get("image", "")
        same_major = request.POST.get("versions") == configuration.SAME_MAJOR
        try:
            saved = configuration.set_image(image, same_major=same_major, user=request.user)
        except configuration.ConfigError as exc:
            return HttpResponse(str(exc), status=400)
        if not request.htmx:
            if saved:
                messages.success(request, _("Saved: %(image)s.") % {"image": image})
            return redirect("veltrix:images")
        row = next((r for r in image_rows() if r.key == image), None)
        if row is None:
            return HttpResponse("")
        row.saved = saved
        context = {"row": row, "can_edit": request.user.is_staff, "SAME_MAJOR": configuration.SAME_MAJOR}
        return HttpResponse(render_to_string("veltrix/config/_image_row.html", context, request))


# MARK: History


class ConfigHistoryView(ConfigMixin, ListView):
    template_name = "veltrix/config/history.html"
    config_tab = "site"
    paginate_by = 100
    queryset = ConfigChange.objects.select_related("changed_by")


# MARK: Export and import


class ConfigExportView(ConfigMixin, View):
    def get(self, request):
        response = HttpResponse(configuration.export_yaml(), content_type="application/yaml; charset=utf-8")
        response["Content-Disposition"] = f'attachment; filename="veltrix-config-{timezone.localdate():%Y%m%d}.yaml"'
        return response


class ConfigImportView(ConfigFormPage):
    form_class = ImportForm
    template_name = "veltrix/config/import.html"
    page_title = _("Import the configuration")
    back_fallback_url_name = "veltrix:config"
    config_tab = "site"

    def form_valid(self, form):
        try:
            changes = configuration.import_config(form.cleaned_data["file"], user=self.request.user)
        except configuration.ConfigError as exc:
            form.add_error("file", str(exc))
            return self.form_invalid(form)
        messages.success(self.request, _("Configuration imported: %(n)s changes.") % {"n": len(changes)})
        return redirect("veltrix:config-history")


# MARK: Notifications


class NotificationTargetsView(ConfigMixin, TemplateView):
    """The targets, each with what it receives and its last delivery; a test button for each."""

    template_name = "veltrix/config/notifications.html"
    config_tab = "notifications"

    def get_context_data(self, **kwargs):
        context = super().get_context_data(**kwargs)
        rows = list(NotificationTarget.objects.all())
        last = {}
        for d in Delivery.objects.filter(destination__in=rows).order_by("-at", "-id")[:500]:
            last.setdefault(d.destination_id, d)
        context.update(
            targets=[
                {
                    "row": r,
                    "kind": KINDS.get(r.kind),
                    "summary": summary(r),
                    "format": format_of(r),
                    "events": [label for value, label in EVENTS if value in r.events],
                    "last": last.get(r.pk),
                }
                for r in rows
            ],
            sending_off=not settings.NOTIFICATIONS_ENABLED,
            key_missing=not settings.SECRETS_KEY.strip(),
        )
        return context


class NotificationTargetFormView(StaffOnlyMixin, ConfigMixin, FormPageMixin, FormView):
    """Adding (first the kind, then its fields) or changing a target."""

    template_name = "veltrix/config/notification_target.html"
    section_title = _("Notifications")
    back_fallback_url_name = "veltrix:notification-targets"
    config_tab = "notifications"
    row = None

    def dispatch(self, request, *args, **kwargs):
        if "pk" in kwargs:
            self.row = get_object_or_404(NotificationTarget, pk=kwargs["pk"])
            self.kind = self.row.kind
        else:
            self.kind = request.GET.get("kind", "")
        return super().dispatch(request, *args, **kwargs)

    def get_page_title(self):
        if self.row:
            return _("Change: %(name)s") % {"name": self.row.name}
        return _("Add a destination")

    def stored(self) -> dict:
        if not self.row:
            return {}
        try:
            return settings_of(self.row)
        except SecretError:
            return {}

    def get(self, request, *args, **kwargs):
        if self.kind not in KINDS:
            return self.render_to_response(self.get_context_data(kinds=list(KINDS.values()), form=None))
        return super().get(request, *args, **kwargs)

    def post(self, request, *args, **kwargs):
        if self.kind not in KINDS:
            raise Http404
        return super().post(request, *args, **kwargs)

    def get_form(self, form_class=None):
        return NotificationTargetForm(**self.get_form_kwargs(), kind=self.kind, stored=self.stored())

    def get_initial(self):
        if not self.row:
            return {}
        return {"name": self.row.name, "events": self.row.events, "enabled": self.row.enabled}

    def get_context_data(self, **kwargs):
        context = super().get_context_data(**kwargs)
        context["kind"] = KINDS.get(self.kind)
        context["row"] = self.row
        return context

    def form_valid(self, form):
        try:
            row = save_target(
                self.row,
                name=form.cleaned_data["name"],
                kind=self.kind,
                values=form.values(),
                events=form.cleaned_data["events"],
                enabled=form.cleaned_data["enabled"],
                user=self.request.user,
            )
        except (SecretError, TargetsError) as exc:
            form.add_error(None, str(exc))
            return self.form_invalid(form)
        messages.success(self.request, _("“%(name)s” saved: try it with “Send test”.") % {"name": row.name})
        return redirect(f"{reverse('veltrix:notification-targets')}#target-{row.pk}")


class NotificationTargetDeleteView(ConfigMixin, View):
    def post(self, request, pk):
        row = get_object_or_404(NotificationTarget, pk=pk)
        name = row.name
        delete_target(row, user=request.user)
        messages.success(request, _("“%(name)s” removed.") % {"name": name})
        if request.htmx:
            return HttpResponseClientRedirect(reverse("veltrix:notification-targets"))
        return redirect("veltrix:notification-targets")


class NotificationTestView(ConfigMixin, View):
    """A test message to one target, in its format: the result in place (htmx) or as a message."""

    def post(self, request, pk):
        row = get_object_or_404(NotificationTarget, pk=pk)
        notification = notify(
            subject=_("Notification test"),
            text=_("Test notification sent by %(user)s. If you read it, this target works.") % {"user": request.user},
            html=render_to_string("emails/test.html", {"user": request.user}),
            kind=NotificationKind.TEST,
            link=site_link(reverse("veltrix:notification-targets")),
            only=row.pk,
        )
        if notification.sent:
            level, text = "success", _("Test sent: check that it arrived.")
        else:
            level, text = "danger", _("Test not sent: %(error)s") % {"error": notification.error}
        if request.htmx:
            return HttpResponse(
                render_to_string(
                    "veltrix/config/_notification_test.html", {"level": level, "text": text}, request=request
                )
            )
        getattr(messages, "success" if level == "success" else "error")(request, text)
        return redirect(f"{reverse('veltrix:notification-targets')}#target-{row.pk}")
