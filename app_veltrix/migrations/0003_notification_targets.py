"""Notification targets as one row each, set up from the fields of their kind, instead of one Apprise configuration.

Each target of the old configuration becomes a row with the same events and format: an email through Gmail,
Outlook or another SMTP server becomes the matching kind (checked: the new address must say exactly the same thing),
anything else an "Other (Apprise address)" target with its URL. Its earlier deliveries are linked to it.

Self-contained (Fernet and Apprise only), so later changes of the app don't change what it does.
"""

import json
import logging
from urllib.parse import quote

import django.db.models.deletion
import django.utils.timezone
from django.conf import settings
from django.db import migrations, models

EVENTS = ["morning_report", "monitoring", "versions"]
SMTP_KINDS = {("smtp.gmail.com", 587, "starttls"): "gmail", ("smtp.office365.com", 587, "starttls"): "outlook"}


def box():
    from cryptography.fernet import Fernet, MultiFernet

    keys = [k.strip() for k in settings.SECRETS_KEY.split(",") if k.strip()]
    if not keys:
        raise RuntimeError("SECRETS_KEY is missing in .env: the notification targets can't be converted")
    return MultiFernet([Fernet(k) for k in keys])


def smtp_url(*, user, password, host, port, mode, sender, to) -> str:
    def q(value):
        return quote(str(value), safe="")

    return f"mailtos://{q(user)}:{q(password)}@{host}:{int(port)}/{q(to)}?smtp={host}&mode={mode}&from={q(sender)}"


def email_facts(server) -> tuple | None:
    """What an email server sends with, or None if it isn't a plain one-recipient SMTP email."""
    v = vars(server)
    targets = [t[1] for t in v.get("targets") or []]
    sender = (v.get("from_addr") or ["", ""])[1] or v.get("user")
    if (
        server.service_name != "E-Mail"
        or len(targets) > 1
        or v.get("cc")
        or v.get("bcc")
        or not v.get("smtp_host")
        or v.get("secure_mode") not in ("starttls", "ssl")
    ):
        return None
    to = targets[0] if targets else sender
    return (v.get("user"), v.get("password"), v["smtp_host"], int(v.get("port")), v["secure_mode"], sender, to)


def as_kind(server, fmt: str) -> tuple[str, dict]:
    import apprise

    facts = email_facts(server) if fmt == "html" else None
    if facts:
        user, password, host, port, mode, sender, to = facts
        kind = SMTP_KINDS.get((host, port, mode)) if user == sender else None
        if kind == "gmail":
            values = {"address": user, "app_password": password} | ({"to": to} if to != user else {})
        elif kind == "outlook":
            values = {"address": user, "password": password} | ({"to": to} if to != user else {})
        else:
            kind = "email"
            values = {
                "host": host,
                "security": mode,
                "port": port,
                "username": user,
                "password": password,
                "sender": sender,
                "to": to,
            }
        rebuilt = apprise.Apprise()
        rebuilt.add(smtp_url(user=user, password=password, host=host, port=port, mode=mode, sender=sender, to=to))
        if len(rebuilt) == 1 and email_facts(rebuilt[0]) == facts:
            return kind, values
    return "apprise", {"url": server.url(privacy=False), "format": fmt}


def convert(apps, schema_editor):
    Settings = apps.get_model("app_veltrix", "NotificationSettings")
    Target = apps.get_model("app_veltrix", "NotificationTarget")
    Delivery = apps.get_model("app_veltrix", "Delivery")
    row = Settings.objects.filter(pk=1).first()
    if not row or not row.config:
        return
    import apprise

    fernet = box()
    text = fernet.decrypt(row.config.encode()).decode()
    if not text.strip():
        return
    config = apprise.AppriseConfig()
    with apprise.LogCapture(level=logging.WARNING):
        config.add_config(text, format="yaml" if text.lstrip().startswith(("urls:", "version:", "#", "---")) else None)
        service = apprise.Apprise()
        service.add(config)
    names = {"gmail": "Gmail", "outlook": "Outlook", "email": "Email", "apprise": None}
    for server in service:
        tags = {str(t) for t in server.tags}
        fmt = "html" if "html" in tags else "text"
        kind, values = as_kind(server, fmt)
        target = Target.objects.create(
            name=names[kind] or server.service_name,
            kind=kind,
            config=fernet.encrypt(json.dumps(values, sort_keys=True).encode()).decode(),
            events=sorted(tags & set(EVENTS)) or list(EVENTS),
        )
        Delivery.objects.filter(destination=None, target=server.url(privacy=True).split("?", 1)[0][:512]).update(
            destination=target
        )


class Migration(migrations.Migration):
    dependencies = [
        ("app_veltrix", "0002_exposure_per_guest"),
        migrations.swappable_dependency(settings.AUTH_USER_MODEL),
    ]

    operations = [
        migrations.AlterField(
            model_name="delivery",
            name="format",
            field=models.CharField(
                choices=[("html", "Whole report (HTML)"), ("text", "Summary (text)")], max_length=8
            ),
        ),
        migrations.CreateModel(
            name="NotificationTarget",
            fields=[
                ("id", models.BigAutoField(auto_created=True, primary_key=True, serialize=False, verbose_name="ID")),
                ("name", models.CharField(max_length=64, verbose_name="name")),
                ("kind", models.CharField(max_length=16, verbose_name="kind")),
                ("config", models.TextField(blank=True)),
                ("events", models.JSONField(default=list, verbose_name="events")),
                ("enabled", models.BooleanField(default=True, verbose_name="enabled")),
                ("created_at", models.DateTimeField(default=django.utils.timezone.now)),
                ("updated_at", models.DateTimeField(default=django.utils.timezone.now)),
                (
                    "updated_by",
                    models.ForeignKey(
                        blank=True,
                        null=True,
                        on_delete=django.db.models.deletion.SET_NULL,
                        related_name="+",
                        to=settings.AUTH_USER_MODEL,
                    ),
                ),
            ],
            options={"ordering": ["created_at", "id"]},
        ),
        migrations.AddField(
            model_name="delivery",
            name="destination",
            field=models.ForeignKey(
                blank=True,
                null=True,
                on_delete=django.db.models.deletion.SET_NULL,
                related_name="deliveries",
                to="app_veltrix.notificationtarget",
            ),
        ),
        migrations.RunPython(convert, migrations.RunPython.noop),
        migrations.DeleteModel(name="NotificationSettings"),
    ]
