"""Notifications through Apprise: targets set up from the fields of their kind (email gets the whole report, chats
a summary), each with its events; the archive of each delivery; settings encrypted, never shown again, never in
errors or in the history.

# MARK index: Secrets, Kinds, Sending, Pages
"""

import io
import json
import logging

from cryptography.fernet import Fernet
from django.core.management import call_command
from django.test import TestCase, override_settings
from django.urls import reverse

from app_veltrix.enums import NotificationKind
from app_veltrix.models import ConfigChange, Delivery, Notification, NotificationTarget
from app_veltrix.services import secret_box
from app_veltrix.services.notifications import (
    SHORT_LENGTH,
    TargetsError,
    notify,
    save_target,
    server_for,
    settings_of,
    short_text,
)
from tests.page_helpers import VerifiedTestCase
from tests.veltrix_data import ALL_EVENTS, EMAIL_SETTINGS, TEST_SECRETS_KEY, use_targets

OLD_KEY = Fernet.generate_key().decode()
EMAIL = ("email", EMAIL_SETTINGS | {"password": "Pa55word-secret"}, ALL_EVENTS)
TELEGRAM = ("telegram", {"token": "123456789:AAbbCCddEEffGGhhIIjjKKllMMnn", "chat_id": "4242"}, ["monitoring"])
NTFY = ("ntfy", {"topic": "alerts-topic"}, ["versions"])
TARGETS = [EMAIL, TELEGRAM, NTFY]


def add(kind, values, events=ALL_EVENTS, **kwargs):
    return save_target(None, name=kind, kind=kind, values=values, events=events, **kwargs)


# MARK: Secrets


@override_settings(SECRETS_KEY=TEST_SECRETS_KEY)
class SecretTests(TestCase):
    def test_round_trip_and_rotation(self):
        token = secret_box.encrypt("s3cret")
        self.assertNotIn("s3cret", token)
        self.assertEqual(secret_box.decrypt(token), "s3cret")
        with override_settings(SECRETS_KEY=f"{OLD_KEY},{TEST_SECRETS_KEY}"):
            self.assertEqual(secret_box.decrypt(token), "s3cret")
        with override_settings(SECRETS_KEY=OLD_KEY), self.assertRaisesRegex(secret_box.SecretError, "changed"):
            secret_box.decrypt(token)

    @override_settings(SECRETS_KEY="")
    def test_missing_key(self):
        with self.assertRaisesRegex(secret_box.SecretError, "SECRETS_KEY"):
            secret_box.encrypt("x")

    def test_rotate_secrets_command(self):
        with override_settings(SECRETS_KEY=OLD_KEY):
            row = add(*EMAIL)
        with override_settings(SECRETS_KEY=f"{TEST_SECRETS_KEY},{OLD_KEY}"):
            call_command("rotate_secrets", stdout=io.StringIO())
        row.refresh_from_db()
        self.assertEqual(settings_of(row)["password"], "Pa55word-secret")  # with the new key alone

    def test_stored_encrypted_and_history_without_secrets(self):
        row = add(*EMAIL)
        self.assertNotIn("Pa55word", row.config)
        save_target(row, name="Ops mail", kind="email", values=json.loads(json.dumps(EMAIL[1])), events=["monitoring"])
        history = "".join(str(c.before) + str(c.after) for c in ConfigChange.objects.all())
        self.assertIn("ops@example.org → ops@example.org (mail.example.org)", history)
        self.assertIn("Ops mail", history)
        self.assertNotIn("Pa55word-secret", history)


# MARK: Kinds


@override_settings(SECRETS_KEY=TEST_SECRETS_KEY)
class KindTests(TestCase):
    def test_every_kind_makes_a_target_apprise_takes(self):
        for kind, values, service, private in (
            ("gmail", {"address": "me@gmail.com", "app_password": "abcd efgh ijkl mnop"}, "E-Mail", "smtp.gmail.com"),
            ("outlook", {"address": "me@outlook.com", "password": "p@ss/w:rd"}, "E-Mail", "smtp.office365.com"),
            ("email", EMAIL_SETTINGS, "E-Mail", "mail.example.org"),
            ("telegram", TELEGRAM[1], "Telegram", "4242"),
            ("ntfy", {"server": "https://ntfy.example.org", "topic": "t1", "token": "tk_secret123"}, "ntfy", "t1"),
            ("discord", {"webhook": "https://discord.com/api/webhooks/123/abcdefghijk"}, "Discord", "discord://"),
            ("slack", {"webhook": "https://hooks.slack.com/services/T000/B000/XXXXXXXX"}, "Slack", "slack://"),
            ("matrix", {"server": "matrix.org", "username": "bot", "password": "pw123456", "room": "#r:matrix.org"},
             "Matrix", "matrix.org"),
            ("apprise", {"url": "ntfys://alerts-topic", "format": "text"}, "ntfy", "alerts-topic"),
        ):  # fmt: skip
            with self.subTest(kind=kind):
                server = server_for(kind, values)
                self.assertEqual(server.service_name, service)
                self.assertIn(private, server.url(privacy=True))

    def test_secrets_survive_special_characters(self):
        server = server_for("outlook", {"address": "me@outlook.com", "password": "p@ss/w:rd?#"})
        self.assertEqual(server.password, "p@ss/w:rd?#")
        self.assertEqual(server_for("gmail", {"address": "a@gmail.com", "app_password": "ab cd"}).password, "abcd")

    def test_settings_apprise_refuses(self):
        with self.assertRaisesRegex(TargetsError, "not accepted"):
            server_for("apprise", {"url": "notaservice://x", "format": "text"})
        with self.assertRaisesRegex(TargetsError, "incomplete"):
            server_for("telegram", {"chat_id": "1"})
        with self.assertRaises(TargetsError):
            server_for("nope", {})


# MARK: Sending


@override_settings(SITE_ADDRESS="https://veltrix.example")
class SendingTests(TestCase):
    def setUp(self):
        self.sent = use_targets(self, TARGETS)

    def test_html_targets_get_the_report_text_targets_the_summary(self):
        n = notify(
            subject="Changes", text="ct1/web: stopped", html="<p>report</p>", kind=NotificationKind.MONITORING,
            link="https://veltrix.example/monitoring/",
        )  # fmt: skip
        self.assertTrue(n.sent)
        self.assertEqual([(s.service, s.body_format) for s in self.sent], [("E-Mail", "html"), ("Telegram", "text")])
        self.assertEqual(self.sent[0].body, "<p>report</p>")
        self.assertEqual(self.sent[1].body, "ct1/web: stopped\n\nhttps://veltrix.example/monitoring/")
        self.assertEqual({s.title for s in self.sent}, {"[Veltrix] Changes"})
        self.assertEqual(
            list(n.deliveries.order_by("id").values_list("service", "format", "sent")),
            [("E-Mail", "html", True), ("Telegram", "text", True)],
        )

    def test_only_the_targets_of_the_event(self):
        notify(subject="x", text="y", kind=NotificationKind.VERSIONS)
        self.assertEqual([s.service for s in self.sent], ["E-Mail", "ntfy"])
        notify(subject="x", text="y", kind=NotificationKind.MORNING_REPORT)
        self.assertEqual([s.service for s in self.sent[2:]], ["E-Mail"])

    def test_html_target_without_html_gets_the_text(self):
        notify(subject="x", text="text only", kind=NotificationKind.MORNING_REPORT)
        self.assertEqual((self.sent[0].body, self.sent[0].body_format), ("text only", "text"))

    def test_test_to_one_target(self):
        notify(
            subject="Prova", text="t", kind=NotificationKind.TEST, only=NotificationTarget.objects.get(kind="ntfy").pk
        )
        self.assertEqual([s.service for s in self.sent], ["ntfy"])

    def test_disabled_targets_get_only_their_test(self):
        NotificationTarget.objects.filter(kind="telegram").update(enabled=False)
        notify(subject="x", text="y", kind=NotificationKind.MONITORING)
        self.assertEqual([s.service for s in self.sent], ["E-Mail"])
        notify(
            subject="x", text="y", kind=NotificationKind.TEST, only=NotificationTarget.objects.get(kind="telegram").pk
        )
        self.assertEqual([s.service for s in self.sent[1:]], ["Telegram"])

    @override_settings(NOTIFICATIONS_ENABLED=False)
    def test_disabled_sending_is_archived_not_sent(self):
        n = notify(subject="x", text="y", kind=NotificationKind.MONITORING)
        self.assertEqual((n.sent, self.sent), (False, []))
        self.assertIn("NOTIFICATIONS_ENABLED", n.error)

    def test_no_target_is_archived_with_the_reason(self):
        NotificationTarget.objects.all().delete()
        n = notify(subject="x", text="y", kind=NotificationKind.MONITORING)
        self.assertFalse(n.sent)
        self.assertIn("no target", n.error)

    def test_failing_target_does_not_stop_the_others_and_hides_its_secret(self):
        def failing(service, *, title="", body="", body_format=None, **kwargs):
            (server,) = list(service)
            if server.service_name == "Telegram":
                logging.getLogger("apprise").warning("Failed to send to %s", server.url(privacy=False))
                return False
            return True

        import apprise

        apprise.Apprise.notify.side_effect = failing  # the fake of use_targets, failing for Telegram
        n = notify(subject="x", text="y", kind=NotificationKind.MONITORING)
        self.assertTrue(n.sent)
        failed = Delivery.objects.get(sent=False)
        self.assertEqual(failed.service, "Telegram")
        self.assertIn("Failed to send", failed.error)
        for text in (failed.error, n.error):
            self.assertNotIn("AAbbCCddEEffGGhhIIjjKKllMMnn", text)
            self.assertNotIn("123456789", text)

    def test_unreadable_configuration_is_archived(self):
        with override_settings(SECRETS_KEY=OLD_KEY):
            n = notify(subject="x", text="y", kind=NotificationKind.MONITORING)
        self.assertFalse(n.sent)
        self.assertIn("unreadable", n.error)
        self.assertIn("no target", n.error)

    def test_short_text(self):
        long = "\n".join(f"line {i}" for i in range(500))
        short = short_text(long, "https://veltrix.example/checks/1/")
        self.assertLess(len(short), SHORT_LENGTH + 80)
        self.assertTrue(short.endswith("…\n\nhttps://veltrix.example/checks/1/"))
        self.assertEqual(short_text("breve"), "breve\n\nhttps://veltrix.example")


# MARK: Pages


class NotificationPageTests(VerifiedTestCase):
    def setUp(self):
        super().setUp()
        self.sent = use_targets(self, TARGETS)
        self.url = reverse("veltrix:notification-targets")
        self.email = NotificationTarget.objects.get(kind="email")

    def staff(self):
        self.user.is_staff = True
        self.user.save()

    def test_non_staff_sees_the_targets_and_changes_nothing(self):
        page = self.client.get(self.url)
        self.assertContains(page, "ops@example.org → ops@example.org (mail.example.org)")
        self.assertContains(page, "chat 4242")
        self.assertNotContains(page, "Pa55word-secret")
        self.assertNotContains(page, "Send test")
        self.assertEqual(self.client.get(reverse("veltrix:notification-target-create")).status_code, 403)
        self.assertEqual(
            self.client.get(reverse("veltrix:notification-target-edit", args=[self.email.pk])).status_code, 403
        )
        self.assertEqual(self.client.post(reverse("veltrix:notification-test", args=[self.email.pk])).status_code, 403)
        self.assertEqual(
            self.client.post(reverse("veltrix:notification-target-delete", args=[self.email.pk])).status_code, 403
        )

    def test_add_a_gmail_target(self):
        self.staff()
        url = reverse("veltrix:notification-target-create")
        chooser = self.client.get(url)
        self.assertContains(chooser, "?kind=gmail")
        self.assertContains(chooser, "?kind=telegram")
        form = self.client.get(url + "?kind=gmail")
        self.assertContains(form, 'name="app_password"')
        self.assertContains(form, "myaccount.google.com/apppasswords")
        bad = self.client.post(
            url + "?kind=gmail", {"name": "Mail", "address": "not-an-address", "events": ["versions"]}
        )
        self.assertContains(bad, "Enter a valid email address.")
        data = {"name": "My Gmail", "address": "me@gmail.com", "app_password": "abcd efgh", "events": ["versions"]}
        data["enabled"] = "on"
        response = self.client.post(url + "?kind=gmail", data)
        row = NotificationTarget.objects.get(name="My Gmail")
        self.assertRedirects(response, f"{self.url}#target-{row.pk}", fetch_redirect_response=False)
        self.assertEqual((row.kind, row.events, row.enabled), ("gmail", ["versions"], True))
        self.assertEqual(settings_of(row), {"address": "me@gmail.com", "app_password": "abcd efgh"})
        self.assertEqual(ConfigChange.objects.latest("pk").changed_by, self.user)

    def test_change_keeps_the_saved_secret_and_never_shows_it(self):
        self.staff()
        url = reverse("veltrix:notification-target-edit", args=[self.email.pk])
        page = self.client.get(url)
        self.assertContains(page, "mail.example.org")
        self.assertNotContains(page, "Pa55word-secret")
        self.assertContains(page, "saved: leave empty to keep it")
        data = {k: v for k, v in EMAIL[1].items() if k != "password"} | {"name": "Ops", "events": ["monitoring"]}
        self.client.post(url, data)
        self.email.refresh_from_db()
        self.assertEqual((self.email.name, self.email.events), ("Ops", ["monitoring"]))
        self.assertEqual(settings_of(self.email)["password"], "Pa55word-secret")
        self.assertFalse(self.email.enabled)  # the box was left unticked

    def test_test_and_delete_in_place(self):
        self.staff()
        telegram = NotificationTarget.objects.get(kind="telegram")
        htmx = {"HX-Request": "true"}
        fragment = self.client.post(reverse("veltrix:notification-test", args=[telegram.pk]), headers=htmx)
        self.assertContains(fragment, "Test sent")
        self.assertNotContains(fragment, "<html")
        self.assertEqual([s.service for s in self.sent], ["Telegram"])
        self.assertEqual(Notification.objects.get(kind=NotificationKind.TEST).deliveries.get().destination, telegram)
        response = self.client.post(reverse("veltrix:notification-target-delete", args=[telegram.pk]), headers=htmx)
        self.assertEqual(response["HX-Redirect"], self.url)
        self.assertFalse(NotificationTarget.objects.filter(pk=telegram.pk).exists())
        self.assertNotContains(self.client.get(self.url), "chat 4242")

    def test_archive_shows_deliveries_without_secrets(self):
        n = notify(subject="Prova", text="testo", kind=NotificationKind.MONITORING)
        page = self.client.get(reverse("veltrix:notification", args=[n.pk]))
        self.assertContains(page, "mailtos://ops:****@mail.example.org")
        self.assertContains(page, "Telegram")
        self.assertNotContains(page, "Pa55word-secret")
