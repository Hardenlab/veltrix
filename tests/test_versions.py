"""New versions of the images in use: references, tag forms, images to watch, rounds, emails, morning report.

# MARK index: Fakes, References and tags, Images in use, Rounds, Morning report, Registry client
"""

import io
import urllib.error
from datetime import timedelta
from email.message import Message
from unittest import mock

from django.test import SimpleTestCase, TestCase
from django.utils import timezone

from app_veltrix.enums import ExposureLevel, NotificationKind, UpdateKind
from app_veltrix.models import ExposureDeclaration, ImageSetting, ImageUpdate, Notification, SiteConfig, VersionCheck
from app_veltrix.services.checks import run_check
from app_veltrix.services.registry import ImageRef, RegistryClient, RegistryError, parse_reference
from app_veltrix.services.reports import morning_email
from app_veltrix.services.versions import (
    check_status_errors,
    check_versions,
    newest_tag,
    open_updates,
    watched_images,
)
from app_veltrix.services.vulnerabilities import analyse
from tests.veltrix_data import container, guest, inventory, record, records, use_targets

# MARK: Fakes

EDGE = {"org.opencontainers.image.base.name": "caddy:2.11.9-alpine"}


class FakeRegistry:
    """Tags and digests by repository, or a RegistryError for the repositories in `broken`."""

    def __init__(self, tags=None, digests=None, broken=()):
        self.tags_by_repo = tags or {}
        self.digests = digests or {}
        self.broken = set(broken)

    def tags(self, ref: ImageRef) -> list[str]:
        if ref.repository in self.broken:
            raise RegistryError(f"{ref.registry}: not reachable")
        return self.tags_by_repo.get(ref.repository, [ref.tag])

    def digest(self, ref: ImageRef) -> str:
        if ref.repository in self.broken:
            raise RegistryError(f"{ref.registry}: not reachable")
        return self.digests.get(ref.repository, "sha256:old")


def declare_lan_except_caddy():
    """Exposure as declared on a server: the edge Caddy on the internet, everything else LAN only."""
    ExposureDeclaration.objects.create(guest="ct101", container="caddy", level=ExposureLevel.INTERNET, reason="edge")
    ExposureDeclaration.objects.create(guest="ct102", level=ExposureLevel.LAN, reason="lan")


def server(*extra):
    """An inventory: the edge Caddy (built here) in its own guest, a LAN app on a version tag, a suite on latest."""
    return inventory(
        guests=[
            guest("ct101", "edge", [container("caddy", "edge-caddy:local", labels=EDGE)]),
            guest(
                "ct102",
                "apps",
                [
                    container("web", "acme/web:1.0", repo_digest="acme/web@sha256:aaa"),
                    container("nc", "ghcr.io/acme/suite:latest", repo_digest="ghcr.io/x@sha256:old"),
                    *extra,
                ],
            ),
        ]
    )


# MARK: References and tags


class ReferenceTests(SimpleTestCase):
    def test_parse(self):
        self.assertEqual(parse_reference("caddy:2.11-alpine"), ImageRef("docker.io", "library/caddy", "2.11-alpine"))
        self.assertEqual(parse_reference("henrygd/beszel"), ImageRef("docker.io", "henrygd/beszel", "latest"))
        self.assertEqual(
            parse_reference("ghcr.io/acme/camera:0.18.3"),
            ImageRef("ghcr.io", "acme/camera", "0.18.3"),
        )
        self.assertEqual(parse_reference("localhost:5000/app:1"), ImageRef("localhost:5000", "app", "1"))
        self.assertIsNone(parse_reference("caddy@sha256:abc"))
        self.assertEqual(parse_reference("caddy:2").host, "registry-1.docker.io")

    def test_newest_tag_keeps_the_same_form(self):
        tags = ["2.11.9-alpine", "2.11.10-alpine", "2.12.0-beta1-alpine", "2.12.0", "2.11.10", "latest", "3-alpine"]
        self.assertEqual(newest_tag(tags, "2.11.9-alpine"), "2.11.10-alpine")
        self.assertIsNone(newest_tag(["2.11.9-alpine", "2.11.8-alpine"], "2.11.9-alpine"))
        self.assertEqual(newest_tag(["0.18.3", "0.19.0", "0.19.0-rc1", "1.0"], "0.18.3"), "0.19.0")
        self.assertIsNone(newest_tag(["latest", "stable"], "latest"))

    def test_newest_tag_within_a_release_line(self):
        tags = ["18.7-alpine", "18.8-alpine", "19.0-alpine", "19.1-alpine"]
        self.assertEqual(newest_tag(tags, "18.7-alpine"), "19.1-alpine")
        self.assertEqual(newest_tag(tags, "18.7-alpine", "18"), "18.8-alpine")
        self.assertIsNone(newest_tag(["18.7-alpine", "19.0-alpine"], "18.7-alpine", "18"))


# MARK: Images in use


class WatchedImagesTests(TestCase):
    def test_what_is_watched(self):
        images = {
            w.reference: w
            for w in watched_images(
                server(
                    container("veltrix", "veltrix:local"),
                    container("grype", "anchore/grype:1", labels={"veltrix.ignore": "1"}),
                    container("web2", "acme/web:1.0", repo_digest="acme/web@sha256:bbb"),
                )
            )
        }
        self.assertEqual(sorted(images), ["acme/web:1.0", "caddy:2.11.9-alpine", "ghcr.io/acme/suite:latest"])
        edge = images["caddy:2.11.9-alpine"]
        self.assertTrue(edge.own_build)
        self.assertEqual(edge.level, ExposureLevel.INTERNET)
        self.assertEqual(edge.running, set())
        web = images["acme/web:1.0"]
        self.assertEqual(web.containers, ["ct102/web", "ct102/web2"])
        self.assertEqual(web.running, {"sha256:aaa", "sha256:bbb"})

    def test_standard_base_image_label(self):
        labels = {"org.opencontainers.image.base.name": "docker.io/library/redis:8.12-alpine"}
        redis = container("redis", "ghcr.io/acme/redis:8.12-20261205", labels=labels)
        images = {w.reference: w for w in watched_images(server(redis))}
        self.assertIn("docker.io/library/redis:8.12-alpine", images)
        self.assertTrue(images["docker.io/library/redis:8.12-alpine"].own_build)

    def test_pinned_official_image_is_still_checked(self):
        pinned = container("web", "acme/web:1.0@sha256:" + "e" * 64)
        images = {w.reference: w for w in watched_images(server(pinned))}
        self.assertIn("acme/web:1.0", images)

    def test_same_major_setting(self):
        db = container("db", "postgres:18.7-alpine")
        images = {w.reference: w for w in watched_images(server(db))}
        self.assertIsNone(images["postgres:18.7-alpine"].branch)
        ImageSetting.objects.create(image="docker.io/library/postgres", same_major=True)
        images = {w.reference: w for w in watched_images(server(db))}
        self.assertEqual(images["postgres:18.7-alpine"].branch, "18")
        self.assertIsNone(newest_tag(["18.7-alpine", "19.0-alpine"], "18.7-alpine", "18"))


# MARK: Rounds


def enable_version_alerts(enabled=True):
    SiteConfig.objects.update_or_create(pk=1, defaults={"version_alerts": enabled})


class RoundTests(TestCase):
    def setUp(self):
        enable_version_alerts()
        declare_lan_except_caddy()
        self.sent = use_targets(self)

    def round(self, registry):
        return check_versions(inventory=server(), client=registry)

    def newer(self, **overrides):
        tags = {"library/caddy": ["2.11.9-alpine", "2.11.10-alpine"], "acme/web": ["1.0", "1.1"]}
        return FakeRegistry({**tags, **overrides}, {"acme/suite": "sha256:old"})

    def test_first_round_is_the_starting_point(self):
        check = self.round(self.newer())
        self.assertTrue(check.baseline)
        self.assertEqual(check.images, 3)
        self.assertEqual(ImageUpdate.objects.filter(reported_at__isnull=False).count(), 2)
        self.assertEqual(self.sent, [])

    def test_new_version_of_an_exposed_image_is_emailed_at_once(self):
        self.round(FakeRegistry())
        self.round(self.newer())
        edge = ImageUpdate.objects.get(reference="caddy:2.11.9-alpine")
        self.assertEqual((edge.kind, edge.available, edge.own_build), (UpdateKind.NEW_VERSION, "2.11.10-alpine", True))
        self.assertEqual(len(self.sent), 1)
        self.assertEqual(self.sent[0].title, "[Veltrix] New versions: caddy:2.11.9-alpine -> 2.11.10-alpine")
        self.assertIn("decide whether to rebuild it", Notification.objects.get(kind=NotificationKind.VERSIONS).text)
        self.assertEqual(edge.notification, Notification.objects.get(kind=NotificationKind.VERSIONS))
        # the LAN image waits for the morning report
        self.assertIsNone(ImageUpdate.objects.get(reference="acme/web:1.0").reported_at)
        self.round(self.newer())
        self.assertEqual(len(self.sent), 1)

    def test_no_email_while_disabled(self):
        enable_version_alerts(False)
        self.round(FakeRegistry())
        self.round(self.newer())
        self.assertEqual(ImageUpdate.objects.count(), 2)
        self.assertEqual(self.sent, [])

    def test_even_newer_version_is_news_again(self):
        self.round(FakeRegistry())
        self.round(self.newer())
        self.round(self.newer(**{"library/caddy": ["2.11.10-alpine", "2.12.0-alpine"]}))
        edge = ImageUpdate.objects.get(reference="caddy:2.11.9-alpine")
        self.assertEqual(edge.available, "2.12.0-alpine")
        self.assertEqual(len(self.sent), 2)
        self.assertEqual(ImageUpdate.objects.filter(reference="caddy:2.11.9-alpine").count(), 1)

    def test_closed_when_caught_up_kept_when_the_registry_fails(self):
        self.round(FakeRegistry())
        self.round(self.newer())
        check = self.round(FakeRegistry(broken={"library/caddy"}))
        self.assertEqual(len(check.errors), 1)
        self.assertTrue(ImageUpdate.objects.get(reference="caddy:2.11.9-alpine").is_open)
        self.assertFalse(ImageUpdate.objects.get(reference="acme/web:1.0").is_open)
        self.round(FakeRegistry())
        self.assertFalse(ImageUpdate.objects.filter(resolved_at=None).exists())

    def test_republished_latest(self):
        self.round(FakeRegistry(digests={"acme/suite": "sha256:old"}))
        self.round(FakeRegistry(digests={"acme/suite": "sha256:new"}))
        update = ImageUpdate.objects.get()
        self.assertEqual((update.kind, update.available), (UpdateKind.REPUBLISHED, "sha256:new"))
        self.assertIn("pull", update.action)

    def test_status_errors(self):
        self.assertEqual(check_status_errors(), [])
        self.round(FakeRegistry(broken={"acme/web"}))
        self.assertEqual(len(check_status_errors()), 1)
        VersionCheck.objects.update(started_at=timezone.now() - timedelta(days=2))
        self.assertIn("stopped", check_status_errors()[0])


# MARK: Morning report


class MorningReportTests(TestCase):
    def setUp(self):
        enable_version_alerts()
        declare_lan_except_caddy()
        self.sent = use_targets(self)

    def test_section_and_escaping(self):
        check_versions(inventory=server(), client=FakeRegistry())
        check_versions(
            inventory=server(container("evil", "acme/<b>x</b>:1.0")),
            client=FakeRegistry({"acme/web": ["1.0", "1.1"], "acme/<b>x</b>": ["1.0", "2.0"]}),
        )
        analysis = analyse(records=records(record()), compliance=[], errors=[])
        _, text, html = morning_email(analysis, open_updates())
        self.assertIn("== NEW VERSIONS AVAILABLE (2)", text)
        self.assertIn("acme/web:1.0 -> 1.1  [new]", text)
        self.assertIn("New versions available (2)", html)
        self.assertNotIn("<b>x</b>", html)

    def test_run_check_reports_them_once(self):
        check_versions(inventory=server(), client=FakeRegistry())
        check_versions(inventory=server(), client=FakeRegistry({"acme/web": ["1.0", "1.1"]}))
        with (
            mock.patch("app_veltrix.services.checks.load_inventory", return_value=server()),
            mock.patch("app_veltrix.services.checks.read_results", return_value=records(record())),
            mock.patch("app_veltrix.services.checks.check_errors", return_value=[]),
            mock.patch("app_veltrix.services.checks.compliance_report") as compliance,
        ):
            compliance.return_value.violations = []
            compliance.return_value.disabled = []
            run_check(scan_images=False)
        self.assertIsNotNone(ImageUpdate.objects.get().reported_at)
        self.assertIn("acme/web:1.0 -> 1.1", Notification.objects.latest("pk").text)


# MARK: Registry client


def http_error(code, headers):
    message = Message()
    for key, value in headers.items():
        message[key] = value
    return urllib.error.HTTPError("https://x", code, "err", message, io.BytesIO(b""))


class FakeResponse(io.BytesIO):
    def __init__(self, body: bytes, headers: dict[str, str]):
        super().__init__(body)
        self.headers = Message()
        for key, value in headers.items():
            self.headers[key] = value


class RegistryClientTests(SimpleTestCase):
    def test_anonymous_token_then_paged_tags(self):
        challenge = 'Bearer realm="https://auth.example/token",service="reg",scope="repository:library/caddy:pull"'
        responses = [
            http_error(401, {"WWW-Authenticate": challenge}),
            FakeResponse(b'{"token": "t1"}', {}),
            FakeResponse(b'{"tags": ["1"]}', {"Link": '</v2/library/caddy/tags/list?last=1&n=1000>; rel="next"'}),
            FakeResponse(b'{"tags": ["2"]}', {}),
        ]
        seen = []

        def urlopen(request, timeout):
            seen.append(request)
            response = responses.pop(0)
            if isinstance(response, Exception):
                raise response
            return response

        with mock.patch("app_veltrix.services.registry.urllib.request.urlopen", urlopen):
            tags = RegistryClient().tags(parse_reference("caddy:1"))
        self.assertEqual(tags, ["1", "2"])
        self.assertIn("scope=repository%3Alibrary%2Fcaddy%3Apull", seen[1].full_url)
        self.assertEqual(seen[2].get_header("Authorization"), "Bearer t1")
        self.assertEqual(seen[3].full_url, "https://registry-1.docker.io/v2/library/caddy/tags/list?last=1&n=1000")

    def test_digest_header_is_case_insensitive(self):
        response = FakeResponse(b"", {"docker-content-digest": "sha256:abc"})
        with mock.patch("app_veltrix.services.registry.urllib.request.urlopen", return_value=response):
            self.assertEqual(RegistryClient().digest(parse_reference("ghcr.io/a/b:latest")), "sha256:abc")

    def test_rate_limit_and_bad_realm(self):
        with (
            mock.patch("app_veltrix.services.registry.urllib.request.urlopen", side_effect=http_error(429, {})),
            self.assertRaisesMessage(RegistryError, "too many requests"),
        ):
            RegistryClient().tags(parse_reference("caddy:1"))
        bad = http_error(401, {"WWW-Authenticate": 'Bearer realm="http://evil/token"'})
        with (
            mock.patch("app_veltrix.services.registry.urllib.request.urlopen", side_effect=bad),
            self.assertRaisesMessage(RegistryError, "invalid"),
        ):
            RegistryClient().tags(parse_reference("caddy:1"))
