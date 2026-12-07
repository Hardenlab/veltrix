"""Deploy rules: turned on/off, renamed and tuned by configuration; exceptions from the database or a label."""

import json
import tempfile
from datetime import timedelta
from pathlib import Path

from django.test import TestCase
from django.utils import timezone

from app_veltrix.enums import ExposureLevel
from app_veltrix.models import ComplianceException, ComplianceRule, ExposureDeclaration, SiteConfig
from app_veltrix.services.compliance import compliance_report
from app_veltrix.services.inventory import load_inventory
from tests.veltrix_data import container, guest, inventory, inventory_file, key_exchange

COMPOSE = {"com.docker.compose.project.config_files": "/opt/x/compose.yaml"}
BAD = {
    "image": "acme/web:latest",
    "labels": {},
    "memory_swap_limit": 0,
    "healthcheck": False,
    "privileged": True,
    "restart_policy": "no",
    "mounts": [{"type": "bind", "source": "/var/run/docker.sock", "target": "/s"}],
}


class ComplianceTests(TestCase):
    def report(self, containers):
        return compliance_report(inventory=inventory(containers))

    def rules_of(self, report):
        return [v.split(": ")[1].split()[0] for v in report.violations]

    def test_compliant_container(self):
        self.assertEqual(self.report([container()]).violations, [])

    def test_violations_by_rule(self):
        rules = self.rules_of(self.report([container(**BAD)]))
        self.assertEqual(rules, ["compose", "tag", "memory", "healthcheck", "privileges", "restart"])

    def test_disabled_rules_and_params(self):
        ComplianceRule.objects.create(key="healthcheck", enabled=False)
        ComplianceRule.objects.create(key="restart-policy", params={"allowed": ["no"]})
        report = self.report([container(**BAD)])
        rules = self.rules_of(report)
        self.assertEqual(rules, ["compose", "tag", "memory", "privileges"])
        self.assertEqual(len(report.disabled), 1)
        self.assertIn("Health check", report.disabled[0])

    def test_require_digest(self):
        ComplianceRule.objects.create(key="pinned-tag", params={"require_digest": True})
        self.assertEqual(self.rules_of(self.report([container()])), ["tag"])
        pinned = container(image="acme/web:1.0@sha256:" + "b" * 64)
        self.assertEqual(self.report([pinned]).violations, [])

    def test_image_pinned_by_digest(self):
        pinned = container(image="ghcr.io/acme/redis:8.12-20261205@sha256:" + "b" * 64)
        self.assertEqual(self.report([pinned]).violations, [])
        c = inventory([pinned]).guests[0].containers[0]
        self.assertEqual(c.image, "ghcr.io/acme/redis:8.12-20261205")
        self.assertEqual(c.pinned_digest, "sha256:" + "b" * 64)

    def test_image_by_digest_only_stays_as_is(self):
        c = inventory([container(image="acme/web@sha256:" + "c" * 64)]).guests[0].containers[0]
        self.assertEqual(c.image, "acme/web@sha256:" + "c" * 64)
        self.assertIsNone(c.pinned_digest)

    def test_exceptions_from_label_and_database(self):
        SiteConfig.objects.update_or_create(pk=1, defaults={"label_prefixes": ["veltrix", "org.example"]})
        by_code = container(
            name="a", image="acme/a:latest", labels={**COMPOSE, "veltrix.exception.pinned-tag": "wanted"}
        )
        by_key = container(
            name="b", image="acme/b:latest", labels={**COMPOSE, "org.example.exception.pinned-tag": "wanted"}
        )
        listed = container(name="job-x", healthcheck=False)
        other = container(name="job-main", healthcheck=False)
        ComplianceException.objects.create(guest="ct101", container="job-x", rules=["healthcheck"], reason="elsewhere")
        report = self.report([by_code, by_key, listed, other])
        self.assertEqual(report.violations, ["ct101/job-main: healthcheck no healthcheck"])
        self.assertEqual(report.waived, 3)

    def test_exception_for_a_whole_guest_and_by_compose_service(self):
        compose = {**COMPOSE, "com.docker.compose.project": "app", "com.docker.compose.service": "worker"}
        ComplianceException.objects.create(guest="ct101", container="app/worker", rules=["healthcheck"], reason="x")
        recreated = container(name="app-worker-7", healthcheck=False, labels=compose)
        self.assertEqual(self.report([recreated]).violations, [])
        ComplianceException.objects.create(guest="ct101", rules=["pinned-tag"], reason="lab guest")
        self.assertEqual(self.report([container(name="any", image="x:latest")]).violations, [])

    def test_ignored_containers_are_left_out(self):
        ComplianceException.objects.create(guest="ct101", container="scan", ignore=True, reason="one-off scanner")
        report = self.report([container(name="scan", image="x:latest"), container(healthcheck=False)])
        self.assertEqual(self.rules_of(report), ["healthcheck"])
        self.assertNotIn("scan", "\n".join(report.lines))

    def test_expired_and_revoked_exceptions_stop_applying(self):
        yesterday = timezone.localdate() - timedelta(days=1)
        ComplianceException.objects.create(
            guest="ct101", container="web", rules=["healthcheck"], reason="x", expires_on=yesterday
        )
        ComplianceException.objects.create(
            guest="ct101", container="web", rules=["healthcheck"], reason="x", revoked_at=timezone.now()
        )
        self.assertEqual(self.rules_of(self.report([container(healthcheck=False)])), ["healthcheck"])

    def test_exception_limited_to_a_guest(self):
        ComplianceException.objects.create(guest="ct999", container="web", rules=["healthcheck"], reason="x")
        self.assertEqual(self.rules_of(self.report([container(healthcheck=False)])), ["healthcheck"])

    def test_temporary_containers_are_skipped(self):
        temp = container(name="scan", image="x:latest", labels={"veltrix.ignore": ""})
        self.assertEqual(self.report([temp]).violations, [])


def published(port):
    return {"container_port": port, "protocol": "tcp", "host_ip": None, "host_port": str(port)}


class KeyExchangeRuleTests(TestCase):
    """pq-key-exchange: classic TLS is a violation where the internet reaches, a warning on the local network."""

    def report(self, measures, ports=(443,), ssh=None, level=None):
        if level is not None:
            ExposureDeclaration.objects.create(guest="ct101", level=level, reason="test")
        data = inventory_file([guest(containers=[container(ports=[published(p) for p in ports])])])
        data["key_exchange"] = measures + ([ssh] if ssh else [])
        root = Path(tempfile.mkdtemp())
        (root / "inventory.json").write_text(json.dumps(data))
        return compliance_report(inventory=load_inventory(root=root))

    def test_post_quantum_passes(self):
        report = self.report([key_exchange()])
        self.assertEqual(report.violations, [])
        self.assertFalse([line for line in report.lines if "post-quantum" in line])

    def test_classic_on_the_internet_is_a_violation(self):
        report = self.report([key_exchange(8971, "classic", "X25519")])
        self.assertEqual(report.violations, ["ct101/web: post-quantum 8971: X25519, classic only"])
        self.assertTrue(any(line.strip().startswith("→ update the image") for line in report.lines))

    def test_classic_on_the_lan_is_a_warning(self):
        report = self.report([key_exchange(8971, "classic", "X25519")], level=ExposureLevel.LAN)
        self.assertEqual(report.violations, [])
        self.assertTrue(any("WARNING" in line and "X25519, classic only" in line for line in report.lines))
        ComplianceRule.objects.create(key="pq-key-exchange", params={"warn_lan": False})
        report = self.report([key_exchange(8971, "classic", "X25519")])
        self.assertFalse(any("classic only" in line for line in report.lines))

    def test_unmeasurable_ports_are_never_judged_classic(self):
        measures = [key_exchange(80, "no-tls", "not TLS"), key_exchange(9000, "unreachable", "no answer")]
        self.assertEqual(self.report(measures, ports=(80, 9000)).violations, [])
        name = self.report([key_exchange(8443, "needs-name", "answers only to a name")], ports=(8443,))
        self.assertEqual(name.violations, [])
        self.assertTrue(any("WARNING" in line and "server name" in line for line in name.lines))

    def test_not_measured(self):
        report = self.report([], ports=())
        self.assertEqual(report.violations, [])
        unmeasured = self.report([])  # a published port the collector hasn't measured: said, on the safe side
        self.assertTrue(any("WARNING" in line and "not measured yet" in line for line in unmeasured.lines))

    def test_ssh_of_the_guest(self):
        classic = key_exchange(22, "classic", "curve25519-sha256", container=None)
        report = self.report([key_exchange()], ssh=classic)
        self.assertIn("   ssh 22      WARNING   curve25519-sha256, classic only", report.lines)
        self.assertEqual(report.violations, [])
        pq = key_exchange(22, "post-quantum", "mlkem768x25519-sha256", container=None)
        self.assertFalse(any(line.startswith("   ssh") for line in self.report([key_exchange()], ssh=pq).lines))

    def test_inventory_without_measures_says_so(self):
        report = compliance_report(inventory=inventory([container()]))
        self.assertTrue(any("Key exchange not measured" in line for line in report.lines))
