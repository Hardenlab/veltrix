"""The request channel to the host (a Unix socket served by systemd on the host): answers, failures, the check."""

import socket
import tempfile
import threading
from datetime import timedelta
from pathlib import Path
from unittest import mock

from django.test import TestCase, override_settings
from django.urls import reverse
from django.utils import timezone

from app_veltrix.enums import HostRequestKind, HostRequestStatus, MonitorEventKind, ScanKind
from app_veltrix.models import HostRequest, Scan
from app_veltrix.services.checks import run_check
from app_veltrix.services.host_requests import ask_host
from app_veltrix.services.monitoring import run_monitoring
from tests.page_helpers import VerifiedTestCase
from tests.veltrix_data import inventory, use_targets


class FakeHost:
    """A one-connection Unix socket server that answers like the host's script (or stays silent)."""

    def __init__(self, path: Path, answer: bytes | None):
        self.received = b""
        self.server = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
        self.server.bind(str(path))
        self.server.listen(1)
        self.answer = answer
        self.thread = threading.Thread(target=self._serve, daemon=True)
        self.thread.start()

    def _serve(self):
        conn, _ = self.server.accept()
        with conn:
            self.received = conn.recv(100)
            if self.answer is None:
                conn.recv(100)  # silent until the client gives up
            else:
                conn.sendall(self.answer)

    def close(self):
        self.thread.join(timeout=5)
        self.server.close()


class AskHostTests(TestCase):
    def setUp(self):
        self.dir = tempfile.TemporaryDirectory()
        self.sock = Path(self.dir.name) / "richieste.sock"
        self.settings = override_settings(HOST_SOCKET=self.sock, HOST_REQUEST_TIMEOUT=1)
        self.settings.enable()

    def tearDown(self):
        self.settings.disable()
        self.dir.cleanup()

    def ask(self, answer: bytes | None) -> tuple[HostRequest, bytes]:
        host = FakeHost(self.sock, answer)
        request = ask_host(HostRequestKind.SBOM)
        host.close()
        return request, host.received

    def test_ok(self):
        request, received = self.ask(b"syft 1.57.2\nok 13 SBOM create\n")
        self.assertEqual(received, b"sbom\n")
        self.assertEqual(request.status, HostRequestStatus.DONE)
        self.assertEqual(request.result, "syft 1.57.2\nok 13 SBOM create")
        self.assertIsNotNone(request.finished_at)

    def test_error_answer(self):
        request, _ = self.ask(b"error veltrix-sbom failed\n")
        self.assertEqual((request.status, request.result), (HostRequestStatus.FAILED, "error veltrix-sbom failed"))

    def test_no_answer(self):
        request, _ = self.ask(b"")
        self.assertEqual((request.status, request.result), (HostRequestStatus.FAILED, "no answer from the host"))

    def test_timeout(self):
        request, _ = self.ask(None)
        self.assertEqual(request.status, HostRequestStatus.FAILED)
        self.assertIn("within 1 seconds", request.result)

    def test_missing_socket(self):
        request = ask_host(HostRequestKind.SBOM)
        self.assertEqual(request.status, HostRequestStatus.FAILED)
        self.assertTrue(request.result.startswith("host not reachable"))


class RunCheckWithSbomsTests(TestCase):
    def setUp(self):
        self.dir = tempfile.TemporaryDirectory()
        root = Path(self.dir.name)
        (root / "grype" / "results").mkdir(parents=True)
        (root / "inventario").mkdir()
        self.settings = override_settings(GRYPE_DIR=root / "grype", INVENTORY_DIR=root / "inventario")
        self.settings.enable()

    def tearDown(self):
        self.settings.disable()
        self.dir.cleanup()

    def check(self, status: HostRequestStatus, result: str):
        request = HostRequest(kind=HostRequestKind.SBOM, status=status, result=result)
        with (
            mock.patch("app_veltrix.services.checks.ask_host", return_value=request) as ask,
            mock.patch("app_veltrix.services.checks.run_grype"),
        ):
            run_check(rebuild_sboms=True, send=False)
        ask.assert_called_once_with(HostRequestKind.SBOM, user=None)
        return Scan.objects.get()

    def test_failed_sboms_are_an_error_of_the_check(self):
        scan = self.check(HostRequestStatus.FAILED, "syft error")
        self.assertIn("SBOMs not redone by the host: syft error", scan.errors)

    def test_done_sboms_add_no_error(self):
        scan = self.check(HostRequestStatus.DONE, "ok 13 SBOM")
        self.assertFalse([e for e in scan.errors if "SBOMs not redone" in e])


class RunCheckViewTests(VerifiedTestCase):
    def test_form_passes_the_options_to_the_task(self):
        with mock.patch("app_veltrix.views.scans.manual_check_task") as task:
            self.client.post(reverse("veltrix:scan-run"), {"rebuild_sboms": "on", "send": "on"})
        task.delay.assert_called_once_with(rebuild_sboms=True, scan_images=False, send=True, user_id=self.user.pk)


class CheckOverdueTests(TestCase):
    def setUp(self):
        self.sent = use_targets(self)

    def test_missing_nightly_check_is_reported_once_then_recovery(self):
        run_monitoring(inventory=inventory())
        scan = Scan.objects.create(kind=ScanKind.NIGHTLY)
        Scan.objects.filter(pk=scan.pk).update(started_at=timezone.now() - timedelta(hours=27))
        self.assertEqual([e.kind for e in run_monitoring(inventory=inventory())], [MonitorEventKind.CHECK_OVERDUE])
        self.assertIn("Nightly vulnerability check", self.sent[-1].title)
        self.assertEqual(run_monitoring(inventory=inventory()), [])
        Scan.objects.create(kind=ScanKind.NIGHTLY)
        self.assertEqual([e.kind for e in run_monitoring(inventory=inventory())], [MonitorEventKind.CHECK_BACK])

    def test_nothing_before_the_first_nightly_check(self):
        run_monitoring(inventory=inventory())
        self.assertEqual(run_monitoring(inventory=inventory()), [])
