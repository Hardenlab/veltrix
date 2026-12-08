"""Native files nothing identifies: kept from the collector's coverage files, shown with their services, mailed once."""

import json
import tempfile
from datetime import date
from pathlib import Path

from django.test import TestCase, override_settings
from django.urls import reverse

from app_veltrix.models import UnidentifiedFile
from app_veltrix.schemas import Inventory, SbomIndex
from app_veltrix.services.reports import morning_email
from app_veltrix.services.unidentified import by_service, sync
from app_veltrix.services.vulnerabilities import analyse
from tests.page_helpers import VerifiedTestCase
from tests.veltrix_data import container, guest, inventory_file, record, records, sbom_index

HEX_WEB = "a" * 64
HEX_DB = "b" * 64


def write_coverage(root: Path, hex_id: str, image: str, files: list[dict]) -> None:
    (root / "coverage").mkdir(parents=True, exist_ok=True)
    document = {"format": "veltrix-coverage", "version": 1, "image": image, "native_files": 100, "unidentified": files}
    (root / "coverage" / f"{hex_id}.json").write_text(json.dumps(document))


def make_inventory(unidentified: dict[str, int | None]) -> Inventory:
    """Two images in use, acme/web (HEX_WEB) and acme/db (HEX_DB); `unidentified` per image id."""
    index = sbom_index({HEX_WEB: "acme/web:1.0", HEX_DB: "acme/db:2.0"})
    for hex_id, n in unidentified.items():
        index["images"][hex_id]["unidentified"] = n
        index["images"][hex_id]["sbom_enrich_version"] = "0.3.0" if n is not None else None
    data = inventory_file(
        guests=[
            guest(
                containers=[
                    container("web", image="acme/web:1.0", image_id=f"sha256:{HEX_WEB}"),
                    container("db", image="acme/db:2.0", image_id=f"sha256:{HEX_DB}"),
                ]
            )
        ]
    )
    inv = Inventory.model_validate(data)
    inv.sboms = SbomIndex.model_validate(index)
    return inv


class SyncTests(TestCase):
    def setUp(self):
        self.root = Path(tempfile.mkdtemp())

    def test_new_kept_removed(self):
        write_coverage(
            self.root,
            HEX_WEB,
            "acme/web:1.0",
            [{"path": "/opt/x/libfoo.so"}, {"path": "/p/numpy.libs/libq.so", "package": "numpy"}],
        )
        inv = make_inventory({HEX_WEB: 2, HEX_DB: None})
        result = sync(inventory=inv, today=date(2026, 12, 8), root=self.root)
        self.assertEqual(sorted(u.path for u in result.new), ["/opt/x/libfoo.so", "/p/numpy.libs/libq.so"])
        self.assertEqual(UnidentifiedFile.objects.get(path="/p/numpy.libs/libq.so").package, "numpy")
        self.assertEqual(result.errors, [])

        # next day: one file gone, nothing new; the first one keeps its first day
        write_coverage(self.root, HEX_WEB, "acme/web:1.0", [{"path": "/opt/x/libfoo.so"}])
        result = sync(inventory=make_inventory({HEX_WEB: 1, HEX_DB: None}), today=date(2026, 12, 9), root=self.root)
        self.assertEqual(result.new, [])
        row = UnidentifiedFile.objects.get()
        self.assertEqual(
            (row.path, row.first_seen, row.last_seen), ("/opt/x/libfoo.so", date(2026, 12, 8), date(2026, 12, 9))
        )

    def test_image_without_coverage_keeps_its_rows(self):
        UnidentifiedFile.objects.create(
            image="acme/db", path="/x", first_seen=date(2026, 1, 1), last_seen=date(2026, 1, 1)
        )
        sync(inventory=make_inventory({HEX_WEB: None, HEX_DB: None}), root=self.root)
        self.assertTrue(UnidentifiedFile.objects.filter(image="acme/db").exists())

    def test_image_no_longer_in_use_loses_its_rows(self):
        UnidentifiedFile.objects.create(
            image="acme/old", path="/x", first_seen=date(2026, 1, 1), last_seen=date(2026, 1, 1)
        )
        sync(inventory=make_inventory({HEX_WEB: None, HEX_DB: None}), root=self.root)
        self.assertFalse(UnidentifiedFile.objects.filter(image="acme/old").exists())

    def test_missing_coverage_is_an_error(self):
        result = sync(inventory=make_inventory({HEX_WEB: 3, HEX_DB: None}), root=self.root)
        self.assertEqual(len(result.errors), 1)

    def test_by_service(self):
        write_coverage(self.root, HEX_WEB, "acme/web:1.0", [{"path": "/opt/x/libfoo.so"}])
        inv = make_inventory({HEX_WEB: 1, HEX_DB: None})
        sync(inventory=inv, root=self.root)
        [group] = by_service(inventory=inv)
        self.assertEqual(group.image, "acme/web")
        self.assertEqual([u.container for u in group.services], ["web"])
        self.assertEqual([f.path for f in group.files], ["/opt/x/libfoo.so"])


class EmailTests(TestCase):
    def test_new_files_in_the_morning_email(self):
        analysis = analyse(records=records(record()), compliance=[], errors=[])
        row = UnidentifiedFile.objects.create(
            image="acme/web", path="/opt/x/libfoo.so", package="numpy", first_seen=date.today(), last_seen=date.today()
        )
        analysis.unidentified_new, analysis.unidentified_total = [row], 1
        _subject, text, html = morning_email(analysis)
        self.assertIn("NATIVE FILES NOT IDENTIFIED: 1, 1 new", text)
        self.assertIn("acme/web  /opt/x/libfoo.so", text)
        self.assertIn("/opt/x/libfoo.so", html)
        self.assertTrue(analysis.should_send)


class PageTests(VerifiedTestCase):
    def test_page(self):
        root = Path(tempfile.mkdtemp())
        UnidentifiedFile.objects.create(
            image="acme/web", path="/opt/x/<b>libfoo.so", first_seen=date(2026, 12, 8), last_seen=date(2026, 12, 8)
        )
        with override_settings(INVENTORY_DIR=root):
            response = self.client.get(reverse("veltrix:unidentified"))
        self.assertEqual(response.status_code, 200)
        self.assertContains(response, "/opt/x/&lt;b&gt;libfoo.so")  # escaped
        response = self.client.get(reverse("home"))
        self.assertContains(response, reverse("veltrix:unidentified"))
