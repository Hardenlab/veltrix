"""Reading the collector's files: format v1, unknown formats and schema errors become readable errors."""

import json
import tempfile
from pathlib import Path

from django.test import SimpleTestCase

from app_veltrix.services.inventory import load_inventory
from tests.veltrix_data import container, guest, inventory_file, key_exchange, sbom_index


class LoadInventoryTests(SimpleTestCase):
    def setUp(self):
        self.root = Path(tempfile.mkdtemp())
        (self.root / "sboms").mkdir()

    def write(self, inventory=None, index=None):
        if inventory is not None:
            (self.root / "inventory.json").write_text(json.dumps(inventory))
        if index is not None:
            (self.root / "sboms" / "index.json").write_text(json.dumps(index))

    def test_reads_both_files(self):
        pinned = container(image="acme/web:1.0@sha256:" + "b" * 64)
        self.write(inventory_file([guest(containers=[pinned])]), sbom_index({"a" * 64: "acme/web:1.0"}))
        inv = load_inventory(root=self.root)
        self.assertEqual(inv.errors, [])
        self.assertEqual(inv.collector.provider, "proxmox")
        ((g, c),) = inv.containers()
        self.assertEqual(
            (g.id, c.name, c.image, c.pinned_digest), ("ct101", "web", "acme/web:1.0", "sha256:" + "b" * 64)
        )
        self.assertEqual(list(inv.sbom_index), ["a" * 64])

    def test_key_exchange_goes_to_its_guest_and_container(self):
        data = inventory_file([guest(containers=[container(name="web"), container(name="db")])])
        ssh = key_exchange(22, "post-quantum", "mlkem768x25519-sha256", container=None)
        data["key_exchange"] = [key_exchange(), ssh, key_exchange(container="gone"), key_exchange(guest_id="ct999")]
        self.write(data, sbom_index())
        inv = load_inventory(root=self.root)
        self.assertEqual(inv.errors, [])
        (g,) = inv.guests
        self.assertEqual(g.ssh.detail, "mlkem768x25519-sha256")
        self.assertEqual([m.port for m in g.containers[0].key_exchange], [443])
        self.assertEqual(g.containers[1].key_exchange, [])
        self.assertEqual(len(inv.key_exchange), 4)
        self.assertNotIn("key_exchange", g.containers[0].model_dump())  # derived, never written back

    def test_missing_files(self):
        inv = load_inventory(root=self.root)
        self.assertEqual(inv.errors, ["inventory: inventory.json is missing", "inventory: sboms/index.json is missing"])
        self.assertIsNone(inv.collected_at)
        self.assertEqual(inv.guests, [])

    def test_unknown_format_or_version_is_refused(self):
        self.write({**inventory_file(), "version": 2}, {"guest.json": []})
        errors = load_inventory(root=self.root).errors
        self.assertIn("veltrix-inventory 2", errors[0])
        self.assertIn("doesn't know", errors[1])

    def test_schema_errors_name_the_place(self):
        broken = inventory_file([guest(containers=[{**container(), "secret_env": "x"}])])
        self.write(broken, sbom_index())
        inv = load_inventory(root=self.root)
        self.assertEqual(len(inv.errors), 1)
        self.assertIn("guests.0.containers.0.secret_env", inv.errors[0])
        self.assertIsNotNone(inv.sboms)

    def test_not_json(self):
        (self.root / "inventory.json").write_text("{")
        self.assertIn("unreadable", load_inventory(root=self.root).errors[0])
