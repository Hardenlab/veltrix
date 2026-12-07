from django.test import SimpleTestCase

from app_veltrix.services.labels import Component, Labels, valid_prefix


class LabelTests(SimpleTestCase):
    def test_fixed_keys_under_each_prefix(self):
        labels = Labels(
            {
                "org.example.sbom.distro": "debian:12",
                "veltrix.sbom.add": "ffmpeg 9.1, Node 22.11.0, broken",
                "org.opencontainers.image.base.name": "docker.io/library/caddy:2",
            },
            ["veltrix", "org.example"],
        )
        self.assertEqual(labels.distro, "debian:12")
        self.assertEqual(labels.components, [Component("ffmpeg", "9.1"), Component("node", "22.11.0")])
        self.assertEqual(labels.base_image, "docker.io/library/caddy:2")
        self.assertFalse(labels.ignored)

    def test_older_names_still_read(self):
        labels = Labels(
            {"org.example.ffmpeg": "n9.1-10-gabc", "org.example.grype-distro": "debian:12"}, ["org.example"]
        )
        self.assertEqual((labels.components, labels.distro), ([Component("ffmpeg", "n9.1-10-gabc")], "debian:12"))

    def test_other_prefixes_are_not_read(self):
        self.assertFalse(Labels({"other.ignore": "1"}, ["veltrix"]).ignored)
        self.assertTrue(Labels({"veltrix.ignore": ""}, ["veltrix"]).ignored)

    def test_valid_prefix(self):
        self.assertTrue(valid_prefix("org.example"))
        for bad in ("", "Org", "a..b", "a b", ".a"):
            self.assertFalse(valid_prefix(bad), bad)
