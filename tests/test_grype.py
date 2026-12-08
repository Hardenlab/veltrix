"""Reading Grype's results: what is reported, merging packages, errors of the nightly steps."""

import json
import os
import tempfile
import time
from datetime import UTC, datetime
from pathlib import Path

from django.test import SimpleTestCase

from app_veltrix.enums import ExposureLevel, Severity
from app_veltrix.models import SiteConfig
from app_veltrix.schemas import SbomEntry, SbomIndex, Usage
from app_veltrix.services.grype import read_results, result_errors, run_grype
from app_veltrix.services.labels import Component
from app_veltrix.services.sbom_adjust import Adjustment
from app_veltrix.services.vulnerabilities import check_errors
from tests.veltrix_data import grype_match, inventory, sbom_index, write_results

HEX = "b" * 64
NOW = datetime.now(UTC)


def entry(image="ghcr.io/acme/web:2.0") -> SbomEntry:
    return SbomEntry(image=image, guests=["ct101"], created_at=NOW)


class ReadResultsTests(SimpleTestCase):
    def setUp(self):
        self.dir = Path(tempfile.mkdtemp())
        self.index = {HEX: entry()}
        self.config = SiteConfig()
        used = Usage(
            guest="ct101",
            guest_name="docker",
            container="web",
            state="running",
            exposure="LAN only",
            level=ExposureLevel.LAN,
        )
        self.usage = {HEX: [used]}

    def read(self, matches):
        write_results(self.dir, HEX, matches)
        return read_results(results_dir=self.dir, sbom_index=self.index, usage=self.usage, config=self.config)

    def test_filter(self):
        found = self.read(
            [
                grype_match("CVE-1", "High"),
                grype_match("CVE-2", "Critical"),
                grype_match("CVE-3", "Medium"),
                grype_match("CVE-4", "Critical", fix_state="not-fixed"),
                grype_match("CVE-5", "Low", fix_state="not-fixed", kev=True),
            ]
        )
        self.assertEqual(sorted(cve for _, cve in found), ["CVE-1", "CVE-2", "CVE-5"])
        self.assertEqual({image for image, _ in found}, {"ghcr.io/acme/web"})

    def test_configured_criterion(self):
        matches = [
            grype_match("CVE-1", "High"),
            grype_match("CVE-3", "Medium"),
            grype_match("CVE-4", "Critical", fix_state="not-fixed"),
            grype_match("CVE-5", "Low", fix_state="not-fixed", kev=True),
        ]
        self.config = SiteConfig(report_min_severity="medium", report_fixed_only=False, report_kev=False)
        self.assertEqual(sorted(cve for _, cve in self.read(matches)), ["CVE-1", "CVE-3", "CVE-4"])

    def test_same_cve_in_several_packages_is_one_record(self):
        found = self.read(
            [
                grype_match("CVE-1", "High", package="liba", epss=0.2),
                grype_match("CVE-1", "Critical", package="libb", epss=0.5, kev=True),
                grype_match("CVE-1", "Critical", package="libb", epss=0.5, kev=True),
            ]
        )
        r = found[("ghcr.io/acme/web", "CVE-1")]
        self.assertEqual([p.name for p in r.packages], ["liba", "libb"])
        self.assertEqual(r.severity, Severity.CRITICAL)
        self.assertEqual(r.epss, 0.5)
        self.assertEqual(len(r.kev), 1)

    def test_results_of_unknown_images_are_ignored(self):
        write_results(self.dir, "c" * 64, [grype_match("CVE-1")])
        found = read_results(results_dir=self.dir, sbom_index=self.index, usage=self.usage, config=self.config)
        self.assertEqual(found, {})

    def test_pinned_digest_is_not_part_of_the_image_name(self):
        self.index = {HEX: entry("ghcr.io/acme/web:2.0@sha256:" + "d" * 64)}
        found = self.read([grype_match("CVE-1", "High")])
        self.assertEqual(list(found), [("ghcr.io/acme/web", "CVE-1")])
        self.assertEqual(found[("ghcr.io/acme/web", "CVE-1")].tag, "ghcr.io/acme/web:2.0")

    def test_images_no_container_uses_are_ignored(self):
        self.usage = {}
        self.assertEqual(self.read([grype_match("CVE-1", "Critical")]), {})


class CheckErrorsTests(SimpleTestCase):
    def test_fresh_results_have_no_errors(self):
        folder = Path(tempfile.mkdtemp())
        write_results(folder, HEX, [])
        inv = inventory()
        inv.sboms = SbomIndex.model_validate(sbom_index())
        self.assertEqual(check_errors(inventory=inv, results_dir=folder), [])

    def test_stale_or_missing_steps_are_errors(self):
        folder = Path(tempfile.mkdtemp())
        inv = inventory()
        inv.sboms = SbomIndex.model_validate(
            {**sbom_index(generated=time.time() - 30 * 3600), "errors": ["SBOM x: err"]}
        )
        errors = check_errors(inventory=inv, results_dir=folder)
        self.assertEqual(len(errors), 3, errors)
        write_results(folder, HEX, [])
        old = time.time() - 30 * 3600
        os.utime(folder / f"{HEX}.json", (old, old))
        self.assertIn("older than", check_errors(inventory=inv, results_dir=folder)[-1])


FAKE_GRYPE = """#!/usr/bin/env python3
import json, sys
args = sys.argv[1:]
if args[:2] == ["db", "update"]:
    sys.exit(0)
if "broken" in args[0]:
    sys.stderr.write("cannot read SBOM")
    sys.exit(1)
out = args[args.index("--file") + 1]
sbom = json.load(open(args[0].removeprefix("sbom:")))
json.dump({"matches": [], "seen": sbom}, open(out, "w"))
"""


class RunGrypeTests(SimpleTestCase):
    def test_results_are_swapped_whole_and_errors_saved(self):
        root = Path(tempfile.mkdtemp())
        binary = root / "grype"
        binary.write_text(FAKE_GRYPE)
        binary.chmod(0o755)
        sboms = root / "sboms"
        sboms.mkdir()
        for name in (HEX, "broken", "index"):
            (sboms / f"{name}.json").write_text("{}")
        work = root / "work"
        write_results(work / "results", "d" * 64, [])  # a previous run, to be replaced

        with self.settings(GRYPE_BIN=str(binary)):
            errors = run_grype(sbom_dir=sboms, work_dir=work)

        self.assertEqual(len(errors), 1)
        self.assertIn("cannot read SBOM", errors[0])
        self.assertEqual(sorted(p.name for p in (work / "results").iterdir()), sorted(["errors.json", f"{HEX}.json"]))
        self.assertEqual(result_errors(results_dir=work / "results"), errors)
        self.assertEqual(list((work / "tmp").iterdir()), [])

    def test_sboms_are_adjusted_on_a_copy(self):
        root = Path(tempfile.mkdtemp())
        binary = root / "grype"
        binary.write_text(FAKE_GRYPE)
        binary.chmod(0o755)
        sboms = root / "sboms"
        sboms.mkdir()
        raw = {"distro": {"id": "debian", "versionID": "13"}, "artifacts": []}
        (sboms / f"{HEX}.json").write_text(json.dumps(raw))
        work = root / "work"
        with self.settings(GRYPE_BIN=str(binary)):
            errors = run_grype(
                sbom_dir=sboms,
                work_dir=work,
                adjust={
                    HEX: Adjustment(
                        distro="debian:12",
                        components=(Component("ffmpeg", "n9.1-10-gabc"), Component("node", "v22.11.0")),
                    )
                },
            )
        self.assertEqual(errors, [])
        seen = json.loads((work / "results" / f"{HEX}.json").read_text())["seen"]
        self.assertEqual(seen["distro"]["versionID"], "12")
        self.assertEqual(seen["distro"]["versionCodename"], "bookworm")
        ffmpeg = seen["artifacts"][0]
        self.assertEqual((ffmpeg["name"], ffmpeg["version"]), ("ffmpeg", "9.1"))
        self.assertEqual(ffmpeg["cpes"][0]["cpe"], "cpe:2.3:a:ffmpeg:ffmpeg:9.1:*:*:*:*:*:*:*")
        self.assertEqual(seen["artifacts"][1]["cpes"][0]["cpe"], "cpe:2.3:a:nodejs:node.js:22.11.0:*:*:*:*:*:*:*")
        self.assertEqual(json.loads((sboms / f"{HEX}.json").read_text()), raw)  # the collector's file is untouched
        self.assertEqual(list((work / "tmp").iterdir()), [])


FAKE_GRYPE_DEB = """#!/usr/bin/env python3
import json, sys
args = sys.argv[1:]
if args[:2] == ["db", "update"]:
    sys.exit(0)
out = args[args.index("--file") + 1]
def match(cve, version):
    return {"vulnerability": {"id": cve, "severity": "High", "fix": {"state": "not-fixed", "versions": []}},
            "artifact": {"type": "deb", "name": "libexpat1", "version": version, "upstreams": [{"name": "expat"}]},
            "relatedVulnerabilities": []}
json.dump({"distro": {"name": "debian", "version": "13"},
           "matches": [match("CVE-1", "2.11.0-2"), match("CVE-2", "2.11.0-2")]}, open(out, "w"))
"""


class FixedElsewhereTests(SimpleTestCase):
    def test_packages_rebuilt_from_a_newer_release_lose_the_fixed_findings(self):
        from unittest import mock

        root = Path(tempfile.mkdtemp())
        binary = root / "grype"
        binary.write_text(FAKE_GRYPE_DEB)
        binary.chmod(0o755)
        sboms = root / "sboms"
        sboms.mkdir()
        (sboms / f"{HEX}.json").write_text(json.dumps({"artifacts": []}))
        tracker = {
            "expat": {
                "CVE-1": {
                    "releases": {
                        "sid": {"status": "resolved", "fixed_version": "2.10.0-1"},
                        "trixie": {"status": "open", "repositories": {"trixie": "2.7.1-2"}},
                    }
                },
                "CVE-2": {"releases": {"sid": {"status": "open"}}},
            }
        }
        work = root / "work"
        with (
            self.settings(GRYPE_BIN=str(binary)),
            mock.patch("app_veltrix.services.grype.load_tracker", return_value=tracker) as loader,
        ):
            errors = run_grype(sbom_dir=sboms, work_dir=work)
        self.assertEqual(errors, [])
        loader.assert_called_once()
        left = json.loads((work / "results" / f"{HEX}.json").read_text())["matches"]
        self.assertEqual([m["vulnerability"]["id"] for m in left], ["CVE-2"])

    def test_tracker_unreachable_keeps_the_findings(self):
        from unittest import mock

        root = Path(tempfile.mkdtemp())
        binary = root / "grype"
        binary.write_text(FAKE_GRYPE_DEB)
        binary.chmod(0o755)
        sboms = root / "sboms"
        sboms.mkdir()
        (sboms / f"{HEX}.json").write_text(json.dumps({"artifacts": []}))
        work = root / "work"
        with (
            self.settings(GRYPE_BIN=str(binary)),
            mock.patch("app_veltrix.services.grype.load_tracker", side_effect=OSError("no network")),
        ):
            errors = run_grype(sbom_dir=sboms, work_dir=work)
        self.assertEqual(len(errors), 1)
        self.assertIn("Debian security tracker", errors[0])
        self.assertEqual(len(json.loads((work / "results" / f"{HEX}.json").read_text())["matches"]), 2)
