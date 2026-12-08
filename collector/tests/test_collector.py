"""The collector, against a fake host: what it writes, what it keeps, what it never exports.

Run: python3 -m unittest discover -s collector/tests -t collector   (from the repository root)
With jsonschema installed, the files written are also checked against schema/.
"""

import json
import socket
import tempfile
import unittest
from datetime import UTC, datetime, timedelta
from pathlib import Path

from tests.fakes import IMAGE_A, IMAGE_B, FakeDocker, image, inspect
from veltrix_collector import config as config_module
from veltrix_collector import key_exchange as kex
from veltrix_collector.config import Config, ProxmoxConfig
from veltrix_collector.inventory import collect
from veltrix_collector.providers.base import Guest, Provider
from veltrix_collector.providers.host import HostProvider
from veltrix_collector.providers.proxmox import ProxmoxProvider
from veltrix_collector.requests import answer
from veltrix_collector.runtimes import docker
from veltrix_collector.sbom import images_in_use, make_sboms, syft_command
from veltrix_collector.util import CommandError

SCHEMA = Path(__file__).resolve().parents[2] / "schema"
try:
    import jsonschema
except ImportError:  # the collector itself needs only the standard library
    jsonschema = None


def check_schema(test, data, name):
    if jsonschema is None:
        return
    schema = json.loads((SCHEMA / name).read_text())
    errors = list(jsonschema.Draft202012Validator(schema).iter_errors(data))
    test.assertEqual(errors, [], [e.message for e in errors[:3]])


class OneGuest(Provider):
    """A provider with one guest whose commands a FakeDocker answers."""

    name = "host"

    def __init__(self, fake, guest_id="host", enter=True):
        super().__init__(fake)
        self.fake, self.present = fake, True
        self.guest = Guest(id=guest_id, name="box", kind="host", state="running", enter=enter)

    def guests(self):
        return [self.guest] if self.present else []

    def exec(self, guest, cmd, timeout=60):
        return self.fake(cmd, timeout=timeout)

    def save_image(self, guest, image_id, out, timeout):
        self.fake(["docker", "save", image_id], timeout=timeout, stdout=out)


# MARK: Docker


class DockerTests(unittest.TestCase):
    def test_only_the_facts_leave_the_guest(self):
        c = docker.container(inspect("web"), {IMAGE_A: image()})
        text = json.dumps(c)
        self.assertNotIn("hunter2", text)
        self.assertNotIn("--secret", text)
        self.assertNotIn("app.api_token", c["labels"])  # a label name that suggests a secret
        self.assertEqual(c["labels"]["veltrix.branch"], "1")
        self.assertEqual(c["repo_digest"], f"nginx@sha256:{'d' * 64}")  # its own repository, not the first
        self.assertEqual(
            c["ports"],
            [
                {"container_port": 53, "protocol": "udp", "host_ip": "127.0.0.1", "host_port": "53"},
                {"container_port": 80, "protocol": "tcp", "host_ip": None, "host_port": "8080"},
            ],
        )
        self.assertEqual(
            c["mounts"][0], {"type": "volume", "source": "web_data", "target": "/data", "read_write": True}
        )
        self.assertEqual((c["healthcheck"], c["health"], c["memory_limit"]), (True, "healthy", 268435456))
        self.assertEqual(c["devices"], ["/dev/dri"])

    def test_disabled_healthcheck_and_missing_image(self):
        raw = inspect("db", image_id=IMAGE_B)
        raw["Config"]["Healthcheck"] = {"Test": ["NONE"]}
        c = docker.container(raw, {})
        self.assertFalse(c["healthcheck"])
        self.assertTrue(c["image_missing"])
        self.assertIsNone(c["repo_digest"])


# MARK: Inventory


class InventoryTests(unittest.TestCase):
    def setUp(self):
        self.out = Path(tempfile.mkdtemp())
        self.fake = FakeDocker(
            [inspect("web"), inspect("db", image_id=IMAGE_B, image="postgres:18")], {IMAGE_A: image()}
        )
        self.provider = OneGuest(self.fake)

    def test_round_writes_the_format(self):
        data = collect(self.provider, self.out)
        self.assertEqual(json.loads((self.out / "inventory.json").read_text()), data)
        check_schema(self, data, "inventory-v1.json")
        guest = data["guests"][0]
        self.assertEqual((guest["runtime"], guest["inspected"]), ("docker", True))
        self.assertEqual([c["name"] for c in guest["containers"]], ["db", "web"])
        self.assertEqual(data["errors"], [])  # db's image missing once: a deploy in progress

    def test_image_still_missing_next_round_is_an_error(self):
        collect(self.provider, self.out)
        data = collect(self.provider, self.out)
        self.assertEqual(len(data["errors"]), 1)
        self.assertIn("container db uses an image that no longer exists", data["errors"][0])

    def test_unreadable_guest_keeps_its_last_known_containers(self):
        first = collect(self.provider, self.out)
        self.fake.fail = True
        data = collect(self.provider, self.out)
        guest = data["guests"][0]
        self.assertFalse(guest["inspected"])
        self.assertEqual(guest["containers"], first["guests"][0]["containers"])
        self.assertEqual(guest["containers_at"], first["guests"][0]["containers_at"])
        self.assertIn("host containers: guest unreachable", data["errors"])
        check_schema(self, data, "inventory-v1.json")

    def test_a_guest_without_docker(self):
        self.fake.present = False
        guest = collect(self.provider, self.out)["guests"][0]
        self.assertEqual((guest["runtime"], guest["inspected"], guest["containers"]), (None, True, []))

    def test_a_guest_that_is_gone_disappears(self):
        collect(self.provider, self.out)
        self.provider.present = False
        self.assertEqual(collect(self.provider, self.out)["guests"], [])

    def test_provider_failure_keeps_the_guests(self):
        collect(self.provider, self.out)

        def broken():
            raise CommandError("pvesh: connection refused")

        self.provider.guests = broken
        data = collect(self.provider, self.out)
        self.assertEqual([g["id"] for g in data["guests"]], ["host"])
        self.assertIn("guests: pvesh: connection refused", data["errors"])


# MARK: Providers


class HostProviderTests(unittest.TestCase):
    def test_host_is_the_only_guest(self):
        ip = [
            {"ifname": "lo", "addr_info": [{"local": "127.0.0.1"}]},
            {"ifname": "eth0", "addr_info": [{"local": "10.0.0.5"}, {"local": "fe80::1"}]},
            {"ifname": "docker0", "addr_info": [{"local": "172.17.0.1"}]},
        ]
        provider = HostProvider(lambda cmd, timeout=60, stdout=None: json.dumps(ip))
        (guest,) = provider.guests()
        self.assertEqual((guest.id, guest.kind, guest.addresses, guest.enter), ("host", "host", ["10.0.0.5"], True))


class FakePve:
    def __init__(self, nodes=1):
        self.nodes = nodes
        self.calls = []

    def __call__(self, cmd, timeout=60, stdout=None):
        self.calls.append(cmd)
        if cmd[:2] == ["pvesh", "get"]:
            return json.dumps(self.api(cmd[2]))
        if cmd[0] == "lxc-info":
            return "4242\n"
        if cmd[0] == "nsenter":
            return json.dumps([{"ifname": "eth0", "addr_info": [{"local": "10.0.0.11"}]}])
        if cmd[:3] == ["qm", "guest", "cmd"]:
            return json.dumps(
                [
                    {"name": "ens18", "ip-addresses": [{"ip-address": "10.0.0.21"}]},
                    {"name": "docker0", "ip-addresses": [{"ip-address": "172.17.0.1"}]},
                ]
            )
        if cmd[:3] == ["qm", "guest", "exec"]:
            return json.dumps({"exitcode": 0, "out-data": "ok\n", "out-truncated": 1 if "big" in cmd else 0})
        if cmd[:2] == ["pct", "exec"] or cmd[0] == "ssh":
            stdout.write(b"tar") if stdout else None
            return "ok\n"
        raise CommandError(f"unexpected {cmd}")

    def api(self, path):
        if path == "/cluster/status":
            return [{"type": "cluster"}] + [
                {"type": "node", "name": f"pve{i}", "local": int(i == 1)} for i in range(1, self.nodes + 1)
            ]
        if path == "/nodes/pve1/lxc":
            return [{"vmid": 201, "name": "apps", "status": "running", "maxmem": 2**31, "tags": "web"}]
        if path == "/nodes/pve1/qemu":
            return [
                {"vmid": 200, "name": "appliance", "status": "running", "maxmem": 2**32},
                {"vmid": 207, "name": "cloud", "status": "running", "maxmem": 2**32, "tags": "veltrix;prod"},
                {"vmid": 209, "name": "old", "status": "stopped", "maxmem": 2**30, "tags": "veltrix"},
            ]
        if path.endswith("/config"):
            return {"onboot": 1, "unprivileged": 1, "agent": "1,fstrim_cloned_disks=1"}
        raise CommandError(path)


class ProxmoxProviderTests(unittest.TestCase):
    def test_guests_of_the_local_node(self):
        provider = ProxmoxProvider(ProxmoxConfig(), FakePve())
        guests = {g.id: g for g in provider.guests()}
        self.assertEqual(list(guests), ["vm200", "ct201", "vm207", "vm209"])
        ct, appliance, cloud, stopped = guests["ct201"], guests["vm200"], guests["vm207"], guests["vm209"]
        self.assertEqual(
            (ct.kind, ct.addresses, ct.enter, ct.details["unprivileged"]),
            ("system-container", ["10.0.0.11"], True, True),
        )
        self.assertFalse(appliance.enter)  # a VM without the tag is listed, not entered
        self.assertEqual(
            (cloud.kind, cloud.addresses, cloud.enter, cloud.tags), ("vm", ["10.0.0.21"], True, ["veltrix", "prod"])
        )
        self.assertFalse(stopped.enter)
        self.assertTrue(cloud.autostart)
        self.assertEqual(provider.errors, [])

    def test_cluster_is_reported(self):
        provider = ProxmoxProvider(ProxmoxConfig(), FakePve(nodes=3))
        provider.guests()
        self.assertIn("cluster of 3 nodes", provider.errors[0])

    def test_exec_and_save(self):
        fake = FakePve()
        provider = ProxmoxProvider(ProxmoxConfig(vm_ssh_hosts={"vm207": "cloud.lan"}), fake)
        guests = {g.id: g for g in provider.guests()}
        self.assertEqual(provider.exec(guests["vm207"], ["docker", "ps"]), "ok\n")
        with self.assertRaisesRegex(CommandError, "output truncated"):
            provider.exec(guests["vm207"], ["docker", "big"])
        provider.exec(guests["ct201"], ["docker", "ps"])
        self.assertEqual(fake.calls[-1], ["pct", "exec", "201", "--", "docker", "ps"])
        with tempfile.TemporaryFile() as out:
            provider.save_image(guests["vm207"], IMAGE_A, out, timeout=10)
        self.assertEqual(fake.calls[-1][-2:], ["veltrix@cloud.lan", f"save {IMAGE_A}"])


# MARK: SBOMs


class SbomTests(unittest.TestCase):
    def setUp(self):
        root = Path(tempfile.mkdtemp())
        self.config = Config(output=root / "inventory", work=root / "work", syft=Path("/opt/syft"))
        self.config.output.mkdir()
        self.fake = FakeDocker(
            [inspect("web"), inspect("web2"), inspect("db", image_id=IMAGE_B)],
            {IMAGE_A: image(), IMAGE_B: image(IMAGE_B, "postgres")},
        )
        self.provider = OneGuest(self.fake)
        self.syft_runs = []

    def syft(self, cmd, timeout=60, stdout=None):
        if cmd[-3:] == ["version", "-o", "json"]:
            return json.dumps({"version": "1.57.2"})
        self.syft_runs.append(cmd)
        archive = Path(next(a for a in cmd if a.startswith("docker-archive:")).split(":", 1)[1])
        self.assertTrue(archive.read_bytes().startswith(b"tar of sha256:"))
        return json.dumps({"artifacts": [{"name": "openssl"}, {"name": "zlib"}], "distro": {"id": "debian"}})

    def test_one_sbom_per_image_then_reused_and_cleaned(self):
        collect(self.provider, self.config.output)
        data = make_sboms(self.config, self.provider, self.syft)
        check_schema(self, data, "sboms-v1.json")
        self.assertEqual(sorted(data["images"]), ["a" * 64, "b" * 64])
        self.assertEqual(data["images"]["a" * 64]["packages"], 2)
        self.assertEqual(len(self.syft_runs), 2)
        self.assertEqual(list(self.config.work.glob("*.tar")), [])  # archives deleted
        raw = json.loads((self.config.output / "sboms" / f"{'a' * 64}.json").read_text())
        self.assertEqual(raw["distro"], {"id": "debian"})  # Syft's output as it is

        make_sboms(self.config, self.provider, self.syft)
        self.assertEqual(len(self.syft_runs), 2)  # same images: nothing to redo

        self.fake.containers = [inspect("web")]
        collect(self.provider, self.config.output)
        data = make_sboms(self.config, self.provider, self.syft)
        self.assertEqual(list(data["images"]), ["a" * 64])
        self.assertFalse((self.config.output / "sboms" / f"{'b' * 64}.json").exists())

    def test_syft_runs_isolated(self):
        cmd = syft_command(self.config, Path("/w/x.tar"), "ghcr.io/org/app:1.2@sha256:" + "e" * 64)
        for flag in ("DynamicUser=yes", "PrivateNetwork=yes", "NoNewPrivileges=yes", "MemoryMax=4G", "ProtectHome=yes"):
            self.assertIn(flag, cmd)
        self.assertEqual(cmd[-4:], ["--source-name", "ghcr.io/org/app", "--source-version", "1.2"])

    def test_failed_sbom_is_reported(self):
        collect(self.provider, self.config.output)

        def failing(cmd, timeout=60, stdout=None):
            if "scan" in cmd:
                raise CommandError("syft: out of memory")
            return self.syft(cmd, timeout)

        data = make_sboms(self.config, self.provider, failing)
        self.assertEqual(data["images"], {})
        self.assertEqual(len(data["errors"]), 2)

    def test_sbom_enrich_adds_components_and_coverage(self):
        wheel = self.config.work.parent / "sbom_enrich.whl"
        wheel.write_bytes(b"PK")
        self.config.sbom_enrich = wheel
        enrich_runs = []
        version = ["0.3.0"]

        def runner(cmd, timeout=60, stdout=None):
            if "--version" in cmd:
                return version[0] + "\n"
            if "enrich" in cmd:
                enrich_runs.append(cmd)
                syft_json = Path(cmd[cmd.index("enrich") + 1])
                self.assertEqual(json.loads(syft_json.read_text())["distro"], {"id": "debian"})
                sbom = {"artifacts": [{"name": "openssl"}, {"name": "zlib"}, {"name": "curl", "version": "8.11.0"}]}
                coverage = {"summary": {"distro": 10, "unknown": 1}, "files": [
                    {"path": "/usr/bin/ls", "status": "distro"},
                    {"path": "/opt/x/libmystery.so", "status": "unknown"},
                    {"path": "/p/numpy.libs/libquadmath.so", "status": "unknown", "owner": "numpy", "vendored": True},
                ]}
                return json.dumps({"sbom": sbom, "coverage": coverage})
            return self.syft(cmd, timeout)

        collect(self.provider, self.config.output)
        data = make_sboms(self.config, self.provider, runner)
        check_schema(self, data, "sboms-v1.json")
        entry = data["images"]["a" * 64]
        self.assertEqual((entry["packages"], entry["unidentified"], entry["sbom_enrich_version"]), (3, 2, "0.3.0"))
        for flag in ("DynamicUser=yes", "PrivateNetwork=yes", "NoNewPrivileges=yes"):
            self.assertIn(flag, enrich_runs[0])
        self.assertTrue(any(f"docker-archive:{self.config.work / ('a' * 64)}.tar" in run for run in enrich_runs))
        coverage = json.loads((self.config.output / "coverage" / f"{'a' * 64}.json").read_text())
        check_schema(self, coverage, "coverage-v1.json")
        self.assertEqual(coverage["unidentified"], [
            {"path": "/opt/x/libmystery.so"}, {"path": "/p/numpy.libs/libquadmath.so", "package": "numpy"}])
        self.assertEqual(list(self.config.work.iterdir()), [])  # archive and Syft's output deleted

        make_sboms(self.config, self.provider, runner)
        self.assertEqual(len(enrich_runs), 2)  # same images, same sbom-enrich: nothing redone
        version[0] = "0.4.0"
        make_sboms(self.config, self.provider, runner)
        self.assertEqual(len(enrich_runs), 4)  # a new sbom-enrich: made again

    def test_sbom_enrich_failure_keeps_syft_sbom(self):
        wheel = self.config.work.parent / "sbom_enrich.whl"
        wheel.write_bytes(b"PK")
        self.config.sbom_enrich = wheel

        def runner(cmd, timeout=60, stdout=None):
            if "--version" in cmd:
                return "0.3.0"
            if "enrich" in cmd:
                raise CommandError("out of memory")
            return self.syft(cmd, timeout)

        collect(self.provider, self.config.output)
        data = make_sboms(self.config, self.provider, runner)
        self.assertEqual(data["images"]["a" * 64]["unidentified"], None)
        self.assertEqual(data["images"]["a" * 64]["packages"], 2)
        self.assertTrue(any("sbom-enrich" in e for e in data["errors"]))

    def test_images_in_use_skips_missing(self):
        inventory = {
            "guests": [{"id": "ct1", "containers": [{"image": "x:1", "image_id": IMAGE_A, "image_missing": True}]}]
        }
        self.assertEqual(images_in_use(inventory), {})


# MARK: Requests and settings


class RequestTests(unittest.TestCase):
    def test_closed_list(self):
        calls = []
        runner = lambda cmd, timeout=60, stdout=None: calls.append(cmd) or ""  # noqa: E731
        self.assertTrue(answer("rm -rf /", Path("/nonexistent"), runner)[-1].startswith("error request not allowed"))
        self.assertEqual(calls, [])
        self.assertTrue(answer("sbom\n", Path("/nonexistent"), runner)[-1].startswith("ok"))
        self.assertEqual(calls, [["systemctl", "start", "veltrix-collector-sbom.service"]])

    def test_failure_answers_error_with_the_log(self):
        def runner(cmd, timeout=60, stdout=None):
            if cmd[0] == "systemctl":
                raise CommandError("exit 1")
            return "line 1\nsyft: out of memory\n"

        lines = answer("sbom", Path("/nonexistent"), runner)
        self.assertEqual(lines[-2], "syft: out of memory")
        self.assertTrue(lines[-1].startswith("error veltrix-collector-sbom.service failed"))


class ConfigTests(unittest.TestCase):
    def write(self, text):
        path = Path(tempfile.mkdtemp()) / "collector.toml"
        path.write_text(text)
        return path

    def test_example_is_valid(self):
        example = (Path(__file__).resolve().parents[1] / "collector.toml.example").read_text()
        config = config_module.load(self.write(example.replace("@PROVIDER@", "proxmox")))
        self.assertEqual((config.provider, config.proxmox.vm_tag), ("proxmox", "veltrix"))

    def test_mistakes_are_refused(self):
        for text in (
            'provider = "kvm"',
            'provider = "host"\nouptut = "/x"',
            '[proxmox]\nvm_tags = "x"',
            "[sbom]\ntimeout_minutes = 0",
            'work = "/tmp/veltrix"',
        ):
            with self.subTest(text=text), self.assertRaises(config_module.ConfigError):
                config_module.load(self.write(text))


# MARK: Key exchange


def kexinit(methods: str) -> bytes:
    """A server's banner and first KEXINIT packet."""
    names = methods.encode()
    payload = bytes([20]) + b"\0" * 16 + len(names).to_bytes(4, "big") + names + b"\0" * 40
    padding = 4
    packet = bytes([padding]) + payload + b"\0" * padding
    return b"SSH-2.0-OpenSSH_10.0\r\n" + len(packet).to_bytes(4, "big") + packet


OPEN_SERVERS = []  # the server ends stay open: the collector sends its banner before reading


def fake_ssh(methods: str):
    def connect(address, port, timeout):
        ours, server = socket.socketpair()
        server.sendall(kexinit(methods))
        OPEN_SERVERS.append(server)
        return ours

    return connect


OPENSSL_35 = "OpenSSL 3.5.10 1 Dec 2026 (Library: OpenSSL 3.5.10 1 Dec 2026)"


def fake_openssl(answers: dict, version=OPENSSL_35):
    """`openssl s_client` answers by "address:port"; a missing one doesn't answer in time."""
    calls = []

    def probe(cmd, timeout):
        calls.append(cmd)
        if cmd[1] == "version":
            return 0, version
        target = cmd[cmd.index("-connect") + 1]
        if target not in answers:
            raise TimeoutError
        return answers[target]

    probe.calls = calls
    return probe


def guest_with(ports, guest_id="vm1", address="10.0.0.5"):
    container = {"name": "proxy", "state": "running", "ports": ports}
    return {"id": guest_id, "state": "running", "addresses": [address], "containers": [container]}


def tcp(port, host_ip=None):
    return {"container_port": port, "protocol": "tcp", "host_ip": host_ip, "host_port": str(port)}


class KeyExchangeTests(unittest.TestCase):
    def test_tls_results(self):
        answers = {
            "10.0.0.5:443": (0, "Negotiated TLS1.3 group: X25519MLKEM768\nProtocol: TLSv1.3"),
            "10.0.0.5:8971": (0, "Negotiated TLS1.3 group: <NULL>\nPeer Temp Key: X25519, 253 bits"),
            "10.0.0.5:80": (1, "error:0A00010B:SSL routines::wrong version number"),
            "10.0.0.5:8443": (1, "SSL alert number 80\nalert internal error"),
            "10.0.0.5:8555": (0, "write:errno=104\nNegotiated TLS1.3 group: <NULL>\nSSL handshake has read 0 bytes"),
        }
        ports = [tcp(443), tcp(8971), tcp(80), tcp(8443), tcp(8555), tcp(9000), tcp(5432, "127.0.0.1")]
        ports.append({"container_port": 53, "protocol": "udp", "host_ip": None, "host_port": "53"})
        results, errors = kex.measure(
            [guest_with(ports)], [], server_names={}, probe=fake_openssl(answers), connect=fake_ssh("curve25519-sha256")
        )
        got = {(r["service"], r["port"]): (r["result"], r["detail"]) for r in results}
        self.assertEqual(got[("tls", 443)], ("post-quantum", "X25519MLKEM768"))
        self.assertEqual(got[("tls", 8971)], ("classic", "X25519"))
        self.assertEqual(got[("tls", 80)][0], "no-tls")
        self.assertEqual(got[("tls", 8443)][0], "needs-name")
        self.assertEqual(got[("tls", 8555)][0], "no-tls")  # closes without a word, like WebRTC
        self.assertEqual(got[("tls", 9000)][0], "unreachable")  # a firewall: never judged as classic
        self.assertEqual(got[("tls", 5432)][0], "unreachable")  # the guest's loopback
        self.assertNotIn(("tls", 53), got)  # udp
        self.assertEqual(got[("ssh", 22)], ("classic", "curve25519-sha256"))
        self.assertEqual(errors, [])

    def test_server_name_is_asked_for(self):
        probe = fake_openssl({"10.0.0.5:443": (0, "Negotiated TLS1.3 group: X25519MLKEM768")})
        results, _ = kex.measure(
            [guest_with([tcp(443)])],
            [],
            server_names={"vm1:443": "cloud.example.org"},
            probe=probe,
            connect=fake_ssh("mlkem768x25519-sha256,curve25519-sha256"),
        )
        self.assertIn(["-servername", "cloud.example.org"], [c[-2:] for c in probe.calls])
        tls = next(r for r in results if r["service"] == "tls")
        self.assertEqual((tls["server_name"], tls["result"]), ("cloud.example.org", "post-quantum"))
        ssh = next(r for r in results if r["service"] == "ssh")
        self.assertEqual((ssh["result"], ssh["detail"]), ("post-quantum", "mlkem768x25519-sha256"))

    def test_old_openssl_measures_nothing_as_classic(self):
        probe = fake_openssl({"10.0.0.5:443": (0, "Peer Temp Key: X25519")}, version="OpenSSL 3.0.2 15 Mar 2022")
        results, errors = kex.measure(
            [guest_with([tcp(443)])], [], server_names={}, probe=probe, connect=fake_ssh("curve25519-sha256")
        )
        tls = next(r for r in results if r["service"] == "tls")
        self.assertEqual(tls["result"], "error")
        self.assertIn("OpenSSL 3.5", errors[0])

    def test_fresh_results_are_kept_old_ones_measured_again(self):
        probe = fake_openssl({"10.0.0.5:443": (0, "Negotiated TLS1.3 group: X25519MLKEM768")})
        guests = [guest_with([tcp(443)])]
        first, _ = kex.measure(guests, [], server_names={}, probe=probe, connect=fake_ssh("sntrup761x25519-sha512"))
        calls = len(probe.calls)
        again, _ = kex.measure(guests, first, server_names={}, probe=probe, connect=fake_ssh("x"))
        self.assertEqual(again, first)
        self.assertEqual(len(probe.calls), calls)  # nothing measured
        old = [r | {"measured_at": (datetime.now(UTC) - timedelta(days=2)).isoformat()} for r in first]
        later, _ = kex.measure(guests, old, server_names={}, probe=probe, connect=fake_ssh("curve25519-sha256"))
        self.assertEqual(next(r for r in later if r["service"] == "ssh")["result"], "classic")

    def test_stopped_guests_and_containers_are_skipped(self):
        guest = guest_with([tcp(443)])
        guest["containers"][0]["state"] = "exited"
        results, _ = kex.measure([guest], [], server_names={}, probe=fake_openssl({}), connect=fake_ssh("x"))
        self.assertEqual([r["service"] for r in results], ["ssh"])
        guest["state"] = "stopped"
        self.assertEqual(kex.measure([guest], [], server_names={}, probe=fake_openssl({}))[0], [])

    def test_results_follow_the_schema(self):
        probe = fake_openssl({"10.0.0.5:443": (0, "Negotiated TLS1.3 group: X25519MLKEM768")})
        results, _ = kex.measure([guest_with([tcp(443)])], [], server_names={}, probe=probe, connect=fake_ssh("a"))
        out = Path(tempfile.mkdtemp())
        data = collect(OneGuest(FakeDocker([], {})), out)
        check_schema(self, data | {"key_exchange": results}, "inventory-v1.json")

    def test_server_names_are_checked(self):
        with self.assertRaises(config_module.ConfigError):
            config_module.load(self.write('[key_exchange]\nserver_names = { "vm1" = "x" }\n'))
        loaded = config_module.load(self.write('[key_exchange]\nserver_names = { "vm1:443" = "a.example" }\n'))
        self.assertEqual(loaded.key_exchange.server_names, {"vm1:443": "a.example"})

    def write(self, text):
        path = Path(tempfile.mkdtemp()) / "collector.toml"
        path.write_text(text)
        return path


if __name__ == "__main__":
    unittest.main()
