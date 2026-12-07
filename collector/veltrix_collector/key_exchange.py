"""How the services of the guests agree on their keys: post-quantum (a hybrid with ML-KEM) or classic only.

Measured from the host, over the network, like any client would see them:

- TLS: every TCP port a container publishes, with the host's `openssl s_client` (OpenSSL 3.5 or later, which offers
  the hybrid X25519MLKEM768 first). The group the server picks is the answer.
- SSH: port 22 of every running guest, reading the key exchange methods the server offers (its KEXINIT, sent in
  clear before any key is agreed; standard library only).

A result is kept for `max_age_hours` and measured again after, or as soon as the endpoint changes. A port the host
can't reach (a firewall, a loopback binding) or a TLS server that answers only to a name is reported as such, never
as classic: only what was measured is judged.

# MARK index: Results, TLS, SSH, Round
"""

import ipaddress
import re
import socket
import subprocess  # nosec B404 # openssl s_client, argument list only
from collections.abc import Callable
from datetime import UTC, datetime, timedelta

from veltrix_collector.util import now

# MARK: Results

POST_QUANTUM = "post-quantum"
CLASSIC = "classic"
NO_TLS = "no-tls"
NEEDS_NAME = "needs-name"
UNREACHABLE = "unreachable"
ERROR = "error"

#: SSH key exchange methods that are post-quantum hybrids.
PQ_SSH = ("mlkem", "sntrup")
LOOPBACK_BINDINGS = ("127.", "::1", "localhost")
#: What openssl says when the other side doesn't speak TLS (plain HTTP, or closes without a word, like WebRTC).
NOT_TLS = r"wrong version number|packet length too long|record layer failure|unexpected eof|handshake has read 0 bytes"


def endpoint_key(e: dict) -> tuple:
    return (e["service"], e["guest"], e.get("container"), e["address"], e["port"], e.get("server_name"))


# MARK: TLS

#: Probe: (argv, timeout) -> (exit code, combined output); raises TimeoutError when it doesn't answer in time.
Probe = Callable[[list[str], float], tuple[int, str]]


def run_probe(cmd: list[str], timeout: float) -> tuple[int, str]:
    try:
        result = subprocess.run(  # noqa: S603  # nosec B603 # argument list built here, no shell
            cmd, stdin=subprocess.DEVNULL, capture_output=True, timeout=timeout, check=False
        )
    except subprocess.TimeoutExpired as exc:
        raise TimeoutError from exc
    return result.returncode, (result.stdout + result.stderr).decode(errors="replace")


def openssl_ready(probe: Probe) -> str | None:
    """None if the host's OpenSSL can offer ML-KEM (3.5 or later), else why not."""
    try:
        code, out = probe(["openssl", "version"], 10)
    except (TimeoutError, OSError) as exc:
        return f"openssl: {exc or 'no answer'}"
    match = re.search(r"OpenSSL (\d+)\.(\d+)", out)
    if code != 0 or not match:
        return f"openssl version: {out.strip()[:120]}"
    if (int(match[1]), int(match[2])) < (3, 5):
        return f"the host's {match[0]} can't offer ML-KEM: OpenSSL 3.5 or later is needed to measure"
    return None


def _target(address: str, port: int) -> str:
    try:
        return f"[{address}]:{port}" if ipaddress.ip_address(address).version == 6 else f"{address}:{port}"
    except ValueError:
        return f"{address}:{port}"


def tls(address: str, port: int, server_name: str | None, probe: Probe, timeout: float) -> tuple[str, str]:
    """(result, detail): the group the server picked, or why there is none."""
    cmd = ["openssl", "s_client", "-connect", _target(address, port)]
    if server_name:
        cmd += ["-servername", server_name]
    try:
        _code, out = probe(cmd, timeout)
    except TimeoutError:
        return UNREACHABLE, f"no answer within {int(timeout)} s (a firewall?)"
    except OSError as exc:
        return ERROR, f"openssl: {exc}"
    group = re.search(r"Negotiated TLS1\.3 group: (\S+)", out)
    name = group[1] if group and group[1] != "<NULL>" else None
    if name is None and (temp := re.search(r"(?:Peer|Server) Temp Key: ([A-Za-z0-9_-]+)", out)):
        name = temp[1]
    if name:
        return (POST_QUANTUM if "MLKEM" in name.upper() else CLASSIC), name
    if "Connection refused" in out:
        return UNREACHABLE, "connection refused"
    if re.search(NOT_TLS, out):
        return NO_TLS, "not TLS"
    if not server_name and re.search(r"alert (internal error|unrecognized name)|alert number (80|112)", out):
        return NEEDS_NAME, "answers only to a server name: set it in collector.toml [key_exchange] server_names"
    last = next((line for line in reversed(out.strip().splitlines()) if "error" in line.lower()), out.strip()[-160:])
    return ERROR, last[-200:]


# MARK: SSH

#: Connect: (address, port, timeout) -> a socket.
Connect = Callable[[str, int, float], socket.socket]


def connect_tcp(address: str, port: int, timeout: float) -> socket.socket:
    return socket.create_connection((address, port), timeout=timeout)


def ssh_methods(address: str, port: int, connect: Connect, timeout: float) -> list[str]:
    """The key exchange methods the SSH server offers, from its first KEXINIT packet (RFC 4253, 7.1)."""
    with connect(address, port, timeout) as sock:
        stream = sock.makefile("rb")
        sock.sendall(b"SSH-2.0-veltrix-collector\r\n")
        for _ in range(20):
            if stream.readline(256).startswith(b"SSH-"):
                break
        else:
            raise ValueError("not an SSH server")
        length = int.from_bytes(stream.read(4), "big")
        if not 16 <= length <= 35000:
            raise ValueError(f"unexpected packet length {length}")
        packet = stream.read(length)
        payload = packet[1 : length - packet[0]]
        if not payload or payload[0] != 20:  # SSH_MSG_KEXINIT
            raise ValueError("no KEXINIT")
        size = int.from_bytes(payload[17:21], "big")
        return [m for m in payload[21 : 21 + size].decode("ascii", errors="replace").split(",") if m]


def ssh(address: str, port: int, connect: Connect, timeout: float) -> tuple[str, str]:
    try:
        methods = ssh_methods(address, port, connect, timeout)
    except ConnectionRefusedError:
        return UNREACHABLE, "connection refused"
    except TimeoutError:
        return UNREACHABLE, f"no answer within {int(timeout)} s (a firewall?)"
    except (OSError, ValueError) as exc:
        return ERROR, str(exc)[:200]
    pq = [m for m in methods if any(p in m for p in PQ_SSH)]
    return (POST_QUANTUM, ", ".join(pq)) if pq else (CLASSIC, ", ".join(methods[:4]))


# MARK: Round


def _any_address(bound: str) -> bool:
    """Published on every address of the guest (no host_ip, 0.0.0.0 or ::)."""
    try:
        return not bound or ipaddress.ip_address(bound).is_unspecified
    except ValueError:
        return False


def endpoints(guests: list[dict], server_names: dict[str, str]) -> list[dict]:
    """What to measure: the published TCP ports of the containers, and SSH of every running guest."""
    found = []
    for g in guests:
        if g.get("state") != "running" or not g.get("addresses"):
            continue
        default = g["addresses"][0]
        found.append({"service": "ssh", "guest": g["id"], "container": None, "address": default, "port": 22})
        for c in g.get("containers") or []:
            if c.get("state") != "running":
                continue
            for p in c.get("ports") or []:
                if p.get("protocol") != "tcp" or not p.get("host_port"):
                    continue
                bound = p.get("host_ip") or ""
                address = default if _any_address(bound) else bound
                port = int(p["host_port"])
                entry = {"service": "tls", "guest": g["id"], "container": c["name"], "address": address, "port": port}
                if name := server_names.get(f"{g['id']}:{port}"):
                    entry["server_name"] = name
                found.append(entry)
    unique = {endpoint_key(e): e for e in found}
    return list(unique.values())


def measure(
    guests: list[dict],
    previous: list[dict],
    *,
    server_names: dict[str, str],
    max_age_hours: float = 24,
    timeout: float = 5,
    probe: Probe = run_probe,
    connect: Connect = connect_tcp,
) -> tuple[list[dict], list[str]]:
    """The results for the current endpoints: kept from `previous` while fresh, measured otherwise."""
    fresh_after = datetime.now(UTC) - timedelta(hours=max_age_hours)
    known = {}
    for e in previous:
        try:
            if datetime.fromisoformat(e["measured_at"]) > fresh_after:
                known[endpoint_key(e)] = e
        except (KeyError, TypeError, ValueError):
            continue
    todo = endpoints(guests, server_names)
    openssl_problem = None
    if any(e["service"] == "tls" and endpoint_key(e) not in known for e in todo):
        openssl_problem = openssl_ready(probe)
    results, errors = [], []
    for e in todo:
        if (old := known.get(endpoint_key(e))) is not None:
            results.append(old)
            continue
        if e["service"] == "ssh":
            result, detail = ssh(e["address"], e["port"], connect, timeout)
        elif e["address"].startswith(LOOPBACK_BINDINGS) and e["guest"] != "host":
            result, detail = UNREACHABLE, "bound to the guest's loopback: not reachable from the host"
        elif openssl_problem:
            result, detail = ERROR, openssl_problem
        else:
            result, detail = tls(e["address"], e["port"], e.get("server_name"), probe, timeout)
        results.append(e | {"result": result, "detail": detail, "measured_at": now()})
    if openssl_problem:
        errors.append(f"key exchange: {openssl_problem}")
    return results, errors
