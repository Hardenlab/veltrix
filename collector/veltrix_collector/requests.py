"""Requests of the app to the host, one per connection on the request socket (veltrix-requests.socket).

stdin and stdout are the socket. The app sends one word; only the words of REQUESTS run, nothing else does.
The answer is lines of text: the last starts with "ok" or "error". See docs/inventory-format.md.
"""

import re
import sys
from pathlib import Path

from veltrix_collector.sbom import DIR, FORMAT, INDEX
from veltrix_collector.util import CommandError, read_json, run

#: The closed list: request -> systemd unit it starts (the unit does the work, as root, with its own limits).
REQUESTS = {"sbom": "veltrix-collector-sbom.service"}


def answer(word: str, output: Path, runner=run) -> list[str]:
    word = re.sub(r"[^a-z_]", "", word)[:32]
    unit = REQUESTS.get(word)
    if unit is None:
        return [f"error request not allowed by the host: {word or '(empty)'}"]
    try:
        runner(["systemctl", "start", unit], timeout=45 * 60)
    except CommandError as exc:
        try:
            log = runner(["journalctl", "-u", unit, "-n", "15", "--no-pager", "-o", "cat"], timeout=20)
        except CommandError:
            log = ""
        return [*log.strip().splitlines()[-15:], f"error {unit} failed: {exc}"]
    index = read_json(output / DIR / INDEX, FORMAT) or {}
    return [f"ok SBOMs: {len(index.get('images', {}))} images, {len(index.get('created', []))} new"]


def serve(output: Path) -> None:
    word = sys.stdin.readline(256).strip()
    print(f"request: {word[:32] or '(empty)'}", file=sys.stderr)
    for line in answer(word, output):
        sys.stdout.write(line + "\n")
    sys.stdout.flush()
