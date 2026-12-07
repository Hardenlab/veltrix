"""Commands, time and atomic files."""

import json
import os
import subprocess  # nosec B404 # the collector runs host commands, argument lists only
import tempfile
from collections.abc import Sequence
from datetime import UTC, datetime
from pathlib import Path


class CommandError(RuntimeError):
    """A command that failed: the message names it and keeps the end of its error output."""


def run(cmd: Sequence[str], *, timeout: float = 60, stdout=None) -> str:
    """Runs a command (never through a shell) and returns its output; raises CommandError when it fails.

    With `stdout` (an open binary file) the output goes there instead, for large data like an image archive.
    """
    try:
        # Argument lists only, never a shell: the collector's purpose is running these commands.
        result = subprocess.run(  # noqa: S603  # nosec B603 # argument lists built in this package, no shell
            list(cmd),
            stdout=stdout if stdout is not None else subprocess.PIPE,
            stderr=subprocess.PIPE,
            timeout=timeout,
            check=False,
        )
    except subprocess.TimeoutExpired as exc:
        raise CommandError(f"{describe(cmd)}: no answer within {int(timeout)} s") from exc
    except OSError as exc:
        raise CommandError(f"{describe(cmd)}: {exc}") from exc
    if result.returncode != 0:
        err = result.stderr.decode(errors="replace").strip()[-300:]
        raise CommandError(f"{describe(cmd)}: exit {result.returncode}: {err}")
    return "" if stdout is not None else result.stdout.decode(errors="replace")


def describe(cmd: Sequence[str]) -> str:
    return " ".join(cmd[:5]) + (" ..." if len(cmd) > 5 else "")


def now() -> str:
    """RFC 3339 in UTC, to the second."""
    return datetime.now(UTC).isoformat(timespec="seconds")


def write_json(path: Path, data) -> None:
    """Replaces `path` atomically (temporary file in the same directory, then rename), readable by all (0644)."""
    fd, tmp = tempfile.mkstemp(dir=path.parent, prefix=".tmp-")
    try:
        with os.fdopen(fd, "w") as f:
            json.dump(data, f, indent=1, ensure_ascii=False)
            f.write("\n")
        os.chmod(tmp, 0o644)
        os.replace(tmp, path)
    except BaseException:
        if os.path.exists(tmp):
            os.remove(tmp)
        raise


def read_json(path: Path, expected_format: str):
    """A file this collector wrote before, or None (missing, unreadable, or another format)."""
    try:
        data = json.loads(path.read_text())
    except (OSError, ValueError):
        return None
    if not isinstance(data, dict) or data.get("format") != expected_format or data.get("version") != 1:
        return None
    return data
