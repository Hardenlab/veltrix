"""veltrix-collector collect | sbom | request | version   [--config /etc/veltrix/collector.toml]"""

import argparse
import sys
from pathlib import Path

from veltrix_collector import NAME, VERSION, config, providers
from veltrix_collector.inventory import collect
from veltrix_collector.requests import serve
from veltrix_collector.sbom import make_sboms


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(prog=NAME, description="Measures guests and containers for Veltrix.")
    parser.add_argument("command", choices=["collect", "sbom", "request", "version"])
    parser.add_argument("--config", type=Path, default=config.DEFAULT_PATH)
    args = parser.parse_args(argv)
    if args.command == "version":
        print(f"{NAME} {VERSION}")
        return 0
    try:
        settings = config.load(args.config)
    except config.ConfigError as exc:
        print(f"configuration: {exc}", file=sys.stderr)
        return 2
    if args.command == "request":
        serve(settings.output)
        return 0
    settings.output.mkdir(mode=0o755, parents=True, exist_ok=True)
    provider = providers.make(settings)
    if args.command == "collect":
        data = collect(provider, settings.output, settings.key_exchange)
        containers = sum(len(g["containers"]) for g in data["guests"])
        print(f"{len(data['guests'])} guests, {containers} containers")
    else:
        data = make_sboms(settings, provider)
        print(f"{len(data['images'])} images, created: {', '.join(data['created']) or 'none'}")
    for error in data["errors"]:
        print(f"error: {error}", file=sys.stderr)
    return 1 if data["errors"] and args.command == "sbom" else 0


if __name__ == "__main__":
    sys.exit(main())
