from __future__ import annotations

import argparse
import sys
from pathlib import Path

from . import __version__
from .output import cbom, sarif, text, to_json
from .scanner import Report, scan_path, scan_tls

SEV = {"low": 0, "medium": 1, "high": 2}


def main(argv: list[str] | None = None) -> int:
    p = argparse.ArgumentParser(prog="pqc-readiness-scanner",
                                description="Find quantum-vulnerable and weak cryptography and build a crypto inventory.")
    p.add_argument("--version", action="version", version=f"%(prog)s {__version__}")
    p.add_argument("paths", nargs="*", help="files or folders to scan")
    p.add_argument("--tls", action="append", default=[], metavar="HOST[:PORT]", help="also inspect a live TLS endpoint")
    p.add_argument("-f", "--format", choices=["text", "json", "sarif", "cbom"], default="text")
    p.add_argument("-o", "--output", help="write to a file instead of stdout")
    p.add_argument("--exclude", action="append", default=[], metavar="GLOB", help="skip paths, e.g. 'tests/*'")
    p.add_argument("--only", choices=["weak", "quantum", "ready"], help="show only one kind of finding")
    p.add_argument("--exit-code", action="store_true", help="exit 1 when findings at or above --fail-on exist")
    p.add_argument("--fail-on", choices=list(SEV), default="medium")
    args = p.parse_args(argv)

    if not args.paths and not args.tls:
        p.error("give at least one path or --tls host")

    rep = Report()
    for path in args.paths:
        if not Path(path).exists():
            print(f"error: {path} does not exist", file=sys.stderr)
            return 2
        r = scan_path(path, args.exclude)
        rep.findings += r.findings
        rep.files_scanned += r.files_scanned
        rep.errors += r.errors
    for target in args.tls:
        host, _, port = target.partition(":")
        try:
            rep.findings += scan_tls(host, int(port or 443))
        except (OSError, ValueError) as e:
            rep.errors.append(f"{target}: {e}")
            print(f"warning: TLS check of {target} failed: {e}", file=sys.stderr)

    if args.only:
        rep.findings = [f for f in rep.findings if f.risk == args.only]

    name = Path(args.paths[0]).resolve().name if args.paths else args.tls[0]
    out = {"text": text, "json": to_json, "sarif": sarif}.get(args.format, lambda r: cbom(r, name))(rep)
    if args.output:
        Path(args.output).write_text(out + "\n", encoding="utf-8")
        print(f"wrote {args.output} ({len(rep.findings)} findings)", file=sys.stderr)
    else:
        print(out)
    if args.exit_code and any(SEV[f.severity] >= SEV[args.fail_on] for f in rep.findings if f.risk != "ready"):
        return 1
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
