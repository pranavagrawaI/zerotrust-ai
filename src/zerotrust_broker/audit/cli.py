"""CLI entrypoint for `zerotrust-audit` (verify, export, view)."""

from __future__ import annotations

import argparse
import json
import sys
from pathlib import Path
from typing import NoReturn

from zerotrust_broker.audit.ocsf import export_ocsf
from zerotrust_broker.audit.verify import EXIT_IO_OR_USAGE, VALID_DECISIONS, verify_audit_log
from zerotrust_broker.audit.view import render_view


class _AuditArgumentParser(argparse.ArgumentParser):
    """ArgumentParser that maps CLI usage errors to ADR-0005 exit code 4."""

    def error(self, message: str) -> NoReturn:
        self.print_usage(sys.stderr)
        print(f"{self.prog}: error: {message}", file=sys.stderr)
        raise SystemExit(EXIT_IO_OR_USAGE)


def _build_parser() -> argparse.ArgumentParser:
    parser = _AuditArgumentParser(
        prog="zerotrust-audit",
        description="Verify, export (OCSF v1.10.0), and inspect ZeroTrust AI tamper-evident Audit Trails.",
    )
    subparsers = parser.add_subparsers(dest="command", required=True)

    # verify
    verify_p = subparsers.add_parser(
        "verify",
        help="Verify Audit Trail JSONL schema, SHA-256 chain, Ed25519 signatures, and Anchored Head.",
    )
    verify_p.add_argument("log", type=Path, help="Path to audit.jsonl")
    verify_p.add_argument("--pubkey", type=Path, default=None, help="Explicit Ed25519 public key PEM path")
    verify_p.add_argument("--head", type=Path, default=None, help="Explicit Anchored Head path")
    verify_p.add_argument(
        "--allow-unanchored",
        action="store_true",
        help="Exit 0 when hash chain and signatures pass but Anchored Head is absent",
    )
    verify_p.add_argument("--json", dest="as_json", action="store_true", help="Emit JSON verification report")

    # export
    export_p = subparsers.add_parser(
        "export",
        help="Export canonical Audit Trail to SIEM-ready OCSF v1.10.0 API Activity (6003).",
    )
    export_p.add_argument("log", type=Path, help="Path to audit.jsonl")
    export_p.add_argument(
        "--format",
        dest="export_format",
        choices=("ocsf",),
        default="ocsf",
        help="Export schema format (ocsf)",
    )
    mode_group = export_p.add_mutually_exclusive_group()
    mode_group.add_argument("--ndjson", action="store_true", help="Emit newline-delimited JSON (default)")
    mode_group.add_argument("--json-array", action="store_true", help="Emit a single JSON array")
    export_p.add_argument("--out", type=Path, default=None, help="Write exported output to file instead of stdout")

    # view
    view_p = subparsers.add_parser(
        "view",
        help="Render a human-readable terminal timeline or detailed forensic view.",
    )
    view_p.add_argument("log", type=Path, help="Path to audit.jsonl")
    view_p.add_argument("--run", dest="run_id", default=None, help="Filter by Run ID (X-Sentinel-Run)")
    view_p.add_argument("--agent", default=None, help="Filter by Agent Identity")
    view_p.add_argument(
        "--decision",
        default=None,
        help="Filter by Decision (ALLOW, MONITOR, STEP_UP, BLOCK)",
    )
    view_p.add_argument(
        "--format",
        dest="view_format",
        choices=("table", "detailed"),
        default="table",
        help="Terminal output style",
    )

    return parser


def main(argv: list[str] | None = None) -> int:
    """Run the zerotrust-audit CLI and return its process exit code."""
    parser = _build_parser()
    try:
        args = parser.parse_args(argv)
    except SystemExit as exc:
        code = exc.code
        return int(code) if isinstance(code, int) else EXIT_IO_OR_USAGE

    if args.command == "verify":
        result = verify_audit_log(
            args.log,
            pubkey_path=args.pubkey,
            head_path=args.head,
            allow_unanchored=args.allow_unanchored,
        )
        if args.as_json:
            print(json.dumps(result.to_dict(), indent=2))
        elif result.ok:
            print(f"OK: {result.message}")
        else:
            print(f"FAIL [{result.status}]: {result.message}", file=sys.stderr)
        return result.exit_code

    if args.command == "export":
        try:
            rendered = export_ocsf(
                args.log,
                as_array=bool(args.json_array),
                out_path=args.out,
            )
        except (OSError, json.JSONDecodeError, ValueError) as exc:
            print(f"ERROR: Export failed: {exc}", file=sys.stderr)
            return EXIT_IO_OR_USAGE
        if args.out is None:
            sys.stdout.write(rendered)
        return 0

    if args.command == "view":
        if args.decision is not None and args.decision.upper() not in VALID_DECISIONS:
            print(
                f"ERROR: Invalid --decision {args.decision!r}; expected one of {', '.join(VALID_DECISIONS)}",
                file=sys.stderr,
            )
            return EXIT_IO_OR_USAGE
        try:
            output = render_view(
                args.log,
                run_id=args.run_id,
                agent=args.agent,
                decision=args.decision,
                fmt=args.view_format,
            )
        except (OSError, json.JSONDecodeError, ValueError) as exc:
            print(f"ERROR: View failed: {exc}", file=sys.stderr)
            return EXIT_IO_OR_USAGE
        print(output)
        return 0

    return EXIT_IO_OR_USAGE


if __name__ == "__main__":
    raise SystemExit(main())
