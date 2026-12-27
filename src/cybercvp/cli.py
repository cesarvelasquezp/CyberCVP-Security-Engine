"""Command-line interface for CyberCVP."""

import argparse
import json
import sys

from . import __version__
from .integrity import calculate_sha256, verify_sha256
from .file_analyzer import identify_file
from .evidence import register_evidence
from .report import generate_report, serialize_report
from .yara_engine import scan_file
from .case_cli import add_case_parser, run_case


def build_parser():
    parser = argparse.ArgumentParser(
        prog="cybercvp",
        description="CyberCVP Security Engine",
    )

    parser.add_argument(
        "--version",
        action="version",
        version=f"%(prog)s {__version__}",
    )

    commands = parser.add_subparsers(
        dest="command",
        required=True,
    )

    for name, description in (
        ("hash", "Calculate SHA-256"),
        ("verify", "Verify file integrity"),
        ("identify", "Identify file signature"),
        ("evidence", "Register digital evidence"),
        ("report", "Generate a JSON report"),
        ("scan", "Scan file using YARA"),
    ):
        command = commands.add_parser(
            name, help=description
        )
        command.add_argument("file")

        if name == "verify":
            command.add_argument("expected_hash")

    add_case_parser(commands)
    return parser


def main(argv=None):
    args = build_parser().parse_args(argv)

    if args.command == "case":
        return run_case(args)

    try:
        if args.command == "hash":
            print(calculate_sha256(args.file))

        elif args.command == "verify":
            valid = verify_sha256(
                args.file, args.expected_hash
            )
            print("MATCH" if valid else "MISMATCH")
            return 0 if valid else 1

        elif args.command == "identify":
            print(identify_file(args.file))

        elif args.command == "evidence":
            print(json.dumps(
                register_evidence(args.file),
                indent=2,
                ensure_ascii=True,
                allow_nan=False,
            ))

        elif args.command == "scan":
            print(json.dumps(
                scan_file(args.file),
                indent=2,
                ensure_ascii=True,
                allow_nan=False,
            ))

        elif args.command == "report":
            print(
                serialize_report(
                    generate_report(args.file)
                ),
                end="",
            )

    except (ValueError, OSError, RuntimeError):
        print(
            "Error: file analysis failed or invalid input",
            file=sys.stderr,
        )
        return 2

    return 0


if __name__ == "__main__":
    raise SystemExit(main())
