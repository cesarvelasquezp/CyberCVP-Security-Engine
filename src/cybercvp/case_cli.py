"""Local case subcommands, with no external actions or arbitrary output paths."""
import csv
import io
import json
import sqlite3
import sys

from .case_manifest import CaseManifest
from .case_store import CaseStore


def add_case_parser(commands):
    parent = commands.add_parser("case", help="Manage local evidence cases")
    parent.add_argument("--store", required=True, help="Dedicated existing mode-0700 directory")
    actions = parent.add_subparsers(dest="case_action", required=True)
    create = actions.add_parser("create", help="Create a local case")
    create.add_argument("--label", required=True)
    create.add_argument("--actor", required=True)
    add = actions.add_parser("add", help="Register an authorized local file")
    add.add_argument("case_id")
    add.add_argument("file")
    add.add_argument("--name", required=True, help="Non-sensitive logical evidence label")
    add.add_argument("--actor", required=True)
    verify = actions.add_parser("verify", help="Verify a fresh local file observation")
    verify.add_argument("case_id")
    verify.add_argument("evidence_id")
    verify.add_argument("file")
    verify.add_argument("--actor", required=True)
    for name in ("review", "close"):
        action = actions.add_parser(name)
        action.add_argument("case_id")
        action.add_argument("--actor", required=True)
    actions.add_parser("list", help="List stored case identifiers")
    show = actions.add_parser("show", help="Export a manifest to stdout")
    show.add_argument("case_id")
    show.add_argument("--format", choices=("json", "csv"), default="json")


def _json(value):
    print(json.dumps(value, indent=2, ensure_ascii=True, sort_keys=True, allow_nan=False))


def _csv(snapshot):
    fields = (
        "case_id", "evidence_id", "logical_name", "sha256", "size_bytes",
        "file_type", "source_registered_at", "verification_status", "integrity_alert",
    )
    out = io.StringIO(newline="")
    writer = csv.DictWriter(out, fieldnames=fields, lineterminator="\n")
    writer.writeheader()
    for entry in snapshot["evidence"]:
        writer.writerow({"case_id": snapshot["case_id"], **entry})
    print(out.getvalue(), end="")


def run_case(args):
    try:
        new_case = (
            CaseManifest(args.label, args.actor) if args.case_action == "create" else None
        )
        with CaseStore(args.store, allow_create=new_case is not None) as store:
            if args.case_action == "create":
                _json({"case_id": store.create(new_case), "status": "open"})
            elif args.case_action == "add":
                evidence_id = store.add_file(args.case_id, args.file, args.name, args.actor)
                _json({"case_id": args.case_id, "evidence_id": evidence_id, "status": "registered"})
            elif args.case_action == "verify":
                result = store.verify_file(args.case_id, args.evidence_id, args.file, args.actor)
                _json({"case_id": args.case_id, "evidence_id": args.evidence_id, "status": result})
                return {"verified": 0, "altered": 1, "inconclusive": 2}[result]
            elif args.case_action == "review":
                store.review(args.case_id, args.actor)
                _json({"case_id": args.case_id, "reviewed": True})
            elif args.case_action == "close":
                store.close(args.case_id, args.actor)
                _json({"case_id": args.case_id, "status": "closed"})
            elif args.case_action == "list":
                _json({"case_ids": store.list_ids()})
            elif args.case_action == "show":
                snapshot = store.show(args.case_id)
                if args.format == "csv":
                    _csv(snapshot)
                else:
                    _json(snapshot)
    except ValueError as exc:
        # All case validation messages are controlled and omit input values.
        print(f"Error: {exc}", file=sys.stderr)
        return 2
    except (OSError, RuntimeError, sqlite3.Error):
        print("Error: case operation failed or store unavailable", file=sys.stderr)
        return 2
    return 0
