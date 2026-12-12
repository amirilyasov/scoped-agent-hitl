#!/usr/bin/env python3
"""Command-line interface for scoped-agent-hitl."""

from __future__ import annotations

import argparse
import json
import sys
from pathlib import Path

from .escalation import EscalationManager
from .projector import ScopeProjectionPolicy, ScopeProjector


def parse_args(argv: list[str] | None = None) -> argparse.Namespace:
    p = argparse.ArgumentParser(
        prog="scoped-agent-hitl",
        description="Fail-closed multi-tenant KB projector & 3-gate HITL escalation engine.",
    )
    sub = p.add_subparsers(dest="cmd", required=True)

    sp_proj = sub.add_parser("project", help="Project scoped active records from master KB to tenant workspace.")
    sp_proj.add_argument("--master-dir", required=True)
    sp_proj.add_argument("--tenant-dir", required=True)
    sp_proj.add_argument("--scope", required=True)
    sp_proj.add_argument("--dry-run", action="store_true")

    sp_scan = sub.add_parser("scan", help="Gate 1: Scan tenant workspaces for new awaiting_supervisor tickets.")
    sp_scan.add_argument("--tenants-root", required=True)

    sp_approve = sub.add_parser("approve", help="Gate 3: Approve and finalize an escalation ticket (prints dispatch).")
    sp_approve.add_argument("--tenants-root", required=True)
    sp_approve.add_argument("ticket_id")
    sp_approve.add_argument("--text", default=None)

    sp_reject = sub.add_parser("reject", help="Gate 3: Reject an escalation ticket without dispatching.")
    sp_reject.add_argument("--tenants-root", required=True)
    sp_reject.add_argument("ticket_id")
    sp_reject.add_argument("--reason", default="")

    return p.parse_args(argv)


def main(argv: list[str] | None = None) -> int:
    args = parse_args(argv)
    try:
        if args.cmd == "project":
            proj = ScopeProjector(
                Path(args.master_dir),
                Path(args.tenant_dir),
                ScopeProjectionPolicy(target_scope=args.scope),
            )
            res = proj.sync(dry_run=args.dry_run)
            print(json.dumps(res, indent=2))
            return 0

        mgr = EscalationManager(Path(args.tenants_root))
        if args.cmd == "scan":
            found = mgr.scan_gate1()
            print(json.dumps({"discovered": len(found), "tickets": found}, indent=2))
            return 0

        if args.cmd == "approve":
            dispatched: list[dict[str, str]] = []
            ticket = mgr.approve_gate3(
                args.ticket_id,
                dispatch_fn=lambda ch, msg: dispatched.append({"channel_id": ch, "message": msg}),
                override_text=args.text,
            )
            print(json.dumps({"ticket": ticket, "dispatched": dispatched}, indent=2))
            return 0

        if args.cmd == "reject":
            ticket = mgr.reject_gate3(args.ticket_id, reason=args.reason)
            print(json.dumps(ticket, indent=2))
            return 0

        return 1
    except Exception as exc:
        print(f"ERROR: {exc}", file=sys.stderr)
        return 1


if __name__ == "__main__":
    sys.exit(main())
