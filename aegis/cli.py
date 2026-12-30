import argparse
import json
import os
from pathlib import Path

from aegis.monitor import system_snapshot
from aegis.ghost_files import scan_paths, write_baseline, compare_baseline
from aegis.audit import record_event
from aegis.admin_setup import bootstrap_admin

BANNER = "AEGIS SKYSHIELD™ | MADE BY SKYKING™"


def configured_paths(args):
    values = args.path or [p for p in os.getenv("AEGIS_GHOST_FILES_PATHS", "").split(":") if p]
    if not values:
        raise SystemExit("No Ghost Files™ paths configured. Set AEGIS_GHOST_FILES_PATHS or pass --path.")
    return [Path(p).expanduser().resolve() for p in values]


def main():
    parser = argparse.ArgumentParser(prog="aegis", description=BANNER)
    sub = parser.add_subparsers(dest="command", required=True)
    sub.add_parser("status", help="Show host health snapshot")
    sub.add_parser("admin-bootstrap", help="Create the initial administrator with TOTP 2FA")

    ghost = sub.add_parser("ghost-scan", help="Scan configured Ghost Files™ paths")
    ghost.add_argument("--path", action="append", default=[])

    baseline = sub.add_parser("ghost-baseline", help="Create a SHA-256 integrity baseline")
    baseline.add_argument("--path", action="append", default=[])
    baseline.add_argument("--baseline", default=os.path.join(
        os.getenv("AEGIS_STATE_DIR", "/var/lib/aegis-skyshield"),
        "ghost-files-baseline.json"))

    verify = sub.add_parser("ghost-verify", help="Compare paths against a saved integrity baseline")
    verify.add_argument("--path", action="append", default=[])
    verify.add_argument("--baseline", default=os.path.join(
        os.getenv("AEGIS_STATE_DIR", "/var/lib/aegis-skyshield"),
        "ghost-files-baseline.json"))

    args = parser.parse_args()
    print(BANNER)
    if args.command == "status":
        print(json.dumps(system_snapshot(), indent=2))
        return
    if args.command == "admin-bootstrap":
        bootstrap_admin()
        return

    paths = configured_paths(args)
    state_dir = Path(os.getenv("AEGIS_STATE_DIR", "/var/lib/aegis-skyshield"))
    if args.command == "ghost-scan":
        print(json.dumps(scan_paths(paths), indent=2))
    elif args.command == "ghost-baseline":
        destination = Path(args.baseline).expanduser().resolve()
        records = write_baseline(paths, destination)
        record_event(state_dir, {"category": "ghost_files", "event": "baseline_created",
                                 "baseline": str(destination), "paths": len(paths),
                                 "files": len(records)})
        print(json.dumps({"baseline": str(destination), "files": len(records)}, indent=2))
    elif args.command == "ghost-verify":
        baseline_path = Path(args.baseline).expanduser().resolve()
        if not baseline_path.is_file():
            raise SystemExit(f"Baseline not found: {baseline_path}. Run aegis ghost-baseline first.")
        changes = compare_baseline(baseline_path, paths)
        record_event(state_dir, {"category": "ghost_files", "event": "integrity_check",
                                 "baseline": str(baseline_path), "changes": len(changes)})
        print(json.dumps({"baseline": str(baseline_path), "changes": changes,
                          "clean": not changes}, indent=2))


if __name__ == "__main__":
    main()
