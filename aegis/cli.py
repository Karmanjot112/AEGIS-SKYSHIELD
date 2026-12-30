import argparse
import json
import os
from pathlib import Path
from aegis.monitor import system_snapshot
from aegis.ghost_files import scan_paths

BANNER = 'AEGIS SKYSHIELD™ | MADE BY SKYKING™'

def main():
    parser = argparse.ArgumentParser(prog='aegis', description=BANNER)
    sub = parser.add_subparsers(dest='command', required=True)
    sub.add_parser('status', help='Show host health snapshot')
    ghost = sub.add_parser('ghost-scan', help='Scan configured Ghost Files™ paths')
    ghost.add_argument('--path', action='append', default=[])
    args = parser.parse_args()
    print(BANNER)
    if args.command == 'status':
        print(json.dumps(system_snapshot(), indent=2))
    elif args.command == 'ghost-scan':
        paths = args.path or [p for p in os.getenv('AEGIS_GHOST_FILES_PATHS', '').split(':') if p]
        print(json.dumps(scan_paths([Path(p) for p in paths]), indent=2))

if __name__ == '__main__':
    main()
