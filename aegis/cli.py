import argparse

from aegis.admin_setup import bootstrap_admin

BANNER = "AEGIS SKYSHIELD™ | MADE BY SKYKING™"


def main():
    parser = argparse.ArgumentParser(prog="aegis", description=BANNER)
    sub = parser.add_subparsers(dest="command", required=True)
    sub.add_parser("admin-bootstrap", help="Create the initial administrator with password authentication")

    args = parser.parse_args()
    print(BANNER)
    if args.command == "admin-bootstrap":
        bootstrap_admin()


if __name__ == "__main__":
    main()
