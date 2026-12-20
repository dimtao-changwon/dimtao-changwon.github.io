"""Command line: ``python3 -m pii_check (--private-terms PATH | --no-private-terms) --repo PATH {staged,history}``."""

import argparse
import sys
from pathlib import Path

from pii_check import scan


def main() -> int:
    parser = argparse.ArgumentParser(
        prog="python3 -m pii_check",
        description="Find personal data in the repo; prints locations and rule ids, never the data.",
    )
    terms = parser.add_mutually_exclusive_group(required=True)
    terms.add_argument(
        "--private-terms",
        type=Path,
        help="the owner's private word list, kept outside the repo",
    )
    terms.add_argument(
        "--no-private-terms",
        action="store_true",
        help="run without the private word list",
    )
    parser.add_argument(
        "--repo", type=Path, default=Path("."), help="the repo to scan (default: .)"
    )
    parser.add_argument(
        "mode",
        choices=sorted(scan.SCANS),
        help="staged: the next commit; history: every ref",
    )
    args = parser.parse_args()
    private_terms = (
        () if args.no_private_terms else scan.load_private_terms(args.private_terms)
    )
    return scan.run(args.mode, args.repo, private_terms)


if __name__ == "__main__":
    sys.exit(main())
