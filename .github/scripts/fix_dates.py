#!/usr/bin/env python3
"""
Check (default) or fix (--write) every entry's `date` against the rule in
public_dates.py: the first public disclosure date = earliest of the CVE's
datePublished and the GHSA's published_at.

Entries whose CVE and GHSA are both non-public keep their placeholder date
and are listed as "unverifiable".

Only the `date:` line of each changed file is rewritten, so formatting and
field order are untouched. README.md / cves.yaml are not regenerated here;
the render workflow does that on push (or run render_readme.py).

Usage:
    python .github/scripts/fix_dates.py            # report drift, exit 1 if any
    python .github/scripts/fix_dates.py --write    # rewrite drifted dates
"""

from __future__ import annotations

import argparse
import re
import sys
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))
import yaml  # noqa: E402
from public_dates import public_date  # noqa: E402

CVES_DIR = Path("cves")
DATE_LINE = re.compile(r"^date: .*$", re.M)


def check(path: Path) -> tuple[Path, str | None, str | None]:
    e = yaml.safe_load(path.read_text()) or {}
    current = str(e["date"])[:10] if e.get("date") else None
    return path, current, public_date(e.get("cve"), e.get("ghsa"), e.get("ghsa_link"))


def main() -> int:
    ap = argparse.ArgumentParser()
    ap.add_argument("--write", action="store_true", help="rewrite drifted dates")
    ap.add_argument("--workers", type=int, default=8)
    args = ap.parse_args()

    paths = sorted(CVES_DIR.glob("*.yaml"))
    with ThreadPoolExecutor(args.workers) as ex:
        results = list(ex.map(check, paths))

    drift = [(p, cur, new) for p, cur, new in results if new and new != cur]
    unverifiable = [(p, cur) for p, cur, new in results if not new]

    for p, cur, new in drift:
        print(f"{p.stem}: {cur} -> {new}")
        if args.write:
            text = p.read_text()
            text, n = DATE_LINE.subn(f"date: '{new}'", text, count=1)
            if n != 1:
                print(f"  {p}: no date line found; skipped", file=sys.stderr)
                continue
            p.write_text(text)
    print(f"\n{len(results)} entries: {len(drift)} "
          f"{'fixed' if args.write else 'drifted'}, "
          f"{len(unverifiable)} with no public CVE/GHSA date (placeholder kept): "
          + ", ".join(p.stem for p, _ in unverifiable))
    return 1 if drift and not args.write else 0


if __name__ == "__main__":
    sys.exit(main())
