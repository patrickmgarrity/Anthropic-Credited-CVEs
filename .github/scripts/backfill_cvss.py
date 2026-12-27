#!/usr/bin/env python3
"""Backfill missing CVSS base scores from the GHSA and NVD.

Walks every published entry under cves/ whose `cvss` is null and looks the score
up:

  1. in its GHSA, when the entry has one (global advisory database, else the
     repository advisory its ghsa_link points to). Many advisories are scored
     in CVSS v4 only, which the scanners used to miss; and GHSA-only entries
     (no CVE yet) have no NVD record at all.
  2. in NVD (NIST), when the entry has a CVE. NVD routinely enriches records
     the CNA left blank, and often adds a score days after a CVE is first
     published.

Both prefer v4.0, then v3.x. Running this periodically (see scan-cves.yml)
self-heals entries the scanners couldn't score at creation.

Reserved entries are skipped. Best-effort: NVD requests are spaced to respect
its anonymous rate limit, and any lookup that fails or returns no score leaves
the entry unchanged.

Run from the repo root:  python .github/scripts/backfill_cvss.py
"""
from __future__ import annotations

import sys
import time

from scan_cves import (
    NVD_SLEEP_SECONDS,
    fetch_nvd_cvss,
    load_cves_yaml,
    write_cve_entry,
)
from scan_ghsas import (
    ADVISORY_URL,
    fetch_repo_advisory,
    ghsa_cvss,
    http_get,
    repo_from_ghsa_link,
)


def ghsa_score(entry: dict) -> float | None:
    ghsa_id = entry.get("ghsa")
    if not ghsa_id:
        return None
    try:
        adv, _ = http_get(ADVISORY_URL.format(ghsa_id=ghsa_id))
    except RuntimeError as exc:
        print(f"  {ghsa_id}: GHSA lookup failed: {exc}", file=sys.stderr)
        adv = None
    if adv is None:
        repo = repo_from_ghsa_link(entry.get("ghsa_link"))
        adv = fetch_repo_advisory(repo, ghsa_id) if repo else None
    return ghsa_cvss(adv) if adv else None


def main() -> int:
    missing = [e for e in load_cves_yaml()
               if e.get("cvss") is None and e.get("status") != "reserved"]
    if not missing:
        print("No published entries are missing CVSS.")
        return 0

    print(f"{len(missing)} published entr{'y' if len(missing) == 1 else 'ies'} "
          f"missing CVSS; querying GHSA / NVD...")
    updated = 0
    for entry in missing:
        ident = entry.get("cve") or entry.get("ghsa")
        score, source = ghsa_score(entry), "GHSA"
        if score is None and entry.get("cve"):
            score, source = fetch_nvd_cvss(entry["cve"]), "NVD"
            time.sleep(NVD_SLEEP_SECONDS)  # respect NVD rate limit
        if score is not None:
            entry["cvss"] = score
            write_cve_entry(entry)
            updated += 1
            print(f"  {ident}: set cvss = {score} (from {source})")
        else:
            print(f"  {ident}: no CVSS in GHSA or NVD (left null)")

    print(f"\nBackfilled {updated}/{len(missing)} entries. "
          f"README.md and cves.yaml regenerate on merge (or run render_readme.py).")
    return 0


if __name__ == "__main__":
    sys.exit(main())
