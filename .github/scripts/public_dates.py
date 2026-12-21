#!/usr/bin/env python3
"""
One definition of an entry's `date`: the FIRST PUBLIC disclosure date,
i.e. the earliest of

  - the CVE record's `datePublished` (MITRE cveawg), and
  - the GHSA's `published_at` (GitHub global advisory database, or the
    repository advisory when it never reached the global database).

Every scanner that creates or updates an entry should take its date from
here, so records agree no matter which scanner found them first.

Not used as a final date: the Anthropic ledger's discovered_on /
committed_at / revealed_at, and the GitHub first-mention date. They are
private-timeline or loosely maintained, and are only acceptable as a
placeholder while no public CVE or GHSA date exists (e.g. reserved CVEs).

Dates are UTC, truncated to YYYY-MM-DD.

Imports of the fetchers are done lazily inside the functions because
scan_ghsas / scan_ledger / recheck_reserved import this module too.
"""

from __future__ import annotations

import sys


def earliest(*dates) -> str | None:
    """Earliest of the non-empty dates (anything str()-able as YYYY-MM-DD...)."""
    vals = [str(d)[:10] for d in dates if d]
    return min(vals) if vals else None


def cve_published(cve_id: str | None) -> str | None:
    """MITRE datePublished for a PUBLISHED CVE, else None (reserved,
    rejected, or lookup failure)."""
    if not cve_id:
        return None
    from recheck_reserved import fetch_record
    try:
        record = fetch_record(cve_id)
    except RuntimeError as e:
        print(f"  {cve_id}: MITRE lookup failed ({e})", file=sys.stderr)
        return None
    meta = (record or {}).get("cveMetadata") or {}
    if meta.get("state") != "PUBLISHED":
        return None
    return (meta.get("datePublished") or "")[:10] or None


def public_advisory(ghsa_id: str | None, ghsa_link: str | None = None) -> dict | None:
    """The public GHSA: global database first, else the repository advisory
    its ghsa_link points at. None if it isn't public (or the lookup failed)."""
    if not ghsa_id:
        return None
    from scan_ledger import fetch_global_advisory
    from scan_ghsas import fetch_repo_advisory, repo_from_ghsa_link
    try:
        adv = fetch_global_advisory(ghsa_id)
    except RuntimeError as e:
        print(f"  {ghsa_id}: GitHub lookup failed ({e})", file=sys.stderr)
        adv = None
    if adv is None:
        repo = repo_from_ghsa_link(ghsa_link)
        adv = fetch_repo_advisory(repo, ghsa_id) if repo else None
    return adv


def ghsa_published(ghsa_id: str | None, ghsa_link: str | None = None,
                   advisory: dict | None = None) -> str | None:
    """published_at of a public GHSA (the given advisory, or looked up)."""
    adv = advisory if advisory is not None else public_advisory(ghsa_id, ghsa_link)
    return ((adv or {}).get("published_at") or "")[:10] or None


def public_date(cve_id: str | None = None, ghsa_id: str | None = None,
                ghsa_link: str | None = None, *, known: tuple = ()) -> str | None:
    """First public disclosure date for an entry, or None if neither its CVE
    nor its GHSA is public yet. `known` = dates already in hand (e.g. the
    published_at of an advisory just fetched) to save a lookup."""
    return earliest(*known, cve_published(cve_id), ghsa_published(ghsa_id, ghsa_link))
