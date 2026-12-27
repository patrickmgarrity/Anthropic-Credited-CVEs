#!/usr/bin/env python3
"""
Scan *repository* security advisories of every project enrolled in
Anthropic's OSS Scanner (github.com/anthropics/oss-scanner) for
Anthropic-credited advisories.

Why a separate scanner: scan_ghsas.py reads GitHub's *global* advisory
database. Most OSS Scanner findings are published as repository advisories
that never reach it (no supported ecosystem/package, or not yet reviewed), so
/advisories/<id> returns 404 and the forward scan never sees them. They are
public, though, under each repo's Security tab, and usually cite the finding
id (ANT-2026-XXXXXXXX), say "OSS Scanner", or credit the `oss-scanner`
account. The GitHub search API does not index advisories, so
report_ant_github.py (issues/PRs) cannot find them either.

How it works
------------
1. Repos to scan = the `repo:` of every projects/<name>/project.yaml in
   anthropics/oss-scanner (shallow clone), plus any repo already linked from a
   `ghsa_link` in cves/. Extra repos can be listed under `advisory_repos:` in
   keywords.yaml.
2. For each repo, list published repository advisories (paginated).
3. Match with scan_ghsas.advisory_matches() using keywords.yaml (text
   keywords + github_usernames against the structured credits), then keep
   only matches tied to Anthropic (see classify()): a collaborator name
   alone (Trail of Bits, Ada Logics, ...) is dropped, since those firms
   also credit other partners such as OpenAI.
4. New matches (published on or after MIN_PUBLISHED, CVE and GHSA not already in cves/, GHSA not in this scanner's
   seen list) are grouped by repo: ONE candidate PR per repo, adding one
   cves/<CVE or GHSA>.yaml per advisory. A first backfill therefore opens
   ~one PR per project instead of one per advisory. At most
   MAX_PRS_PER_RUN PRs per run; the rest roll over to the next run.
5. GHSAs in an opened PR are recorded in state/repo_advisories.json and are
   never re-proposed (closing the PR rejects them for good, like the other
   scanners). A repo whose candidate PR is still open is skipped until that
   PR is merged or closed.

Usage (repo root):
    SEARCH_TOKEN=... python3 .github/scripts/scan_repo_advisories.py --dry-run
    python3 .github/scripts/scan_repo_advisories.py --dry-run --repos pypa/pipx
    GITHUB_REPOSITORY=owner/repo python3 .github/scripts/scan_repo_advisories.py

--dry-run prints what would be proposed and writes
repo_advisory_report.json; nothing is committed, pushed or saved.

Rate limits: ~600 repos -> ~600-700 REST calls per run (personal token: 5,000/hr).
"""

from __future__ import annotations

import argparse
import datetime as dt
import json
import os
import re
import sys
import tempfile
import time
from collections import defaultdict
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path
from urllib.error import HTTPError, URLError
from urllib.request import Request, urlopen

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import yaml  # noqa: E402
from scan_cves import KEYWORDS_PATH, USER_AGENT, load_cves_yaml, run, write_cve_entry  # noqa: E402
from scan_ghsas import (  # noqa: E402
    PR_PAUSE_SECONDS,
    REPO_ADVISORY_LINK_RE,
    advisory_matches,
    extract_ghsa_summary,
    load_keyword_config,
    parse_next_link,
    reset_to_base,
)

OSS_SCANNER_REPO = "https://github.com/anthropics/oss-scanner.git"
STATE_PATH = Path("state/repo_advisories.json")
REPORT_PATH = Path("repo_advisory_report.json")
BRANCH_PREFIX = "auto-repo-adv/"
MAX_PRS_PER_RUN = int(os.environ.get("REPO_ADV_MAX_PRS", "25"))
# Only advisories published on or after this date. Keywords include long-time
# collaborators (Doyensec, Calif.io, Ada Logics, Trail of Bits, researchers),
# so without a floor their pre-Anthropic work (e.g. a 2023 Doyensec XSS)
# matched too. Same cutoff report_ant_github.py applies to linked CVEs.
MIN_PUBLISHED = os.environ.get("REPO_ADV_MIN_PUBLISHED", "2026-01-01")
WORKERS = 6
GITHUB_REPO_RE = re.compile(r"https?://github\.com/([\w.-]+)/([\w.-]+?)(?:\.git)?/?(?:#.*)?$")
ANT_ID_RE = re.compile(r"\bANT-2026-[0-9A-Z]{4,10}\b")
# Wording that ties an advisory to the scanner itself, not just to Anthropic
# (advisories also mention "Anthropic API keys", "written with Claude", ...).
SCANNER_TEXT_RE = re.compile(
    r"oss[ -]?scanner"
    r"|scan(?:ner)?\s+(?:run|operated)\s+by\s+anthropic"
    r"|anthropic'?s?\s+(?:open[ -]source\s+)?(?:security\s+)?scann"
    # Credit phrasings for Anthropic itself (not tool-use disclosures such as
    # "Anthropic API key" or "Co-Authored-By: Claude <noreply@anthropic.com>").
    # Matched against markdown-stripped text (see anthropic_text()).
    r"|(?:discovered|reported|disclosed|found|identified)\b[^.\n]{0,40}"
    r"\bby\s+(?:the\s+)?(?:@?claude\W{1,4})?anthropic\b"   # by Claude (Anthropic)
    r"|in\s+collaboration\s+with\s+(?:@?claude\s+and\s+)?anthropic"
    r"|anthropic\s+(?:cvd|mythos|research|security\s+team|agents?\b)"
    r"|anthropic'?s\s+coordinated\s+vulnerability"
    r"|anthropic\s+used\s+claude"
    r"|(?:assistance|assisted)\s+(?:to|from|by)\s+anthropic"
    r"|^\W*(?:credits?|acknowledge?ments?|thanks)\s*[:\-][^\n]*\banthropic\b"
    r"|glasswing"                                          # Anthropic's program
    r"|mythos\s+(?:\(anthropic[^)]*\)\s+)?audit",
    re.I | re.M)


def anthropic_text(adv: dict) -> str:
    """Summary + description with markdown emphasis removed, so that
    "in collaboration with **Anthropic**" reads as plain text."""
    text = (adv.get("summary") or "") + "\n" + (adv.get("description") or "")
    return re.sub(r"[*_`]", "", text)


CREDITS_SECTION_RE = re.compile(
    r"^#{1,6}\s*(?:credits?|acknowledge?ments?|reported by)\s*\n+(.+?)(?:\n\s*\n|\n#|\Z)",
    re.I | re.M | re.S)


# ---------- HTTP ----------

def _headers() -> dict:
    h = {"User-Agent": USER_AGENT, "Accept": "application/vnd.github+json",
         "X-GitHub-Api-Version": "2022-11-28"}
    # The Actions GITHUB_TOKEN is scoped to this repo; a personal token is
    # needed for a sane rate limit against ~600 other repos.
    token = (os.environ.get("SEARCH_TOKEN") or os.environ.get("GITHUB_TOKEN")
             or os.environ.get("GH_TOKEN"))
    if token:
        h["Authorization"] = f"Bearer {token}"
    return h


def get_json(url: str, retries: int = 4):
    """(body, headers); body None on 403/404 (advisories disabled, repo gone)."""
    err = None
    for attempt in range(retries):
        try:
            with urlopen(Request(url, headers=_headers()), timeout=30) as r:
                return json.loads(r.read().decode("utf-8")), dict(r.headers.items())
        except HTTPError as e:
            if e.code == 404:
                return None, {}
            if e.code in (403, 429):
                reset = (e.headers or {}).get("X-RateLimit-Reset")
                remaining = (e.headers or {}).get("X-RateLimit-Remaining")
                if remaining == "0" and reset:
                    wait = max(1, int(reset) - int(time.time())) + 2
                    if wait > 900:
                        raise RuntimeError(f"rate limited for {wait}s; giving up") from e
                    print(f"  rate limited; sleeping {wait}s", file=sys.stderr)
                    time.sleep(wait)
                    continue
                if e.code == 403:
                    return None, {}
            err = e
        except (URLError, TimeoutError, json.JSONDecodeError) as e:
            err = e
        time.sleep(2 ** attempt)
    raise RuntimeError(f"failed to fetch {url}: {err}")


def list_repo_advisories(repo: str) -> tuple[str, list[dict], str]:
    url = f"https://api.github.com/repos/{repo}/security-advisories?state=published&per_page=100"
    out: list[dict] = []
    try:
        while url:
            body, headers = get_json(url)
            if body is None:
                return repo, out, "unavailable"
            out.extend(body)
            url = parse_next_link(headers.get("Link"))
    except RuntimeError as e:
        return repo, out, str(e)[:200]
    return repo, out, ""


# ---------- Repo list ----------

def enrolled_repos() -> dict[str, str]:
    """owner/repo (lowercased key) -> OSS Scanner project name."""
    repos: dict[str, str] = {}
    with tempfile.TemporaryDirectory() as tmp:
        res = run(["git", "clone", "-q", "--depth", "1", OSS_SCANNER_REPO, tmp], check=False)
        if res.returncode != 0:
            print(f"  could not clone oss-scanner: {res.stderr.strip()}", file=sys.stderr)
            return repos
        for yml in sorted(Path(tmp, "projects").glob("*/project.yaml")):
            try:
                cfg = yaml.safe_load(yml.read_text(encoding="utf-8")) or {}
            except yaml.YAMLError:
                continue
            m = GITHUB_REPO_RE.match(str(cfg.get("repo") or "").strip())
            if m:
                repos.setdefault(f"{m.group(1)}/{m.group(2)}".lower(), yml.parent.name)
    return repos


def tracked_repos(entries: list[dict]) -> set[str]:
    out = set()
    for e in entries:
        m = REPO_ADVISORY_LINK_RE.match(e.get("ghsa_link") or "")
        if m:
            out.add(m.group(1).lower())
    return out


def extra_repos() -> set[str]:
    if not KEYWORDS_PATH.exists():
        return set()
    raw = yaml.safe_load(KEYWORDS_PATH.read_text(encoding="utf-8")) or {}
    return {str(r).strip().lower() for r in (raw.get("advisory_repos") or []) if str(r).strip()}


# ---------- Entries ----------

def credit_text(adv: dict) -> str:
    """Prose credit from the advisory's Credits section, else structured logins."""
    m = CREDITS_SECTION_RE.search(adv.get("description") or "")
    if m:
        text = " ".join(m.group(1).split())
        return text[:300]
    return ""


def classify(adv: dict, matches: dict) -> str | None:
    """How a keyword match ties the advisory to Anthropic.

    "strong" (added): a structured credit to a watched account, an ANT-2026
    id, scanner / Anthropic-credit wording, or Anthropic named in the
    advisory's Credits section ("Discovered by Claude, Anthropic's AI
    assistant", "Anthropic and Ada Logics").
    "weak" (listed in the PR for review, not added): Anthropic is mentioned
    somewhere else, e.g. "Anthropic API key" or an AI-use disclosure.
    None (dropped): only a collaborator matched (Trail of Bits, Ada Logics,
    Doyensec, ...). Those firms also work with others, e.g. Trail of Bits
    "in collaboration with OpenAI", so the name alone is not an Anthropic
    finding.
    """
    if "credits.user.login" in matches:
        return "strong"
    text = anthropic_text(adv)
    if ANT_ID_RE.search(text) or SCANNER_TEXT_RE.search(text):
        return "strong"
    m = CREDITS_SECTION_RE.search(adv.get("description") or "")
    if m and "anthropic" in m.group(1).lower():
        return "strong"
    if "anthropic" in text.lower():
        return "weak"
    return None


def build_entry(adv: dict, repo: str) -> dict:
    adv = dict(adv)
    adv["credits"] = adv.get("credits_detailed") or []
    entry = extract_ghsa_summary(adv)
    entry["ghsa_link"] = adv.get("html_url") or f"https://github.com/{repo}/security/advisories/{adv['ghsa_id']}"
    # Repository advisories often have no package; fall back to owner/repo.
    if not entry.get("product") or entry.get("vendor") in ("", "other"):
        owner, name = repo.split("/", 1)
        entry["vendor"], entry["product"] = (entry.get("vendor") if entry.get("vendor") not in ("", "other") else owner,
                                             entry.get("product") or name)
    # Go modules: "github.com/owner/name/v3" -> vendor owner, product name.
    pkg = f"{entry.get('vendor')}/{entry.get('product')}"
    m = re.match(r"(?:github\.com|gitlab\.com|codeberg\.org)/([^/]+)/([^/]+)", pkg)
    if m:
        entry["vendor"], entry["product"] = m.group(1), m.group(2)
    text = (adv.get("summary") or "") + "\n" + (adv.get("description") or "")
    ids = sorted(set(ANT_ID_RE.findall(text)))
    prose = credit_text(adv)
    if prose:
        entry["credit"] = prose + (f" | {entry['credit']}" if entry.get("credit") else "")
    # Make the Anthropic attribution visible in the credit column when the
    # structured credits only name maintainers/submitters.
    if "anthropic" not in (entry.get("credit") or "").lower():
        sm = SCANNER_TEXT_RE.search(anthropic_text(adv))
        tag = (" ".join(sm.group(0).split()) if sm
               else "Anthropic OSS Scanner" if ids else "")
        if tag:
            entry["credit"] = " | ".join(x for x in (tag, entry.get("credit")) if x)
    if ids:
        entry["notes"] = "Anthropic finding " + ", ".join(ids) + ", seen in the repository advisory"
    return entry


# ---------- PRs ----------

def open_repo_pr(gh_repo: str, src_repo: str, project: str | None,
                 items: list[tuple[dict, dict, dict]], weak: list[tuple[dict, dict]]) -> bool:
    branch = BRANCH_PREFIX + src_repo.replace("/", "--").lower()
    base = run(["git", "rev-parse", "--abbrev-ref", "HEAD"]).stdout.strip()
    try:
        run(["git", "fetch", "origin", base], check=False)
        run(["git", "branch", "-D", branch], check=False)
        run(["git", "checkout", "-b", branch])
        paths = [str(write_cve_entry(entry)) for entry, _, _ in items]
        run(["git", "add", *paths])
        run(["git", "commit", "-m", f"auto: add {len(items)} repository advisory/ies from {src_repo}"])
        push = run(["git", "push", "--force", "-u", "origin", branch], check=False)
        if push.returncode != 0:
            print(f"  push failed: {push.stderr.strip()}", file=sys.stderr)
            return False
        time.sleep(PR_PAUSE_SECONDS)
        title = f"[candidate] {src_repo}: {len(items)} repository advisory/ies"
        body = render_body(src_repo, project, items, weak)
        args = ["gh", "pr", "create", "--repo", gh_repo, "--base", base, "--head", branch,
                "--title", title, "--body", body]
        res = run(args + ["--label", "cve-candidate"], check=False)
        if res.returncode != 0 and "label" in res.stderr.lower():
            res = run(args, check=False)
        if res.returncode != 0:
            print(f"  pr create failed: {res.stderr.strip()}", file=sys.stderr)
            return False
        print(f"  opened PR: {res.stdout.strip()}")
        return True
    finally:
        reset_to_base(base)


def render_body(src_repo: str, project: str | None, items, weak=()) -> str:
    rows = []
    for entry, adv, matches in items:
        where = "; ".join(f"{loc}: {', '.join(dict.fromkeys(k))}" for loc, k in matches.items())
        summary = (adv.get("summary") or "").replace("|", "\\|")[:110]
        rows.append(f"| [{adv['ghsa_id']}]({entry['ghsa_link']}) | {entry.get('cve') or ''} | "
                    f"{adv.get('severity') or ''} | {entry.get('date') or ''} | {summary} | {where} |")
    enrolled = (f"Enrolled in the OSS Scanner as "
                f"[`projects/{project}`](https://github.com/anthropics/oss-scanner/tree/main/projects/{project})."
                if project else "Not in the OSS Scanner enrollment list (linked from cves/ or `advisory_repos`).")
    return f"""## Repository advisories from `{src_repo}`

{enrolled} These are published **repository** advisories that are not in GitHub's global advisory database, so `scan_ghsas.py` cannot see them. Each adds one file under `cves/`.

| GHSA | CVE | Severity | Date | Summary | Match |
| --- | --- | --- | --- | --- | --- |
{chr(10).join(rows)}

{weak_block(weak)}
---
**To accept:** merge. **To reject all:** close (these GHSAs are recorded as seen and won't be re-proposed). **To reject some:** delete their files on this branch, then merge.

_Surfaced automatically by `.github/scripts/scan_repo_advisories.py`._
"""


def weak_block(weak) -> str:
    if not weak:
        return ""
    lines = [f"- [{a['ghsa_id']}]({a.get('html_url')}) {(a.get('summary') or '')[:100]}" for a, _ in weak]
    return ("### Not added: keyword-only matches (" + str(len(weak)) + ")\n\n"
            "These mention a keyword (usually \"Anthropic\") but cite no ANT-2026 id, "
            "credit no watched account and do not name the scanner. Add by hand if real.\n\n"
            + "\n".join(lines) + "\n")


def open_branch_repos(gh_repo: str) -> set[str]:
    res = run(["gh", "pr", "list", "--repo", gh_repo, "--state", "open", "--limit", "500",
               "--json", "headRefName"], check=False)
    if res.returncode != 0:
        return set()
    return {p["headRefName"] for p in json.loads(res.stdout or "[]")
            if p["headRefName"].startswith(BRANCH_PREFIX)}


# ---------- Main ----------

def load_state() -> dict:
    if STATE_PATH.exists():
        try:
            return json.loads(STATE_PATH.read_text())
        except json.JSONDecodeError:
            pass
    return {}


def main() -> int:
    ap = argparse.ArgumentParser(description=__doc__.split("\n\n")[0])
    ap.add_argument("--dry-run", action="store_true", help="report only; no git, no PRs, no state")
    ap.add_argument("--repos", nargs="*", help="only scan these owner/repo (testing)")
    args = ap.parse_args()

    gh_repo = os.environ.get("GITHUB_REPOSITORY")
    if not args.dry_run and not gh_repo:
        print("GITHUB_REPOSITORY not set (use --dry-run locally)", file=sys.stderr)
        return 2

    keywords, usernames = load_keyword_config()
    entries = load_cves_yaml()
    by_cve = {e["cve"].upper() for e in entries if e.get("cve")}
    by_ghsa = {e["ghsa"].upper() for e in entries if e.get("ghsa")}
    state = load_state()
    seen = set(state.get("seen_ghsa_ids") or [])
    # GHSAs scan_ghsas.py already proposed or rejected (global database ones):
    # don't propose them a second time from the repository side.
    try:
        ghsa_state = json.loads(Path("state/seen.json").read_text())
        handled_elsewhere = set(ghsa_state.get("seen_ghsa_ids") or [])
    except (OSError, json.JSONDecodeError):
        handled_elsewhere = set()

    enrolled = enrolled_repos()
    if args.repos:
        repos = sorted({r.lower() for r in args.repos})
    else:
        repos = sorted(set(enrolled) | tracked_repos(entries) | extra_repos())
    print(f"Scanning {len(repos)} repo(s) ({len(enrolled)} enrolled in OSS Scanner); "
          f"{len(keywords)} keyword(s), {len(usernames)} username(s)")

    with ThreadPoolExecutor(WORKERS) as ex:
        results = list(ex.map(list_repo_advisories, repos))

    total = sum(len(a) for _, a, _ in results)
    errors = [(r, e) for r, _, e in results if e and e != "unavailable"]
    print(f"Fetched {total} published repository advisories; {len(errors)} error(s)")
    for r, e in errors[:10]:
        print(f"  {r}: {e}", file=sys.stderr)

    candidates: dict[str, list] = defaultdict(list)
    already = 0
    for repo, advs, _ in results:
        for adv in advs:
            gid = adv.get("ghsa_id") or ""
            if adv.get("withdrawn_at") or gid in seen or gid in handled_elsewhere:
                continue
            if (adv.get("published_at") or "")[:10] < MIN_PUBLISHED:
                continue
            fake = dict(adv, credits=adv.get("credits_detailed") or [])
            matches = advisory_matches(fake, keywords, usernames)
            if not matches:
                continue
            cve = (adv.get("cve_id") or "").upper()
            if gid.upper() in by_ghsa or (cve and cve in by_cve):
                already += 1
                continue
            tie = classify(adv, matches)
            if tie is None:
                continue
            candidates[repo].append((adv, matches, tie == "strong"))

    n_strong = sum(1 for v in candidates.values() for c in v if c[2])
    n_weak = sum(1 for v in candidates.values() for c in v if not c[2])
    print(f"Matches already tracked: {already}; new: {n_strong} strong + {n_weak} weak "
          f"(weak = keyword only, listed for review, not added) in {len(candidates)} repo(s)")

    if args.dry_run:
        report = []
        for repo, items in sorted(candidates.items(), key=lambda kv: -len(kv[1])):
            print(f"  {repo:50} strong={sum(1 for i in items if i[2]):4} "
                  f"weak={sum(1 for i in items if not i[2]):4}")
            for adv, matches, strong in items:
                e = build_entry(adv, repo) if not os.environ.get("NO_DATES") else {}
                report.append({"repo": repo, "project": enrolled.get(repo), "ghsa": adv["ghsa_id"],
                               "cve": adv.get("cve_id"), "severity": adv.get("severity"),
                               "summary": adv.get("summary"), "matches": matches, "strong": strong,
                               "entry": e})
        REPORT_PATH.write_text(json.dumps(report, indent=2, default=str))
        print(f"Dry run: wrote {REPORT_PATH}")
        return 0

    busy = open_branch_repos(gh_repo)
    opened = 0
    for repo, items in sorted(candidates.items(), key=lambda kv: -len(kv[1])):
        if opened >= MAX_PRS_PER_RUN:
            print(f"PR cap ({MAX_PRS_PER_RUN}) reached; remaining repos roll over to the next run")
            break
        branch = BRANCH_PREFIX + repo.replace("/", "--")
        if branch in busy:
            print(f"  {repo}: candidate PR still open; skipping")
            continue
        weak = [(adv, m) for adv, m, strong in items if not strong]
        built, seen_in_pr = [], set()
        for adv, matches, strong in items:
            if not strong:
                continue
            entry = build_entry(adv, repo)
            # Two advisories can share a CVE: keep one file per id.
            ident = (entry.get("cve") or entry.get("ghsa")).upper()
            if ident in seen_in_pr:
                continue
            seen_in_pr.add(ident)
            built.append((entry, adv, matches))
        if not built:
            # Weak-only repo: no PR. Leave them unseen; they show up in
            # --dry-run reports for a human to add by hand if real.
            continue
        print(f"{repo}: proposing {len(built)} advisory/ies ({len(weak)} weak listed)")
        if open_repo_pr(gh_repo, repo, enrolled.get(repo), built, weak):
            opened += 1
            seen.update(adv["ghsa_id"] for adv, _, _ in items)

    state["seen_ghsa_ids"] = sorted(seen)
    state["last_run"] = dt.datetime.now(dt.timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")
    STATE_PATH.parent.mkdir(parents=True, exist_ok=True)
    STATE_PATH.write_text(json.dumps(state, indent=2, sort_keys=True) + "\n")
    print(f"Done. Opened {opened} PR(s).")
    return 0


if __name__ == "__main__":
    sys.exit(main())
