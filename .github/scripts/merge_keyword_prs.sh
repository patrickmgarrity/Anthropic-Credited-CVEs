#!/usr/bin/env bash
# Merge every open "[candidate] CVE-... — keyword match" bot PR.
# Usage: bash .github/scripts/merge_keyword_prs.sh      (lists them, asks before merging)
#        bash .github/scripts/merge_keyword_prs.sh -y   (no prompt)
set -euo pipefail

prs=$(gh pr list --author app/github-actions --state open --limit 500 \
        --json number,title \
        -q '.[] | select(.title | test("keyword match")) | "\(.number)\t\(.title)"')

if [[ -z "$prs" ]]; then
  echo "No open keyword-match PRs."
  exit 0
fi

echo "$prs"
echo "---- $(wc -l <<<"$prs" | tr -d ' ') PR(s)"

if [[ "${1:-}" != "-y" ]]; then
  read -r -p "Merge all of these? [y/N] " ans
  [[ "$ans" == [yY]* ]] || { echo "Aborted."; exit 1; }
fi

failed=()
while IFS=$'\t' read -r n _; do
  if gh pr merge "$n" --squash --delete-branch; then
    echo "merged #$n"
  else
    failed+=("$n")
  fi
done <<<"$prs"

if (( ${#failed[@]} )); then
  echo "FAILED: ${failed[*]}"
  exit 1
fi
