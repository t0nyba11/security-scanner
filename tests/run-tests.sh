#!/usr/bin/env bash
# Tests the skill's Bash code: the redaction filter, the search patterns (grep -E), and osv-cache.sh.
# The cache tests query api.osv.dev with the public packages in tests/fixtures/inventory.tsv.
#
# Usage: bash tests/run-tests.sh
# Set SHARED_CACHE to a directory to keep the cache, so tests/run-tests.ps1 can check that
# osv-cache.ps1 reads what osv-cache.sh wrote.

set -u

root=$(cd "$(dirname "$0")/.." && pwd)
skill="$root/.agents/skills/security-scanner"
fixtures="$root/tests/fixtures"
tmp=$(mktemp -d)
trap 'rm -rf "$tmp"' EXIT
bash_bin=${BASH:-bash}
failures=0

pass() { printf 'ok   %s\n' "$1"; }
fail() { printf 'FAIL %s\n' "$1"; failures=$((failures + 1)); }

echo "bash $BASH_VERSION on $(uname -s)"

# --- Redaction filter -------------------------------------------------------------------------

eval "$(sed -n '/^REDACT_AWK=/,/^redact() /p' "$skill/references/secrets.md")"
eval "$(sed -n '/^show_redacted() {/,/^}/p' "$skill/references/secrets.md")"

redact < "$fixtures/redact-input.txt" > "$tmp/redact-out.txt"
if grep -n Hunter2pw "$tmp/redact-out.txt"; then fail "redaction: fake secret leaked (lines above)"; else pass "redaction: no fake secret in output"; fi
if diff "$fixtures/redact-expected.txt" "$tmp/redact-out.txt"; then pass "redaction: output matches expected"; else fail "redaction: output differs from expected (diff above)"; fi
show_redacted "$fixtures/redact-input.txt" 6 > "$tmp/show-out.txt"
if grep -q Hunter2pw "$tmp/show-out.txt"; then fail "redaction: show_redacted leaked inside a YAML block"; else pass "redaction: show_redacted hides YAML block values"; fi

# --- Search patterns --------------------------------------------------------------------------

for f in source-review.md secrets.md ci-cd.md; do
  sed -n -E 's/^ *`([^`]+)`$/\1/p; s/^\* .*: `([^`]+)`$/\1/p' "$skill/references/$f"
done > "$tmp/patterns.txt"
sed 's/~//g' "$fixtures/pattern-samples.txt" > "$tmp/samples.txt"

total=0; bad=0
while IFS= read -r p; do
  total=$((total + 1))
  grep -Eiq -e "$p" "$tmp/samples.txt"
  case $? in
    0) ;;
    1) echo "  no sample matches: $p"; bad=$((bad + 1)) ;;
    *) echo "  does not compile in grep -E: $p"; bad=$((bad + 1)) ;;
  esac
done < "$tmp/patterns.txt"
if [ "$total" -lt 90 ]; then fail "patterns: only $total extracted, expected 90 or more"
elif [ "$bad" -gt 0 ]; then fail "patterns: $bad of $total failed (listed above)"
else pass "patterns: all $total compile in grep -E and match a sample"; fi

# --- osv-cache.sh -----------------------------------------------------------------------------

cache=${SHARED_CACHE:-$tmp/cache}
if command -v cygpath >/dev/null 2>&1; then cache=$(cygpath -u "$cache"); fi # Windows Git Bash
rm -rf "$cache"
script="$skill/scripts/osv-cache.sh"
inventory="$fixtures/inventory.tsv"

# check_statuses LABEL STATUS OUTPUT_FILE: every line must have STATUS, one line per inventory package.
packages=$(grep -cv '^#' "$inventory")
check_statuses() {
  local label=$1 want=$2 out=$3 ok=1 lines st name
  lines=$(wc -l < "$out" | tr -d ' ')
  [ "$lines" -eq "$packages" ] || { echo "  expected $packages lines, got $lines"; ok=0; }
  while IFS=$'\t' read -r st _ _ _ name _ _; do
    [ "$st" = "$want" ] || { echo "  $name: $st"; ok=0; }
  done < "$out"
  if [ "$ok" -eq 1 ]; then pass "$label: all $want"; else fail "$label: expected all $want"; fi
}

# check_ids OUTPUT_FILE NAME EXPECTED: EXPECTED is an advisory ID that must be listed, or - for none.
check_ids() {
  local out=$1 name=$2 want=$3 ids
  ids=$(awk -F'\t' -v n="$name" '$5 == n { print $3 }' "$out")
  case ",$ids," in
    *",$want,"*) pass "osv-cache.sh: $name lists $want" ;;
    *) fail "osv-cache.sh: $name lists '$ids', expected $want" ;;
  esac
}

"$bash_bin" "$script" --batch-size 2 --cache-dir "$cache" "$inventory" > "$tmp/run1.txt"
check_statuses "osv-cache.sh first run (batches of 2)" fetched "$tmp/run1.txt"
check_ids "$tmp/run1.txt" lodash GHSA-35jh-r3h4-6jhm
check_ids "$tmp/run1.txt" Newtonsoft.Json GHSA-5crp-9r3c-p9vr
check_ids "$tmp/run1.txt" security-scanner-test-no-such-package -
check_ids "$tmp/run1.txt" actions/download-artifact GHSA-cxww-7g56-2vh6
check_ids "$tmp/run1.txt" pkg:npm/lodash@4.17.20 GHSA-35jh-r3h4-6jhm
check_ids "$tmp/run1.txt" pkg:maven/org.apache.logging.log4j/log4j-core@2.14.1 GHSA-jfh8-c2jp-5v3q
if [ -f "$cache/osv/npm/%40types%2Fnode@20.0.0.json" ] && [ -f "$cache/osv/GitHub%20Actions/actions%2Fdownload-artifact.json" ] &&
   [ -f "$cache/osv/purl/pkg%3Anpm%2Flodash%404.17.20.json" ]; then
  pass "osv-cache.sh: cache file names are percent-encoded"
else
  fail "osv-cache.sh: expected percent-encoded cache file names"; find "$cache" -type f
fi

"$bash_bin" "$script" --cache-dir "$cache" "$inventory" > "$tmp/run2.txt"
check_statuses "osv-cache.sh second run" cached "$tmp/run2.txt"

"$bash_bin" "$script" --offline --max-age-hours 0 --cache-dir "$cache" "$inventory" > "$tmp/run3.txt"
check_statuses "osv-cache.sh offline with expired cache" stale "$tmp/run3.txt"

"$bash_bin" "$script" --offline --cache-dir "$tmp/empty-cache" "$inventory" > "$tmp/run4.txt"
check_statuses "osv-cache.sh offline with no cache" missing "$tmp/run4.txt"

# --- Line endings -----------------------------------------------------------------------------

crlf=0
for f in "$skill/scripts/osv-cache.sh" "$root/tests/run-tests.sh" "$fixtures"/*; do
  if grep -q "$(printf '\r')" "$f"; then echo "  CRLF line endings: $f"; crlf=1; fi
done
if [ "$crlf" -eq 0 ]; then pass "line endings: scripts and fixtures use LF"; else fail "line endings: CRLF found (listed above)"; fi

echo
if [ "$failures" -eq 0 ]; then echo "All Bash tests passed."; else echo "$failures Bash test(s) failed."; fi
[ "$failures" -eq 0 ]
