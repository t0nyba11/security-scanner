#!/usr/bin/env bash
# Tests the skill's Bash code: the redaction filter, the search patterns (grep -E), osv-lookup.sh, and osv-summary.sh.
# The lookup tests query api.osv.dev with the public packages in tests/fixtures/inventory.tsv.
#
# Usage: bash tests/run-tests.sh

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

# Run the actual general search example against a credential in ordinary code.
printf '%s\n' 'client.Connect("Hunter2pw");' > "$tmp/example.cs"
search=$(sed -n '/^grep -rnIHEZ /,/^  done$/p' "$skill/SKILL.md" | sed 's/PATTERN/Connect/')
location=$(cd "$tmp" && eval "$search")
context=$(show_redacted "$tmp/example.cs" 1)
if [[ $location == './example.cs:1' && $context == *'[REDACTED]'* && $context != *Hunter2pw* ]]; then
  pass 'ordinary source search shows only location and redacted context'
else fail 'ordinary source search'; fi

# --- Search patterns --------------------------------------------------------------------------

for f in source-review.md secrets.md ci-cd.md containers-iac.md; do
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

# --- osv-lookup.sh ----------------------------------------------------------------------------

script="$skill/scripts/osv-lookup.sh"
inventory="$fixtures/inventory.tsv"
# Intercept curl in a subshell so no mixed inventory can reach a real service.
mock_lookup() (
  export fixtures tmp scenario=$1
  shift
  : > "$tmp/requests"
  curl() {
    local url body out
    while [ $# -gt 0 ]; do
      case $1 in
        -X) url=$3; shift 3 ;;
        --data-binary) body=$(cat "${2#@}"); shift 2 ;;
        -o) out=$2; shift 2 ;;
        *) shift ;;
      esac
    done
    printf '%s %s\n' "$url" "$body" >> "$tmp/requests"
    if [[ $scenario == mirror ]]; then echo '{"results":[{},{},{}]}' > "$out"
    elif [[ $scenario == all && $url == */querybatch ]]; then
      echo '{"results":[{"vulns":[{"id":"TEST-A"}]},{},{"vulns":[{"id":"TEST-A"}]}]}' > "$out"
    elif [[ $scenario == malformed ]]; then echo '{"results":[{]}' > "$out"
    elif [[ $url == */querybatch ]]; then cp "$fixtures/batch.json" "$out"
    elif [[ $body != *'"page_token":"page2="'* || $scenario == loop ]]; then cp "$fixtures/first.json" "$out"
    elif [[ $scenario == interrupted ]]; then return 1
    else cp "$fixtures/last.json" "$out"; fi
    printf 200
  }
  export -f curl
  "$bash_bin" "$script" "$@" "$fixtures/mixed.tsv" "$tmp/$scenario" > "$tmp/rows"
)
if mock_lookup complete && ! grep -Eq 'internal-parent|unknown|legacy' "$tmp/requests" &&
   grep -q lodash "$tmp/requests" && [ "$(grep -c '^skipped' "$tmp/rows")" = 3 ] &&
   grep -q $'^ok\tTEST-A,TEST-B\t' "$tmp/rows" &&
   [ "$(wc -l < "$tmp/complete/advisories.tsv")" -eq 3 ] && grep -q CVE-2000-1234 "$tmp/complete/advisories.tsv"; then
  pass 'public child only, all pages merged and deduplicated'
else fail 'public filtering and pagination'; fi
check_mixed_requests() {
  [ "$(wc -l < "$tmp/requests")" -eq "$2" ] &&
    grep -Fq "$1/v1/querybatch " "$tmp/requests" &&
    grep -q internal-parent "$tmp/requests" && grep -q lodash "$tmp/requests" &&
    grep -q 'pkg:npm/unknown@1' "$tmp/requests" && ! grep -q legacy "$tmp/requests" &&
    [ "$(cut -f1 "$tmp/rows" | paste -sd, -)" = 'ok,ok,skipped,ok' ]
}
if mock_lookup all --mode all && check_mixed_requests https://api.osv.dev 5 &&
   grep -q 'internal-parent.*CVE-2000-1234' "$tmp/all/advisories.tsv" &&
   grep -q 'unknown.*CVE-2000-1234' "$tmp/all/advisories.tsv"; then
  pass 'all labeled packages sent to OSV'
else fail 'all mode'; fi
if mock_lookup mirror --mode private --internal-url https://mirror.example.org &&
   check_mixed_requests https://mirror.example.org 1; then
  pass 'private mirror only'
else fail 'private mode'; fi
if mock_lookup offline --mode offline && [ ! -s "$tmp/requests" ] && [ "$(grep -c '^skipped' "$tmp/rows")" = 4 ]; then
  pass 'offline sends nothing'
else fail 'offline mode'; fi
for scenario in interrupted loop; do
  if mock_lookup "$scenario" && grep -q $'^partial\tTEST-A\t' "$tmp/rows" && grep -q TEST-A "$tmp/$scenario/advisories.tsv"; then
    pass "$scenario preserves partial coverage"
  else fail "$scenario pagination"; fi
done
if mock_lookup malformed && grep -q '^failed' "$tmp/rows"; then pass 'invalid batch rejected'; else fail 'invalid batch'; fi

if [ "${1:-}" != --offline ]; then
packages=$(grep -cv '^#' "$inventory")

# check_statuses LABEL STATUS OUTPUT_FILE: every line must have STATUS, one line per inventory package.
check_statuses() {
  local label=$1 want=$2 out=$3 ok=1 lines st name
  lines=$(wc -l < "$out" | tr -d ' ')
  [ "$lines" -eq "$packages" ] || { echo "  expected $packages lines, got $lines"; ok=0; }
  while IFS=$'\t' read -r st _ _ name _ _; do
    [ "$st" = "$want" ] || { echo "  $name: $st"; ok=0; }
  done < "$out"
  if [ "$ok" -eq 1 ]; then pass "$label: all $want"; else fail "$label: expected all $want"; fi
}

# check_ids OUTPUT_FILE NAME EXPECTED: EXPECTED is an advisory ID that must be listed, or - for none.
check_ids() {
  local out=$1 name=$2 want=$3 ids
  ids=$(awk -F'\t' -v n="$name" '$4 == n { print $2 }' "$out")
  case ",$ids," in
    *",$want,"*) pass "osv-lookup.sh: $name lists $want" ;;
    *) fail "osv-lookup.sh: $name lists '$ids', expected $want" ;;
  esac
}

"$bash_bin" "$script" --batch-size 2 "$inventory" "$tmp/osv" > "$tmp/run1.txt"
check_statuses "osv-lookup.sh (batches of 2)" ok "$tmp/run1.txt"
check_ids "$tmp/run1.txt" lodash GHSA-35jh-r3h4-6jhm
check_ids "$tmp/run1.txt" Newtonsoft.Json GHSA-5crp-9r3c-p9vr
check_ids "$tmp/run1.txt" security-scanner-test-no-such-package -
check_ids "$tmp/run1.txt" actions/download-artifact GHSA-cxww-7g56-2vh6
check_ids "$tmp/run1.txt" pkg:npm/lodash@4.17.20 GHSA-35jh-r3h4-6jhm
check_ids "$tmp/run1.txt" pkg:maven/org.apache.logging.log4j/log4j-core@2.14.1 GHSA-jfh8-c2jp-5v3q

# Packages with advisories have a details file with the full advisories; the others have none.
details=$(awk -F'\t' '$4 == "lodash" { print $6 }' "$tmp/run1.txt")
clean=$(awk -F'\t' '$4 == "@types/node" { print $6 }' "$tmp/run1.txt")
if [ -f "$details" ] && grep -q '"affected"' "$details" && [ "$clean" = - ]; then
  pass "osv-lookup.sh: saves full details only for packages with advisories"
else
  fail "osv-lookup.sh: details file for lodash '$details', for @types/node '$clean'"
fi

OSV_API_URL=http://127.0.0.1:9 "$bash_bin" "$script" "$inventory" "$tmp/osv-down" > "$tmp/run2.txt" 2>/dev/null
check_statuses "osv-lookup.sh with OSV unreachable" failed "$tmp/run2.txt"

# The lookup wrote a compact summary with severity and fixed versions.
if grep -q "$(printf 'GHSA-jfh8-c2jp-5v3q\tCVE-2021-44228\tCritical\tghsa\t')" "$tmp/osv/advisories.tsv" &&
   [ -f "$tmp/osv/lookup.tsv" ]; then
  pass "osv-lookup.sh: writes lookup.tsv and advisories.tsv"
else
  fail "osv-lookup.sh: advisories.tsv is missing Log4Shell as Critical"
fi

fi

# --- osv-summary.sh ---------------------------------------------------------------------------

# Offline: summarize fixture OSV responses that cover every severity source, CVSS scores, text
# cleanup, and package matching. osv-summary.ps1 must produce the same expected file.
(cd "$fixtures" && "$bash_bin" "$skill/scripts/osv-summary.sh" summary-lookup.tsv) > "$tmp/summary.tsv"
if diff "$fixtures/summary-expected.tsv" "$tmp/summary.tsv" > "$tmp/summary.diff"; then
  pass "osv-summary.sh: output matches expected"
else
  sed 's/^/  /' "$tmp/summary.diff"; fail "osv-summary.sh: output differs from expected (above)"
fi

# --- Line endings -----------------------------------------------------------------------------

crlf=0
for f in "$skill"/scripts/*.sh "$root/tests/run-tests.sh" "$fixtures"/*.* "$fixtures"/osv/*; do
  if grep -q "$(printf '\r')" "$f"; then echo "  CRLF line endings: $f"; crlf=1; fi
done
if [ "$crlf" -eq 0 ]; then pass "line endings: scripts and fixtures use LF"; else fail "line endings: CRLF found (listed above)"; fi

echo
if [ "$failures" -eq 0 ]; then echo "All Bash tests passed."; else echo "$failures Bash test(s) failed."; fi
[ "$failures" -eq 0 ]
