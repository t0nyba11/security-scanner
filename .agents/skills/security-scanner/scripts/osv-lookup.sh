#!/usr/bin/env bash
# Looks up a dependency inventory in OSV.dev and saves full advisory details for packages that have any.
#
# Uses only bash, curl, and the standard GNU utilities that ship with Linux and Git for Windows (no jq).
# Nothing is kept between runs: every run queries OSV, so results are always current.
#
# Usage: osv-lookup.sh [--batch-size N] INVENTORY OUT_DIR
#
# The inventory is a UTF-8 text file with one package per line, four tab-separated columns:
#     ecosystem<TAB>name<TAB>version<TAB>visibility
# Use OSV ecosystem names (see references/cve-databases.md). Leave the version empty to fetch every
# advisory for the package (for example a GitHub Action pinned only to a major tag). A line can
# instead be a single package URL with its version, such as pkg:npm/lodash@4.17.20; qualifiers and
# subpaths (anything from ? or #) are removed, because OSV finds nothing when they are present.
# Blank lines and lines starting with # are skipped.
#
# For purls use purl<TAB>visibility. Default --mode public sends only public rows.
# --mode all sends public, private and unknown coordinates to OSV.dev.
# --mode private --internal-url HTTPS_URL sends those rows only to an internal mirror.
# --mode offline skips all rows. Missing or invalid visibility always skips.
#
# Eligible packages are sent to OSV /v1/querybatch, up to --batch-size per request. Packages with
# advisories are then fetched one by one from /v1/query, and each full response is saved in OUT_DIR.
# Requests that fail with a network error, HTTP 429, or HTTP 5xx are retried up to 3 times.
#
# Output: one tab-separated line per package, in inventory order:
#     status  vuln_ids  ecosystem  name  version  details_file
# status is one of:
#     ok       looked up; vuln_ids lists the advisories (- for none)
#     partial  incomplete advisory coverage, including interrupted pagination
#     skipped  excluded by mode or missing classification
#     failed   the lookup failed: list the package as not checked
# details_file is the saved /v1/query response with the full advisories, or - when there is none.
# The same lines are saved to lookup.tsv in OUT_DIR. advisories.tsv in OUT_DIR has one compact line per
# advisory, with severity and fixed versions (see osv-summary.sh): read that instead of the details files.

set -u

mode=public
internal_url=
batch_size=1000
while [ $# -gt 0 ]; do
  case $1 in
    --mode) mode=$2; shift 2 ;;
    --internal-url) internal_url=$2; shift 2 ;;
    --batch-size) batch_size=$2; shift 2 ;;
    -h|--help) sed -n '/^#/!q;2,$p' "$0"; exit 0 ;;
    -*) echo "Unknown option: $1" >&2; exit 2 ;;
    *) break ;;
  esac
done
[ $# -eq 2 ] || { echo "Usage: $0 [--batch-size N] INVENTORY OUT_DIR" >&2; exit 2; }
inventory=$1
out_dir=$2
if [[ ! $batch_size =~ ^[1-9][0-9]{0,3}$ || $batch_size -gt 1000 ]]; then echo "--batch-size must be between 1 and 1000" >&2; exit 2; fi

# OSV_API_URL is only for tests, to simulate an unreachable server.
api=${OSV_API_URL:-https://api.osv.dev}
api=${api%/}

case $mode in
  public|offline) ;;
  all)
    if [ -n "$internal_url" ]; then echo 'Use --mode private with --internal-url' >&2; exit 2; fi
    api=https://api.osv.dev ;;
  private)
    if [[ ! $internal_url =~ ^https://[a-zA-Z0-9.-]+(:[0-9]+)?(/[a-zA-Z0-9._/-]*)?$ ||
          ${internal_url,,} =~ ^https://api\.osv\.dev\.*(:|/|$) ]]; then
      echo 'Private mode requires a trusted internal HTTPS OSV endpoint' >&2; exit 2
    fi
    api=${internal_url%/} ;;
  *) echo 'Invalid mode' >&2; exit 2 ;;
esac
parser=$(dirname "$0")/osv-response.awk
mkdir -p "$out_dir" || exit 1
work=$(mktemp -d) || exit 1
trap 'rm -rf "$work"' EXIT

# Helpers return results in REPLY, to avoid starting a subshell per package.
json_escape() {
  local s=${1//\\/\\\\}
  REPLY=${s//\"/\\\"}
}

# Print the OSV query object for package index $1.
query_json() {
  local q
  if [ "${ecos[$1]}" = purl ]; then
    json_escape "${names[$1]}"; printf '{"package":{"purl":"%s"}}' "$REPLY"; return
  fi
  json_escape "${ecos[$1]}"; q="{\"package\":{\"ecosystem\":\"$REPLY\""
  json_escape "${names[$1]}"; q+=",\"name\":\"$REPLY\"}"
  if [ -n "${vers[$1]}" ]; then json_escape "${vers[$1]}"; q+=",\"version\":\"$REPLY\""; fi
  printf '%s}' "$q"
}

# POST the JSON file $2 to URL $1, saving the response to $3. curl retries network errors,
# HTTP 408, 429, and 5xx. Fails unless the response looks like a complete JSON object.
osv_post() {
  local code
  code=$(curl -q -sS --fail --max-time 120 --retry 3 --retry-delay 2 -X POST "$1" \
    -H 'Content-Type: application/json' --data-binary "@$2" -o "$3" -w "%{http_code}") && [ "$code" = 200 ] &&
    grep -q '^[[:space:]]*{' "$3" && grep -q '}[[:space:]]*$' "$3"
}

# Start a fresh full query, then follow its own tokens (batch results only
# provide IDs). Preserve known IDs and complete pages on interruption.
fetch_details() {
  local i=$1 query file id raw token='' first=1
  local -A seen=() tokens=() saved=()
  local -a known=()
  statuses[i]=partial
  IFS=, read -ra known <<< "${ids[i]}"
  for id in "${known[@]}"; do
    if [ "$id" != - ]; then seen[$id]=1; fi
  done
  query=$(query_json "$i")
  printf -v file '%s/%05d.json' "$out_dir" $((i + 1))
  ids[i]=-
  while :; do
    if [ -n "$token" ]; then
      printf '%s,"page_token":%s}' "${query%?}" "$token"
    else
      printf '%s' "$query"
    fi > "$work/query.json"
    if ! osv_post "$api/v1/query" "$work/query.json" "$work/page.json" ||
       ! LC_ALL=C awk -v mode=page -f "$parser" "$work/page.json" > "$work/page.tsv"; then
      break
    fi
    token=''
    while IFS=$'\t' read -r id raw; do
      if [ "$id" = @ ]; then token=$raw; continue; fi
      [ -z "${saved[$id]:-}" ] || continue
      saved[$id]=1
      unset 'seen[$id]'
      if [ "$first" = 1 ]; then
        printf '{"vulns":[' > "$file"
        files[i]=$file; ids[i]=$id; first=0
      else
        printf ',' >> "$file"
        ids[i]+=",$id"
      fi
      printf '%s' "$raw" >> "$file"
    done < "$work/page.tsv"
    if [ -z "$token" ]; then
      if [ "${#seen[@]}" -eq 0 ]; then statuses[i]=ok; fi
      break
    fi
    if [[ -n ${tokens[$token]:-} ]]; then break; fi
    tokens[$token]=1
  done
  if [ "$first" = 0 ]; then printf ']}\n' >> "$file"; fi
  for id in "${known[@]}"; do
    if [ -n "${seen[$id]:-}" ]; then
      if [ "${ids[i]}" = - ]; then ids[i]=$id; else ids[i]+=",$id"; fi
      unset 'seen[$id]'
    fi
  done
}

# Keep empty version fields intact. Filter only after inventory construction.
ecos=(); names=(); vers=(); statuses=(); ids=(); files=(); pending=()
count=0
while IFS= read -r line || [ -n "$line" ]; do
  line=${line%$'\r'}
  case $line in ''|'#'*) continue ;; esac
  [[ $line != *$'\034'* ]] || exit 2
  IFS=$'\034' read -r eco name ver visibility extra <<< "${line//$'\t'/$'\034'}"
  case $eco in pkg:*)
    visibility=$name
    if [[ -n $ver || $line == *$'\t'*$'\t'* ]]; then visibility=''; fi
    name=${eco%%[?#]*}; eco=purl; ver='' ;;
  esac
  if [[ -z $eco || -z $name ]]; then echo 'Skipping malformed inventory row' >&2; continue; fi
  ecos[count]=$eco; names[count]=$name; vers[count]=$ver
  statuses[count]=skipped; ids[count]=-; files[count]=-
  if [[ $line != *$'\t'*$'\t'*$'\t'*$'\t'* && -z $extra && $mode != offline &&
        $visibility =~ ^(public|private|unknown)$ && ( $mode != public || $visibility == public ) ]]; then
    pending+=("$count"); statuses[count]=failed
  fi
  count=$((count + 1))
done < "$inventory" || exit 1

for ((start = 0; start < ${#pending[@]}; start += batch_size)); do
  end=$((start + batch_size)); [ "$end" -gt "${#pending[@]}" ] && end=${#pending[@]}
  {
    printf '{"queries":['
    for ((j = start; j < end; j++)); do
      [ "$j" -gt "$start" ] && printf ','
      query_json "${pending[j]}"
    done
    printf ']}'
  } > "$work/batch.json"
  if ! osv_post "$api/v1/querybatch" "$work/batch.json" "$work/batch-out.json" ||
     ! LC_ALL=C awk -v mode=batch -f "$parser" "$work/batch-out.json" > "$work/results.txt" ||
     [ "$(wc -l < "$work/results.txt" | tr -d ' ')" -ne $((end - start)) ]; then
    echo "OSV batch query failed for $((end - start)) packages" >&2
    continue
  fi
  idx=$start
  while IFS=$'\t' read -r batch_ids more; do
    i=${pending[idx]}; idx=$((idx + 1))
    ids[i]=$batch_ids
    if [[ $batch_ids == - && $more == 0 ]]; then statuses[i]=ok
    else fetch_details "$i"; fi
  done < "$work/results.txt"
done

for ((i = 0; i < count; i++)); do
  printf '%s\t%s\t%s\t%s\t%s\t%s\n' "${statuses[i]}" "${ids[i]}" "${ecos[i]}" "${names[i]}" "${vers[i]:--}" "${files[i]}"
done > "$out_dir/lookup.tsv"
cat "$out_dir/lookup.tsv"
bash "$(dirname "$0")/osv-summary.sh" "$out_dir/lookup.tsv" > "$out_dir/advisories.tsv"
