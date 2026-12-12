#!/usr/bin/env bash
# Looks up a dependency inventory in OSV.dev and saves full advisory details for packages that have any.
#
# Uses only bash, curl, and the standard GNU utilities that ship with Linux and Git for Windows (no jq).
# Nothing is kept between runs: every run queries OSV, so results are always current.
#
# Usage: osv-lookup.sh [--batch-size N] INVENTORY OUT_DIR
#
# The inventory is a UTF-8 text file with one package per line, three tab-separated columns:
#     ecosystem<TAB>name<TAB>version
# Use OSV ecosystem names (see references/cve-databases.md). Leave the version empty to fetch every
# advisory for the package (for example a GitHub Action pinned only to a major tag). A line can
# instead be a single package URL with its version, such as pkg:npm/lodash@4.17.20; qualifiers and
# subpaths (anything from ? or #) are removed, because OSV finds nothing when they are present.
# Blank lines and lines starting with # are skipped.
#
# Every line is sent to api.osv.dev, private package names included.
#
# All packages are sent to OSV /v1/querybatch, up to --batch-size per request. Packages with
# advisories are then fetched one by one from /v1/query, and each full response is saved in OUT_DIR.
# Requests that fail with a network error, HTTP 429, or HTTP 5xx are retried up to 3 times.
#
# Output: one tab-separated line per package, in inventory order:
#     status  vuln_ids  ecosystem  name  version  details_file
# status is one of:
#     ok       looked up; vuln_ids lists the advisories (- for none)
#     partial  advisory IDs are known, but the details are missing or incomplete; fetch each one
#              with GET https://api.osv.dev/v1/vulns/<id>
#     failed   the lookup failed: list the package as not checked
# details_file is the saved /v1/query response with the full advisories, or - when there is none.
# The same lines are saved to lookup.tsv in OUT_DIR. advisories.tsv in OUT_DIR has one compact line per
# advisory, with severity and fixed versions (see osv-summary.sh): read that instead of the details files.

set -u

batch_size=1000
while [ $# -gt 0 ]; do
  case $1 in
    --batch-size) batch_size=$2; shift 2 ;;
    -h|--help) sed -n '/^#/!q;2,$p' "$0"; exit 0 ;;
    -*) echo "Unknown option: $1" >&2; exit 2 ;;
    *) break ;;
  esac
done
[ $# -eq 2 ] || { echo "Usage: $0 [--batch-size N] INVENTORY OUT_DIR" >&2; exit 2; }
inventory=$1
out_dir=$2
if [ "$batch_size" -lt 1 ] || [ "$batch_size" -gt 1000 ]; then echo "--batch-size must be between 1 and 1000" >&2; exit 2; fi

# OSV_API_URL is only for tests, to simulate an unreachable server.
api=${OSV_API_URL:-https://api.osv.dev}
api=${api%/}

mkdir -p "$out_dir" || exit 1
work=$(mktemp -d)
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
  curl -sS --fail --max-time 120 --retry 3 --retry-delay 2 -X POST "$1" \
    -H 'Content-Type: application/json' --data-binary "@$2" -o "$3" &&
    grep -q '^[[:space:]]*{' "$3" && grep -q '}[[:space:]]*$' "$3"
}

# Split an OSV querybatch response into one line per result, in order.
split_results() {
  awk '
    { buf = buf $0 }
    END {
      depth = 0; ins = 0; esc = 0; cur = ""
      n = length(buf)
      for (i = 1; i <= n; i++) {
        c = substr(buf, i, 1)
        if (ins) {
          if (depth >= 2) cur = cur c
          if (esc) esc = 0; else if (c == "\\") esc = 1; else if (c == "\"") ins = 0
          continue
        }
        if (c == "\"") { ins = 1; if (depth >= 2) cur = cur c; continue }
        if (c == "{") { depth++; if (depth >= 2) cur = cur c; continue }
        if (c == "}") {
          if (depth >= 2) cur = cur c
          if (depth == 2) { print cur; cur = "" }
          depth--
          continue
        }
        if (depth >= 2) cur = cur c
      }
    }' "$1"
}

# Comma-separated advisory IDs in a JSON file, or - for none.
vuln_ids() {
  local ids
  ids=$(grep -o '"id": *"[^"]*"' "$1" | sed 's/.*"\([^"]*\)"$/\1/' | paste -sd, -)
  REPLY=${ids:--}
}

# Read the inventory.
ecos=(); names=(); vers=(); statuses=(); ids=(); files=()
count=0
while IFS=$'\t' read -r eco name ver _ || [ -n "${eco:-}" ]; do
  eco=${eco%$'\r'}; name=${name%$'\r'}; ver=${ver%$'\r'}
  case $eco in ''|'#'*) continue ;; esac
  case $eco in pkg:*) name=${eco%%[?#]*}; eco=purl; ver='' ;; esac
  if [ -z "$name" ]; then echo "Skipping malformed line for ecosystem: $eco" >&2; continue; fi
  ecos[count]=$eco; names[count]=$name; vers[count]=$ver
  statuses[count]=failed; ids[count]=-; files[count]=-
  count=$((count + 1))
done < "$inventory"

# Batch query everything, then fetch full details only for packages with advisories.
for ((start = 0; start < count; start += batch_size)); do
  end=$((start + batch_size)); [ "$end" -gt "$count" ] && end=$count
  {
    printf '{"queries":['
    for ((j = start; j < end; j++)); do
      [ "$j" -gt "$start" ] && printf ','
      query_json "$j"
    done
    printf ']}'
  } > "$work/batch.json"
  if ! osv_post "$api/v1/querybatch" "$work/batch.json" "$work/batch-out.json"; then
    echo "OSV batch query failed for $((end - start)) packages" >&2
    continue
  fi
  split_results "$work/batch-out.json" > "$work/results.txt"
  if [ "$(wc -l < "$work/results.txt" | tr -d ' ')" -ne $((end - start)) ]; then
    echo "OSV batch query returned an unexpected number of results" >&2
    continue
  fi
  idx=$start
  while IFS= read -r result; do
    i=$idx; idx=$((idx + 1))
    case $result in
      *'"vulns"'*|*'"next_page_token"'*) ;;
      *) statuses[i]=ok; continue ;;
    esac
    printf '%s\n' "$result" > "$work/result.json"
    vuln_ids "$work/result.json"; ids[i]=$REPLY
    statuses[i]=partial
    query_json "$i" > "$work/query.json"
    printf -v file '%s/%05d.json' "$out_dir" $((i + 1))
    if osv_post "$api/v1/query" "$work/query.json" "$file"; then
      files[i]=$file
      vuln_ids "$file"; ids[i]=$REPLY
      grep -q '"next_page_token": *"[^"]' "$file" || statuses[i]=ok
    else
      rm -f "$file"
      echo "OSV query failed for ${ecos[i]} ${names[i]} ${vers[i]}" >&2
    fi
  done < "$work/results.txt"
done

for ((i = 0; i < count; i++)); do
  printf '%s\t%s\t%s\t%s\t%s\t%s\n' "${statuses[i]}" "${ids[i]}" "${ecos[i]}" "${names[i]}" "${vers[i]:--}" "${files[i]}"
done > "$out_dir/lookup.tsv"
cat "$out_dir/lookup.tsv"
bash "$(dirname "$0")/osv-summary.sh" "$out_dir/lookup.tsv" > "$out_dir/advisories.tsv"
