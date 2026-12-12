#!/usr/bin/env bash
# Checks a dependency inventory against the local OSV cache, querying OSV.dev only for packages
# that are not cached or whose cached result is out of date.
#
# Uses only bash, curl, and the standard GNU utilities that ship with Linux and Git for Windows (no jq).
#
# Usage: osv-cache.sh [--cache-dir DIR] [--max-age-hours N] [--batch-size N] [--refresh] [--offline] INVENTORY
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
# Packages that need a query are first sent to OSV /v1/querybatch, up to --batch-size per request.
# Packages with no advisories are cached as {} straight away; only packages with advisories are then
# fetched one by one from /v1/query. Requests that fail with a network error, HTTP 429, or HTTP 5xx
# are retried up to 3 times.
#
# Each cache file holds the raw OSV /v1/query response, so it contains the full advisories (summary,
# aliases, severity, affected and fixed ranges). An empty object {} means OSV knows no advisories for
# that version. The file's modified time is the time the data was fetched.
#
# Output: one tab-separated line per package, in inventory order:
#     status  fetched_utc  vuln_ids  ecosystem  name  version  cache_file
# status is one of:
#     cached   fresh cached result used, no query sent
#     fetched  queried OSV now and saved the result
#     stale    query failed or --offline was set, so an older cached result was used
#     partial  OSV returned more results than fit in one page; query the rest manually
#     missing  no cached result and none could be fetched: list the package as not checked
# vuln_ids is a comma-separated list of advisory IDs, or - when there are none.

set -u

cache_dir="${HOME}/.cache/security-scanner/cve-cache"
max_age_hours=24
batch_size=1000
refresh=0
offline=0

while [ $# -gt 0 ]; do
  case $1 in
    --cache-dir) cache_dir=$2; shift 2 ;;
    --max-age-hours) max_age_hours=$2; shift 2 ;;
    --batch-size) batch_size=$2; shift 2 ;;
    --refresh) refresh=1; shift ;;
    --offline) offline=1; shift ;;
    -h|--help) sed -n '/^#/!q;2,$p' "$0"; exit 0 ;;
    -*) echo "Unknown option: $1" >&2; exit 2 ;;
    *) break ;;
  esac
done
[ $# -eq 1 ] || { echo "Usage: $0 [--cache-dir DIR] [--max-age-hours N] [--batch-size N] [--refresh] [--offline] INVENTORY" >&2; exit 2; }
inventory=$1
if [ "$batch_size" -lt 1 ] || [ "$batch_size" -gt 1000 ]; then echo "--batch-size must be between 1 and 1000" >&2; exit 2; fi

work=$(mktemp -d)
trap 'rm -rf "$work"' EXIT

# The helpers below avoid starting external programs per package, which is slow on large
# inventories (and very slow on Windows). Results are returned in REPLY.

# Percent-encode every byte outside A-Z a-z 0-9 . _ - so any package name is a safe file name.
encode() {
  local LC_ALL=C s=$1 out='' c i hex
  for ((i = 0; i < ${#s}; i++)); do
    c=${s:i:1}
    case $c in
      [A-Za-z0-9._-]) out+=$c ;;
      *) printf -v hex '%%%02X' "'$c"; out+=$hex ;;
    esac
  done
  REPLY=$out
}

# Epoch seconds to an ISO 8601 UTC time, using integer date arithmetic.
utc_time() {
  local s=$1 z era doe yoe y doy mp d m
  z=$((s / 86400 + 719468))
  era=$(( (z >= 0 ? z : z - 146096) / 146097 ))
  doe=$((z - era * 146097))
  yoe=$(( (doe - doe / 1460 + doe / 36524 - doe / 146096) / 365 ))
  y=$((yoe + era * 400))
  doy=$((doe - (365 * yoe + yoe / 4 - yoe / 100)))
  mp=$(( (5 * doy + 2) / 153 ))
  d=$((doy - (153 * mp + 2) / 5 + 1))
  m=$((mp < 10 ? mp + 3 : mp - 9))
  [ "$m" -le 2 ] && y=$((y + 1))
  printf -v REPLY '%04d-%02d-%02dT%02d:%02d:%02dZ' "$y" "$m" "$d" \
    $((s % 86400 / 3600)) $((s % 3600 / 60)) $((s % 60))
}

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

made_dirs=$'\n'
ensure_dir() {
  case $made_dirs in *$'\n'"$1"$'\n'*) return 0 ;; esac
  mkdir -p "$1" && made_dirs+="$1"$'\n'
}

save_cache() { # index, source file
  ensure_dir "${dirs[$1]}" &&
    cp "$2" "${files[$1]}.tmp" && mv -f "${files[$1]}.tmp" "${files[$1]}" && mtimes[$1]=$now
}

save_empty() { # index: no advisories; a 2-byte write needs no temporary file
  ensure_dir "${dirs[$1]}" && printf '{}' > "${files[$1]}" && mtimes[$1]=$now
}

vuln_ids() {
  local head='' ids
  IFS= read -r -n 3 head < "$1" || true
  if [ "$head" = '{}' ]; then REPLY='-'; return; fi
  ids=$(grep -o '"id": *"[^"]*"' "$1" | sed 's/.*"\([^"]*\)"$/\1/' | paste -sd, -)
  REPLY=${ids:--}
}

now=$(date +%s)
max_age=$((max_age_hours * 3600))

# Read the inventory.
ecos=(); names=(); vers=(); dirs=(); files=(); statuses=(); mtimes=()
count=0
while IFS=$'\t' read -r eco name ver _ || [ -n "${eco:-}" ]; do
  eco=${eco%$'\r'}; name=${name%$'\r'}; ver=${ver%$'\r'}
  case $eco in ''|'#'*) continue ;; esac
  case $eco in pkg:*) name=${eco%%[?#]*}; eco=purl; ver='' ;; esac
  if [ -z "$name" ]; then echo "Skipping malformed line for ecosystem: $eco" >&2; continue; fi
  encode "$eco"; dir="$cache_dir/osv/$REPLY"
  encode "$name"; file="$dir/$REPLY"
  if [ -n "$ver" ]; then encode "$ver"; file+="@$REPLY.json"; else file+=".json"; fi
  ecos[count]=$eco; names[count]=$name; vers[count]=$ver; dirs[count]=$dir; files[count]=$file
  statuses[count]=''; mtimes[count]=''
  count=$((count + 1))
done < "$inventory"

# Modified times of the cached files, from one batched stat call.
existing=()
for ((i = 0; i < count; i++)); do [ -f "${files[i]}" ] && existing+=("$i"); done
if [ "${#existing[@]}" -gt 0 ]; then
  for i in "${existing[@]}"; do printf '%s\0' "${files[i]}"; done |
    xargs -0 stat -c %Y > "$work/mtimes.txt"
  j=0
  while IFS= read -r t; do
    i=${existing[j]}; j=$((j + 1))
    mtimes[i]=$t
    if [ "$refresh" -eq 0 ] && [ $((now - t)) -lt "$max_age" ]; then statuses[i]=cached; fi
  done < "$work/mtimes.txt"
fi

# Query OSV for everything that is not fresh: batch first, then full details only for hits.
if [ "$offline" -eq 0 ]; then
  pending=()
  for ((i = 0; i < count; i++)); do [ -z "${statuses[i]}" ] && pending+=("$i"); done
  npending=${#pending[@]}
  for ((start = 0; start < npending; start += batch_size)); do
    end=$((start + batch_size)); [ "$end" -gt "$npending" ] && end=$npending
    {
      printf '{"queries":['
      for ((j = start; j < end; j++)); do
        [ "$j" -gt "$start" ] && printf ','
        query_json "${pending[j]}"
      done
      printf ']}'
    } > "$work/batch.json"
    if ! osv_post https://api.osv.dev/v1/querybatch "$work/batch.json" "$work/batch-out.json"; then
      echo "OSV batch query failed for $((end - start)) packages" >&2
      continue
    fi
    split_results "$work/batch-out.json" > "$work/results.txt"
    if [ "$(wc -l < "$work/results.txt" | tr -d ' ')" -ne $((end - start)) ]; then
      echo "OSV batch query returned an unexpected number of results" >&2
      continue
    fi
    j=$start
    while IFS= read -r result; do
      idx=${pending[j]}
      j=$((j + 1))
      case $result in
        *'"vulns"'*|*'"next_page_token"'*) ;;
        *) save_empty "$idx" && statuses[idx]=fetched; continue ;;
      esac
      query_json "$idx" > "$work/query.json"
      if osv_post https://api.osv.dev/v1/query "$work/query.json" "$work/query-out.json"; then
        save_cache "$idx" "$work/query-out.json"
        if grep -q '"next_page_token": *"[^"]' "$work/query-out.json"; then statuses[idx]=partial; else statuses[idx]=fetched; fi
      else
        echo "OSV query failed for ${ecos[idx]} ${names[idx]} ${vers[idx]}" >&2
      fi
    done < "$work/results.txt"
  done
fi

# Report, in inventory order.
for ((i = 0; i < count; i++)); do
  status=${statuses[i]}
  ver=${vers[i]:--}
  if [ -z "$status" ]; then
    if [ -f "${files[i]}" ]; then status=stale; else status=missing; fi
  fi
  if [ "$status" = missing ]; then
    printf '%s\t-\t-\t%s\t%s\t%s\t-\n' "$status" "${ecos[i]}" "${names[i]}" "$ver"
  else
    utc_time "${mtimes[i]:-$now}"; fetched=$REPLY
    vuln_ids "${files[i]}"
    printf '%s\t%s\t%s\t%s\t%s\t%s\t%s\n' "$status" "$fetched" "$REPLY" \
      "${ecos[i]}" "${names[i]}" "$ver" "${files[i]}"
  fi
done
