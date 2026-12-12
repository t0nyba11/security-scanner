#!/usr/bin/env bash
# Checks a dependency inventory against the local OSV cache, querying OSV.dev only for packages
# that are not cached or whose cached result is out of date.
#
# Uses only bash, curl, and standard POSIX utilities (no jq).
#
# Usage: osv-cache.sh [--cache-dir DIR] [--max-age-hours N] [--refresh] [--offline] INVENTORY
#
# The inventory is a UTF-8 text file with one package per line, three tab-separated columns:
#     ecosystem<TAB>name<TAB>version
# Use OSV ecosystem names (see references/cve-databases.md). Leave the version empty to fetch every
# advisory for the package (for example a GitHub Action pinned only to a major tag). Blank lines and
# lines starting with # are skipped.
#
# Put only public package coordinates in the inventory. Never include private or internal packages:
# this script sends every line to api.osv.dev.
#
# Each cache file holds the raw OSV /v1/query response, so it contains the full advisories (summary,
# aliases, severity, affected and fixed ranges). An empty object {} means OSV knows no advisories for
# that version. The file's modified time is the time the data was fetched.
#
# Output: one tab-separated line per package:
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
refresh=0
offline=0

while [ $# -gt 0 ]; do
  case $1 in
    --cache-dir) cache_dir=$2; shift 2 ;;
    --max-age-hours) max_age_hours=$2; shift 2 ;;
    --refresh) refresh=1; shift ;;
    --offline) offline=1; shift ;;
    -h|--help) sed -n '2,30p' "$0"; exit 0 ;;
    -*) echo "Unknown option: $1" >&2; exit 2 ;;
    *) break ;;
  esac
done
[ $# -eq 1 ] || { echo "Usage: $0 [--cache-dir DIR] [--max-age-hours N] [--refresh] [--offline] INVENTORY" >&2; exit 2; }
inventory=$1

# Percent-encode every byte outside A-Z a-z 0-9 . _ - so any package name is a safe file name.
encode() {
  local LC_ALL=C s=$1 out='' c i
  for ((i = 0; i < ${#s}; i++)); do
    c=${s:i:1}
    case $c in
      [A-Za-z0-9._-]) out+=$c ;;
      *) out+=$(printf '%%%02X' "'$c") ;;
    esac
  done
  printf '%s' "$out"
}

json_escape() {
  local s=${1//\\/\\\\}
  printf '%s' "${s//\"/\\\"}"
}

# File modified time as epoch seconds (GNU stat, then BSD/macOS stat).
mtime() { stat -c %Y "$1" 2>/dev/null || stat -f %m "$1"; }

utc_time() {
  date -u -d "@$1" +%Y-%m-%dT%H:%M:%SZ 2>/dev/null || date -u -r "$1" +%Y-%m-%dT%H:%M:%SZ
}

vuln_ids() {
  local ids
  ids=$(grep -o '"id": *"[^"]*"' "$1" | sed 's/.*"\([^"]*\)"$/\1/' | paste -sd, -)
  printf '%s' "${ids:--}"
}

now=$(date +%s)
max_age=$((max_age_hours * 3600))

while IFS=$'\t' read -r eco name ver _ || [ -n "${eco:-}" ]; do
  eco=${eco%$'\r'}; name=${name%$'\r'}; ver=${ver%$'\r'}
  case $eco in ''|'#'*) continue ;; esac
  if [ -z "$name" ]; then echo "Skipping malformed line for ecosystem: $eco" >&2; continue; fi

  dir="$cache_dir/osv/$(encode "$eco")"
  if [ -n "$ver" ]; then file="$dir/$(encode "$name")@$(encode "$ver").json"; else file="$dir/$(encode "$name").json"; fi

  status=''
  fresh=0
  if [ -f "$file" ] && [ "$refresh" -eq 0 ] && [ $((now - $(mtime "$file"))) -lt "$max_age" ]; then fresh=1; fi

  if [ "$fresh" -eq 1 ]; then
    status=cached
  elif [ "$offline" -eq 0 ]; then
    body="{\"package\":{\"ecosystem\":\"$(json_escape "$eco")\",\"name\":\"$(json_escape "$name")\"}"
    [ -n "$ver" ] && body+=",\"version\":\"$(json_escape "$ver")\""
    body+='}'
    mkdir -p "$dir"
    tmp="$file.tmp"
    if curl -sS --fail --max-time 60 -X POST https://api.osv.dev/v1/query \
         -H 'Content-Type: application/json' --data-binary "$body" -o "$tmp" &&
       grep -q '^[[:space:]]*{' "$tmp" && grep -q '}[[:space:]]*$' "$tmp"; then
      mv -f "$tmp" "$file"
      if grep -q '"next_page_token": *"[^"]' "$file"; then status=partial; else status=fetched; fi
    else
      rm -f "$tmp"
      echo "OSV query failed for $eco $name $ver" >&2
    fi
  fi
  if [ -z "$status" ]; then
    if [ -f "$file" ]; then status=stale; else status=missing; fi
  fi

  if [ "$status" = missing ]; then
    printf '%s\t-\t-\t%s\t%s\t%s\t-\n' "$status" "$eco" "$name" "${ver:--}"
  else
    printf '%s\t%s\t%s\t%s\t%s\t%s\t%s\n' "$status" "$(utc_time "$(mtime "$file")")" "$(vuln_ids "$file")" \
      "$eco" "$name" "${ver:--}" "$file"
  fi
done < "$inventory"
