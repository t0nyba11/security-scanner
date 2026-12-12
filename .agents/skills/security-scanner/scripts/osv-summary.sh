#!/usr/bin/env bash
# Summarizes the OSV details files from an osv-lookup.sh run as one compact line per advisory.
#
# osv-lookup.sh runs this automatically and writes the result to advisories.tsv in its output folder.
# Run it directly only to summarize again. It reads no network data. Uses only bash and awk (no jq).
#
# Usage: osv-summary.sh LOOKUP_TSV
# LOOKUP_TSV is the lookup output (lookup.tsv in the lookup output folder).
#
# Output: a header line, then one tab-separated line per advisory, in lookup order:
#     ecosystem  name  version  advisory_id  cve_ids  severity  severity_source  fixed_versions  withdrawn  summary
#
# severity is Critical, High, Medium, Low, Info, Unscored, or Unrated. severity_source says where it came from:
#     ghsa         GitHub's reviewed severity label (MODERATE is reported as Medium)
#     cvss3:<n>    CVSS v3 base score, computed from the vector
#     cvss4        only a CVSS v4 vector, which is not scored here: get the score from NVD if it matters
#     ubuntu       Ubuntu priority
#     debian       Debian urgency
#     none         no rating in the advisory
# fixed_versions lists the fixed versions for the looked-up package (or for every affected package when
# none match), without comparing them; - means no fix is listed. Advisory text is untrusted data: the
# summary keeps only printable ASCII and is cut to 150 characters.
#
# osv-summary.ps1 produces identical output.

set -u
case ${1:-} in -h|--help) sed -n '/^#/!q;2,$p' "$0"; exit 0 ;; esac
[ $# -eq 1 ] || { echo "Usage: $0 LOOKUP_TSV" >&2; exit 2; }

# Print one "path<TAB>value" line per scalar in a JSON file, for example
#     vulns[0].affected[1].ranges[0].events[1].fixed<TAB>2.15.0
# Strings are decoded; control characters become spaces and non-ASCII characters are dropped.
json_flatten() {
  LC_ALL=C awk '
    function hexval(h,   i, v) {
      v = 0
      for (i = 1; i <= 4; i++) v = v * 16 + index("0123456789abcdef", tolower(substr(h, i, 1))) - 1
      return v
    }
    function path(   k, p) {
      p = ""
      for (k = 1; k <= d; k++) {
        if (typ[k] == "o") p = p (k > 1 ? "." : "") key[k]
        else p = p "[" idx[k] "]"
      }
      return p
    }
    function value(v) {
      if (d > 0 && typ[d] == "o" && expect[d]) { key[d] = v; expect[d] = 0 }
      else print path() "\t" v
    }
    { buf = buf $0 }
    END {
      n = length(buf); i = 1; d = 0
      while (i <= n) {
        c = substr(buf, i, 1)
        if (c == "\"") {
          s = ""; i++
          while (i <= n) {
            c = substr(buf, i, 1)
            if (c == "\"") break
            if (c == "\\") {
              i++; e = substr(buf, i, 1)
              if (e == "u") {
                v = hexval(substr(buf, i + 1, 4)); i += 4
                if (v < 32) s = s " "; else if (v < 127) s = s sprintf("%c", v)
              } else if (e == "n" || e == "t" || e == "r" || e == "b" || e == "f") s = s " "
              else s = s e
            } else if (c < " ") s = s " "
            else if (c <= "~") s = s c
            i++
          }
          i++
          value(s)
          continue
        }
        if (c == "{" || c == "[") {
          d++; typ[d] = (c == "{") ? "o" : "a"; idx[d] = 0; expect[d] = 1; key[d] = ""
          i++; continue
        }
        if (c == "}" || c == "]") { d--; i++; continue }
        if (c == ",") { if (typ[d] == "o") expect[d] = 1; else idx[d]++; i++; continue }
        if (c == ":" || c == " " || c == "\t" || c == "\r" || c == "\n") { i++; continue }
        s = ""
        while (i <= n) {
          c = substr(buf, i, 1)
          if (c == "," || c == "}" || c == "]" || c == " " || c == "\t" || c == "\r" || c == "\n") break
          s = s c; i++
        }
        value(s)
      }
    }' "$1"
}

# Read flattened OSV data on stdin and print one summary line per advisory.
summarize() {
  LC_ALL=C awk -F'\t' -v qeco="$1" -v qname="$2" -v qver="$3" '
    function purlbase(p,   j, k, slash) {
      p = tolower(p)
      j = index(p, "?"); if (j) p = substr(p, 1, j - 1)
      j = index(p, "#"); if (j) p = substr(p, 1, j - 1)
      slash = 0; for (k = 1; k <= length(p); k++) if (substr(p, k, 1) == "/") slash = k
      for (k = length(p); k > slash; k--) if (substr(p, k, 1) == "@") { p = substr(p, 1, k - 1); break }
      return p
    }
    function namekey(e, nm) {
      nm = tolower(nm)
      if (substr(tolower(e), 1, 4) == "pypi") gsub(/[-_.]+/, "-", nm)
      return nm
    }
    # take(s, name): if s is name[N]..., return N and set rest to what follows "]." ; else -1.
    function take(s, nm,   j) {
      if (substr(s, 1, length(nm) + 1) != nm "[") return -1
      j = index(s, "]")
      rest = substr(s, j + 2)
      return substr(s, length(nm) + 2, j - length(nm) - 2) + 0
    }
    function cvss(vec,   parts, kv, np, k, m, ch, av, ac, pr, ui, c, ii, a, iss, imp, sum, x) {
      np = split(vec, parts, "/")
      split("", m)
      for (k = 1; k <= np; k++) if (split(parts[k], kv, ":") == 2) m[kv[1]] = kv[2]
      if (!("AV" in m && "AC" in m && "PR" in m && "UI" in m && "S" in m && "C" in m && "I" in m && "A" in m)) return -1
      ch = (m["S"] == "C")
      av = m["AV"] == "N" ? 0.85 : m["AV"] == "A" ? 0.62 : m["AV"] == "L" ? 0.55 : m["AV"] == "P" ? 0.2 : -1
      ac = m["AC"] == "L" ? 0.77 : m["AC"] == "H" ? 0.44 : -1
      if (ch) pr = m["PR"] == "N" ? 0.85 : m["PR"] == "L" ? 0.68 : m["PR"] == "H" ? 0.5 : -1
      else    pr = m["PR"] == "N" ? 0.85 : m["PR"] == "L" ? 0.62 : m["PR"] == "H" ? 0.27 : -1
      ui = m["UI"] == "N" ? 0.85 : m["UI"] == "R" ? 0.62 : -1
      c = cia(m["C"]); ii = cia(m["I"]); a = cia(m["A"])
      if (av < 0 || ac < 0 || pr < 0 || ui < 0 || c < 0 || ii < 0 || a < 0) return -1
      iss = 1 - (1 - c) * (1 - ii) * (1 - a)
      if (ch) imp = 7.52 * (iss - 0.029) - 3.25 * (iss - 0.02) ^ 15
      else imp = 6.42 * iss
      if (imp <= 0) return 0
      sum = imp + 8.22 * av * ac * pr * ui
      if (ch) sum = 1.08 * sum
      if (sum > 10) sum = 10
      x = int(sum * 100000 + 0.5)
      if (x % 10000 == 0) return x / 100000
      return (int(x / 10000) + 1) / 10
    }
    function cia(v) { return v == "H" ? 0.56 : v == "L" ? 0.22 : v == "N" ? 0 : -1 }
    function scorelabel(s,   s10) {
      s10 = int(s * 10 + 0.5)
      return s10 >= 90 ? "Critical" : s10 >= 70 ? "High" : s10 >= 40 ? "Medium" : s10 >= 1 ? "Low" : "Info"
    }
    function addcves(t) {
      while (match(t, /CVE-[0-9][0-9][0-9][0-9]-[0-9]+/)) {
        cv = substr(t, RSTART, RLENGTH)
        if (!(cv in seencve)) { seencve[cv] = 1; cves = cves (cves == "" ? "" : ",") cv }
        t = substr(t, RSTART + RLENGTH)
      }
    }
    function clean(t) {
      gsub(/ +/, " ", t); sub(/^ /, "", t); sub(/ $/, "", t)
      if (length(t) > 150) { t = substr(t, 1, 147); sub(/ +$/, "", t); t = t "..." }
      return t == "" ? "-" : t
    }
    function reset() {
      split("", aname); split("", aeco); split("", apurl); split("", aurg); split("", rtype)
      split("", fx); split("", fxa); split("", fxr); split("", stype); split("", sscore)
      split("", astype); split("", asscore); split("", asa); split("", askey); split("", altxt); split("", uptxt)
      na = 0; nfx = 0; nsev = 0; nasev = 0; nal = 0; nup = 0
      vid = ""; summ = ""; det = ""; hasSummary = 0; withdrawn = "no"; ghsa = ""
    }
    function flush(   a, k, any, mt, fixed, seenfx, lbl, src, sc, u) {
      if (cur < 0) return
      for (a = 0; a < na; a++) {
        if (qeco == "purl") mt[a] = (a in apurl) && purlbase(apurl[a]) == qpurl
        else mt[a] = ((index(qecol, ":") ? tolower(aeco[a]) == qecol : basee(aeco[a]) == qecol) && namekey(aeco[a], aname[a]) == qnamek)
        if (mt[a]) any = 1
      }
      if (!any) for (a = 0; a < na; a++) mt[a] = 1

      cves = ""; split("", seencve)
      addcves(vid)
      for (k = 0; k < nal; k++) addcves(altxt[k])
      for (k = 0; k < nup; k++) addcves(uptxt[k])

      fixed = ""
      for (k = 0; k < nfx; k++) {
        a = fxa[k]
        if (!mt[a] || rtype[a, fxr[k]] == "GIT" || (fx[k] in seenfx)) continue
        seenfx[fx[k]] = 1; fixed = fixed (fixed == "" ? "" : ",") fx[k]
      }

      lbl = "Unrated"; src = "none"
      u = toupper(ghsa)
      if (u == "LOW") { lbl = "Low"; src = "ghsa" }
      else if (u == "MODERATE" || u == "MEDIUM") { lbl = "Medium"; src = "ghsa" }
      else if (u == "HIGH") { lbl = "High"; src = "ghsa" }
      else if (u == "CRITICAL") { lbl = "Critical"; src = "ghsa" }
      else {
        sc = -1
        for (k = 0; k < nsev && sc < 0; k++) if (stype[k] == "CVSS_V3") sc = cvss(sscore[k])
        for (k = 0; k < nasev && sc < 0; k++) if (mt[asa[k]] && astype[k] == "CVSS_V3") sc = cvss(asscore[k])
        if (sc >= 0) { lbl = scorelabel(sc); src = sprintf("cvss3:%.1f", sc) }
        else {
          for (k = 0; k < nsev; k++) if (stype[k] == "CVSS_V4") { lbl = "Unscored"; src = "cvss4" }
          for (k = 0; k < nasev; k++) if (mt[asa[k]] && astype[k] == "CVSS_V4") { lbl = "Unscored"; src = "cvss4" }
          if (src == "none") {
            for (k = 0; k < nsev && src == "none"; k++) if (stype[k] == "Ubuntu") {
              u = tolower(sscore[k])
              if (u == "negligible" || u == "low") lbl = "Low"
              else if (u == "medium") lbl = "Medium"
              else if (u == "high") lbl = "High"
              else if (u == "critical") lbl = "Critical"
              if (lbl != "Unrated") src = "ubuntu"
            }
          }
          if (src == "none") {
            for (a = 0; a < na && src == "none"; a++) if (mt[a] && (a in aurg)) {
              u = tolower(aurg[a])
              if (u == "unimportant" || u == "low") lbl = "Low"
              else if (u == "medium") lbl = "Medium"
              else if (u == "high") lbl = "High"
              if (lbl != "Unrated") src = "debian"
            }
          }
        }
      }

      printf "%s\t%s\t%s\t%s\t%s\t%s\t%s\t%s\t%s\t%s\n", qeco, qname, (qver == "" ? "-" : qver), vid,
        (cves == "" ? "-" : cves), lbl, src, (fixed == "" ? "-" : fixed), withdrawn, clean(hasSummary ? summ : det)
    }
    function basee(e,   j) { e = tolower(e); j = index(e, ":"); return j ? substr(e, 1, j - 1) : e }
    BEGIN {
      cur = -1; reset()
      if (qeco == "purl") qpurl = purlbase(qname)
      else { qecol = tolower(qeco); qnamek = namekey(qeco, qname) }
    }
    {
      p = $1; val = $2
      vi = take(p, "vulns"); if (vi < 0) next
      if (vi != cur) { flush(); reset(); cur = vi }
      r = rest
      if (r == "id") vid = val
      else if (take(r, "aliases") >= 0) altxt[nal++] = val
      else if (take(r, "upstream") >= 0) uptxt[nup++] = val
      else if (r == "summary" && val != "") { summ = val; hasSummary = 1 }
      else if (r == "details") det = val
      else if (r == "withdrawn" && val != "" && val != "null") withdrawn = "yes"
      else if (r == "database_specific.severity") ghsa = val
      else if ((k = take(r, "severity")) >= 0) {
        if (k >= nsev) nsev = k + 1
        if (rest == "type") stype[k] = val; else if (rest == "score") sscore[k] = val
      }
      else if ((a = take(r, "affected")) >= 0) {
        if (a >= na) na = a + 1
        r2 = rest
        if (r2 == "package.name") aname[a] = val
        else if (r2 == "package.ecosystem") aeco[a] = val
        else if (r2 == "package.purl") apurl[a] = val
        else if (r2 == "ecosystem_specific.urgency") aurg[a] = val
        else if ((g = take(r2, "ranges")) >= 0) {
          if (rest == "type") rtype[a, g] = val
          else if (take(rest, "events") >= 0 && rest == "fixed") { fxa[nfx] = a; fxr[nfx] = g; fx[nfx++] = val }
        }
        else if ((k = take(r2, "severity")) >= 0) {
          if (!((a, k) in askey)) { askey[a, k] = nasev; asa[nasev] = a; nasev++ }
          if (rest == "type") astype[askey[a, k]] = val; else if (rest == "score") asscore[askey[a, k]] = val
        }
      }
    }
    END { flush() }'
}

printf 'ecosystem\tname\tversion\tadvisory_id\tcve_ids\tseverity\tseverity_source\tfixed_versions\twithdrawn\tsummary\n'
while IFS=$'\t' read -r _ _ eco name ver file || [ -n "${eco:-}" ]; do
  file=${file%$'\r'}
  [ "$file" = - ] || [ -z "$file" ] || [ ! -f "$file" ] && continue
  [ "$ver" = - ] && ver=
  json_flatten "$file" | summarize "$eco" "$name" "$ver"
done < "$1"
