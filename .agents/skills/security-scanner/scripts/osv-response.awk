# Validate an OSV batch or detail page without jq. Keep advisory objects and
# continuation tokens as raw JSON so escaped text survives merging intact.
function ws() { while (substr(buf,pos,1) ~ /[ \r\n\t]/) pos++ }
function string_value(    start,c,e) {
  start=pos++
  while (pos<=length(buf)) {
    c=substr(buf,pos++,1)
    if (c=="\"") return substr(buf,start,pos-start)
    if (c ~ /[[:cntrl:]]/) exit 1
    if (c=="\\") {
      e=substr(buf,pos++,1)
      if (e=="u") {
        if (length(substr(buf,pos,4))!=4 || substr(buf,pos,4) ~ /[^0-9a-fA-F]/) exit 1
        pos+=4
      } else if (e !~ /^["\\\/bfnrt]$/) exit 1
    }
  }
  exit 1
}
function value(kind,depth,    c,start,end,obj,key,child,sep,s,id,token,ids,seen) {
  ws(); start=pos; c=substr(buf,pos,1)
  if (depth>128) exit 1
  if ((kind=="batch" || kind=="page" || kind=="advisory") && c!="{") exit 1
  if ((kind=="results" || kind=="vulns") && c!="[") exit 1
  if (c=="\"") return string_value()
  if (c!="{" && c!="[") {
    while (pos<=length(buf) && substr(buf,pos,1) !~ /[ \t\r\n,}\]]/) pos++
    s=substr(buf,start,pos-start)
    if (s !~ /^(true|false|null|-?(0|[1-9][0-9]*)(\.[0-9]+)?([eE][+-]?[0-9]+)?)$/) exit 1
    return s
  }
  obj=(c=="{"); end=obj ? "}" : "]"; pos++; ws()
  if (substr(buf,pos,1)!=end) while (1) {
    if (obj) {
      if (substr(buf,pos,1)!="\"") exit 1
      key=string_value(); ws()
      if (substr(buf,pos++,1)!=":") exit 1
    }
    child=""
    if (kind=="batch" && key=="\"results\"") { child="results"; seen++ }
    if (kind=="results") child="page"
    if (kind=="page" && key=="\"vulns\"") { child="vulns"; seen++ }
    if (kind=="vulns") child="advisory"
    if (kind=="page" && key=="\"error\"") exit 1
    s=value(child,depth+1)
    if (kind=="page" && key=="\"next_page_token\"") {
      if (substr(s,1,1)!="\"") exit 1
      if (s!="\"\"") token=s
    }
    if (kind=="advisory" && key=="\"id\"") {
      if (s !~ /^"[a-zA-Z0-9._:-]+"$/) exit 1
      id=substr(s,2,length(s)-2)
    }
    if (kind=="vulns") ids=ids (ids ? "," : "") s
    if (child=="vulns") ids=s
    ws(); sep=substr(buf,pos,1)
    if (sep==end) break
    if (sep!=",") exit 1
    pos++; ws()
  }
  pos++
  if (kind=="batch" && seen!=1) exit 1
  if (kind=="advisory") {
    if (!id) exit 1
    if (mode=="page") print id "\t" substr(buf,start,pos-start)
    return id
  }
  if (kind=="vulns") return ids
  if (kind=="page") {
    if (seen>1) exit 1
    if (mode=="batch") print (ids ? ids : "-") "\t" (token ? 1 : 0)
    else if (token) print "@\t" token
  }
}
{ buf=buf $0 " " }
END {
  pos=1
  value(mode,0)
  ws()
  if (pos<=length(buf)) exit 1
}
