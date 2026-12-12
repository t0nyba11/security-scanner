# Source Review

Use this reference when reviewing application code, or the code changed in a commit range. For credentials, keys, and tokens, use `references/secrets.md`.

## Focus Areas

* Authentication and authorization: missing authentication, IDOR, missing ownership checks, privilege escalation, tenant isolation
* Input handling: SQL injection, command injection, path traversal, SSRF, XSS, unsafe deserialization
* Tokens and sessions: JWT validation, token leakage to logs, insecure token storage or handling
* Sensitive data: PII/PHI exposure, sensitive logging, weak cryptography
* File handling: unrestricted upload, unsafe parsing, dangerous path construction, missing file type validation
* Web security: missing security headers, insecure cookies, CORS misconfiguration
* Configuration: debug mode, disabled certificate validation, disabled security controls, missing production hardening

## Approach

There is no SAST tool. Find candidate code with the search patterns below, then trace each candidate by reading the code:

1. **Map entry points:** routes, controllers, handlers, message consumers, scheduled jobs, CLI arguments. Note which ones need authentication.
2. **Find sinks:** search for the dangerous operations listed for the language.
3. **Trace backwards:** from each sink, follow the data to its origin. If it reaches an untrusted source without effective validation, encoding, or parameterization, you have a candidate finding.
4. **Check controls on the path:** authorization checks, ownership checks, allowlists, framework auto-escaping, ORM parameterization. Check that the control applies to this path and this input, not just that it exists somewhere.

A pattern match is a lead, not a finding. Many matches are safe uses (a parameterized query, a constant command, a trusted URL). Report only paths you have traced.

This reference has patterns for C#/.NET, JavaScript/TypeScript, Python, Java, Go, and PHP. For any other language in scope, map entry points and sinks by reading the code, and say in Coverage that no search patterns were available for it.

Run the searches with the PowerShell or Bash commands in `SKILL.md`. Pass the language's file types to `Find-RepoFiles` (PowerShell) or `--include` (Bash) to limit each search to them. Each pattern is on its own line so it can be copied as is. Patterns are portable between `Select-String` and `grep -E`. Unless a pattern says otherwise, search case-sensitively.

## C# / .NET

File types: `*.cs`, `*.cshtml`, `*.razor`, `*.config`, `appsettings*.json`

Untrusted sources:
`\[From(Query|Body|Form|Route|Header)\]|Request\.(Query|Form|Headers|Cookies|Body|RouteValues)|HttpContext\.Request`

Authorization surface (check that every sensitive endpoint is covered):
`\[Authorize|\[AllowAnonymous\]|RequireAuthorization|AllowAnonymous\(\)|MapGet\(|MapPost\(|MapPut\(|MapDelete\(`

* **SQL injection (CWE-89)**
  `FromSqlRaw|ExecuteSqlRaw|ExecuteSqlCommand|SqlQueryRaw|new SqlCommand|CommandText *=|\.Query(Async)?<`
* **Command injection (CWE-78)**
  `Process\.Start|ProcessStartInfo`
* **Unsafe deserialization (CWE-502)**
  `BinaryFormatter|NetDataContractSerializer|SoapFormatter|LosFormatter|ObjectStateFormatter|TypeNameHandling\.(All|Auto|Objects)|SimpleTypeResolver`
* **Path traversal (CWE-22)**
  `File\.(Read|Write|Open|Delete|Copy|Move|Append)|Path\.Combine|new FileStream|PhysicalFile\(`
* **SSRF (CWE-918)**
  `HttpClient|WebRequest\.Create|\.GetAsync\(|\.PostAsync\(|\.SendAsync\(`
* **XSS (CWE-79)**
  `Html\.Raw\(|MarkupString|HtmlString\(`
* **XXE (CWE-611)**
  `XmlResolver *=|DtdProcessing\.Parse|XmlTextReader`
* **Certificate validation (CWE-295)**
  `ServerCertificateCustomValidationCallback|ServerCertificateValidationCallback|DangerousAcceptAnyServerCertificateValidator`
* **Weak cryptography (CWE-327)**
  `MD5|SHA1|DESCryptoServiceProvider|TripleDES|RC2|CipherMode\.ECB|new Random\(`
* **Open redirect (CWE-601)** (compare with `LocalRedirect`)
  `Redirect\(|RedirectPermanent\(`
* **Sensitive logging (CWE-532)** (check what is logged)
  `_logger\.Log|Log(Information|Debug|Trace|Warning|Error)\(`

Notes: Entity Framework LINQ queries and `FromSqlInterpolated` are parameterized. `FromSqlRaw` with string concatenation or `$"..."` interpolation is not. Razor encodes output by default; `Html.Raw` disables it.

## JavaScript / TypeScript

File types: `*.js`, `*.jsx`, `*.ts`, `*.tsx`, `*.mjs`, `*.cjs`, `*.vue`, `*.html`

Untrusted sources:
`req\.(query|body|params|headers|cookies)|request\.(query|body|params)|location\.(hash|search|href)|window\.name|addEventListener\(.message|URLSearchParams`

Authorization surface:
`app\.(get|post|put|patch|delete|use)\(|router\.(get|post|put|patch|delete|use)\(|@(Get|Post|Put|Patch|Delete|UseGuards)\(`

* **Command injection (CWE-78)**
  `child_process|exec\(|execSync\(|spawn\(|shell: *true`
* **Code injection (CWE-94)**
  `eval\(|new Function\(|vm\.run|setTimeout\( *[a-zA-Z_]+ *,`
* **XSS (CWE-79)**
  `innerHTML|outerHTML|insertAdjacentHTML|document\.write|dangerouslySetInnerHTML|v-html|bypassSecurityTrust`
* **SQL / NoSQL injection (CWE-89)**
  `\.query\(|\.raw\(|knex\.raw|sequelize\.query|queryRawUnsafe|executeRawUnsafe|\$where`
* **Path traversal (CWE-22)**
  `fs\.(readFile|writeFile|createReadStream|createWriteStream|unlink|readdir)|sendFile\(|path\.join\(|path\.resolve\(`
* **SSRF (CWE-918)**
  `axios|fetch\(|http\.get\(|https\.get\(|got\(|request\(`
* **Prototype pollution (CWE-1321)**
  `__proto__|constructor\.prototype|Object\.assign\(|merge\(|extend\(`
* **Unsafe deserialization (CWE-502)**
  `node-serialize|unserialize\(|yaml\.load\(`
* **Open redirect (CWE-601)**
  `res\.redirect\(|location\.(href|assign|replace) *=?`
* **Certificate validation (CWE-295)**
  `rejectUnauthorized: *false|NODE_TLS_REJECT_UNAUTHORIZED`
* **JWT handling (CWE-347)**
  `jwt\.decode\(|algorithms:.*none|ignoreExpiration`
* **CORS (CWE-942)**
  `cors\(|Access-Control-Allow-Origin|origin: *(true|\*)`

Notes: React, Angular, and Vue escape output by default; the patterns above are the escape hatches. `jwt.decode` does not verify a signature; `jwt.verify` does.

## Python

File types: `*.py`, `*.html`, `*.jinja`, `*.jinja2`, `*.j2`

Untrusted sources:
`request\.(args|form|json|values|files|cookies|headers|data|GET|POST|body|query_params)|sys\.argv|input\(`

Authorization surface:
`@app\.route|@(router|app)\.(get|post|put|patch|delete)|@login_required|@permission_required|permission_classes|@csrf_exempt|Depends\(`

* **Command injection (CWE-78)**
  `os\.system|os\.popen|subprocess\.|shell=True`
* **Code injection (CWE-94)**
  `eval\(|exec\(|compile\(`
* **Unsafe deserialization (CWE-502)**
  `pickle\.loads?|cPickle|dill\.loads?|marshal\.loads|shelve\.open|jsonpickle|yaml\.load\(|yaml\.unsafe_load`
* **SQL injection (CWE-89)** (check for f-strings, `%`, `+`, or `.format` in the query)
  `\.execute\(|\.executemany\(|\.raw\(|\.extra\(|text\(`
* **Path traversal (CWE-22)**
  `open\(|send_file\(|send_from_directory|FileResponse\(|os\.path\.join|shutil\.`
* **SSRF (CWE-918)**
  `requests\.(get|post|put|request)|urllib\.request|urlopen\(|httpx\.|aiohttp`
* **XSS / template injection (CWE-79, CWE-94)**
  `mark_safe|[|] *safe|Markup\(|render_template_string|autoescape *[=:] *False`
* **XXE (CWE-611)**
  `xml\.etree|xml\.dom|xml\.sax|lxml\.etree|resolve_entities *= *True`
* **Certificate validation (CWE-295)**
  `verify *= *False|_create_unverified_context|CERT_NONE`
* **Debug in production (CWE-489)**
  `DEBUG *= *True|debug *= *True`
* **Weak cryptography or randomness (CWE-327, CWE-338)** (`random` is only a finding for tokens, passwords, or keys)
  `hashlib\.(md5|sha1)|random\.(random|randint|choice|getrandbits)|DES|ARC4`

Notes: Django and SQLAlchemy ORM queries are parameterized. `cursor.execute(sql, params)` with a separate parameters argument is safe. Jinja2 autoescaping is on in Flask templates by default but off in `jinja2.Environment` unless enabled.

## Java

File types: `*.java`, `*.kt`, `*.jsp`, `*.xml`, `*.properties`, `*.yml`

Untrusted sources:
`getParameter\(|getHeader\(|getCookies\(|getInputStream\(|getQueryString\(|@RequestParam|@PathVariable|@RequestBody|@RequestHeader|@QueryParam|@PathParam`

Authorization surface:
`@(Get|Post|Put|Patch|Delete|Request)Mapping|@PreAuthorize|@Secured|@RolesAllowed|permitAll\(\)|authenticated\(\)|csrf\(\)\.disable|csrf\(.*disable`

* **SQL injection (CWE-89)** (in MyBatis XML, `${` is unsafe and `#{` is safe)
  `createStatement|executeQuery\(|executeUpdate\(|createQuery\(|createNativeQuery\(|jdbcTemplate\.(query|update|execute)|\$\{`
* **Command injection (CWE-78)**
  `Runtime\.getRuntime\(\)\.exec|ProcessBuilder`
* **Unsafe deserialization (CWE-502)**
  `ObjectInputStream|readObject\(|XMLDecoder|XStream|enableDefaultTyping|activateDefaultTyping|JsonTypeInfo\.Id\.CLASS|new Yaml\(`
* **XXE (CWE-611)** (check for `disallow-doctype-decl` or equivalent)
  `DocumentBuilderFactory|SAXParserFactory|XMLInputFactory|TransformerFactory|SAXReader|SchemaFactory`
* **Path traversal (CWE-22)**
  `new File\(|Paths\.get\(|Path\.of\(|Files\.(read|write|newInputStream|newOutputStream|copy|delete)|getResourceAsStream`
* **SSRF (CWE-918)**
  `new URL\(|openConnection\(|RestTemplate|WebClient|HttpClient|OkHttpClient`
* **Expression injection (CWE-917)**
  `SpelExpressionParser|parseExpression\(|Ognl|ScriptEngine|MVEL`
* **XSS (CWE-79)**
  `getWriter\(\)\.(print|write)|th:utext|escapeXml *= *.false|<%=`
* **Certificate validation (CWE-295)**
  `X509TrustManager|TrustAllCerts|HostnameVerifier|ALLOW_ALL_HOSTNAME_VERIFIER|NoopHostnameVerifier`
* **Weak cryptography (CWE-327)**
  `getInstance\(.(MD5|SHA-?1|DES|AES/ECB|AES.\))|new Random\(`
* **LDAP injection (CWE-90)**
  `DirContext|InitialDirContext|\.search\(`

Notes: JPA named parameters (`:name`) and `PreparedStatement` placeholders (`?`) are parameterized. String concatenation into `createQuery` or `createStatement` is not.

## Go

File types: `*.go`, `*.tmpl`, `*.gohtml`

Untrusted sources:
`r\.(URL\.Query|FormValue|PostFormValue|Form|PostForm|Header|Body|Cookie|MultipartForm)|c\.(Query|Param|PostForm|FormValue|GetHeader|Cookie|Bind|ShouldBind)|mux\.Vars\(|chi\.URLParam\(|os\.Args`

Authorization surface:
`HandleFunc\(|\.Handle\(|\.(GET|POST|PUT|PATCH|DELETE|Group|Use)\(|\.(Get|Post|Put|Patch|Delete|Route)\(`

* **SQL injection (CWE-89)** (check for `fmt.Sprintf` or `+` building the query)
  `\.(Query|QueryRow|Exec)(Context)?\(|\.Raw\(|\.Where\(fmt\.Sprintf`
* **Command injection (CWE-78)**
  `exec\.Command(Context)?\(|syscall\.Exec`
* **Path traversal (CWE-22)** (including archive extraction, "zip slip")
  `os\.(Open|OpenFile|ReadFile|WriteFile|Create|Remove|RemoveAll)\(|filepath\.Join\(|http\.ServeFile\(|zip\.OpenReader|tar\.NewReader`
* **SSRF (CWE-918)**
  `http\.(Get|Post|Head|NewRequest|NewRequestWithContext)\(|\.Do\(`
* **XSS (CWE-79)**
  `template\.(HTML|JS|URL|HTMLAttr|CSS)\(|"text/template"`
* **Certificate validation (CWE-295)**
  `InsecureSkipVerify: *true`
* **Weak cryptography or randomness (CWE-327, CWE-338)** (`math/rand` is only a finding for tokens, passwords, or keys)
  `crypto/(md5|sha1|des|rc4)|"math/rand"`
* **Open redirect (CWE-601)**
  `http\.Redirect\(|c\.Redirect\(`
* **Unsafe deserialization (CWE-502)**
  `encoding/gob|yaml\.Unmarshal\(.*interface`

Notes: `database/sql` placeholders (`?`, `$1`) are parameterized; `fmt.Sprintf` or concatenation into the query string is not. `html/template` escapes output by context; converting a value to `template.HTML` (or the other `template.*` types) turns that off, and `text/template` never escapes.

## PHP

File types: `*.php`, `*.phtml`, `*.inc`, `*.twig`

Untrusted sources:
`\$_(GET|POST|REQUEST|COOKIE|FILES|SERVER)|php://input|\$request->(input|get|query|post|all|file|header|cookie)\(|Request::(input|get|all|query)\(`

Authorization surface:
`Route::(get|post|put|patch|delete|any|match|resource)\(|->middleware\(|#\[Route\(|@Route\(|IsGranted|denyAccessUnlessGranted|Gate::`

* **SQL injection (CWE-89)**
  `mysqli_query\(|->query\(|DB::(raw|select|statement|unprepared)\(|(where|select|orderBy|having)Raw\(|->exec\(`
* **Command injection (CWE-78)** (also look for the backtick operator)
  `(exec|shell_exec|system|passthru|popen|proc_open|pcntl_exec)\(`
* **Code injection (CWE-94)**
  `eval\(|assert\(|create_function\(|call_user_func(_array)?\(|preg_replace\(.*/e`
* **File inclusion and path traversal (CWE-98, CWE-22)**
  `(include|require)(_once)?[ (]+.*\$|file_get_contents\(|fopen\(|readfile\(|file_put_contents\(|unlink\(|move_uploaded_file\(`
* **Unsafe deserialization (CWE-502)**
  `unserialize\(|phar://`
* **SSRF (CWE-918)**
  `curl_init\(|CURLOPT_URL|file_get_contents\( *\$|Http::(get|post|put|send)\(`
* **XSS (CWE-79)** (Blade `{!! !!}` and Twig `|raw` turn escaping off)
  `echo +\$|print +\$|<\?= *\$|\{!!|[|] *raw`
* **Certificate validation (CWE-295)**
  `CURLOPT_SSL_VERIFYPEER, *(false|0)|CURLOPT_SSL_VERIFYHOST, *(false|0)|verify_peer.*false`
* **Weak cryptography or randomness (CWE-327, CWE-338)** (use `password_hash` for passwords, `random_bytes` for tokens)
  `md5\(|sha1\(|[^_]rand\(|mt_rand\(|crypt\(`

Notes: PDO and mysqli prepared statements with bound parameters are safe. Laravel's query builder and Eloquent are parameterized except for the `*Raw` methods and `DB::raw`. Blade `{{ }}` and Twig output are escaped by default.

