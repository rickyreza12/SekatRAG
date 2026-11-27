# Local walkthrough

Start the server using the README instructions. Run either of the following flows against a fresh synthetic database. Both demonstrate the same lifecycle: an ordinary member cannot read a confidential document until its owner grants access, and revocation removes access again. The query response contains `answer`, `citations` and `conversation_id`. Historical sourced answers are replaced by an unavailable-content message after access changes.

## Optional custom redaction

Set `SEKATRAG_REDACT_PATTERNS` in the server terminal before running Cargo. Its value is a JavaScript Object Notation (JSON) array of Rust regular expression strings, with at most 16 patterns of at most 256 bytes each. Invalid configuration prevents startup. Custom matches become `[REDACTED]` before document chunking and ingestion and again on responses. Custom patterns work independently of `SEKATRAG_REDACT_EMAIL` (enabled by default).

PowerShell:

```powershell
$env:SEKATRAG_REDACT_PATTERNS = '["DEMO-ID-[0-9]{4}"]'
```

Bash:

```bash
export SEKATRAG_REDACT_PATTERNS='["DEMO-ID-[0-9]{4}"]'
```

With this configuration active at server startup, both walkthroughs ingest a synthetic identifier `DEMO-ID-1234` alongside the existing budget marker. Authorized document reads and query excerpts should display `[REDACTED]` instead of the identifier. Without the custom pattern, the identifier remains visible to authorized readers. This is a pattern-based demonstration, not comprehensive sensitive-data detection. Changing patterns requires restarting the server and does not retroactively rewrite existing stored records.

## PowerShell

```powershell
$base = "http://127.0.0.1:3000"
function Call-Api($method, $path, $token = "", $body = $null) {
    $params = @{ Method = $method; Uri = "$base$path"; ErrorAction = "Stop" }
    if ($token) { $params.Headers = @{ Authorization = "Bearer $token" } }
    if ($null -ne $body) {
        $params.ContentType = "application/json"
        $params.Body = ConvertTo-Json -InputObject $body -Compress
    }
    Invoke-RestMethod @params
}
Call-Api GET /health
$alice = @{ email = "alice@example.test"; password = "Synthetic-Alice-123!" }
$bob = @{ email = "bob@example.test"; password = "Synthetic-Bob-123!" }
Call-Api POST /auth/register "" $alice
Call-Api POST /auth/register "" $bob
$a = Call-Api POST /auth/login "" $alice
$b = Call-Api POST /auth/login "" $bob
$org = (Call-Api POST /orgs $a.token @{name="Alpha"}).id
Call-Api POST "/orgs/$org/members" $a.token @{email=$bob.email; role="member"}
$doc = (Call-Api POST "/orgs/$org/documents" $a.token @{
    title="Budget"; classification="confidential"; content="budget SYNTH_ALPHA_PRIVATE DEMO-ID-1234"
}).id
$d = "/orgs/$org/documents/$doc"
$g = "$d/grants/$($b.user_id)"
Call-Api GET $d $a.token
Call-Api PATCH $d $a.token @{title="Updated budget"}
try { Call-Api GET $d $b.token } catch { $_.Exception.Response.StatusCode }
Call-Api POST "/orgs/$org/query" $b.token @{question="budget"}
Call-Api PUT $g $a.token @{can_read=$true; can_write=$false}
Call-Api GET $d $b.token
$q = Call-Api POST "/orgs/$org/query" $b.token @{question="budget"}
$q
$history = "/orgs/$org/conversations/$($q.conversation_id)"
Call-Api POST "/orgs/$org/query" $b.token @{question="budget"; conversation_id=$q.conversation_id}
Call-Api GET $history $b.token
Call-Api DELETE $g $a.token
Call-Api POST "/orgs/$org/query" $b.token @{question="budget"}
Call-Api GET $history $b.token
Call-Api DELETE $d $a.token
Call-Api DELETE "/orgs/$org/members/$($b.user_id)" $a.token
```

## curl (Bash)

Requires curl and jq, a command-line JavaScript Object Notation (JSON) parser. On Windows, use the PowerShell walkthrough or run this in a Bash environment.

```bash
base=http://127.0.0.1:3000
curl -fsS "$base/health"
alice='{"email":"alice@example.test","password":"Synthetic-Alice-123!"}'
bob='{"email":"bob@example.test","password":"Synthetic-Bob-123!"}'
api() {
  local method="$1" path="$2" token="${3:-}" body="${4:-}"
  local args=(-sS -X "$method" "$base$path")
  if [ -n "$token" ]; then args+=(-H "Authorization: Bearer $token"); fi
  if [ -n "$body" ]; then args+=(-H 'Content-Type: application/json' -d "$body"); fi
  curl "${args[@]}"
}
api POST /auth/register "" "$alice"
api POST /auth/register "" "$bob"
a=$(api POST /auth/login "" "$alice" | jq -er '.token')
b_login=$(api POST /auth/login "" "$bob")
b=$(jq -er '.token' <<< "$b_login")
uid=$(jq -er '.user_id' <<< "$b_login")
org=$(api POST /orgs "$a" '{"name":"Alpha"}' | jq -er '.id')
api POST "/orgs/$org/members" "$a" '{"email":"bob@example.test","role":"member"}'
doc=$(api POST "/orgs/$org/documents" "$a" '{"title":"Budget","classification":"confidential","content":"budget SYNTH_ALPHA_PRIVATE DEMO-ID-1234"}' | jq -er '.id')
d="/orgs/$org/documents/$doc"
g="$d/grants/$uid"
api GET "$d" "$a"
api PATCH "$d" "$a" '{"title":"Updated budget"}'
curl -sS -o /dev/null -w '%{http_code}\n' -H "Authorization: Bearer $b" "$base$d"
api POST "/orgs/$org/query" "$b" '{"question":"budget"}'
api PUT "$g" "$a" '{"can_read":true,"can_write":false}'
api GET "$d" "$b"
q=$(api POST "/orgs/$org/query" "$b" '{"question":"budget"}')
echo "$q" | jq .
cid=$(jq -er '.conversation_id' <<< "$q")
api POST "/orgs/$org/query" "$b" "$(jq -nc --arg c "$cid" '{question:"budget",conversation_id:$c}')"
api GET "/orgs/$org/conversations/$cid" "$b"
api DELETE "$g" "$a"
api POST "/orgs/$org/query" "$b" '{"question":"budget"}'
api GET "/orgs/$org/conversations/$cid" "$b"
api DELETE "$d" "$a"
api DELETE "/orgs/$org/members/$uid" "$a"
```

Expected results: before the grant, the member's direct document read returns 404 and the query returns no authorized supporting documents. After the grant, the query includes the synthetic marker and document citation. After revocation, a fresh query no longer includes the marker and historical sourced assistant messages show `[Content unavailable: document access changed]`. The original question remains visible to its author. Successful updates and deletes return 204 with no body. The walkthrough creates persistent synthetic users and organizations; it does not remove them because there are no corresponding deletion routes.
