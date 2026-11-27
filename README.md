# SekatRAG

SekatRAG is a security-focused multi-tenant Retrieval-Augmented Generation (RAG) reference application built with Rust, Axum and SQLite. It authenticates users, manages organization membership and document permissions, and retrieves authorized passages before generating answers. The default providers use deterministic token hashing and quoted excerpts, requiring no remote language model or vector service.

## Run locally

Install Rust and Cargo, then run `cargo test`. Cargo may require network access to fetch dependencies on the first build.

| Environment variable | Default | Purpose |
| --- | --- | --- |
| SEKATRAG_JWT_SECRET | Required | JSON Web Token (JWT) signing secret; at least 32 bytes. |
| DATABASE_URL | sqlite://sekat.db | SQLite database connection string; migrations run at startup. |
| SEKATRAG_REDACT_EMAIL | true | Enable email redaction; only false disables it. |
| SEKATRAG_REDACT_PATTERNS | [] | JavaScript Object Notation (JSON) array of Rust regular expressions: at most 16 patterns, each at most 256 bytes. Matches are replaced with `[REDACTED]`. |
| SEKATRAG_BIND | 127.0.0.1:3000 | Local listening address. |

PowerShell:

```powershell
$env:SEKATRAG_JWT_SECRET = ([guid]::NewGuid().ToString("N") + [guid]::NewGuid().ToString("N"))
$env:DATABASE_URL = "sqlite://sekat-demo.db"
$env:SEKATRAG_REDACT_PATTERNS = '["DEMO-ID-[0-9]{4}"]'
cargo run
```

Bash:

```bash
export SEKATRAG_JWT_SECRET="$(openssl rand -hex 32)"
export DATABASE_URL=sqlite://sekat-demo.db
export SEKATRAG_REDACT_PATTERNS='["DEMO-ID-[0-9]{4}"]'
cargo run
```

Keep the server running in one terminal and use a second terminal for the examples below. The examples assume a fresh database and synthetic accounts. Reuse a stable secret across restarts if existing tokens must remain valid.

The optional pattern setting above masks synthetic identifiers such as `DEMO-ID-1234`. Custom patterns apply in addition to optional email redaction, before document ingestion and chunking and again on responses. Invalid JSON, invalid Rust regular expressions or values exceeding the configured limits prevent startup. Omit the variable or set it to `[]` to disable custom patterns; email redaction is controlled independently.

## Application programming interface (API)

All routes except health, registration and login require `Authorization: Bearer <token>`. Login tokens expire after 24 hours. Registration requires passwords of 12–256 bytes.

| Method and path | Request body | Success |
| --- | --- | --- |
| GET /health | None | 200, status |
| POST /auth/register | email, password | 201, id and email |
| POST /auth/login | email, password | 200, token and user_id |
| POST /orgs | name | 201, id |
| POST /orgs/{org_id}/members | email, role | 201 |
| DELETE /orgs/{org_id}/members/{user_id} | None | 204 |
| POST /orgs/{org_id}/documents | title, classification, content | 201, id |
| GET /orgs/{org_id}/documents/{doc_id} | None | 200, id, title, classification, content |
| PATCH /orgs/{org_id}/documents/{doc_id} | Optional title, classification, content; at least one | 204 |
| DELETE /orgs/{org_id}/documents/{doc_id} | None | 204 |
| PUT /orgs/{org_id}/documents/{doc_id}/grants/{user_id} | can_read, can_write (booleans) | 204 |
| DELETE /orgs/{org_id}/documents/{doc_id}/grants/{user_id} | None | 204 |
| POST /orgs/{org_id}/query | question, optional conversation_id | 200, answer, citations, conversation_id |
| GET /orgs/{org_id}/conversations/{conversation_id} | None | 200, messages |

Organization creators become owners. Only organization owners add or remove members; new members have role `member` or `admin`. All document access requires current organization membership.

| Classification | Read access within organization |
| --- | --- |
| public | All members |
| internal | Document owner, organization owner/admin, or explicit read grant |
| confidential | Document owner or explicit read grant |

Document owners control classification, grants and deletion. A write grant permits title/content updates and requires a read grant. Organization administrators do not automatically gain access to confidential documents.

## Local walkthrough

See [PowerShell and curl walkthrough](docs/LOCAL_GUIDE.md) for registration, login, organization creation, membership, document creation and updates, authorization checks, granting access, querying, conversation history, revocation and cleanup.

## Security and limitations

Retrieval filters by organization and document access before ranking. The cache stores chunk identifiers keyed by organization, user, question digest and policy epoch; cache hits are intersected with currently authorized candidates. Query persistence checks the policy epoch and membership again. Conversation history is scoped to its creator and organization, and sourced messages are withheld when current document access is lost. Audit events record mutation and query metadata. Email and custom pattern redaction do not encrypt stored documents, retroactively scrub existing records, or provide comprehensive sensitive-data detection.

The default answer provider quotes excerpts as untrusted data. Provider traits support substitution, but real model safety has not been established. PostgreSQL support and optional Python integrations remain future work. The local Benchoryx examples are illustrative synthetic records using a proposed interchange format, not an official Benchoryx interface.

- [Threat model](docs/THREAT_MODEL.md)
- [Trust boundaries](docs/TRUST_BOUNDARIES.md)
- [Remediation and regression checks](docs/REMEDIATION.md)
- [Benchoryx synthetic cases](benchmark/benchoryx/README.md)

Use only synthetic data for demonstrations. Production deployment requires independent security review, operational controls, transport encryption and evaluation of any real model provider.
