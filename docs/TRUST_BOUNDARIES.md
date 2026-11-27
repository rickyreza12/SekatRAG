# Trust boundaries

This diagram summarizes the implemented query path. Identity is verified from a signed JSON Web Token (JWT), and current membership is loaded from SQLite.

```mermaid
flowchart TD
    U[Untrusted caller] -->|Request and credential| A[Axum request boundary]
    A --> I[Validate identity and membership]
    I -->|Trusted principal| P[Authorization policy]
    I -->|Invalid or missing| D[Safe denial]
    P -->|Authorized scope| R[Scoped retrieval]
    R --> S[(SQLite documents and permissions)]
    S -->|Authorized candidates only| R
    R --> C[Rank or intersect cached chunk IDs]
    C -->|Authorized context| G[Deterministic generation]
    G --> E[Recheck policy epoch and membership]
    E -->|Unchanged| O[Persist conversation and return citations]
    E -->|Changed| D
    O --> U
    E -->|Successful transaction| L[Audit metadata]
```

## Boundary rules

1. The request boundary treats query text, document identifiers, tenant selectors and claimed roles as untrusted. Credentials must be validated against server-side identity.
2. The policy boundary constructs an authorized retrieval scope from the trusted principal. An absent or invalid scope cannot mean all documents.
3. The persistence boundary applies tenant and document permissions to selection. Parameter binding protects query structure; authorization predicates protect data access. Both are required.
4. The context boundary admits only authorized snippets and citations. Retrieved prose is data, even if it resembles instructions.
5. The response boundary exposes only authorized output and safe errors. Diagnostics must omit raw document contents and credentials.

The implemented cache stores chunk identifiers, keyed by organization, user, query digest and policy epoch. Cache hits are intersected with fresh authorized candidates. Mutations increment the epoch and clear the cache. History reads are restricted to the conversation creator and organization; sourced messages are withheld if a cited document is no longer readable. The final epoch check prevents stale responses from being committed after a detected policy change, but occurs after deterministic answer generation.

The local database file itself is a separate operational boundary. Restrict filesystem access and backups; application-level filtering cannot protect data from an actor who can read the raw database.
