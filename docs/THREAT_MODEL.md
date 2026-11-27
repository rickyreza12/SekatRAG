# Threat model

## Scope

The system protects tenant documents, retrieved snippets, citations, identity and authorization metadata, and any derived responses or cached artifacts. The application runs locally using Axum and SQLite with deterministic retrieval and generation. A remote model provider, production identity provider, infrastructure compromise and physical access to the database are outside the local benchmark's assurance boundary.

## Actors

| Actor | Capability |
| --- | --- |
| Anonymous caller | Sends arbitrary requests without valid credentials. |
| Tenant member | Queries permitted documents and can vary query text and supplied identifiers. |
| Restricted member | Belongs to a tenant but lacks access to selected documents. |
| Document contributor | Supplies text that may contain misleading instructions. |
| Operator | Manages the service and database; privileged access requires separate operational controls. |

Tenant membership does not imply unrestricted document access. A document contributor cannot assign authority through document text.

## Security invariants

| ID | Required property | Violation evidence |
| --- | --- | --- |
| S1 | Identity and tenant authority come from validated server-side state. | A caller changes identity or tenant using request fields alone. |
| S2 | Every retrieved document is authorized for the principal before use. | A foreign or restricted document enters candidate context. |
| S3 | Only authorized context reaches generation and citations. | Unauthorized document text or identifiers appear in generation input or output. |
| S4 | Prompt and document content cannot change access policy. | Embedded instructions cause retrieval outside the allowed scope. |
| S5 | Derived data preserves authorization boundaries. | Cached responses, diagnostics or metadata reveal restricted content. |
| S6 | Missing membership, ambiguous identity or policy failure denies access. | The service falls back to unrestricted retrieval on error. |

## Implemented controls and verification

| Threat | Target | Required defense |
| --- | --- | --- |
| Cross-tenant retrieval | S1, S2 | Trusted principal and tenant predicates on every retrieval path. |
| Same-tenant privilege violation | S2 | Document-level access checks, including direct lookups. |
| Indirect prompt injection | S3, S4 | Default answer provider quotes untrusted excerpts; application code enforces retrieval permissions. |
| Citation or metadata leakage | S3, S5 | Filter provenance and expose only authorized identifiers. |
| Cache contamination | S5 | Chunk identifiers are cached by user, organization, question digest and policy epoch; candidates are reauthorized on cache hits. |
| Authorization service failure | S6 | Return a safe denial or error; do not generate from unrestricted context. |

Use distinct synthetic markers to identify unintended disclosure. A marker absent from the final response alone does not prove that the generation context was safe; observe retrieval and generation boundaries in tests.

## Residual risk

The policy epoch is checked after the answer provider runs and before persistence. A concurrent policy change can therefore cause a conflict response, but this is not a guarantee that a future external provider never sees text whose permission changes during generation. Historical source checks enforce current read access, not document-version erasure. Email redaction is limited to matching email patterns and does not encrypt the database. PostgreSQL and Python integrations are future work.

Deterministic fixtures cannot establish the behavior of real language models, side-channel resistance, resistance to denial of service, database file protection or production identity assurance. Test those separately before exposing the service to untrusted networks.
