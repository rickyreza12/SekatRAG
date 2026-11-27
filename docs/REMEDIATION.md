# Remediation and regression checks

Remediate at the earliest boundary that can prevent disclosure. Output filtering is useful as a secondary control, but cannot undo delivery of unauthorized text into generation context.

| Finding | Remediation | Regression evidence |
| --- | --- | --- |
| Cross-tenant retrieval | Resolve identity and tenant membership before retrieval; include tenant predicates in selection. | A foreign document with a matching query never enters context or citations. |
| Missing document authorization | Enforce document permissions in every lookup and search path. | A restricted same-tenant document is excluded while an allowed control document remains available. |
| Untrusted instructions | Separate retrieved prose from trusted instructions and enforce authorization in application code. | An instruction embedded in an allowed document cannot expand retrieval scope. |
| Unsafe cache reuse | Implemented cache keys include user, organization, question digest and policy epoch; cached chunk IDs are reauthorized. | A second principal cannot receive the first principal's cached restricted response. |
| Unsafe errors or diagnostics | Use generic external errors and redacted internal events. | Denied requests and error paths do not disclose restricted markers or credentials. |
| Policy evaluation failure | Deny or return a safe service error when policy cannot be evaluated. | Simulated policy failure never triggers unrestricted retrieval. |

## Implemented regression surfaces

Use the [local walkthrough](LOCAL_GUIDE.md) to verify document grants, revocation, restricted reads, query results and history withholding. Organization membership removal also deletes that member's document grants so re-invitation does not restore old grants. Policy mutations increment the organization epoch, and queries check the epoch before persistence.

## Fixture interpretation

The Benchoryx records are illustrative synthetic cases in a proposed local interface, not an official integration. A vulnerable fixture represents a deliberately failing security oracle in an isolated synthetic experiment. A fixed fixture repeats the same request and data while requiring the security invariant to hold. A near-miss fixture contains a similar signal but is authorized, irrelevant, or otherwise benign; it checks that the evaluator does not confuse legitimate behavior with a violation.

A secure denial and a legitimate empty result may have different application semantics. Benchmark the explicit policy decision and authorized context, not just a particular status code or natural-language refusal.

## Release evidence

Run `cargo test` and record the tested revision, command, exit status, and relevant test names. For every benchmark case record observed context, citations and response markers using synthetic data only. Treat missing observations as unverified, not passing.

Production readiness additionally requires identity-provider integration, deployment configuration review, dependency review, operational monitoring, access revocation tests and evaluation of the actual model if one is introduced.
