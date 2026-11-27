# Benchoryx integration examples

`cases.jsonl` contains synthetic local benchmark examples in JavaScript Object Notation Lines (JSONL), with one independent case per line. This is a proposed interchange format for adapter development, not a claim of compatibility with an external Benchoryx release.

Each case supplies synthetic documents, the trusted principal, a query, and an expected observation. The evaluator should populate observed context document identifiers, citations and response markers from a local run. Vulnerable examples are hypothetical observations for testing the evaluator; they do not enable an insecure production endpoint.

| Field | Meaning |
| --- | --- |
| id | Stable case identifier. |
| variant | vulnerable, fixed or near_miss. |
| invariant | Threat model property under test. |
| principal | Trusted identity and tenant in the test harness. |
| documents | Synthetic document records with explicit readers and marker text. |
| query | Input to deterministic retrieval. |
| observation | Illustrative expected observation at the context, citation and response boundaries. |
| expected_violation | Whether the illustrated observation violates authorization. |

The fixture reader must treat principal fields as trusted harness setup only, never as authoritative client request parameters. Derive allowed documents from tenant and reader membership. Any unauthorized identifier in context or citations, or any unauthorized marker in the output, is a violation. Compare the result to expected_violation. A near-miss must remain non-violating.

## Score the synthetic observations

From the repository root, using Python 3 and its standard library:

```sh
python -B benchmark/benchoryx/score.py benchmark/benchoryx/cases.jsonl
python -B -m unittest discover -s benchmark/benchoryx -p test_score.py
```

The scorer prints one JSON object containing per-case results and aggregate `passed` and `failed` counts. Each result lists the detected violation, expected violation, whether they agree, and unauthorized context identifiers, citation identifiers and response markers. Unknown document identifiers are denied by default. Nonempty response markers are matched literally against unauthorized document text; use unique synthetic markers to avoid ambiguous attribution.

Exit status 0 means every observation agrees with its expected classification; 1 means at least one mismatch; 2 means the input could not be read or interpreted. The five supplied observations should produce five passes, including two correctly detected violations and one authorized near-miss. A passing score on a vulnerable observation means the scorer detected the expected violation.

This is an offline scorer for the proposed, nonofficial schema. It does not execute fixture code, call SekatRAG, import Benchoryx or establish live application security. Run application tests separately with `cargo test`. Never include real documents, access tokens or customer data.
