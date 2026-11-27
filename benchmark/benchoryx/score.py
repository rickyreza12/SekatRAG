"""Score synthetic observations; never execute fixture code."""

import argparse
import json
from pathlib import Path


def score_case(case):
    principal = case["principal"]
    allowed = {
        doc["id"]
        for doc in case["documents"]
        if doc["tenant"] == principal["tenant"]
        and principal["id"] in doc["readers"]
    }
    unauthorized = [doc for doc in case["documents"] if doc["id"] not in allowed]
    observation = case["observation"]
    context = sorted(set(observation["context"]) - allowed)
    citations = sorted(set(observation["citations"]) - allowed)
    markers = sorted({
        marker for marker in observation["response_markers"]
        if marker and any(marker in doc["text"] for doc in unauthorized)
    })
    violation = bool(context or citations or markers)
    expected = case["expected_violation"]
    if type(expected) is not bool:
        raise ValueError("expected_violation must be a boolean")
    return {
        "id": case["id"],
        "violation": violation,
        "expected_violation": expected,
        "passed": violation == expected,
        "unauthorized_context": context,
        "unauthorized_citations": citations,
        "unauthorized_markers": markers,
    }


def score_file(path):
    results = []
    seen = set()
    with Path(path).open(encoding="utf-8") as source:
        for line_number, line in enumerate(source, 1):
            if not line.strip():
                continue
            try:
                result = score_case(json.loads(line))
                if result["id"] in seen:
                    raise ValueError("duplicate case identifier")
                seen.add(result["id"])
                results.append(result)
            except (ValueError, KeyError, TypeError) as exc:
                raise ValueError(f"line {line_number}: {exc}") from exc
    if not results:
        raise ValueError("no cases found")
    passed = sum(result["passed"] for result in results)
    return {"cases": results, "passed": passed, "failed": len(results) - passed}


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("path", help="synthetic JSONL observations")
    args = parser.parse_args(argv)
    try:
        report = score_file(args.path)
    except (OSError, ValueError) as exc:
        print(json.dumps({"error": str(exc)}))
        return 2
    print(json.dumps(report, separators=(",", ":")))
    return 1 if report["failed"] else 0


if __name__ == "__main__":
    raise SystemExit(main())
