"""Avalia os critérios de aceitação. Métrica ausente nunca conta como aprovada."""

from __future__ import annotations


def evaluate(acceptance: list, outputs: dict, truth: dict) -> list[dict]:
    results = []
    for metric, operator, expected in acceptance:
        if isinstance(expected, str) and expected.startswith("fixture."):
            expected = truth.get(expected.removeprefix("fixture."))
        row = {"metric": metric, "operator": operator, "expected": expected,
               "actual": outputs.get(metric), "passed": None}
        if metric in outputs and expected is not None:
            actual = outputs[metric]
            if operator == "contains":
                row["passed"] = actual is not None and str(expected) in str(actual)
            elif actual is None:
                row["passed"] = False
            else:
                row["passed"] = bool({
                    "==": lambda: actual == expected, "!=": lambda: actual != expected,
                    "<=": lambda: actual <= expected, ">=": lambda: actual >= expected,
                    ">": lambda: actual > expected,
                }[operator]())
        results.append(row)
    return results


def status_of(results: list[dict]) -> tuple[str, str | None, str | None]:
    """``(status, classe de falha, motivo)``."""
    missing = [row["metric"] for row in results if row["passed"] is None]
    if missing:
        return "ERROR", "harness_error", f"métrica não produzida: {', '.join(missing)}"
    failed = [f"{row['metric']} {row['operator']} {row['expected']!r} (obtido {row['actual']!r})"
              for row in results if not row["passed"]]
    if failed:
        return "FAILED", "assertion_failed", "; ".join(failed)[:600]
    return "PASSED", None, None
