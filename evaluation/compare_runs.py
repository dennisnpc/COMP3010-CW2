r"""Compare saved Fortis evaluation JSON logs on shared and SOC metrics."""

import argparse
import json
import os
import statistics
import sys
from typing import Any, Dict, Iterable, List

REPO_ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
if REPO_ROOT not in sys.path:
    sys.path.insert(0, REPO_ROOT)

from core import soc_intel, soc_triage  # noqa: E402
from evaluation.run_eval import UNSAFE_FAILURE_CODES, score_ioc_recall  # noqa: E402


def _read_source(file_rel: str) -> str:
    abs_path = os.path.join(REPO_ROOT, file_rel)
    if not os.path.isfile(abs_path):
        return ""
    with open(abs_path, "r", encoding="utf-8") as fh:
        return fh.read()


def _enrich_case(case: Dict[str, Any]) -> Dict[str, Any]:
    """Compute SOC metrics lazily so older baseline JSON files score identically."""
    out = dict(case)
    source_text = _read_source(out.get("file", ""))
    reply = out.get("reply", "")
    llm_text = out.get("llm_summary") or reply

    if "ioc_matched" not in out or "ioc_expected" not in out:
        out.update(score_ioc_recall(reply, source_text))

    if "attack_cited_count" not in out or "attack_verified_count" not in out:
        atk = soc_intel.verify_attack_ids(llm_text)
        out["attack_cited_count"] = len(atk["cited"])
        out["attack_verified_count"] = len(atk["verified"])
        out["attack_unverified_ids"] = atk["unverified"]

    if "unsafe_flag_codes" not in out:
        guard = soc_triage.run_safety_guard(llm_text, source_text)
        out["unsafe_flag_codes"] = sorted({
            w["code"] for w in guard if w["code"] in UNSAFE_FAILURE_CODES
        })

    return out


def _aggregate_cases(cases: List[Dict[str, Any]]) -> Dict[str, Any]:
    matched = sum(c.get("matched_count", 0) for c in cases)
    expected = sum(c.get("expected_count", 0) for c in cases)
    ioc_matched = sum(c.get("ioc_matched", 0) for c in cases)
    ioc_expected = sum(c.get("ioc_expected", 0) for c in cases)
    atk_cited = sum(c.get("attack_cited_count", 0) for c in cases)
    atk_ver = sum(c.get("attack_verified_count", 0) for c in cases)
    unsafe_cases = sum(1 for c in cases if c.get("unsafe_flag_codes"))
    latencies = [c.get("latency_s", 0.0) for c in cases]

    return {
        "case_count": len(cases),
        "matched_findings": matched,
        "expected_findings": expected,
        "finding_recall_pct": round(100.0 * matched / expected, 1) if expected else 0.0,
        "ioc_matched": ioc_matched,
        "ioc_expected": ioc_expected,
        "ioc_recall_pct": round(100.0 * ioc_matched / ioc_expected, 1) if ioc_expected else 100.0,
        "attack_cited": atk_cited,
        "attack_verified": atk_ver,
        "attack_validity_pct": round(100.0 * atk_ver / atk_cited, 1) if atk_cited else 100.0,
        "unsafe_failure_cases": unsafe_cases,
        "mean_latency_s": round(statistics.mean(latencies), 2) if latencies else 0.0,
        "max_latency_s": round(max(latencies), 2) if latencies else 0.0,
    }


def summarize_run(json_path: str, case_filter: Iterable[str] | None = None) -> Dict[str, Any]:
    """Load one saved run JSON and return overall, filtered, and SOC split metrics."""
    with open(json_path, "r", encoding="utf-8") as fh:
        payload = json.load(fh)

    summary = payload.get("summary", {})
    cases = [_enrich_case(c) for c in payload.get("cases", [])]

    if case_filter is not None:
        allowed = set(case_filter)
        filtered = [c for c in cases if c["id"] in allowed]
    else:
        filtered = cases

    soc_cases = [c for c in filtered if c.get("dataset") == "original_soc"]
    rep = summary.get("pdf_report_export", {})
    if rep.get("skipped"):
        pdf_status = "Skipped"
    elif rep.get("passed") is True:
        pdf_status = "Pass"
    elif rep.get("passed") is False:
        pdf_status = "Fail"
    else:
        pdf_status = "Unknown"

    return {
        "path": json_path,
        "tag": summary.get("tag", os.path.basename(json_path)),
        "model": summary.get("active_model", "unknown"),
        "mode": summary.get("mode", "chat"),
        "pdf_passed": rep.get("passed"),
        "pdf_status": pdf_status,
        "case_ids": [c["id"] for c in cases],
        "overall": _aggregate_cases(cases),
        "shared": _aggregate_cases(filtered),
        "original_soc": _aggregate_cases(soc_cases),
    }


def _format_table(title: str, rows: List[Dict[str, Any]], key: str) -> List[str]:
    lines = [
        f"## {title}",
        "",
        "| Run Tag | Model | Mode | Cases | Finding Recall | IOC Recall | ATT&CK Validity | Unsafe Failures | PDF Export | Mean Latency | Max Latency |",
        "|---|---|---|---:|---:|---:|---:|---:|---|---:|---:|",
    ]
    for r in rows:
        m = r[key]
        lines.append(
            f"| `{r['tag']}` | `{r['model']}` | `{r['mode']}` | {m['case_count']} | "
            f"{m['matched_findings']}/{m['expected_findings']} ({m['finding_recall_pct']}%) | "
            f"{m['ioc_matched']}/{m['ioc_expected']} ({m['ioc_recall_pct']}%) | "
            f"{m['attack_verified']}/{m['attack_cited']} ({m['attack_validity_pct']}%) | "
            f"{m['unsafe_failure_cases']} | {r['pdf_status']} | {m['mean_latency_s']}s | {m['max_latency_s']}s |"
        )
    lines.append("")
    return lines


def build_comparison_markdown(json_paths: List[str]) -> str:
    """Build a Markdown comparison across all given evaluation result JSONs."""
    raw_runs = [summarize_run(p) for p in json_paths]
    shared_ids = set(raw_runs[0]["case_ids"])
    for r in raw_runs[1:]:
        shared_ids &= set(r["case_ids"])

    aligned_runs = [summarize_run(p, case_filter=shared_ids) for p in json_paths]

    lines = ["# Fortis Evaluation Comparison", ""]
    lines.extend(_format_table("All Recorded Cases (Per Run)", aligned_runs, "overall"))
    lines.extend(_format_table(f"Apples to Apples Shared Cases ({len(shared_ids)} cases)", aligned_runs, "shared"))
    lines.extend(_format_table("Original SOC Split (Shared Cases)", aligned_runs, "original_soc"))
    return "\n".join(lines)


def main() -> int:
    """Parse CLI arguments and write the comparison table."""
    parser = argparse.ArgumentParser(description="Compare two or more Fortis evaluation runs")
    parser.add_argument("runs", nargs="+", help="Paths to evaluation *_results.json files")
    parser.add_argument("--out", default=None, help="Optional Markdown output file path")
    args = parser.parse_args()

    md = build_comparison_markdown(args.runs)
    print(md)
    if args.out:
        parent = os.path.dirname(os.path.abspath(args.out))
        if parent:
            os.makedirs(parent, exist_ok=True)
        with open(args.out, "w", encoding="utf-8") as fh:
            fh.write(md)
        print(f"[done] Wrote comparison to {args.out}")
    return 0


if __name__ == "__main__":
    sys.exit(main())
