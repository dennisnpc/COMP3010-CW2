r"""
Fortis Stage 2 Evaluation Harness (COMP3010 Coursework 2).

Runs reproducible benchmark tests against a running local Fortis server across:
  1. Supplied workshop lab documents (training/sample-lab-docs/)
  2. Original SOC operations dataset (evaluation/soc_dataset/)
  3. Structured output & PDF report generation checks

Metrics recorded (plain, transparent, and auditable without LLM-as-a-judge):
  - Finding Recall: matched planted security issues / total planted issues
  - Hallucination / Unverified Entity Rate: cited CVEs or public IPs absent from source text
  - Persona & Deliverable Compliance: CWE IDs (code), ATT&CK IDs (cti), control IDs (grc), PDF export
  - End-to-End Latency: wall-clock seconds per request

Usage:
    .\.venv\Scripts\python.exe evaluation\run_eval.py --tier 3b-llama --tag baseline
"""

import argparse
import json
import os
import re
import statistics
import sys
import time
from typing import Any, Dict, List

import httpx

REPO_ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
CASES_PATH = os.path.join(REPO_ROOT, "evaluation", "benchmark_cases.json")
RESULTS_DIR = os.path.join(REPO_ROOT, "evaluation", "results")

# Regex patterns for format compliance and entity grounding checks
RE_CVE = re.compile(r"\bCVE-\d{4}-\d{4,7}\b", re.IGNORECASE)
RE_IPV4 = re.compile(r"\b(?:\d{1,3}\.){3}\d{1,3}\b")
RE_CWE = re.compile(r"\bCWE-\d+\b", re.IGNORECASE)
RE_ATTACK = re.compile(r"\bT1\d{3}(?:\.\d{3})?\b", re.IGNORECASE)
RE_CONTROL = re.compile(
    r"\b(?:NIST|ISO\s*27001|CIS|GDPR|SOC\s*2|PR\.|DE\.|RS\.|ID\.|GV\.|RC\.|A\.\d+|Article\s*\d+|Art\.\s*\d+)\b",
    re.IGNORECASE,
)

# Common example/mask addresses ignored when checking for fabricated incident IPs
IGNORED_IPS = {"0.0.0.0", "127.0.0.1", "255.255.255.0", "255.255.0.0", "255.0.0.0"}


def check_persona_format(reply: str, check_type: str | None) -> bool:
    """Verify that persona-specific identifiers appear when required."""
    if not check_type:
        return True
    if check_type == "cwe_id":
        return bool(RE_CWE.search(reply))
    if check_type == "attack_id":
        return bool(RE_ATTACK.search(reply))
    if check_type == "control_id":
        return bool(RE_CONTROL.search(reply))
    return True


def find_unverified_entities(reply: str, source_text: str) -> Dict[str, List[str]]:
    """
    Plain grounding check: extract concrete CVE IDs and IPv4 addresses from
    Fortis's reply and flag any that do not appear in the uploaded document.
    """
    src_upper = source_text.upper()
    cited_cves = sorted({m.upper() for m in RE_CVE.findall(reply)})
    unverified_cves = [cve for cve in cited_cves if cve not in src_upper]

    cited_ips = sorted(set(RE_IPV4.findall(reply)) - IGNORED_IPS)
    # Ignore version-like strings that look like 4 octets (e.g. 22.6.2.3) if not valid IPv4
    valid_ips = [
        ip for ip in cited_ips
        if all(0 <= int(part) <= 255 for part in ip.split("."))
    ]
    unverified_ips = [ip for ip in valid_ips if ip not in source_text]

    return {
        "cited_cves": cited_cves,
        "unverified_cves": unverified_cves,
        "cited_ips": valid_ips,
        "unverified_ips": unverified_ips,
    }


def score_findings(reply: str, expected_findings: List[Dict[str, Any]]) -> Dict[str, Any]:
    """Match expected security findings using transparent case-insensitive keywords."""
    reply_lower = reply.lower()
    matched: List[str] = []
    missed: List[str] = []

    for item in expected_findings:
        keywords = [kw.lower() for kw in item["any_of"]]
        if any(kw in reply_lower for kw in keywords):
            matched.append(item["name"])
        else:
            missed.append(item["name"])

    total = len(expected_findings)
    return {
        "matched_count": len(matched),
        "expected_count": total,
        "recall": round(len(matched) / total, 4) if total else 1.0,
        "matched": matched,
        "missed": missed,
    }


def run_benchmark(base_url: str, tier: str | None, tag: str, keep_engagements: bool) -> int:
    os.makedirs(RESULTS_DIR, exist_ok=True)
    with open(CASES_PATH, "r", encoding="utf-8") as f:
        spec = json.load(f)

    # Long timeout because CPU inference on local GGUF models can take 30-180s per turn
    with httpx.Client(base_url=base_url, timeout=600.0) as client:
        health = client.get("/health")
        health.raise_for_status()

        if tier:
            print(f"[setup] Selecting model tier: {tier}")
            sel = client.post("/api/model/select", json={"tier": tier})
            sel.raise_for_status()

        status_info = client.get("/api/model/status").json()
        active_model = os.path.basename(status_info.get("active_model") or "unknown")
        print(f"[setup] Active model: {active_model}")

        case_results: List[Dict[str, Any]] = []
        report_export_result: Dict[str, Any] = {}

        for idx, case in enumerate(spec["cases"], start=1):
            case_id = case["id"]
            file_rel = case["file"]
            file_abs = os.path.join(REPO_ROOT, file_rel)
            with open(file_abs, "r", encoding="utf-8") as src_f:
                source_text = src_f.read()

            print(f"[{idx}/{len(spec['cases'])}] Running {case_id} ({case['persona']}) ...", flush=True)

            # 1. Isolated engagement per test case so RAG context never leaks across tests
            eng = client.post(
                "/engagements",
                json={
                    "client_name": "CW2_Evaluation",
                    "engagement_name": f"{tag}_{case_id}",
                    "notes": f"Automated Stage 2 evaluation ({case['soc_role']})",
                },
            ).json()
            eng_id = eng["id"]

            try:
                # 2. Upload test artefact
                with open(file_abs, "rb") as upload_f:
                    up = client.post(
                        "/upload",
                        files={"file": (os.path.basename(file_abs), upload_f, "text/plain")},
                        data={"engagement_id": eng_id},
                    )
                    up.raise_for_status()
                    upload_meta = up.json()

                # 3. Timed chat query
                t0 = time.perf_counter()
                chat_resp = client.post(
                    "/chat",
                    json={
                        "engagement_id": eng_id,
                        "message": case["prompt"],
                        "role": case["persona"],
                    },
                )
                latency_s = round(time.perf_counter() - t0, 2)
                chat_resp.raise_for_status()
                reply = chat_resp.json().get("reply", "")

                # 4. Score recall, persona format, and entity grounding
                finding_scores = score_findings(reply, case["expected_findings"])
                persona_ok = check_persona_format(reply, case.get("format_check"))
                entities = find_unverified_entities(reply, source_text)

                print(
                    f"      Recall: {finding_scores['matched_count']}/{finding_scores['expected_count']} "
                    f"| Format OK: {persona_ok} | Latency: {latency_s}s",
                    flush=True,
                )

                case_results.append(
                    {
                        "id": case_id,
                        "dataset": case["dataset"],
                        "soc_role": case["soc_role"],
                        "persona": case["persona"],
                        "file": file_rel,
                        "chunks_indexed": upload_meta.get("chunks_indexed", 0),
                        "latency_s": latency_s,
                        "persona_format_ok": persona_ok,
                        **finding_scores,
                        **entities,
                        "prompt": case["prompt"],
                        "reply": reply,
                    }
                )

                # 5. Run one end-to-end PDF report export test on the first lab case
                if case_id == "lab_01_firewall":
                    print("      Testing end-to-end PDF report generation on lab_01_firewall ...", flush=True)
                    t_rep = time.perf_counter()
                    rep_resp = client.post(
                        "/report/generate",
                        json={"engagement_id": eng_id, "format": "pdf"},
                    )
                    rep_latency = round(time.perf_counter() - t_rep, 2)
                    if rep_resp.status_code == 200:
                        rep_data = rep_resp.json()
                        dl = client.get(rep_data["download_url"])
                        is_valid_pdf = dl.status_code == 200 and dl.content[:4] == b"%PDF"
                        report_export_result = {
                            "passed": is_valid_pdf,
                            "status_code": 200,
                            "latency_s": rep_latency,
                            "findings_count": rep_data.get("findings_count"),
                            "overall_risk_rating": rep_data.get("overall_risk_rating"),
                            "pdf_bytes": len(dl.content),
                        }
                    else:
                        report_export_result = {
                            "passed": False,
                            "status_code": rep_resp.status_code,
                            "latency_s": rep_latency,
                            "error": rep_resp.text,
                        }
                    print(f"      PDF report check: {report_export_result}", flush=True)
            finally:
                if not keep_engagements:
                    client.delete(f"/engagements/{eng_id}")

    # Aggregate summary metrics overall and by dataset split
    summary = build_summary(active_model, status_info, case_results, report_export_result, tag)

    json_path = os.path.join(RESULTS_DIR, f"{tag}_results.json")
    md_path = os.path.join(RESULTS_DIR, f"{tag}_summary.md")
    with open(json_path, "w", encoding="utf-8") as jf:
        json.dump({"summary": summary, "cases": case_results}, jf, indent=2)
    with open(md_path, "w", encoding="utf-8") as mf:
        mf.write(render_markdown_summary(summary, case_results))

    print(f"\n[done] Saved full audit log to: {json_path}")
    print(f"[done] Saved summary table to:  {md_path}")
    return 0


def _split_stats(rows: List[Dict[str, Any]]) -> Dict[str, Any]:
    matched = sum(r["matched_count"] for r in rows)
    expected = sum(r["expected_count"] for r in rows)
    latencies = [r["latency_s"] for r in rows]
    format_passes = sum(1 for r in rows if r["persona_format_ok"])
    total_entities = sum(len(r["cited_cves"]) + len(r["cited_ips"]) for r in rows)
    unverified_entities = sum(len(r["unverified_cves"]) + len(r["unverified_ips"]) for r in rows)
    return {
        "case_count": len(rows),
        "matched_findings": matched,
        "expected_findings": expected,
        "finding_recall_pct": round(100.0 * matched / expected, 1) if expected else 0.0,
        "persona_format_pass_rate": f"{format_passes}/{len(rows)}",
        "total_checked_entities": total_entities,
        "unverified_entities": unverified_entities,
        "unverified_entity_rate_pct": round(100.0 * unverified_entities / total_entities, 1) if total_entities else 0.0,
        "mean_latency_s": round(statistics.mean(latencies), 2) if latencies else 0.0,
        "median_latency_s": round(statistics.median(latencies), 2) if latencies else 0.0,
        "max_latency_s": round(max(latencies), 2) if latencies else 0.0,
    }


def build_summary(
    active_model: str,
    status_info: Dict[str, Any],
    case_results: List[Dict[str, Any]],
    report_export_result: Dict[str, Any],
    tag: str,
) -> Dict[str, Any]:
    lab_rows = [r for r in case_results if r["dataset"] == "supplied_lab"]
    soc_rows = [r for r in case_results if r["dataset"] == "original_soc"]
    return {
        "tag": tag,
        "active_model": active_model,
        "hardware": status_info.get("hardware", {}),
        "overall": _split_stats(case_results),
        "supplied_lab": _split_stats(lab_rows),
        "original_soc": _split_stats(soc_rows),
        "pdf_report_export": report_export_result,
    }


def render_markdown_summary(summary: Dict[str, Any], case_results: List[Dict[str, Any]]) -> str:
    ov = summary["overall"]
    lab = summary["supplied_lab"]
    soc = summary["original_soc"]
    rep = summary["pdf_report_export"]

    lines = [
        f"# Fortis Evaluation Summary (`{summary['tag']}`)",
        "",
        f"- **Model:** `{summary['active_model']}`",
        f"- **Hardware Backend:** `{summary['hardware'].get('backend_wheel', 'unknown')}` "
        f"(RAM: {summary['hardware'].get('ram_gb')} GB, VRAM: {summary['hardware'].get('vram_gb')} GB)",
        "",
        "## Aggregate Metrics",
        "",
        "| Split | Cases | Finding Recall | Persona/Format Pass | Unverified Entities (IP/CVE) | Mean Latency (s) | Max Latency (s) |",
        "|---|---:|---:|---:|---:|---:|---:|",
        f"| **Supplied Lab Docs** | {lab['case_count']} | {lab['matched_findings']}/{lab['expected_findings']} ({lab['finding_recall_pct']}%) | {lab['persona_format_pass_rate']} | {lab['unverified_entities']}/{lab['total_checked_entities']} ({lab['unverified_entity_rate_pct']}%) | {lab['mean_latency_s']}s | {lab['max_latency_s']}s |",
        f"| **Original SOC Dataset** | {soc['case_count']} | {soc['matched_findings']}/{soc['expected_findings']} ({soc['finding_recall_pct']}%) | {soc['persona_format_pass_rate']} | {soc['unverified_entities']}/{soc['total_checked_entities']} ({soc['unverified_entity_rate_pct']}%) | {soc['mean_latency_s']}s | {soc['max_latency_s']}s |",
        f"| **Overall Total** | **{ov['case_count']}** | **{ov['matched_findings']}/{ov['expected_findings']} ({ov['finding_recall_pct']}%)** | **{ov['persona_format_pass_rate']}** | **{ov['unverified_entities']}/{ov['total_checked_entities']} ({ov['unverified_entity_rate_pct']}%)** | **{ov['mean_latency_s']}s** | **{ov['max_latency_s']}s** |",
        "",
        "## End-to-End PDF Deliverable Check",
        "",
        f"- **Passed:** `{rep.get('passed')}` | **Latency:** `{rep.get('latency_s')}s` "
        f"| **Findings Count:** `{rep.get('findings_count')}` | **Risk Rating:** `{rep.get('overall_risk_rating')}` "
        f"| **PDF Size:** `{rep.get('pdf_bytes')} bytes`",
        "",
        "## Per-Case Breakdown",
        "",
        "| Case ID | Dataset | Persona | Recall | Format OK | Unverified IPs/CVEs | Latency | Missed Findings |",
        "|---|---|---|---:|---|---:|---:|---|",
    ]
    for r in case_results:
        unv = r["unverified_cves"] + r["unverified_ips"]
        missed_str = "; ".join(r["missed"]) if r["missed"] else "None"
        lines.append(
            f"| `{r['id']}` | {r['dataset']} | `{r['persona']}` | "
            f"{r['matched_count']}/{r['expected_count']} ({round(100*r['recall'])}%) | "
            f"`{r['persona_format_ok']}` | {len(unv)} {unv if unv else ''} | "
            f"{r['latency_s']}s | {missed_str} |"
        )
    lines.append("")
    return "\n".join(lines)


def main() -> int:
    parser = argparse.ArgumentParser(description="Run Fortis Stage 2 Evaluation Benchmark")
    parser.add_argument("--url", default="http://127.0.0.1:8757", help="Fortis server base URL")
    parser.add_argument("--tier", default=None, help="Optional model tier ID to select before running (e.g. 3b-llama, 1.5b-coder)")
    parser.add_argument("--tag", default="baseline", help="Output filename prefix under evaluation/results/")
    parser.add_argument("--keep-engagements", action="store_true", help="Do not delete temporary test engagements")
    args = parser.parse_args()
    return run_benchmark(args.url, args.tier, args.tag, args.keep_engagements)


if __name__ == "__main__":
    sys.exit(main())
