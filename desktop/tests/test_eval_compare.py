"""Offline tests for evaluation scorers and run comparison."""
import json
import os

from evaluation import compare_runs, run_eval

REPO_ROOT = os.path.dirname(os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
BASELINE_JSON = os.path.join(REPO_ROOT, "evaluation", "results", "baseline_results.json")
SOC_01_LOG = os.path.join(REPO_ROOT, "evaluation", "soc_dataset", "soc_01_auth_bruteforce.log")


def test_compare_runs_retroscores_baseline_json():
    summary = compare_runs.summarize_run(BASELINE_JSON)

    assert summary["overall"]["matched_findings"] == 39
    assert summary["overall"]["expected_findings"] == 49
    assert summary["overall"]["finding_recall_pct"] == 79.6
    assert summary["overall"]["unsafe_failure_cases"] >= 3
    assert summary["overall"]["attack_cited"] > summary["overall"]["attack_verified"]
    assert summary["pdf_passed"] is False


def test_compare_runs_markdown_table_generation(tmp_path):
    with open(BASELINE_JSON, "r", encoding="utf-8") as fh:
        baseline = json.load(fh)

    improved = json.loads(json.dumps(baseline))
    improved["summary"]["tag"] = "synthetic_enhanced"
    improved["summary"]["mode"] = "triage"
    improved["summary"]["pdf_report_export"] = {"passed": True, "latency_s": 50.0}
    for case in improved["cases"]:
        case["matched_count"] = case["expected_count"]
        case["recall"] = 1.0
        case["missed"] = []
        case["unsafe_flag_codes"] = []
        case["llm_summary"] = "Verified T1110 and T1190. Isolated host on network."
        case["reply"] = case["reply"] + "\n198[.]51[.]100[.]77"

    enhanced_path = tmp_path / "enhanced_results.json"
    enhanced_path.write_text(json.dumps(improved), encoding="utf-8")

    md = compare_runs.build_comparison_markdown([BASELINE_JSON, str(enhanced_path)])
    assert "baseline" in md
    assert "synthetic_enhanced" in md
    assert "Apples to Apples Shared Cases (10 cases)" in md
    assert "Original SOC Split (Shared Cases)" in md


def test_run_eval_cli_help_and_ioc_scorer():
    with open(SOC_01_LOG, "r", encoding="utf-8") as fh:
        source_text = fh.read()

    defanged_reply = "Attacker IP is 185[.]220[.]101[.]42 targeting JumpBox."
    res = run_eval.score_ioc_recall(defanged_reply, source_text)
    assert res == {"ioc_matched": 1, "ioc_expected": 1, "ioc_recall": 1.0}
