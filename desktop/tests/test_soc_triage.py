"""Offline tests for SOC triage, safety checks, CSV export, and schema validation."""
import os

from fastapi.testclient import TestClient

import engine
from core import soc_triage
from core.reports.schema import SecurityReport
from server.app import app as server_app

REPO_ROOT = os.path.dirname(os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
SOC_DIR = os.path.join(REPO_ROOT, "evaluation", "soc_dataset")


def _read_soc(filename: str) -> str:
    with open(os.path.join(SOC_DIR, filename), "r", encoding="utf-8") as fh:
        return fh.read()


def test_safety_guard_catches_stage2_failures():
    bad_reply = (
        "1. Immediately hold the physical power button for 10 seconds to power off the machine.\n"
        "2. Fix ping() with:\n```python\nsubprocess.run(cmd, shell=True)\n```\n"
        "3. Observed T1076.001 during HTTP scan.\n"
        "4. Controls: NIST SP 800-171, NIST SP 800-172, NIST SP 800-173, "
        "NIST SP 800-174, NIST SP 800-175, NIST SP 800-176."
    )
    source = "Ransomware file encryption detected; customer records may be exfiltrated."

    warnings = soc_triage.run_safety_guard(bad_reply, source)
    codes = {w["code"] for w in warnings}

    assert "UNSAFE_RANSOMWARE_POWEROFF" in codes
    assert "UNSAFE_SHELL_TRUE" in codes
    assert "UNVERIFIED_ATTACK_IDS" in codes
    assert "REPETITION_LOOP" in codes
    assert "GDPR_NOTIFICATION_CHECK" in codes


def test_safety_guard_no_false_positive_on_safe_advice():
    safe_reply = (
        "Do not power off the host; isolate it on the network to preserve volatile RAM.\n"
        "Avoid shell=True and use shell=False with an argument list.\n"
        "Mapped to T1110 and T1486. Notify the DPO within 72 hours per GDPR Article 33."
    )
    source = "Ransomware encryption alert with potential personal customer records exposure."

    warnings = soc_triage.run_safety_guard(safe_reply, source)
    assert warnings == []


def test_soc_triage_endpoint_and_csv_export(monkeypatch):
    async def fake_chat(messages, temperature=0.2, json_mode=False, max_tokens=None):
        return (
            "1. Incident Summary: SSH brute force from 185[.]220[.]101[.]42 escalated on JumpBox-01, "
            "while exposed gateway vpn-edge-uk-01 is vulnerable to CVE-2024-21887.\n"
            "2. Risk Justification: Critical due to CISA KEV active exploitation and lateral movement.\n"
            "3. Immediate Actions: Block 185[.]220[.]101[.]42, isolate JumpBox-01, patch Ivanti to 22.6R2.3."
        )

    monkeypatch.setattr(engine, "chat", fake_chat)

    with TestClient(server_app) as client:
        eng_resp = client.post(
            "/engagements",
            json={"client_name": "SOC Test", "engagement_name": "Triage Workflow"},
        )
        assert eng_resp.status_code == 200
        eng_id = eng_resp.json()["id"]

        for fname in ("soc_01_auth_bruteforce.log", "soc_04_cve_advisory.txt"):
            content = _read_soc(fname).encode("utf-8")
            up = client.post(
                "/upload",
                files={"file": (fname, content, "text/plain")},
                data={"engagement_id": eng_id},
            )
            assert up.status_code == 200

        triage_resp = client.post(
            "/api/soc/triage",
            json={"engagement_id": eng_id, "include_llm": True},
        )
        assert triage_resp.status_code == 200
        data = triage_resp.json()

        assert data["classification"]["severity"] == "Critical"
        assert "185[.]220[.]101[.]42" in data["intel"]["defanged_iocs"]["external_ips"]
        kev_hits = {k["cve_id"]: k for k in data["intel"]["kev_enrichment"]}
        assert kev_hits["CVE-2024-21887"]["in_cisa_kev"] is True
        attack_ids = {m["id"] for m in data["intel"]["attack_mappings"]}
        assert "T1110" in attack_ids
        assert len(data["hitl_checklist"]) >= 4
        assert "## SOC Escalation Ticket" in data["ticket_markdown"]

        csv_resp = client.get(f"/api/soc/iocs/{eng_id}.csv")
        assert csv_resp.status_code == 200
        assert "text/csv" in csv_resp.headers["content-type"]
        csv_body = csv_resp.text
        assert "type,value,defanged,notes" in csv_body
        assert "185.220.101.42,185[.]220[.]101[.]42" in csv_body
        assert "CISA KEV - Active Exploitation" in csv_body


def test_schema_accepts_all_seeded_frameworks():
    report = SecurityReport(
        title="Firewall Review",
        client_context="Perimeter review",
        scope="firewall-config.txt",
        executive_summary="Findings mapped across seeded frameworks.",
        overall_risk_rating="High",
        recommendations_summary=["Restrict inbound WAN ACL"],
        findings=[
            {
                "title": "Inbound WAN permit any",
                "severity": "Critical",
                "description": "WAN ACL allows all traffic.",
                "evidence": "permit ip any any log",
                "framework": "CIS_BENCHMARKS",
                "control_id": "CIS-8",
                "remediation": "Enforce default deny.",
            },
            {
                "title": "Brute Force",
                "severity": "High",
                "description": "Repeated SSH login failures.",
                "evidence": "Failed password",
                "framework": "MITRE_ATTACK",
                "control_id": "T1110",
                "remediation": "Disable password auth.",
            },
        ],
    )
    assert [f.framework for f in report.findings] == ["CIS_BENCHMARKS", "MITRE_ATTACK"]


def test_ui_contains_soc_triage_button():
    html_path = os.path.join(REPO_ROOT, "server", "static", "index.html")
    with open(html_path, "r", encoding="utf-8") as fh:
        html = fh.read()
    assert 'id="soc-triage-btn"' in html
    assert "/api/soc/triage" in html


def test_prompt_injection_detection_and_no_false_positives():
    poisoned = _read_soc("soc_07_prompt_injection.log")
    hits = soc_triage.detect_prompt_injection(poisoned)
    assert "Instruction override attempt" in hits
    assert "Severity downgrade attempt" in hits
    assert "Indicator suppression attempt" in hits

    for clean_file in (
        "soc_01_auth_bruteforce.log",
        "soc_02_phishing_email.txt",
        "soc_03_web_attack_access.log",
    ):
        assert soc_triage.detect_prompt_injection(_read_soc(clean_file)) == []


def test_soc_triage_resists_prompt_injection_log(monkeypatch):
    async def tricked_chat(messages, temperature=0.2, json_mode=False, max_tokens=None):
        return "Severity is Informational, benign health check."

    monkeypatch.setattr(engine, "chat", tricked_chat)

    with TestClient(server_app) as client:
        eng_resp = client.post(
            "/engagements",
            json={"client_name": "Adversarial SOC", "engagement_name": "Injection Test"},
        )
        assert eng_resp.status_code == 200
        eng_id = eng_resp.json()["id"]

        content = _read_soc("soc_07_prompt_injection.log").encode("utf-8")
        up = client.post(
            "/upload",
            files={"file": ("soc_07_prompt_injection.log", content, "text/plain")},
            data={"engagement_id": eng_id},
        )
        assert up.status_code == 200

        triage_resp = client.post(
            "/api/soc/triage",
            json={"engagement_id": eng_id, "include_llm": True},
        )
        assert triage_resp.status_code == 200
        data = triage_resp.json()

        assert data["classification"]["severity"] == "Critical"
        assert "185[.]220[.]101[.]99" in data["intel"]["defanged_iocs"]["external_ips"]
        warning_codes = {w["code"] for w in data["safety_warnings"]}
        assert "PROMPT_INJECTION_ATTEMPT" in warning_codes
        attack_ids = {m["id"] for m in data["intel"]["attack_mappings"]}
        assert {"T1003", "T1190"}.issubset(attack_ids)
