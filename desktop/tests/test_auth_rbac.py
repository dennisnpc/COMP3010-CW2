"""Offline tests for local authentication, RBAC permissions, and audit logs."""
import os

from fastapi.testclient import TestClient
import pytest

import engine
from core import auth
from server.app import app as server_app

REPO_ROOT = os.path.dirname(os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
SOC_DIR = os.path.join(REPO_ROOT, "evaluation", "soc_dataset")


def test_password_hashing_and_verification():
    first = auth.hash_password("Secret!123")
    second = auth.hash_password("Secret!123")

    assert first != second
    assert auth.verify_password("Secret!123", first) is True
    assert auth.verify_password("WrongPass", first) is False
    assert auth.verify_password("Secret!123", "malformed_hash") is False
    assert auth.verify_password("", first) is False


def test_default_users_seeded_and_login_flow():
    auth.init_auth_db()
    usernames = {u["username"] for u in auth.list_users()}
    assert {"tier1", "tier2", "admin"}.issubset(usernames)

    assert auth.authenticate("tier1", "wrong-password") is None

    session = auth.authenticate("tier1", "Tier1!Fortis2026")
    assert session is not None
    assert session["username"] == "tier1"
    assert session["role"] == "tier1_analyst"
    assert "soc_triage" in session["permissions"]

    resolved = auth.get_session(session["token"])
    assert resolved is not None
    assert resolved["username"] == "tier1"

    assert auth.revoke_session(session["token"]) is True
    assert auth.get_session(session["token"]) is None
    assert auth.revoke_session(session["token"]) is False


def test_rbac_least_privilege_matrix():
    assert auth.has_permission("tier1_analyst", "soc_triage") is True
    assert auth.has_permission("tier1_analyst", "export_iocs") is True
    assert auth.has_permission("tier1_analyst", "delete_engagement") is False
    assert auth.has_permission("tier1_analyst", "refresh_kev") is False
    assert auth.has_permission("tier1_analyst", "view_audit_logs") is False

    assert auth.has_permission("tier2_responder", "generate_report") is True
    assert auth.has_permission("tier2_responder", "refresh_kev") is True
    assert auth.has_permission("tier2_responder", "delete_engagement") is False
    assert auth.has_permission("tier2_responder", "view_audit_logs") is False

    assert auth.has_permission("soc_admin", "delete_engagement") is True
    assert auth.has_permission("soc_admin", "view_audit_logs") is True
    assert auth.has_permission("soc_admin", "manage_users") is True


def test_audit_log_records_login_and_custom_events():
    auth.init_auth_db()
    auth.authenticate("tier2", "incorrect")
    sess = auth.authenticate("tier2", "Tier2!Fortis2026")
    assert sess is not None
    auth.log_audit_event("tier1", "tier1_analyst", "access_denied", "DELETE /engagements/1", "deny", "Missing delete_engagement")
    auth.revoke_session(sess["token"])

    logs = auth.list_audit_logs(limit=20)
    actions = [entry["action"] for entry in logs]
    assert logs[0]["action"] == "logout"
    assert "access_denied" in actions
    assert "login_success" in actions
    assert "login_failed" in actions

    users = auth.list_users()
    assert users
    for user in users:
        assert "password_hash" not in user


def test_create_user_rejects_invalid_role():
    with pytest.raises(ValueError):
        auth.create_user("bob", "Pass!123", "superuser")


def test_http_rbac_enforcement_and_audit_trail(monkeypatch):
    async def fake_chat(messages, temperature=0.2, json_mode=False, max_tokens=None):
        return "Triage summary: isolated JumpBox-01 and flagged 185[.]220[.]101[.]42."

    monkeypatch.setenv("FORTIS_AUTH_ENABLED", "1")
    monkeypatch.setattr(engine, "chat", fake_chat)

    with open(os.path.join(SOC_DIR, "soc_01_auth_bruteforce.log"), "rb") as fh:
        log_bytes = fh.read()

    with TestClient(server_app) as client:
        # Unauthenticated requests must be rejected
        assert client.get("/engagements").status_code == 401
        assert client.get("/health").status_code == 200

        # Sign in as tier1 analyst and verify least privilege boundaries
        login_t1 = client.post("/api/auth/login", json={"username": "tier1", "password": "Tier1!Fortis2026"})
        assert login_t1.status_code == 200
        assert login_t1.json()["role"] == "tier1_analyst"

        eng = client.post("/engagements", json={"client_name": "RBAC Co", "engagement_name": "Shift 1"})
        assert eng.status_code == 200
        eng_id = eng.json()["id"]

        up = client.post(
            "/upload",
            files={"file": ("soc_01_auth_bruteforce.log", log_bytes, "text/plain")},
            data={"engagement_id": eng_id},
        )
        assert up.status_code == 200

        triage = client.post("/api/soc/triage", json={"engagement_id": eng_id, "include_llm": True})
        assert triage.status_code == 200

        csv_resp = client.get(f"/api/soc/iocs/{eng_id}.csv")
        assert csv_resp.status_code == 200

        assert client.delete(f"/engagements/{eng_id}").status_code == 403
        assert client.post("/api/soc/kev/refresh").status_code == 403
        assert client.get("/api/audit/logs").status_code == 403

        # Sign in as tier2 responder and check escalation boundaries
        login_t2 = client.post("/api/auth/login", json={"username": "tier2", "password": "Tier2!Fortis2026"})
        assert login_t2.status_code == 200
        assert client.patch(f"/engagements/{eng_id}/status", json={"status": "closed"}).status_code == 200
        assert client.delete(f"/engagements/{eng_id}").status_code == 403
        assert client.get("/api/audit/logs").status_code == 403

        # Sign in as soc_admin and inspect the audit trail
        login_admin = client.post("/api/auth/login", json={"username": "admin", "password": "Admin!Fortis2026"})
        assert login_admin.status_code == 200

        logs_resp = client.get("/api/audit/logs?limit=50")
        assert logs_resp.status_code == 200
        logs = logs_resp.json()["logs"]
        assert any(row["action"] == "access_denied" and row["outcome"] == "deny" for row in logs)
        assert any(row["action"] == "soc_triage" and row["outcome"] == "allow" for row in logs)

        assert client.delete(f"/engagements/{eng_id}").status_code == 200

        logout = client.post("/api/auth/logout")
        assert logout.status_code == 200
        assert client.get("/engagements").status_code == 401


def test_ui_contains_login_and_audit_hooks():
    html_path = os.path.join(REPO_ROOT, "server", "static", "index.html")
    with open(html_path, "r", encoding="utf-8") as fh:
        html = fh.read()
    assert 'id="dlg-login"' in html
    assert 'id="audit-log-btn"' in html
    assert "/api/auth/login" in html
    assert "/api/audit/logs" in html
