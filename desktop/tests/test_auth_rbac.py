"""Offline tests for local authentication, RBAC permissions, and audit logs."""
import pytest

from core import auth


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
