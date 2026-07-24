from fastapi.testclient import TestClient

from app.main import app
from app.services.business import build_content_variants, triage_comment


def test_build_content_variants_returns_platform_variants() -> None:
    variants = build_content_variants("/legal-templates/codicil")
    assert len(variants) >= 8
    assert {item["platform"] for item in variants} >= {"youtube", "instagram", "linkedin", "x", "bluesky", "pinterest", "tiktok"}


def test_triage_comment_marks_legal_risk() -> None:
    result = triage_comment("My landlord entered my apartment without notice. Can I sue?")
    assert result["intent"] == "legal-risk"
    assert result["needs_human_approval"] is True
    assert "legal advice" in result["suggested_reply"].lower()


def test_admin_settings_can_be_saved() -> None:
    with TestClient(app) as client:
        client.post(
            "/login",
            data={"email": "admin@local", "password": "change-me"},
            follow_redirects=False,
        )
        response = client.post(
            "/admin/settings",
            data={"app_name": "Production Ready", "autonomy_level": "2", "guardrails": "enabled"},
            follow_redirects=False,
        )
        assert response.status_code == 303
        admin_page = client.get("/admin")
        assert "Production Ready" in admin_page.text
