from fastapi.testclient import TestClient

from app.main import app, build_content_variants, triage_comment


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
        # Login
        login_response = client.post(
            "/login",
            data={"email": "admin@local", "password": "SecureP@ssw0rd123!"},
            follow_redirects=False,
        )
        assert login_response.status_code == 303
        
        # Get admin page to retrieve CSRF token
        admin_page = client.get("/admin")
        assert admin_page.status_code == 200
        
        # Extract CSRF token from the page (it's in a script tag)
        import re
        csrf_match = re.search(r'window\.csrfToken\s*=\s*[\'"]([^\'"]+)[\'"]', admin_page.text)
        assert csrf_match is not None, "CSRF token not found in admin page"
        csrf_token = csrf_match.group(1)
        
        # Post settings with CSRF token
        response = client.post(
            "/admin/settings",
            data={"app_name": "Production Ready", "autonomy_level": "2", "guardrails": "enabled", "csrf_token": csrf_token},
            follow_redirects=False,
        )
        assert response.status_code == 303
        
        # Verify settings were saved
        admin_page_after = client.get("/admin")
        assert "Production Ready" in admin_page_after.text
