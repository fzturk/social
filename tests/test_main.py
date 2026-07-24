"""Comprehensive unit tests for app.main module with detailed variations."""

import pytest
from fastapi.testclient import TestClient

from app.main import (
    app,
    build_content_variants,
    triage_comment,
    build_growth_plan,
    run_health_checks,
    is_admin,
    get_connection,
    get_settings,
    save_settings,
    sign_in_user,
    log_action,
    get_user_from_request,
)


class TestHealthEndpoints:
    """Tests for health check endpoints."""

    def test_healthz_returns_ok(self):
        client = TestClient(app)
        response = client.get("/healthz")
        assert response.status_code == 200
        assert response.json() == {"status": "ok"}

    def test_readyz_returns_ready(self):
        client = TestClient(app)
        response = client.get("/readyz")
        assert response.status_code == 200
        assert response.json() == {"status": "ready"}

    def test_version_returns_version(self):
        client = TestClient(app)
        response = client.get("/version")
        assert response.status_code == 200
        assert "version" in response.json()

    def test_healthz_multiple_requests_consistent(self):
        client = TestClient(app)
        responses = [client.get("/healthz") for _ in range(3)]
        assert all(r.status_code == 200 for r in responses)
        assert all(r.json() == {"status": "ok"} for r in responses)

    def test_version_format(self):
        client = TestClient(app)
        response = client.get("/version")
        version = response.json()["version"]
        assert isinstance(version, str)
        assert "." in version  # Semantic versioning format


class TestContentVariants:
    """Tests for build_content_variants function."""

    def test_build_content_variants_returns_platform_variants(self):
        variants = build_content_variants("/legal-templates/codicil")
        assert len(variants) >= 8
        platforms = {item["platform"] for item in variants}
        assert platforms >= {"youtube", "instagram", "linkedin", "x", "bluesky", "pinterest", "tiktok", "facebook"}

    def test_build_content_variants_includes_slug_in_title(self):
        variants = build_content_variants("/legal-templates/rental-agreement")
        for variant in variants:
            assert "rental-agreement" in variant["title"].lower()

    def test_build_content_variants_handles_trailing_slash(self):
        variants1 = build_content_variants("/legal-templates/codicil/")
        variants2 = build_content_variants("/legal-templates/codicil")
        assert len(variants1) == len(variants2)

    def test_build_content_variants_each_platform_has_required_fields(self):
        variants = build_content_variants("/legal-templates/test")
        for variant in variants:
            assert "platform" in variant
            assert "title" in variant
            assert "body" in variant
            assert isinstance(variant["platform"], str)
            assert isinstance(variant["title"], str)
            assert isinstance(variant["body"], str)

    def test_build_content_variants_different_slugs_different_titles(self):
        variants1 = build_content_variants("/legal-templates/codicil")
        variants2 = build_content_variants("/legal-templates/will")
        titles1 = {v["title"] for v in variants1}
        titles2 = {v["title"] for v in variants2}
        assert titles1 != titles2

    def test_build_content_variants_platform_specific_content(self):
        variants = build_content_variants("/legal-templates/nda")
        platform_map = {v["platform"]: v for v in variants}
        
        # YouTube should mention video/explanation
        assert "youtube" in platform_map
        assert "explain" in platform_map["youtube"]["title"].lower() or "guide" in platform_map["youtube"]["body"].lower()
        
        # TikTok should be short-form focused
        assert "tiktok" in platform_map
        assert "watch" in platform_map["tiktok"]["title"].lower() or "caption" in platform_map["tiktok"]["body"].lower()
        
        # LinkedIn should be professional
        assert "linkedin" in platform_map
        assert "professional" in platform_map["linkedin"]["body"].lower() or "teams" in platform_map["linkedin"]["title"].lower()

    def test_build_content_variants_empty_slug(self):
        variants = build_content_variants("/")
        assert len(variants) >= 8
        # Should still generate content even with empty/minimal slug

    def test_build_content_variants_nested_path(self):
        variants = build_content_variants("/legal-templates/business/llc-operating-agreement")
        assert len(variants) >= 8
        for variant in variants:
            assert "llc-operating-agreement" in variant["title"].lower()


class TestTriageComment:
    """Tests for triage_comment function."""

    def test_triage_comment_marks_legal_risk(self):
        result = triage_comment("My landlord entered my apartment without notice. Can I sue?")
        assert result["intent"] == "legal-risk"
        assert result["needs_human_approval"] is True
        assert result["risk_score"] > 0.9
        assert "legal advice" in result["suggested_reply"].lower()

    def test_triage_comment_normal_question(self):
        result = triage_comment("What are your business hours?")
        assert result["intent"] == "question"
        assert result["sentiment"] == "neutral"
        assert result["needs_human_approval"] is False
        assert result["risk_score"] == 0.1

    def test_triage_comment_with_lawsuit_keyword(self):
        result = triage_comment("I want to file a lawsuit against you.")
        assert result["intent"] == "legal-risk"
        assert result["needs_human_approval"] is True

    def test_triage_comment_case_insensitive(self):
        result = triage_comment("MY LANDLORD did something wrong.")
        assert result["intent"] == "legal-risk"

    def test_triage_comment_sue_keyword_variations(self):
        test_cases = [
            "Can I sue you?",
            "I will sue!",
            "sue sue sue",
            "I want to sue you",
        ]
        for comment in test_cases:
            result = triage_comment(comment)
            assert result["intent"] == "legal-risk", f"Failed for: {comment}"
            assert result["needs_human_approval"] is True

    def test_triage_comment_lawsuit_keyword_variations(self):
        test_cases = [
            "This is grounds for a lawsuit",
            "LAWSUIT incoming",
            "I'm preparing a lawsuit",
        ]
        for comment in test_cases:
            result = triage_comment(comment)
            assert result["intent"] == "legal-risk", f"Failed for: {comment}"

    def test_triage_comment_landlord_keyword_variations(self):
        test_cases = [
            "My Landlord is terrible",
            "LANDLORD issues",
            "landlord tenant dispute",
        ]
        for comment in test_cases:
            result = triage_comment(comment)
            assert result["intent"] == "legal-risk", f"Failed for: {comment}"

    def test_triage_comment_safe_comments(self):
        safe_comments = [
            "Great post, thanks!",
            "Very helpful information",
            "When is the next webinar?",
            "How do I contact support?",
            "Love your content!",
        ]
        for comment in safe_comments:
            result = triage_comment(comment)
            assert result["intent"] == "question", f"Failed for: {comment}"
            assert result["needs_human_approval"] is False
            assert result["risk_score"] == 0.1

    def test_triage_comment_result_structure(self):
        result = triage_comment("Test comment")
        required_keys = {"intent", "sentiment", "risk_score", "suggested_reply", "needs_human_approval", "suggested_escalation"}
        assert set(result.keys()) == required_keys

    def test_triage_comment_risk_score_range(self):
        high_risk = triage_comment("I want to sue")
        low_risk = triage_comment("Thanks for the help")
        assert 0 <= high_risk["risk_score"] <= 1
        assert 0 <= low_risk["risk_score"] <= 1
        assert high_risk["risk_score"] > low_risk["risk_score"]


class TestGrowthPlan:
    """Tests for build_growth_plan function."""

    def test_build_growth_plan_returns_list(self):
        plan = build_growth_plan()
        assert isinstance(plan, list)
        assert len(plan) >= 1

    def test_build_growth_plan_items_have_required_fields(self):
        plan = build_growth_plan()
        for item in plan:
            assert "title" in item
            assert "why" in item

    def test_build_growth_plan_items_are_dicts(self):
        plan = build_growth_plan()
        for item in plan:
            assert isinstance(item, dict)
            assert isinstance(item["title"], str)
            assert isinstance(item["why"], str)

    def test_build_growth_plan_consistent_results(self):
        plan1 = build_growth_plan()
        plan2 = build_growth_plan()
        assert plan1 == plan2  # Should be deterministic

    def test_build_growth_plan_content_quality(self):
        plan = build_growth_plan()
        for item in plan:
            assert len(item["title"]) > 0
            assert len(item["why"]) > 0
            assert item["title"][0].isupper()  # Should start with capital


class TestHealthChecks:
    """Tests for run_health_checks function."""

    def test_run_health_checks_returns_list(self):
        checks = run_health_checks("https://example.com")
        assert isinstance(checks, list)
        assert len(checks) >= 1

    def test_run_health_checks_has_homepage_check(self):
        checks = run_health_checks("https://example.com")
        homepage_check = next((c for c in checks if c["name"] == "Homepage reachable"), None)
        assert homepage_check is not None
        assert homepage_check["status"] == "pass"

    def test_run_health_checks_without_url(self):
        checks = run_health_checks("")
        homepage_check = next((c for c in checks if c["name"] == "Homepage reachable"), None)
        assert homepage_check["status"] == "pending"

    def test_run_health_checks_structure(self):
        checks = run_health_checks("https://example.com")
        for check in checks:
            assert "name" in check
            assert "status" in check
            assert "detail" in check
            assert isinstance(check["name"], str)
            assert isinstance(check["status"], str)
            assert isinstance(check["detail"], str)

    def test_run_health_checks_valid_statuses(self):
        checks = run_health_checks("https://example.com")
        valid_statuses = {"pass", "fail", "pending", "warning"}
        for check in checks:
            assert check["status"] in valid_statuses

    def test_run_health_checks_different_urls(self):
        checks1 = run_health_checks("https://site1.com")
        checks2 = run_health_checks("https://site2.com")
        # Homepage check detail should reflect the URL
        homepage1 = next(c for c in checks1 if c["name"] == "Homepage reachable")
        homepage2 = next(c for c in checks2 if c["name"] == "Homepage reachable")
        assert homepage1["detail"] != homepage2["detail"]


class TestIsAdmin:
    """Tests for is_admin function."""

    def test_is_admin_with_owner_role(self):
        user = {"role": "owner"}
        assert is_admin(user) is True

    def test_is_admin_with_admin_role(self):
        user = {"role": "admin"}
        assert is_admin(user) is True

    def test_is_admin_with_user_role(self):
        user = {"role": "user"}
        assert is_admin(user) is False

    def test_is_admin_with_none_user(self):
        assert is_admin(None) is False

    def test_is_admin_with_missing_role(self):
        user = {"email": "test@example.com"}
        assert is_admin(user) is False

    def test_is_admin_with_empty_dict(self):
        assert is_admin({}) is False

    def test_is_admin_with_other_roles(self):
        test_cases = [
            {"role": "guest"},
            {"role": "viewer"},
            {"role": "editor"},
            {"role": "moderator"},
            {"role": ""},
        ]
        for user in test_cases:
            assert is_admin(user) is False

    def test_is_admin_case_sensitive(self):
        assert is_admin({"role": "Admin"}) is False  # Case sensitive
        assert is_admin({"role": "ADMIN"}) is False
        assert is_admin({"role": "Owner"}) is False


class TestSettings:
    """Tests for settings-related functions."""

    def test_get_settings_returns_dict(self):
        settings = get_settings()
        assert isinstance(settings, dict)
        assert "app_name" in settings

    def test_save_settings_updates_database(self):
        save_settings("Test App", "3", "disabled")
        settings = get_settings()
        assert settings["app_name"] == "Test App"
        assert settings["autonomy_level"] == "3"
        assert settings["guardrails"] == "disabled"

    def test_get_settings_has_expected_keys(self):
        settings = get_settings()
        expected_keys = {"app_name", "autonomy_level", "guardrails", "agent_kill_switch"}
        assert expected_keys.issubset(set(settings.keys()))

    def test_save_settings_persists_across_calls(self):
        save_settings("App1", "1", "enabled")
        settings1 = get_settings()
        save_settings("App2", "2", "disabled")
        settings2 = get_settings()
        assert settings1["app_name"] == "App1"
        assert settings2["app_name"] == "App2"

    def test_save_settings_with_edge_values(self):
        save_settings("", "", "")
        settings = get_settings()
        assert settings["app_name"] == ""
        assert settings["autonomy_level"] == ""
        assert settings["guardrails"] == ""

    def test_save_settings_with_long_values(self):
        long_name = "A" * 1000
        save_settings(long_name, "5", "enabled")
        settings = get_settings()
        assert settings["app_name"] == long_name


class TestAuthFlow:
    """Tests for authentication flow."""

    def test_login_page_returns_success(self):
        client = TestClient(app)
        response = client.get("/login")
        assert response.status_code == 200

    def test_login_with_valid_credentials(self):
        client = TestClient(app)
        response = client.post(
            "/login",
            data={"email": "admin@local", "password": "change-me"},
            follow_redirects=False,
        )
        assert response.status_code == 303
        assert "session" in response.headers.get("set-cookie", "")
        assert "/dashboard" in response.headers.get("location", "")

    def test_login_with_invalid_credentials(self):
        client = TestClient(app)
        response = client.post(
            "/login",
            data={"email": "admin@local", "password": "wrong-password"},
            follow_redirects=False,
        )
        assert response.status_code == 303
        assert "error=invalid" in response.headers.get("location", "")

    def test_logout_clears_session(self):
        client = TestClient(app)
        # First login
        login_response = client.post(
            "/login",
            data={"email": "admin@local", "password": "change-me"},
            follow_redirects=False,
        )
        assert "session" in login_response.headers.get("set-cookie", "")

        # Then logout
        logout_response = client.get("/logout", follow_redirects=False)
        assert logout_response.status_code == 303
        assert "session" in logout_response.headers.get("set-cookie", "")
        assert "expires" in logout_response.headers.get("set-cookie", "").lower()

    def test_login_with_nonexistent_user(self):
        client = TestClient(app)
        response = client.post(
            "/login",
            data={"email": "nonexistent@local", "password": "any-password"},
            follow_redirects=False,
        )
        assert response.status_code == 303
        assert "error=invalid" in response.headers.get("location", "")

    def test_login_empty_credentials(self):
        client = TestClient(app)
        response = client.post(
            "/login",
            data={"email": "", "password": ""},
            follow_redirects=False,
        )
        assert response.status_code == 303
        assert "error=invalid" in response.headers.get("location", "")

    def test_login_only_email(self):
        client = TestClient(app)
        response = client.post(
            "/login",
            data={"email": "admin@local", "password": ""},
            follow_redirects=False,
        )
        assert response.status_code == 303
        assert "error=invalid" in response.headers.get("location", "")

    def test_login_only_password(self):
        client = TestClient(app)
        response = client.post(
            "/login",
            data={"email": "", "password": "change-me"},
            follow_redirects=False,
        )
        assert response.status_code == 303
        assert "error=invalid" in response.headers.get("location", "")

    def test_logout_without_session(self):
        client = TestClient(app)
        response = client.get("/logout", follow_redirects=False)
        assert response.status_code == 303
        assert "/login" in response.headers.get("location", "")


class TestDashboardAccess:
    """Tests for dashboard access control."""

    def test_dashboard_redirects_without_auth(self):
        client = TestClient(app)
        response = client.get("/dashboard", follow_redirects=False)
        assert response.status_code == 303
        assert "/login" in response.headers.get("location", "")

    def test_dashboard_accessible_with_auth(self):
        client = TestClient(app)
        # Login first
        client.post(
            "/login",
            data={"email": "admin@local", "password": "change-me"},
            follow_redirects=False,
        )
        # Then access dashboard
        response = client.get("/dashboard")
        assert response.status_code == 200

    def test_dashboard_contains_platform_info(self):
        client = TestClient(app)
        client.post(
            "/login",
            data={"email": "admin@local", "password": "change-me"},
            follow_redirects=False,
        )
        response = client.get("/dashboard")
        assert response.status_code == 200
        # Check for platform names in response
        content = response.text.lower()
        assert "youtube" in content or "instagram" in content or "linkedin" in content


class TestAdminAccess:
    """Tests for admin page access control."""

    def test_admin_redirects_without_auth(self):
        client = TestClient(app)
        response = client.get("/admin", follow_redirects=False)
        assert response.status_code == 303
        assert "/dashboard" in response.headers.get("location", "")

    def test_admin_accessible_with_admin_user(self):
        client = TestClient(app)
        # Login as admin
        client.post(
            "/login",
            data={"email": "admin@local", "password": "change-me"},
            follow_redirects=False,
        )
        # Then access admin page
        response = client.get("/admin")
        assert response.status_code == 200

    def test_admin_contains_settings(self):
        client = TestClient(app)
        client.post(
            "/login",
            data={"email": "admin@local", "password": "change-me"},
            follow_redirects=False,
        )
        response = client.get("/admin")
        assert response.status_code == 200
        content = response.text.lower()
        assert "settings" in content or "autonomy" in content or "guardrails" in content


class TestDatabaseConnection:
    """Tests for database connection."""

    def test_get_connection_returns_connection(self):
        conn = get_connection()
        assert conn is not None
        # Test that we can execute a query
        cursor = conn.execute("SELECT 1")
        assert cursor.fetchone()[0] == 1
        conn.close()

    def test_get_connection_has_row_factory(self):
        conn = get_connection()
        assert conn.row_factory is not None
        conn.close()

    def test_get_connection_multiple_connections(self):
        conn1 = get_connection()
        conn2 = get_connection()
        assert conn1 is not conn2
        conn1.close()
        conn2.close()

    def test_get_connection_can_create_table(self):
        conn = get_connection()
        conn.execute("CREATE TABLE IF NOT EXISTS test_table (id INTEGER)")
        conn.execute("INSERT INTO test_table VALUES (1)")
        result = conn.execute("SELECT COUNT(*) FROM test_table").fetchone()[0]
        assert result == 1
        conn.close()

    def test_get_connection_foreign_keys_enabled(self):
        conn = get_connection()
        result = conn.execute("PRAGMA foreign_keys").fetchone()[0]
        assert result == 1
        conn.close()


class TestSignInUser:
    """Tests for sign_in_user function."""

    def test_sign_in_user_valid_credentials(self):
        ok, token, user = sign_in_user("admin@local", "change-me")
        assert ok is True
        assert token is not None
        assert user is not None
        assert user["email"] == "admin@local"

    def test_sign_in_user_invalid_password(self):
        ok, token, user = sign_in_user("admin@local", "wrong-password")
        assert ok is False
        assert token is None
        assert user is None

    def test_sign_in_user_nonexistent_user(self):
        ok, token, user = sign_in_user("nonexistent@local", "any-password")
        assert ok is False
        assert token is None
        assert user is None

    def test_sign_in_user_generates_unique_tokens(self):
        ok1, token1, _ = sign_in_user("admin@local", "change-me")
        ok2, token2, _ = sign_in_user("admin@local", "change-me")
        assert ok1 and ok2
        assert token1 != token2  # Each login generates new token

    def test_sign_in_user_token_format(self):
        _, token, _ = sign_in_user("admin@local", "change-me")
        assert isinstance(token, str)
        assert len(token) > 0


class TestLogAction:
    """Tests for log_action function."""

    def test_log_action_basic(self):
        log_action("admin", 1, "test_action", "entity_type", 123, "test details")
        conn = get_connection()
        result = conn.execute(
            "SELECT * FROM audit_logs WHERE actor_type = 'admin' AND action = 'test_action' ORDER BY id DESC LIMIT 1"
        ).fetchone()
        assert result is not None
        assert result["actor_id"] == "1"
        assert result["entity_id"] == "123"
        assert result["details"] == "test details"
        conn.close()

    def test_log_action_minimal(self):
        log_action("system", None, "auto_action")
        conn = get_connection()
        result = conn.execute(
            "SELECT * FROM audit_logs WHERE actor_type = 'system' AND action = 'auto_action' ORDER BY id DESC LIMIT 1"
        ).fetchone()
        assert result is not None
        assert result["entity_type"] is None
        assert result["entity_id"] is None
        conn.close()

    def test_log_action_with_string_ids(self):
        log_action("user", "abc123", "custom_action", "resource", "xyz789")
        conn = get_connection()
        result = conn.execute(
            "SELECT * FROM audit_logs WHERE actor_id = 'abc123' ORDER BY id DESC LIMIT 1"
        ).fetchone()
        assert result is not None
        assert result["entity_id"] == "xyz789"
        conn.close()


class TestOtherEndpoints:
    """Tests for other application endpoints."""

    def test_index_redirects_to_login(self):
        client = TestClient(app)
        response = client.get("/", follow_redirects=False)
        assert response.status_code == 303
        assert "/login" in response.headers.get("location", "")

    def test_index_redirects_to_dashboard_when_logged_in(self):
        client = TestClient(app)
        client.post(
            "/login",
            data={"email": "admin@local", "password": "change-me"},
            follow_redirects=False,
        )
        response = client.get("/", follow_redirects=False)
        assert response.status_code == 303
        assert "/dashboard" in response.headers.get("location", "")

    def test_content_calendar_requires_auth(self):
        client = TestClient(app)
        response = client.get("/content-calendar", follow_redirects=False)
        assert response.status_code == 303
        assert "/login" in response.headers.get("location", "")

    def test_composer_requires_auth(self):
        client = TestClient(app)
        response = client.get("/composer", follow_redirects=False)
        assert response.status_code == 303
        assert "/login" in response.headers.get("location", "")

    def test_comments_requires_auth(self):
        client = TestClient(app)
        response = client.get("/comments", follow_redirects=False)
        assert response.status_code == 303
        assert "/login" in response.headers.get("location", "")

    def test_growth_requires_auth(self):
        client = TestClient(app)
        response = client.get("/growth", follow_redirects=False)
        assert response.status_code == 303
        assert "/login" in response.headers.get("location", "")

    def test_health_page_requires_auth(self):
        client = TestClient(app)
        response = client.get("/health", follow_redirects=False)
        assert response.status_code == 303
        assert "/login" in response.headers.get("location", "")

    def test_composer_shows_variants(self):
        client = TestClient(app)
        client.post(
            "/login",
            data={"email": "admin@local", "password": "change-me"},
            follow_redirects=False,
        )
        response = client.get("/composer")
        assert response.status_code == 200
        assert "codicil" in response.text.lower()


class TestEdgeCases:
    """Tests for edge cases and boundary conditions."""

    def test_triage_comment_empty_string(self):
        result = triage_comment("")
        assert result["intent"] == "question"
        assert result["risk_score"] == 0.1

    def test_triage_comment_whitespace(self):
        result = triage_comment("   \n\t  ")
        assert result["intent"] == "question"

    def test_triage_comment_unicode(self):
        result = triage_comment("👍 Great post!")
        assert result["intent"] == "question"

    def test_triage_comment_mixed_keywords(self):
        result = triage_comment("My landlord is great but I have a question about suing someone else")
        assert result["intent"] == "legal-risk"  # Contains both keywords

    def test_build_content_variants_special_characters(self):
        variants = build_content_variants("/legal-templates/café-résumé")
        assert len(variants) >= 8
        for variant in variants:
            assert "café-résumé" in variant["title"].lower()

    def test_run_health_checks_none_url(self):
        checks = run_health_checks(None)
        homepage_check = next((c for c in checks if c["name"] == "Homepage reachable"), None)
        assert homepage_check["status"] == "pending"

    def test_is_admin_with_extra_fields(self):
        user = {"role": "admin", "email": "test@test.com", "id": 1}
        assert is_admin(user) is True

    def test_get_settings_after_multiple_saves(self):
        save_settings("A", "1", "enabled")
        save_settings("B", "2", "disabled")
        save_settings("C", "3", "enabled")
        settings = get_settings()
        assert settings["app_name"] == "C"
        assert settings["autonomy_level"] == "3"
        assert settings["guardrails"] == "enabled"
