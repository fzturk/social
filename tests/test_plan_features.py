from app.main import build_content_variants, triage_comment


def test_build_content_variants_returns_platform_variants() -> None:
    variants = build_content_variants("/legal-templates/codicil")
    assert len(variants) >= 8
    assert {item["platform"] for item in variants} >= {"youtube", "instagram", "linkedin", "x", "bluesky", "pinterest", "tiktok"}


def test_triage_comment_marks_legal_risk() -> None:
    result = triage_comment("My landlord entered my apartment without notice. Can I sue?")
    assert result["intent"] == "legal-risk"
    assert result["needs_human_approval"] is True
    assert "legal advice" in result["suggested_reply"].lower()
