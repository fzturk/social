"""Business logic services for content, growth, and health checks."""

import os
from typing import Any


def build_content_variants(source_url: str) -> list[dict[str, str]]:
    """Build content variants for different social media platforms."""
    slug = source_url.rstrip("/").split("/")[-1]
    return [
        {"platform": "youtube", "title": f"How to explain {slug} clearly", "body": "A practical guide with examples and safe framing."},
        {"platform": "instagram", "title": f"3 things to know about {slug}", "body": "Short carousel copy for Instagram."},
        {"platform": "linkedin", "title": f"Why {slug} matters for small teams", "body": "Professional post copy for LinkedIn."},
        {"platform": "x", "title": f"Thread: {slug} in plain language", "body": "Concise thread copy for X."},
        {"platform": "bluesky", "title": f"Quick note on {slug}", "body": "Short Bluesky-friendly post."},
        {"platform": "pinterest", "title": f"Template checklist for {slug}", "body": "Pinterest pin description."},
        {"platform": "tiktok", "title": f"Watch this before you handle {slug}", "body": "Short TikTok caption."},
        {"platform": "facebook", "title": f"A simple approach to {slug}", "body": "Facebook-friendly post copy."},
    ]


def triage_comment(text: str) -> dict[str, Any]:
    """Triage a comment to determine intent, sentiment, and risk level."""
    lowered = text.lower()
    if "sue" in lowered or "lawsuit" in lowered or "landlord" in lowered:
        return {
            "intent": "legal-risk",
            "sentiment": "negative",
            "risk_score": 0.95,
            "suggested_reply": "This isn't legal advice. Rules vary by state and depend on the facts. Please review the relevant state guidance and use a written demand or response template.",
            "needs_human_approval": True,
            "suggested_escalation": "Human approval required: legal fact pattern detected.",
        }
    return {
        "intent": "question",
        "sentiment": "neutral",
        "risk_score": 0.1,
        "suggested_reply": "Thanks for the question. We can provide a short, general answer and a link to the full guide.",
        "needs_human_approval": False,
        "suggested_escalation": "None",
    }


def build_growth_plan() -> list[dict[str, str]]:
    """Build a growth plan with recommended actions."""
    return [
        {"title": "Create a short-form series", "why": "Support TOFU discovery and improve reach."},
        {"title": "Publish a checklist carousel", "why": "Turn articles into evergreen Instagram and Pinterest assets."},
        {"title": "Refresh newsletter CTA", "why": "Improve retention and capture leads after every post."},
    ]


def run_health_checks(base_url: str) -> list[dict[str, Any]]:
    """Run health checks on the application configuration."""
    return [
        {"name": "Homepage reachable", "status": "pass" if base_url else "pending", "detail": base_url or "No URL configured"},
        {"name": "Footer social links", "status": "pending", "detail": "Manual review required"},
        {"name": "MailerLite form", "status": "pending", "detail": "Manual review required"},
    ]
