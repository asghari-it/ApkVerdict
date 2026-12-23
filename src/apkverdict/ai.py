"""Optional AI explanation layer.

The full report is complete without AI. If the user sets their own API key
in the environment, we ask an OpenAI-compatible endpoint to rewrite the
findings in plain language. Only the findings summary is sent — never the
APK file, never its contents.

Environment variables:
    APKVERDICT_AI_KEY    API key (required to enable)
    APKVERDICT_AI_BASE   base URL, default https://api.openai.com/v1
    APKVERDICT_AI_MODEL  model name, default gpt-4o-mini
"""

from __future__ import annotations

import json
import os
import urllib.error
import urllib.request

from .analyzer import Analysis


def ai_configured() -> bool:
    return bool(os.environ.get("APKVERDICT_AI_KEY"))


def explain(analysis: Analysis, lang: str = "en", timeout: float = 30.0) -> str:
    """Return a plain-language AI explanation, or raise RuntimeError."""
    key = os.environ.get("APKVERDICT_AI_KEY", "")
    if not key:
        raise RuntimeError(
            "AI explanation is optional and not configured. "
            "Set APKVERDICT_AI_KEY to enable it."
        )
    base = os.environ.get("APKVERDICT_AI_BASE", "https://api.openai.com/v1")
    model = os.environ.get("APKVERDICT_AI_MODEL", "gpt-4o-mini")
    language = "Persian" if lang == "fa" else "English"
    summary = {
        "package": analysis.package,
        "verdict": analysis.verdict,
        "score": analysis.score,
        "findings": [
            {"severity": f.severity, "title": f.title_en}
            for f in analysis.findings
        ],
        "permissions": [str(p["short"]) for p in analysis.permissions],
    }
    prompt = (
        "You explain Android APK static-analysis results to a non-technical "
        f"person in {language}. Be honest: static analysis cannot prove an "
        "app is malware or safe. In at most 180 words, explain what this app "
        "can do, the worst realistic scenario, and whether you would install "
        f"it. Data: {json.dumps(summary, ensure_ascii=False)}"
    )
    payload = json.dumps({
        "model": model,
        "messages": [{"role": "user", "content": prompt}],
        "temperature": 0.2,
    }).encode("utf-8")
    request = urllib.request.Request(
        base.rstrip("/") + "/chat/completions",
        data=payload,
        headers={
            "Content-Type": "application/json",
            "Authorization": f"Bearer {key}",
        },
        method="POST",
    )
    try:
        with urllib.request.urlopen(request, timeout=timeout) as response:
            body = json.loads(response.read().decode("utf-8"))
    except (urllib.error.URLError, TimeoutError, json.JSONDecodeError) as exc:
        raise RuntimeError(f"AI request failed: {exc}") from exc
    try:
        return str(body["choices"][0]["message"]["content"]).strip()
    except (KeyError, IndexError, TypeError) as exc:
        raise RuntimeError("AI response had an unexpected shape") from exc
