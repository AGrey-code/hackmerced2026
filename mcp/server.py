from __future__ import annotations

import os
from typing import Any

from google import genai
from fastmcp import FastMCP

SERVER_NAME = "bullshitrepo-gemini"
DEFAULT_MODEL = os.getenv("GEMINI_MODEL", "gemini-2.0-flash")

mcp = FastMCP(SERVER_NAME)


def _require_api_key() -> str:
    api_key = os.getenv("GEMINI_API_KEY", "").strip()
    if not api_key:
        raise RuntimeError("GEMINI_API_KEY is not set")
    return api_key


def _response_text(resp: Any) -> str:
    # google-genai usually exposes .text, but this fallback keeps the server
    # resilient across SDK shape changes.
    text = getattr(resp, "text", None)
    if isinstance(text, str) and text.strip():
        return text.strip()

    candidates = getattr(resp, "candidates", None) or []
    for candidate in candidates:
        content = getattr(candidate, "content", None)
        parts = getattr(content, "parts", None) if content else None
        if not parts:
            continue
        for part in parts:
            part_text = getattr(part, "text", None)
            if isinstance(part_text, str) and part_text.strip():
                return part_text.strip()

    return str(resp)


@mcp.tool()
def gemini_generate(prompt: str, model: str = DEFAULT_MODEL, temperature: float = 0.2) -> str:
    """Generate text with Google Gemini."""
    api_key = _require_api_key()
    client = genai.Client(api_key=api_key)

    response = client.models.generate_content(
        model=model,
        contents=prompt,
        config={"temperature": temperature},
    )
    return _response_text(response)


@mcp.tool()
def server_health() -> str:
    """Return a basic health string for smoke tests."""
    has_key = bool(os.getenv("GEMINI_API_KEY", "").strip())
    return f"ok server={SERVER_NAME} gemini_key_configured={has_key} default_model={DEFAULT_MODEL}"


if __name__ == "__main__":
    mcp.run()
