"""
test_render_email.py — HTML/plain email rendering tests for Bastion (Spec #287).

Interface assumed (does not exist yet — TDD red state):
    render_email.py :: render_finding_email(findings: list[dict], tier: str) -> tuple[str, str]
        findings: same dict shape as digest._query_new_findings() output
                  (key, id, observation, severity, matches_baseline,
                  recommendation, created_at).
        tier: "daily" | "immediate" -- affects heading/labeling only; the
              palette and layout are identical (both morning-mesa LIGHT).
        Returns (html, plain) -- html is a complete, standalone, hand-rolled
        inlined-CSS HTML document (morning-mesa LIGHT literal hex, system
        fonts, table layout, no emoji); plain is the paired text/plain
        alternative body. Never sends email or calls Ollama -- pure render.

All operations here are on synthetic in-memory data; no real email is sent
and no live Ollama call is made.

DoD coverage:
    test_render_uses_morning_mesa_hex_literals -> DOD-2-15
    test_render_no_grid_or_boxshadow            -> DOD-2-16
    test_render_no_emoji                        -> DOD-2-17
    test_render_system_fonts_only                -> DOD-2-18
    test_render_has_text_plain_alt_part          -> DOD-2-19
    test_render_reflects_input_findings          -> DOD-2-19b

All tests MUST FAIL before render_email.py exists (ModuleNotFoundError).
"""

import re
import sys
from pathlib import Path

import pytest

BASTION_REPO = Path(__file__).resolve().parent.parent

# Morning-mesa LIGHT literal hex tokens (Talking Rock Design System,
# colors_and_type.css:116,121) -- must survive into the rendered output
# verbatim since the bastion venv has no premailer (no CSS var resolution
# at send time; every var(--x) must already be a literal hex by render time).
_MORNING_MESA_BG = "#faf7f3"
_MORNING_MESA_BORDER_STRONG = "#8b6540"

# Conservative emoji-range scanner. Deliberately EXCLUDES the Geometric
# Shapes / Box Drawing blocks (U+2500-25FF) so allowed glyphs (◆ ◇ ▣ ●)
# never false-positive.
_EMOJI_RE = re.compile(
    "["
    "\U0001F300-\U0001FAFF"  # misc pictographs, emoticons, transport, supplemental symbols
    "\U00002600-\U000026FF"  # misc symbols
    "\U00002700-\U000027BF"  # dingbats
    "\U00002B00-\U00002BFF"  # misc symbols and arrows
    "\U0001F1E6-\U0001F1FF"  # regional indicator (flag) symbols
    "\U0000FE0F"             # variation selector-16 (emoji presentation)
    "]"
)

_SAMPLE_FINDINGS = [
    {
        "key": "port:tcp/3389@0.0.0.0",
        "id": 42,
        "observation": "RDP listener open to all interfaces (0.0.0.0:3389).",
        "severity": "high",
        "matches_baseline": "no",
        "recommendation": "Restrict RDP to VPN/Tailscale only.",
        "created_at": "2026-07-03 06:00 UTC",
    },
]


# ---------------------------------------------------------------------------
# Helpers
# ---------------------------------------------------------------------------

def _import_render_email():
    """Import render_email module fresh. Raises ModuleNotFoundError if absent."""
    if "render_email" in sys.modules:
        del sys.modules["render_email"]
    sys.path.insert(0, str(BASTION_REPO))
    import render_email
    return render_email


def _render(findings=None, tier="daily"):
    render_email = _import_render_email()
    return render_email.render_finding_email(findings or _SAMPLE_FINDINGS, tier=tier)


# ---------------------------------------------------------------------------
# Tests
# ---------------------------------------------------------------------------

def test_render_uses_morning_mesa_hex_literals():
    """Rendered HTML contains literal morning-mesa hexes, no unresolved var(--).

    DoD trace: DOD-2-15. No premailer in the bastion venv -- every CSS
    variable reference must already be a literal hex by render time.
    """
    html, _plain = _render()
    assert _MORNING_MESA_BG in html, f"expected literal {_MORNING_MESA_BG} in rendered HTML"
    assert _MORNING_MESA_BORDER_STRONG in html, (
        f"expected literal {_MORNING_MESA_BORDER_STRONG} in rendered HTML"
    )
    assert "var(--" not in html, "unresolved CSS variable found -- does not survive email clients"


def test_render_no_grid_or_boxshadow():
    """Rendered HTML avoids display:grid and box-shadow (Outlook/M365-safe).

    DoD trace: DOD-2-16. Table layout preferred over CSS grid/shadow.
    """
    html, _plain = _render()
    compact = re.sub(r"\s+", "", html)
    assert "display:grid" not in compact, "display:grid is not Outlook/M365-safe"
    assert "box-shadow" not in compact, "box-shadow does not render in Outlook/M365"


def test_render_no_emoji():
    """Rendered HTML contains zero Unicode emoji; geometric glyphs are allowed.

    DoD trace: DOD-2-17.
    """
    html, _plain = _render()
    matches = _EMOJI_RE.findall(html)
    assert matches == [], f"unexpected emoji character(s) found in rendered HTML: {matches!r}"


def test_render_system_fonts_only():
    """Rendered HTML uses the system-font stack; no @import or web-font <link>.

    DoD trace: DOD-2-18.
    """
    html, _plain = _render()
    assert "-apple-system" in html, "expected the -apple-system system-font stack"
    assert "@import" not in html, "no external font @import allowed (privacy/render-safety)"
    assert "<link" not in html.lower(), "no web-font <link> tag allowed"


def test_render_has_text_plain_alt_part():
    """render_finding_email always returns a genuine text/plain alternative.

    DoD trace: DOD-2-19.
    """
    _html, plain = _render()
    assert isinstance(plain, str)
    assert plain.strip() != "", "text/plain alternative must not be empty"
    assert "<html" not in plain.lower(), "plain part must be real plain text, not HTML"


def test_render_reflects_input_findings():
    """render_finding_email must reflect its findings argument, not a static template.

    DoD trace: DOD-2-19b. Closes the adversarial gap where render_finding_email
    could ignore its `findings` argument and always emit a hardcoded template
    that happens to pass every hex/no-emoji/no-grid check.
    """
    marker = "ZZ_MARKER_9f8ac2b1_DISTINCTIVE_OBSERVATION_STRING"
    findings = [
        {
            "key": "port:tcp/4444@0.0.0.0",
            "id": 999,
            "observation": marker,
            "severity": "medium",
            "matches_baseline": "no",
            "recommendation": "",
            "created_at": "2026-07-03 06:00 UTC",
        }
    ]
    html, _plain = _render(findings=findings)
    assert marker in html, (
        "render_finding_email did not reflect the input finding's observation "
        "text -- looks like a static template ignoring its argument"
    )
