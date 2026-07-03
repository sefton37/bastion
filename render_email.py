#!/usr/bin/env python3
"""
render_email.py — Bastion finding email rendering (Spec #287).

render_finding_email(findings, tier) hand-rolls an inlined-CSS, table-based
HTML email (Outlook/M365-safe: no display:grid, no box-shadow) using the
morning-mesa LIGHT palette from the Talking Rock Design System, resolved to
literal hex — the bastion venv carries no premailer, so every design-token
reference must already be a literal value by render time. System fonts only,
sentence case body copy, geometric glyphs (never emoji) for grounding/status
marks. Visually follows Freya's #401 "Ember signal" card/row/chip/move
structure (issue-401-brief-email-proposals.html), rebuilt as email-safe
tables in the morning-mesa light theme rather than desert-ember dark.

Always paired with a genuine text/plain alternative body — never sends mail
or calls Ollama; this module is pure rendering.
"""

from jinja2 import Environment, select_autoescape

# ---------------------------------------------------------------------------
# Morning-mesa LIGHT literal hex tokens (Talking Rock Design System,
# colors_and_type.css:114 morning-mesa block) -- resolved to literal hex
# because the bastion venv has no premailer (no var(--x) resolution at
# render time; every reference must already be a literal by now).
# ---------------------------------------------------------------------------
_BG = "#faf7f3"
_SURFACE = "#ffffff"
_RAISED = "#f5f0ea"
_LINE = "#e0d8ce"
_LINE_STRONG = "#8b6540"
_ACCENT = "#8b6540"
_FG = "#1c1917"
_MUTED = "#78716a"
_SUBTLE = "#a8a198"
_ONACCENT = "#ffffff"
_OK = "#3d7a50"
_WARN = "#a8691f"
_ERR = "#a83b3b"

_SYSTEM_FONT_STACK = (
    '-apple-system,BlinkMacSystemFont,"Segoe UI",Roboto,Oxygen,Ubuntu,'
    'Cantarell,"Helvetica Neue",Arial,sans-serif'
)
_MONO_FONT_STACK = (
    '"SF Mono","Fira Code","Fira Mono","JetBrains Mono",ui-monospace,'
    "Menlo,Consolas,monospace"
)

_SEVERITY_ACCENT = {
    "critical": _ERR,
    "high": _ERR,
    "medium": _WARN,
    "low": _OK,
    "none": _SUBTLE,
}

_TIER_COPY = {
    "daily": {
        "eyebrow": "bastion — daily digest",
        "headline": "Daily security digest",
        "intro": "New findings since the last digest, grouped for a quick morning read.",
    },
    "immediate": {
        "eyebrow": "bastion — immediate alert",
        "headline": "Immediate security alert",
        "intro": "A rare, high-signal finding that could not wait for the daily digest.",
    },
}

# Geometric glyphs (Box Drawing / Geometric Shapes block, U+25xx) -- never
# emoji. ◆ grounded, ◇ speculation, ▣ needs you, ● status.
_GLYPH_GROUNDED = "◆"
_GLYPH_SPECULATION = "◇"
_GLYPH_NEEDS_YOU = "▣"
_GLYPH_STATUS = "●"

_HTML_TEMPLATE = """<!DOCTYPE html>
<html lang="en">
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1.0">
<title>{{ headline }}</title>
</head>
<body style="margin:0;padding:0;background-color:{{ bg }};">
<table role="presentation" width="100%" cellpadding="0" cellspacing="0" border="0" style="background-color:{{ bg }};">
<tr><td align="center" style="padding:24px 12px;">
<table role="presentation" width="600" cellpadding="0" cellspacing="0" border="0" style="width:600px;max-width:600px;background-color:{{ surface }};border:1px solid {{ line }};border-radius:6px;">

<tr><td style="padding:28px 32px 6px 32px;font-family:{{ font }};">
  <div style="font-size:11px;font-weight:600;letter-spacing:1.4px;text-transform:uppercase;color:{{ accent }};">{{ eyebrow }}</div>
  <div style="font-size:24px;font-weight:700;color:{{ fg }};margin-top:8px;line-height:1.3;">{{ headline }}</div>
  <div style="font-size:13px;color:{{ muted }};margin-top:8px;line-height:1.6;">{{ intro }}</div>
  <div style="font-size:12px;color:{{ subtle }};margin-top:10px;font-family:{{ mono }};">{{ meta_line }}</div>
</td></tr>

<tr><td style="padding:0 32px;">
  <div style="border-top:3px solid {{ fg }};margin:14px 0 10px 0;"></div>
</td></tr>

<tr><td style="padding:0 32px 16px 32px;font-family:{{ mono }};font-size:11px;color:{{ muted }};">
  legend: <span style="color:{{ accent }};">{{ glyph_grounded }} grounded (observed)</span>
  &nbsp;&nbsp;<span style="color:{{ warn }};">{{ glyph_speculation }} speculation</span>
  &nbsp;&nbsp;<span style="background-color:{{ accent }};color:{{ onaccent }};padding:2px 6px;border-radius:3px;">{{ glyph_needs_you }} needs you</span>
</td></tr>

{% for f in findings %}
<tr><td style="padding:0 32px 14px 32px;">
  <table role="presentation" width="100%" cellpadding="0" cellspacing="0" border="0" style="border:1px solid {{ line }};border-radius:6px;">
    <tr><td style="padding:9px 16px;background-color:{{ raised }};border-bottom:1px solid {{ line }};font-family:{{ font }};font-size:11px;font-weight:600;letter-spacing:1px;text-transform:uppercase;color:{{ muted }};">
      <span style="color:{{ f.accent_color }};">{{ glyph_status }}</span> {{ f.severity_label }}{% if f.already_flagged %} &middot; already flagged{% endif %}
    </td></tr>
    <tr><td style="padding:14px 16px;font-family:{{ font }};">
      <div style="font-size:14px;font-weight:600;color:{{ fg }};line-height:1.5;">{{ glyph_grounded }} {{ f.observation }}</div>
      <div style="font-size:11px;font-family:{{ mono }};color:{{ subtle }};margin-top:6px;word-break:break-all;">{{ f.key }}</div>
      {% if f.baseline_note %}
      <div style="font-size:12px;color:{{ muted }};margin-top:6px;">{{ f.baseline_note }}</div>
      {% endif %}
      {% if f.recommendation %}
      <table role="presentation" width="100%" cellpadding="0" cellspacing="0" border="0" style="margin-top:10px;border:1px solid {{ accent }};border-radius:0 4px 4px 0;">
        <tr><td style="border-left:3px solid {{ accent }};background-color:{{ raised }};padding:10px 14px;">
          <div style="font-size:10px;font-weight:600;letter-spacing:1px;text-transform:uppercase;color:{{ accent }};margin-bottom:4px;">recommended action</div>
          <div style="font-size:13px;color:{{ fg }};line-height:1.5;">{{ f.recommendation }}</div>
        </td></tr>
      </table>
      {% endif %}
    </td></tr>
  </table>
</td></tr>
{% endfor %}

{% if not findings %}
<tr><td style="padding:0 32px 20px 32px;font-family:{{ font }};font-size:13px;color:{{ muted }};">
  No findings to report.
</td></tr>
{% endif %}

<tr><td style="padding:10px 32px 28px 32px;text-align:center;font-family:{{ font }};font-size:11px;color:{{ subtle }};border-top:1px solid {{ line }};">
  bastion — local-first security intelligence for this host. never phone home. constitution-bound. advise only.
</td></tr>

</table>
</td></tr>
</table>
</body>
</html>
"""

_env = Environment(autoescape=select_autoescape(["html", "xml"]))
_template = _env.from_string(_HTML_TEMPLATE)


def _severity_label(severity: str) -> str:
    """Uppercase severity label for the card-header treatment (CSS text-transform).

    This mirrors Freya's #401 ".ch" card-header uppercase treatment (the
    documented sentence-case exception) — not raw Title Case in the copy.
    """
    return (severity or "none").strip() or "none"


def _baseline_note(matches_baseline: str) -> str:
    """Sentence-case baseline annotation, or empty string if not known-benign."""
    if (matches_baseline or "").strip().lower() == "yes":
        return "matches the known baseline (known-benign)."
    return ""


def render_finding_email(findings: list[dict], tier: str = "daily") -> tuple[str, str]:
    """Render one findings digest as (html, plain) email bodies.

    Args:
        findings: list of dicts in digest._query_new_findings()'s shape
                   (key, id, observation, severity, matches_baseline,
                   recommendation, created_at). An optional "already_flagged"
                   bool key is honored if present (annotates the card).
        tier:      "daily" | "immediate" -- affects heading/labeling only;
                   palette and layout are identical (both morning-mesa LIGHT).

    Returns:
        (html, plain) -- html is a complete, standalone, hand-rolled
        inlined-CSS document; plain is the paired text/plain alternative.
    """
    copy = _TIER_COPY.get(tier, _TIER_COPY["daily"])

    view_findings = []
    for f in findings:
        severity = (f.get("severity") or "none").strip() or "none"
        view_findings.append(
            {
                "key": f.get("key") or "",
                "observation": (f.get("observation") or "").strip(),
                "severity_label": _severity_label(severity),
                "accent_color": _SEVERITY_ACCENT.get(severity, _SUBTLE),
                "recommendation": (f.get("recommendation") or "").strip(),
                "baseline_note": _baseline_note(f.get("matches_baseline") or ""),
                "already_flagged": bool(f.get("already_flagged")),
            }
        )

    meta_line = f"{len(findings)} finding" + ("" if len(findings) == 1 else "s")

    html = _template.render(
        eyebrow=copy["eyebrow"],
        headline=copy["headline"],
        intro=copy["intro"],
        meta_line=meta_line,
        findings=view_findings,
        bg=_BG,
        surface=_SURFACE,
        raised=_RAISED,
        line=_LINE,
        accent=_ACCENT,
        fg=_FG,
        muted=_MUTED,
        subtle=_SUBTLE,
        onaccent=_ONACCENT,
        warn=_WARN,
        font=_SYSTEM_FONT_STACK,
        mono=_MONO_FONT_STACK,
        glyph_grounded=_GLYPH_GROUNDED,
        glyph_speculation=_GLYPH_SPECULATION,
        glyph_needs_you=_GLYPH_NEEDS_YOU,
        glyph_status=_GLYPH_STATUS,
    )

    plain = _render_plain(view_findings, copy, meta_line)
    return html, plain


def _render_plain(view_findings: list[dict], copy: dict, meta_line: str) -> str:
    """Build the text/plain alternative body (real plain text, no HTML)."""
    lines = [
        copy["headline"],
        copy["intro"],
        meta_line,
        "",
        "=" * 60,
        "",
    ]
    if not view_findings:
        lines.append("No findings to report.")
    for f in view_findings:
        tag = " (already flagged)" if f["already_flagged"] else ""
        lines.append(f"[{f['severity_label'].upper()}]{tag} {f['observation']}")
        lines.append(f"  Artifact : {f['key']}")
        if f["baseline_note"]:
            lines.append(f"  Baseline : {f['baseline_note']}")
        if f["recommendation"]:
            lines.append(f"  Action   : {f['recommendation']}")
        lines.append("")

    lines += [
        "--",
        "Bastion — local-first security intelligence for this host",
        "Never phone home. Constitution-bound. Advise only.",
    ]
    return "\n".join(lines)
