"""Self-contained HTML report and shareable report card generation.

Two layers, mirroring the web UI: a Simple view anyone can understand in
ten seconds (verdict stage, top reasons, danger-story rail, next steps),
then an Expert view with the full technical evidence. The generated files
have no external dependencies and no JavaScript, so they can be sent to
family members and opened anywhere.
"""

from __future__ import annotations

import html
import json
import math

from .analyzer import Analysis

_CSS = """
:root{--ink:#0B0E11;--panel:#11161B;--raised:#182028;--line:#26313C;
--text:#E8EDF1;--muted:#9AA7B4;--amber:#FFB224;--red:#FF5A4E;--green:#3ECF8E}
*{box-sizing:border-box}body{margin:0;background:var(--ink);color:var(--text);
font-family:Vazirmatn,system-ui,-apple-system,"Segoe UI",Tahoma,sans-serif;
line-height:1.7}
[dir=rtl] body{line-height:1.9}
.wrap{max-width:980px;margin:0 auto;padding:32px 20px 72px}
.brand{color:var(--amber);font-weight:800;letter-spacing:.06em;font-size:14px}
.muted{color:var(--muted)}.mono{font-family:ui-monospace,Menlo,Consolas,monospace;
font-size:13px;word-break:break-all}
.stage{position:relative;display:grid;grid-template-columns:1fr auto;gap:32px;
align-items:center;padding:44px;border:1px solid var(--line);border-radius:20px;
background:var(--panel);overflow:hidden;margin:20px 0}
.stage::before{content:"";position:absolute;inset:0 0 auto 0;height:4px;
background:var(--amber)}
.stage.high::before{background:var(--red)}.stage.low::before{background:var(--green)}
.eyebrow{color:var(--muted);font-size:14px;font-weight:600;margin:0 0 14px}
.verdict{font-size:clamp(42px,7vw,68px);font-weight:800;line-height:1.1;margin:0}
[dir=rtl] .verdict{line-height:1.35}
.stage.high .verdict{color:var(--red)}.stage.low .verdict{color:var(--green)}
.stage.suspicious .verdict{color:var(--amber)}
.subtitle{font-size:18px;opacity:.88;max-width:560px;margin:16px 0 0}
.stats{display:flex;flex-wrap:wrap;gap:12px 36px;margin:32px 0 0;padding-top:24px;
border-top:1px solid var(--line)}
.stats div{display:flex;flex-direction:column}
.stats dt{font-size:28px;font-weight:800;line-height:1.1}
.stats dd{margin:2px 0 0;color:var(--muted);font-size:13px}
.gauge{width:240px;max-width:100%;display:block}
.gauge-track{fill:none;stroke:#232E38;stroke-width:14;stroke-linecap:round}
.gauge-fill{fill:none;stroke:var(--amber);stroke-width:14;stroke-linecap:round}
.gauge-fill.high{stroke:var(--red)}.gauge-fill.low{stroke:var(--green)}
.gauge-score{fill:var(--text);font-size:52px;font-weight:800}
.gauge-max{fill:var(--muted);font-size:12px}
.mode{display:grid;grid-template-columns:1fr 1fr;gap:6px;padding:6px;
border:1px solid var(--line);border-radius:16px;background:var(--panel);margin:8px 0}
.mode div{text-align:center;padding:12px;border-radius:11px;color:var(--muted);
font-weight:700}
.mode div.on{background:var(--amber);color:var(--ink)}
.fake{display:flex;gap:16px;padding:20px 24px;border:1px solid var(--red);
border-radius:16px;background:#22100E;margin:24px 0}
.fake strong{color:#FFD9D6;font-size:18px}.fake p{margin:4px 0 0}
h2{font-size:24px;margin:48px 0 8px}
.reasons{list-style:none;margin:0;padding:0}
.reason{display:grid;grid-template-columns:72px 1fr auto;gap:20px;align-items:start;
padding:24px 4px;border-bottom:1px solid var(--line)}
.reason-num{font-size:40px;font-weight:800;line-height:1;color:var(--amber)}
.reason h3{margin:2px 0 6px;font-size:19px}
.reason p{margin:0;color:var(--muted)}
.sev{font-size:11px;font-weight:800;letter-spacing:.06em;padding:2px 9px;
border-radius:999px;border:1px solid var(--line);white-space:nowrap}
.sev.critical{color:var(--red);border-color:var(--red)}
.sev.high{color:var(--amber);border-color:var(--amber)}
.sev.medium{color:#E8C97A}.sev.low,.sev.info{color:var(--muted)}
.story-block{padding:32px;border:1px solid var(--line);border-radius:20px;
background:#10161E;margin-top:48px}
.story-block h2{margin-top:0}
.story{margin-top:24px}
.story + .story{margin-top:36px;padding-top:32px;border-top:1px dashed var(--line)}
.rail{list-style:none;margin:0;padding:0;display:grid;
grid-template-columns:repeat(auto-fit,minmax(150px,1fr))}
.node{position:relative;padding:0 14px;text-align:center}
.node::before{content:"";position:absolute;top:21px;inset-inline-start:-50%;
width:100%;height:2px;background:#33424F}
.node:first-child::before{display:none}
.dot{position:relative;z-index:1;display:inline-flex;align-items:center;
justify-content:center;width:44px;height:44px;border-radius:50%;
background:var(--raised);border:2px solid var(--amber);color:var(--amber);
font-weight:800}
.node.final .dot{background:#2A1210;border-color:var(--red);color:var(--red)}
.node-text{display:block;margin-top:14px;font-weight:600}
.node.final .node-text{color:#FFD9D6}
.caption{color:var(--muted);margin:24px 0 0}
.next{border:1px solid var(--line);border-radius:20px;background:var(--panel);
padding:28px;margin-top:48px}
.next h2{margin-top:0}
.next ol{margin:16px 0 0;padding-inline-start:22px;display:grid;gap:12px;
font-size:16.5px}
.expert{margin-top:64px;padding-top:8px;border-top:2px solid var(--line)}
.finding{border:1px solid var(--line);background:var(--panel);
border-radius:12px;padding:16px 18px;margin:10px 0}
.finding p{color:var(--muted);margin:8px 0 0}
table{width:100%;border-collapse:collapse;font-size:14px}
td,th{border-bottom:1px solid var(--line);padding:9px 10px;text-align:start;
vertical-align:top}
th{color:var(--muted)}
.tablewrap{border:1px solid var(--line);border-radius:14px;background:var(--panel);
padding:4px 18px;overflow-x:auto}
.pill{display:inline-block;border:1px solid var(--line);border-radius:999px;
padding:3px 11px;margin:2px;font-size:13px;background:var(--panel)}
pre{max-height:420px;overflow:auto;font-size:12px;color:var(--muted);
border:1px solid var(--line);border-radius:14px;background:var(--panel);
padding:16px}
footer{margin-top:56px;color:var(--muted);font-size:13px}
@media (max-width:760px){
.stage{grid-template-columns:1fr;padding:32px 24px}
.gauge-wrap{order:-1;justify-self:center}.gauge{width:200px}
.reason{grid-template-columns:48px 1fr}.reason .sev{display:none}
.reason-num{font-size:30px}
.rail{grid-template-columns:1fr}
.node{display:flex;gap:16px;align-items:flex-start;text-align:start;
padding:0 0 26px}
.node::before{top:44px;inset-inline-start:21px;width:2px;height:100%}
.node:last-child{padding-bottom:0}
.node-text{margin-top:10px}
}
"""

_STRINGS = {
    "en": {
        "report": "APK verdict report",
        "score": "risk score",
        "simple": "Simple — for everyone",
        "expert": "Expert — full technical detail",
        "top_reasons": "The three things that matter most",
        "stories": "Danger stories",
        "no_stories": "No danger story pattern was found in this file.",
        "what_next": "What to do next",
        "next_high": ["Do not install this file.",
                      "Delete it, and warn whoever sent it to you.",
                      "Get the real app only from its official store page."],
        "next_suspicious": ["Pause before installing.",
                            "Check who sent this file and whether the app "
                            "is official.",
                            "If it asks for SMS, accessibility, or overlay "
                            "access, refuse."],
        "next_low": ["No strong danger signs were found.",
                     "Still install only from a source you trust.",
                     "Watch the permissions it asks for on first run."],
        "fake_warning": "Fake-app warning",
        "verdict_for": "Verdict for",
        "stat_findings": "danger findings",
        "stat_perms": "risky permissions",
        "stat_domains": "domains in code",
        "stat_trackers": "tracker SDKs",
        "all_findings": "All findings",
        "permissions": "Permissions",
        "permission": "Permission",
        "risk": "Risk",
        "meaning": "What it means",
        "identity": "App identity",
        "package": "Package", "version": "Version", "sdk": "Android API",
        "signing": "Signing", "schemes": "Schemes", "subject": "Signer",
        "fingerprint": "SHA-256 fingerprint",
        "components": "Components",
        "network": "Network endpoints found in code",
        "trackers": "Tracker / ad SDKs",
        "indicators": "Code indicators",
        "native": "Native libraries",
        "flags": "Manifest flags",
        "raw": "Raw analysis JSON",
        "none": "None found",
        "footer": "Generated locally by ApkVerdict. Static analysis only: "
                  "the app was never installed or run. A low score is not "
                  "a guarantee of safety.",
        "file": "File",
        "checked": "Checked with ApkVerdict — never installed, analyzed locally",
    },
    "fa": {
        "report": "گزارش حکم APK",
        "score": "امتیاز خطر",
        "simple": "ساده — برای همه",
        "expert": "تخصصی — جزئیات فنی کامل",
        "top_reasons": "سه نکته‌ای که از همه مهم‌ترند",
        "stories": "داستان‌های خطر",
        "no_stories": "الگوی داستان خطری در این فایل پیدا نشد.",
        "what_next": "حالا چه کار کنید",
        "next_high": ["این فایل را نصب نکنید.",
                      "حذفش کنید و به کسی که فرستاده هشدار بدهید.",
                      "برنامه واقعی را فقط از صفحه رسمی فروشگاه بگیرید."],
        "next_suspicious": ["قبل از نصب صبر کنید.",
                            "بررسی کنید فایل را چه کسی فرستاده و برنامه "
                            "رسمی است یا نه.",
                            "اگر پیامک، دسترسی‌پذیری یا نمایش روی "
                            "برنامه‌ها خواست، رد کنید."],
        "next_low": ["نشانه خطر جدی پیدا نشد.",
                     "با این حال فقط از منبع مطمئن نصب کنید.",
                     "هنگام اولین اجرا به مجوزهایی که می‌خواهد دقت کنید."],
        "fake_warning": "هشدار برنامه جعلی",
        "verdict_for": "حکم برای",
        "stat_findings": "یافته خطر",
        "stat_perms": "مجوز پرخطر",
        "stat_domains": "دامنه در کد",
        "stat_trackers": "SDK ردیاب",
        "all_findings": "همه یافته‌ها",
        "permissions": "مجوزها",
        "permission": "مجوز",
        "risk": "خطر",
        "meaning": "یعنی چه",
        "identity": "هویت برنامه",
        "package": "پکیج", "version": "نسخه", "sdk": "API اندروید",
        "signing": "امضا", "schemes": "طرح‌ها", "subject": "امضاکننده",
        "fingerprint": "اثر انگشت SHA-256",
        "components": "اجزا",
        "network": "نقطه‌های شبکه پیدا شده در کد",
        "trackers": "SDKهای ردیاب و تبلیغاتی",
        "indicators": "نشانه‌های کد",
        "native": "کتابخانه‌های بومی",
        "flags": "پرچم‌های مانیفست",
        "raw": "JSON خام تحلیل",
        "none": "چیزی پیدا نشد",
        "footer": "به‌صورت محلی با ApkVerdict ساخته شده است. فقط تحلیل ایستا: "
                  "برنامه هرگز نصب یا اجرا نشد. امتیاز پایین تضمین امنیت نیست.",
        "file": "فایل",
        "checked": "بررسی‌شده با ApkVerdict — بدون نصب، روی کامپیوتر خودم",
    },
}

_FA_DIGITS = str.maketrans("0123456789", "۰۱۲۳۴۵۶۷۸۹")


def _esc(value: object) -> str:
    return html.escape(str(value), quote=True)


def _num(value: object, lang: str) -> str:
    text = str(value)
    return text.translate(_FA_DIGITS) if lang == "fa" else text


def _gauge(score: int, band: str, lang: str, label: str) -> str:
    radius = 84
    arc = math.pi * radius
    filled = max(0, min(100, score)) / 100 * arc
    return (
        f'<svg class="gauge" viewBox="0 0 200 118" role="img" '
        f'aria-label="{_esc(label)} {score}/100">'
        f'<path class="gauge-track" d="M16 104 A84 84 0 0 1 184 104"/>'
        f'<path class="gauge-fill {band}" d="M16 104 A84 84 0 0 1 184 104" '
        f'stroke-dasharray="{filled:.1f} {arc:.1f}"/>'
        f'<text class="gauge-score" x="100" y="88" text-anchor="middle">'
        f"{_num(score, lang)}</text>"
        f'<text class="gauge-max" x="100" y="110" text-anchor="middle">'
        f"/ {_num(100, lang)} · {_esc(label)}</text></svg>"
    )


def render_html(analysis: Analysis, lang: str = "en") -> str:
    """Render the Simple + Expert report as one HTML document."""
    if lang not in _STRINGS:
        lang = "en"
    s = _STRINGS[lang]
    direction = "rtl" if lang == "fa" else "ltr"
    data = analysis.to_dict()
    verdict = data["verdict"]  # type: ignore[assignment]
    label = analysis.label or analysis.package
    band = analysis.verdict

    danger = [f for f in analysis.findings if f.severity != "info"]
    risky_perms = sum(
        1 for p in analysis.permissions if p.get("risk") in ("critical", "high")
    )
    stats = [
        (len(danger), s["stat_findings"]),
        (risky_perms, s["stat_perms"]),
        (len(analysis.domains), s["stat_domains"]),
        (len(analysis.trackers), s["stat_trackers"]),
    ]
    stats_html = "".join(
        f"<div><dt>{_num(num, lang)}</dt><dd>{_esc(name)}</dd></div>"
        for num, name in stats
    )

    fake = next((f for f in analysis.findings if f.id == "fake-app"), None)
    fake_html = ""
    if fake is not None:
        detail = fake.detail_fa if lang == "fa" else fake.detail_en
        fake_html = (
            f'<div class="fake"><div><strong>{s["fake_warning"]}</strong>'
            f"<p>{_esc(detail)}</p></div></div>"
        )

    reasons_html = ""
    for index, finding in enumerate(danger[:3], start=1):
        title = finding.title_fa if lang == "fa" else finding.title_en
        detail = finding.detail_fa if lang == "fa" else finding.detail_en
        reasons_html += (
            f'<li class="reason"><span class="reason-num">'
            f"{_num(f'{index:02d}', lang)}</span>"
            f"<div><h3>{_esc(title)}</h3><p>{_esc(detail)}</p></div>"
            f'<span class="sev {finding.severity}">'
            f"{finding.severity.upper()}</span></li>"
        )
    if not reasons_html:
        subtitle = verdict["subtitle"][lang]  # type: ignore[index]
        reasons_html = (
            f'<li class="reason"><span class="reason-num">'
            f"{_num('01', lang)}</span>"
            f"<div><h3>{_esc(subtitle)}</h3></div></li>"
        )

    stories_html = ""
    for story in analysis.stories:
        steps = story.steps_fa if lang == "fa" else story.steps_en
        caption = story.caption_fa if lang == "fa" else story.caption_en
        nodes = "".join(
            f'<li class="node{" final" if i == len(steps) - 1 else ""}">'
            f'<span class="dot">{_num(i + 1, lang)}</span>'
            f'<span class="node-text">{_esc(step)}</span></li>'
            for i, step in enumerate(steps)
        )
        stories_html += (
            f'<article class="story"><ol class="rail">{nodes}</ol>'
            f'<p class="caption">{_esc(caption)}</p></article>'
        )
    if not stories_html:
        stories_html = f'<p class="muted">{s["no_stories"]}</p>'

    next_items = s[f"next_{band}"]  # type: ignore[assignment]
    next_html = "".join(f"<li>{_esc(item)}</li>" for item in next_items)

    findings_html = ""
    for finding in analysis.findings:
        title = finding.title_fa if lang == "fa" else finding.title_en
        detail = finding.detail_fa if lang == "fa" else finding.detail_en
        evidence = ""
        if finding.evidence:
            evidence = (
                f'<div class="mono muted">'
                f"{' · '.join(_esc(e) for e in finding.evidence)}</div>"
            )
        findings_html += (
            f'<div class="finding"><span class="sev {finding.severity}">'
            f"{finding.severity.upper()}</span> "
            f"<strong>{_esc(title)}</strong> "
            f'<span class="mono muted">{_esc(finding.id)}</span>'
            f"<p>{_esc(detail)}</p>{evidence}</div>"
        )

    perm_rows = "".join(
        f"<tr><td class='mono'>{_esc(p['short'])}</td>"
        f"<td>{_esc(p['risk'])}</td>"
        f"<td>{_esc(p['plain'][lang])}</td></tr>"  # type: ignore[index]
        for p in analysis.permissions
    ) or f"<tr><td colspan='3' class='muted'>{s['none']}</td></tr>"

    component_rows = "".join(
        f"<tr><td>{_esc(c.kind)}</td><td class='mono'>{_esc(c.name)}</td>"
        f"<td>{'exported' if c.exported else '—'}</td>"
        f"<td class='mono'>{_esc(c.permission)}</td></tr>"
        for c in analysis.components
    ) or f"<tr><td colspan='4' class='muted'>{s['none']}</td></tr>"

    cert_html = ""
    for cert in analysis.signing.get("certificates", []):  # type: ignore[union-attr]
        cert_html += (
            f"<tr><td>{s['subject']}</td>"
            f"<td>{_esc(cert.get('subject', ''))}</td></tr>"
            f"<tr><td>{s['fingerprint']}</td>"
            f"<td class='mono'>{_esc(cert.get('sha256', ''))}</td></tr>"
        )
    schemes = ", ".join(analysis.signing.get("schemes", [])) or s["none"]  # type: ignore[arg-type]

    domains = "".join(
        f'<span class="pill mono">{_esc(d)}</span>' for d in analysis.domains
    ) or f"<span class='muted'>{s['none']}</span>"
    ips = "".join(
        f'<span class="pill mono">{_esc(ip)}</span>' for ip in analysis.ips
    )
    trackers = "".join(
        f'<span class="pill">{_esc(t["name"])}</span>'
        for t in analysis.trackers
    ) or f"<span class='muted'>{s['none']}</span>"
    indicators = "".join(
        f"<tr><td>{_esc(ind['title'][lang])}</td>"  # type: ignore[index]
        f"<td class='mono'>{_esc(ind['id'])}</td></tr>"
        for ind in analysis.indicators
    )
    native = "".join(
        f"<tr><td class='mono'>{_esc(lib['path'])}</td>"
        f"<td>{_esc(lib['abi'])}</td></tr>"
        for lib in analysis.native_libraries
    )
    flags = "".join(
        f"<tr><td class='mono'>{_esc(key)}</td><td>{_esc(value)}</td></tr>"
        for key, value in analysis.flags.items()
    )
    raw_json = _esc(json.dumps(data, ensure_ascii=False, indent=2))

    def _optional(title: str, rows: str) -> str:
        if not rows:
            return ""
        return (
            f"<h2>{title}</h2><div class='tablewrap'>"
            f"<table>{rows}</table></div>"
        )

    indicators_html = _optional(s["indicators"], indicators)
    native_html = _optional(s["native"], native)
    flags_html = _optional(s["flags"], flags)

    version = f" · v{_esc(analysis.version_name)}" if analysis.version_name else ""
    return f"""<!DOCTYPE html>
<html lang="{lang}" dir="{direction}">
<head><meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<title>{_esc(s['report'])} — {_esc(label)}</title>
<style>{_CSS}</style></head>
<body><div class="wrap">
<div class="brand">APKVERDICT</div>
<section class="stage {band}">
  <div>
    <p class="eyebrow">{s['verdict_for']} · {_esc(label)}
      <span class="mono">{_esc(analysis.package)}</span>{version}</p>
    <h1 class="verdict">{_esc(verdict['title'][lang])}</h1>
    <p class="subtitle">{_esc(verdict['subtitle'][lang])}</p>
    <dl class="stats">{stats_html}</dl>
  </div>
  <div class="gauge-wrap">{_gauge(analysis.score, band, lang, s['score'])}</div>
</section>
<div class="mode"><div class="on">{s['simple']}</div><div>{s['expert']}</div></div>
{fake_html}
<h2>{s['top_reasons']}</h2>
<ol class="reasons">{reasons_html}</ol>
<section class="story-block">
  <h2>{s['stories']}</h2>
  {stories_html}
</section>
<section class="next">
  <h2>{s['what_next']}</h2>
  <ol>{next_html}</ol>
</section>

<section class="expert">
<h2>{s['expert']}</h2>
<h2>{s['identity']}</h2>
<div class="tablewrap"><table>
<tr><td>{s['file']}</td><td class="mono">{_esc(analysis.file_name)}
 ({_num(f'{analysis.file_size:,}', lang)} bytes)</td></tr>
<tr><td>SHA-256</td><td class="mono">{_esc(analysis.sha256)}</td></tr>
<tr><td>{s['package']}</td><td class="mono">{_esc(analysis.package)}</td></tr>
<tr><td>{s['version']}</td><td>{_esc(analysis.version_name)}
 ({_num(analysis.version_code, lang)})</td></tr>
<tr><td>{s['sdk']}</td><td>min {_num(analysis.min_sdk, lang)} ·
 target {_num(analysis.target_sdk, lang)}</td></tr>
</table></div>
<h2>{s['signing']}</h2>
<div class="tablewrap"><table>
<tr><td>{s['schemes']}</td><td>{_esc(schemes)}</td></tr>{cert_html}
</table></div>
<h2>{s['all_findings']}</h2>
{findings_html}
<h2>{s['permissions']}</h2>
<div class="tablewrap"><table>
<tr><th>{s['permission']}</th><th>{s['risk']}</th>
<th>{s['meaning']}</th></tr>{perm_rows}</table></div>
<h2>{s['components']}</h2>
<div class="tablewrap"><table>
<tr><th>kind</th><th>name</th><th>exported</th>
<th>{s['permission']}</th></tr>{component_rows}</table></div>
<h2>{s['network']}</h2><p>{domains}</p><p>{ips}</p>
<h2>{s['trackers']}</h2><p>{trackers}</p>
{indicators_html}
{native_html}
{flags_html}
<h2>{s['raw']}</h2>
<pre>{raw_json}</pre>
</section>
<footer>{_esc(s['footer'])}</footer>
</div></body></html>
"""


def render_card(analysis: Analysis, lang: str = "en") -> str:
    """Render the shareable one-screen verdict card as standalone HTML."""
    if lang not in _STRINGS:
        lang = "en"
    s = _STRINGS[lang]
    direction = "rtl" if lang == "fa" else "ltr"
    verdict = analysis.to_dict()["verdict"]  # type: ignore[assignment]
    color = {"high": "#FF5A4E", "suspicious": "#FFB224", "low": "#3ECF8E"}[
        analysis.verdict
    ]
    top = [f for f in analysis.findings if f.severity != "info"][:3]
    reasons = "".join(
        f'<li><span class="num">{_num(i, lang)}</span>'
        f"{_esc(f.title_fa if lang == 'fa' else f.title_en)}</li>"
        for i, f in enumerate(top, start=1)
    )
    label = analysis.label or analysis.package
    return f"""<!DOCTYPE html>
<html lang="{lang}" dir="{direction}"><head><meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<title>ApkVerdict card — {_esc(label)}</title>
<style>body{{margin:0;background:#0B0E11;color:#E8EDF1;
font-family:Vazirmatn,system-ui,Tahoma,sans-serif;line-height:1.8}}
.card{{max-width:640px;margin:40px auto;background:#11161B;
border:1px solid #26313C;border-top:6px solid {color};border-radius:20px;
padding:36px}}.brand{{color:#FFB224;font-weight:800;letter-spacing:.08em;
font-size:13px}}
.big{{font-size:46px;font-weight:800;color:{color};line-height:1.25;margin:12px 0}}
.mono{{font-family:ui-monospace,monospace;font-size:13px;color:#9AA7B4;
word-break:break-all}}
ul{{list-style:none;margin:24px 0;padding:0;display:grid;gap:14px}}
li{{display:flex;gap:14px;align-items:baseline;font-size:17px}}
.num{{color:#FFB224;font-weight:800;font-size:22px}}
.score{{display:flex;gap:10px;align-items:baseline;border-top:1px solid #26313C;
padding-top:18px;margin-top:8px}}
.score strong{{font-size:34px;color:{color}}}
.foot{{color:#9AA7B4;font-size:13px;margin-top:18px}}</style></head>
<body><div class="card">
<div class="brand">APKVERDICT</div>
<div class="big">{_esc(verdict['title'][lang])}</div>
<p>{_esc(label)} · <span class="mono">{_esc(analysis.package)}</span></p>
<ul>{reasons}</ul>
<div class="score"><strong>{_num(analysis.score, lang)}</strong>
<span class="mono">/ {_num(100, lang)} · {s['score']} ·
sha256 {_esc(analysis.sha256[:16])}…</span></div>
<p class="foot">{_esc(s['checked'])}</p>
</div></body></html>
"""
