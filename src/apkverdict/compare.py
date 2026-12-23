"""Compare two APK versions: what got more dangerous, what got safer."""

from __future__ import annotations

from .analyzer import Analysis


def _perm_names(analysis: Analysis) -> set[str]:
    return {str(p["name"]) for p in analysis.permissions}


def _finding_ids(analysis: Analysis) -> set[str]:
    return {f.id for f in analysis.findings if f.severity != "info"}


def _cert_fingerprints(analysis: Analysis) -> set[str]:
    certs = analysis.signing.get("certificates", [])
    return {str(c.get("sha256", "")) for c in certs}  # type: ignore[union-attr]


def compare(old: Analysis, new: Analysis) -> dict[str, object]:
    """Return a bilingual-ready diff dictionary between two analyses."""
    old_perms, new_perms = _perm_names(old), _perm_names(new)
    old_findings, new_findings = _finding_ids(old), _finding_ids(new)
    old_certs, new_certs = _cert_fingerprints(old), _cert_fingerprints(new)
    same_signer = bool(old_certs & new_certs) if old_certs and new_certs else None

    warnings: list[dict[str, str]] = []
    if old.package != new.package:
        warnings.append({
            "en": f"Different packages ({old.package} vs {new.package}): "
                  "these are not two versions of the same app.",
            "fa": f"پکیج‌ها متفاوت‌اند ({old.package} در برابر {new.package})؛ "
                  "این‌ها دو نسخه از یک برنامه نیستند.",
        })
    if same_signer is False:
        warnings.append({
            "en": "The signing certificate changed. A genuine update keeps "
                  "the same signer; a changed signer means a different "
                  "author or a repackaged app.",
            "fa": "گواهی امضا عوض شده است. به‌روزرسانی واقعی همان امضاکننده "
                  "را دارد؛ امضای متفاوت یعنی نویسنده دیگر یا برنامه "
                  "بازبسته‌بندی‌شده.",
        })

    return {
        "old": {
            "file": old.file_name, "package": old.package,
            "version_name": old.version_name, "version_code": old.version_code,
            "score": old.score, "verdict": old.verdict,
        },
        "new": {
            "file": new.file_name, "package": new.package,
            "version_name": new.version_name, "version_code": new.version_code,
            "score": new.score, "verdict": new.verdict,
        },
        "score_delta": new.score - old.score,
        "same_package": old.package == new.package,
        "same_signer": same_signer,
        "permissions_added": sorted(new_perms - old_perms),
        "permissions_removed": sorted(old_perms - new_perms),
        "findings_added": sorted(new_findings - old_findings),
        "findings_resolved": sorted(old_findings - new_findings),
        "domains_added": sorted(set(new.domains) - set(old.domains)),
        "trackers_added": sorted(
            {str(t["name"]) for t in new.trackers}
            - {str(t["name"]) for t in old.trackers}
        ),
        "warnings": warnings,
    }
