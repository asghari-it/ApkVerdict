"""Core APK static analysis.

Reads an APK as a ZIP archive, parses the binary manifest, scans DEX string
tables and native libraries, extracts signing information, and turns the
evidence into findings, danger stories and a transparent risk score.

Safety properties of this tool itself:

* The APK is never installed, executed or extracted to disk.
* Entry sizes are capped; zip bombs and path traversal are irrelevant
  because nothing is written out.
* No network access is made during analysis.
"""

from __future__ import annotations

import hashlib
import io
import re
import zipfile
from collections import Counter
from dataclasses import dataclass, field
from pathlib import Path

from . import brands as brand_registry
from .axml import AxmlError, Element, parse_axml
from .certs import extract_signing_info
from .dex import DexError, dex_strings, dex_type_names
from .permissions import RISK_ORDER, describe_permission
from .rules import (
    NEVER_EXCUSED,
    VERDICT_TEXT,
    DangerStory,
    Finding,
    PermissionSet,
    cap_data_permission_evidence,
    combination_findings,
    verdict_for_score,
)

MAX_APK_BYTES = 512 * 1024 * 1024          # refuse absurd inputs
MAX_ENTRY_BYTES = 96 * 1024 * 1024         # per-entry decompression cap
MAX_TOTAL_SCAN_BYTES = 256 * 1024 * 1024   # total bytes we will scan
MAX_DEX_FILES = 16

_URL_RE = re.compile(r"https?://[^\s\"'<>\\]{4,200}")
_DOMAIN_RE = re.compile(
    r"\b(?:[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?\.)+"
    r"(?:com|net|org|io|ir|co|me|info|xyz|top|site|online|app|dev|ai|"
    r"ru|cn|tk|ml|ga|cf|gq|pw|cc|su|click|link|live|store|tech|fun)\b",
    re.IGNORECASE,
)
_IP_RE = re.compile(r"\b(?:\d{1,3}\.){3}\d{1,3}(?::\d{2,5})?\b")

# Domains that are plumbing, not evidence.
_BORING_DOMAINS = {
    "schemas.android.com", "www.w3.org", "ns.adobe.com", "purl.org",
    "www.apache.org", "developer.android.com", "schemas.openxmlformats.org",
    "www.google.com", "play.google.com", "www.googleapis.com",
    "firebase.google.com", "www.gstatic.com", "fonts.googleapis.com",
    "fonts.gstatic.com", "www.youtube.com", "youtu.be", "github.com",
    "xmlpull.org", "java.sun.com", "www.oracle.com",
}

_TRACKERS: tuple[tuple[str, str, str], ...] = (
    # (class-name prefix, display name, category)
    ("com.google.android.gms.ads", "Google AdMob", "advertising"),
    ("com.google.firebase.analytics", "Firebase Analytics", "analytics"),
    ("com.google.android.gms.measurement", "Google Analytics", "analytics"),
    ("com.facebook.ads", "Meta Audience Network", "advertising"),
    ("com.facebook.appevents", "Meta App Events", "analytics"),
    ("com.appsflyer", "AppsFlyer", "attribution"),
    ("io.branch", "Branch", "attribution"),
    ("com.adjust.sdk", "Adjust", "attribution"),
    ("com.amplitude", "Amplitude", "analytics"),
    ("com.mixpanel", "Mixpanel", "analytics"),
    ("com.onesignal", "OneSignal", "push/marketing"),
    ("com.unity3d.ads", "Unity Ads", "advertising"),
    ("com.applovin", "AppLovin", "advertising"),
    ("com.ironsource", "ironSource", "advertising"),
    ("com.mbridge", "Mintegral", "advertising"),
    ("com.startapp", "StartApp", "advertising"),
    ("com.yandex.metrica", "Yandex Metrica", "analytics"),
    ("com.flurry", "Flurry", "analytics"),
    ("com.sentry", "Sentry", "crash reporting"),
    ("com.google.firebase.crashlytics", "Firebase Crashlytics", "crash reporting"),
    ("ir.tapsell", "Tapsell", "advertising"),
    ("com.adtrace", "AdTrace", "attribution"),
    ("com.huawei.hms.ads", "Huawei Ads", "advertising"),
    ("com.bytedance.sdk.openadsdk", "Pangle (ByteDance)", "advertising"),
    ("com.vungle", "Vungle", "advertising"),
    ("com.chartboost", "Chartboost", "advertising"),
    ("com.inmobi", "InMobi", "advertising"),
    ("com.my.target", "myTarget", "advertising"),
)

_SENSITIVE_INDICATORS: tuple[tuple[str, str, str, int], ...] = (
    # (needle in dex strings, title_en, title_fa, score)
    ("sendTextMessage", "Sends SMS from code", "از داخل کد پیامک می‌فرستد", 6),
    ("getDeviceId", "Reads device identifiers", "شناسه دستگاه می‌خواند", 3),
    ("getImei", "Reads the IMEI", "IMEI را می‌خواند", 3),
    ("getSubscriberId", "Reads the IMSI", "IMSI را می‌خواند", 3),
    ("DexClassLoader", "Loads code dynamically", "کد را پویا بارگذاری می‌کند", 6),
    ("PathClassLoader", "Loads code dynamically", "کد را پویا بارگذاری می‌کند", 3),
    ("Runtime.exec", "Runs shell commands", "دستور سیستمی اجرا می‌کند", 6),
    ("/system/bin/sh", "References a shell", "به شل سیستم ارجاع می‌دهد", 4),
    ("AccessibilityService", "Uses accessibility APIs",
     "از API دسترسی‌پذیری استفاده می‌کند", 5),
    ("DevicePolicyManager", "Uses device-admin APIs",
     "از API مدیر دستگاه استفاده می‌کند", 5),
    ("getInstalledPackages", "Lists installed apps",
     "برنامه‌های نصب‌شده را فهرست می‌کند", 3),
    ("SmsManager", "Uses SMS APIs", "از API پیامک استفاده می‌کند", 4),
    ("MediaRecorder", "Can record audio/video", "می‌تواند صدا/تصویر ضبط کند", 3),
    ("getLastKnownLocation", "Reads last known location",
     "آخرین موقعیت را می‌خواند", 3),
    ("Cipher.getInstance", "Uses encryption APIs", "از API رمزنگاری استفاده می‌کند", 1),
    ("installPackage", "Installs packages from code",
     "از داخل کد برنامه نصب می‌کند", 5),
)

_PACKER_SIGNATURES: tuple[tuple[str, str], ...] = (
    ("libjiagu", "Qihoo 360 packer"),
    ("libshell", "Tencent packer"),
    ("libDexHelper", "Bangcle packer"),
    ("libsecexe", "Bangcle packer"),
    ("libprotect", "app protector"),
    ("com.stub.StubApp", "Qihoo 360 packer"),
    ("com.secneo", "Bangcle packer"),
    ("com.qihoo", "Qihoo packer"),
    ("com.tencent.StubShell", "Tencent packer"),
    ("com.bangcle", "Bangcle packer"),
    ("com.ijiami", "Ijiami packer"),
    ("libchaquopy", "Chaquopy (Python runtime)"),
    ("libflutter", "Flutter engine"),
    ("libreactnativejni", "React Native"),
    ("libunity", "Unity engine"),
    ("libil2cpp", "Unity IL2CPP"),
    ("libgodot", "Godot engine"),
)


class AnalysisError(ValueError):
    """Bilingual, user-facing analysis failure."""

    def __init__(self, en: str, fa: str) -> None:
        super().__init__(en)
        self.en = en
        self.fa = fa

    def to_dict(self) -> dict[str, str]:
        return {"en": self.en, "fa": self.fa}


@dataclass
class Component:
    kind: str  # activity | service | receiver | provider
    name: str
    exported: bool | None
    permission: str = ""

    def to_dict(self) -> dict[str, object]:
        return {
            "kind": self.kind, "name": self.name,
            "exported": self.exported, "permission": self.permission,
        }


@dataclass
class Analysis:
    file_name: str
    file_size: int
    sha256: str
    package: str = ""
    label: str = ""
    version_name: str = ""
    version_code: int | None = None
    min_sdk: int | None = None
    target_sdk: int | None = None
    permissions: list[dict[str, object]] = field(default_factory=list)
    components: list[Component] = field(default_factory=list)
    native_libraries: list[dict[str, object]] = field(default_factory=list)
    domains: list[str] = field(default_factory=list)
    urls: list[str] = field(default_factory=list)
    ips: list[str] = field(default_factory=list)
    trackers: list[dict[str, str]] = field(default_factory=list)
    indicators: list[dict[str, object]] = field(default_factory=list)
    signing: dict[str, object] = field(default_factory=dict)
    brand_matches: list[dict[str, object]] = field(default_factory=list)
    findings: list[Finding] = field(default_factory=list)
    stories: list[DangerStory] = field(default_factory=list)
    flags: dict[str, object] = field(default_factory=dict)
    dex_count: int = 0
    score: int = 0
    verdict: str = "low"

    def to_dict(self) -> dict[str, object]:
        verdict_text = VERDICT_TEXT[self.verdict]
        return {
            "file": {
                "name": self.file_name,
                "size": self.file_size,
                "sha256": self.sha256,
            },
            "app": {
                "package": self.package,
                "label": self.label,
                "version_name": self.version_name,
                "version_code": self.version_code,
                "min_sdk": self.min_sdk,
                "target_sdk": self.target_sdk,
            },
            "verdict": {
                "band": self.verdict,
                "score": self.score,
                "title": {"en": verdict_text["en"], "fa": verdict_text["fa"]},
                "subtitle": {
                    "en": verdict_text["sub_en"], "fa": verdict_text["sub_fa"],
                },
            },
            "permissions": self.permissions,
            "components": [c.to_dict() for c in self.components],
            "native_libraries": self.native_libraries,
            "network": {
                "domains": self.domains, "urls": self.urls, "ips": self.ips,
            },
            "trackers": self.trackers,
            "indicators": self.indicators,
            "signing": self.signing,
            "brand_matches": self.brand_matches,
            "findings": [f.to_dict() for f in self.findings],
            "stories": [s.to_dict() for s in self.stories],
            "flags": self.flags,
            "dex_count": self.dex_count,
        }


def _bool_attr(element: Element | None, name: str) -> bool | None:
    if element is None:
        return None
    value = element.attr(name)
    if isinstance(value, bool):
        return value
    if isinstance(value, str) and value in ("true", "false"):
        return value == "true"
    return None


def _int_attr(element: Element | None, name: str) -> int | None:
    if element is None:
        return None
    value = element.attr(name)
    if isinstance(value, bool):
        return None
    if isinstance(value, int):
        return value
    if isinstance(value, str) and value.lstrip("-").isdigit():
        return int(value)
    return None


def _str_attr(element: Element | None, name: str) -> str:
    if element is None:
        return ""
    value = element.attr(name)
    return value if isinstance(value, str) else ""


def _read_entry(archive: zipfile.ZipFile, name: str) -> bytes | None:
    try:
        info = archive.getinfo(name)
    except KeyError:
        return None
    if info.file_size > MAX_ENTRY_BYTES:
        return None
    try:
        with archive.open(info) as handle:
            return handle.read(MAX_ENTRY_BYTES + 1)
    except (RuntimeError, zipfile.BadZipFile, OSError):
        return None


def analyze_bytes(data: bytes, file_name: str = "app.apk") -> Analysis:
    """Analyze APK bytes. Raises :class:`AnalysisError` on unusable input."""
    if len(data) > MAX_APK_BYTES:
        raise AnalysisError(
            "This file is larger than 512 MB; refusing to analyze it.",
            "این فایل از ۵۱۲ مگابایت بزرگ‌تر است؛ تحلیل نمی‌شود.",
        )
    if len(data) < 4 or data[:2] != b"PK":
        raise AnalysisError(
            "This is not an APK file (an APK is a ZIP archive).",
            "این فایل APK نیست؛ APK یک آرشیو ZIP است.",
        )
    try:
        archive = zipfile.ZipFile(io.BytesIO(data))
        names = archive.namelist()
    except zipfile.BadZipFile as exc:
        raise AnalysisError(
            "This file looks like a ZIP but is damaged or truncated.",
            "این فایل شبیه ZIP است اما خراب یا ناقص است.",
        ) from exc

    if "AndroidManifest.xml" not in names:
        raise AnalysisError(
            "No AndroidManifest.xml inside: this ZIP is not an Android app.",
            "داخل فایل AndroidManifest.xml نیست؛ این ZIP برنامه اندرویدی نیست.",
        )
    manifest_bytes = _read_entry(archive, "AndroidManifest.xml")
    if manifest_bytes is None:
        raise AnalysisError(
            "The manifest could not be read (too large or corrupt).",
            "مانیفست خوانده نشد؛ بیش از حد بزرگ یا خراب است.",
        )
    try:
        root = parse_axml(manifest_bytes)
    except AxmlError as exc:
        raise AnalysisError(
            f"The manifest is malformed: {exc}",
            "مانیفست خراب است و خوانده نمی‌شود.",
        ) from exc

    analysis = Analysis(
        file_name=file_name,
        file_size=len(data),
        sha256=hashlib.sha256(data).hexdigest(),
    )
    _fill_identity(analysis, root)
    _fill_components(analysis, root)
    _fill_native_libraries(analysis, archive, names)
    dex_strings_all, type_names = _scan_dex(analysis, archive, names)
    _scan_network(analysis, dex_strings_all)
    _scan_trackers(analysis, type_names)
    _scan_indicators(analysis, dex_strings_all)
    analysis.signing = extract_signing_info(data, archive).to_dict()
    _brand_check(analysis)
    _score(analysis, type_names, names)
    return analysis


def analyze_file(path: str | Path) -> Analysis:
    path = Path(path)
    if not path.is_file():
        raise AnalysisError(
            f"File not found: {path}", f"فایل پیدا نشد: {path}"
        )
    if path.stat().st_size > MAX_APK_BYTES:
        raise AnalysisError(
            "This file is larger than 512 MB; refusing to analyze it.",
            "این فایل از ۵۱۲ مگابایت بزرگ‌تر است؛ تحلیل نمی‌شود.",
        )
    return analyze_bytes(path.read_bytes(), file_name=path.name)


# --------------------------------------------------------------------------
# Sections
# --------------------------------------------------------------------------


def _fill_identity(analysis: Analysis, root: Element) -> None:
    analysis.package = _str_attr(root, "package")
    analysis.version_name = _str_attr(root, "versionName")
    analysis.version_code = _int_attr(root, "versionCode")
    uses_sdk = next(iter(root.find_all("uses-sdk")), None)
    analysis.min_sdk = _int_attr(uses_sdk, "minSdkVersion")
    analysis.target_sdk = _int_attr(uses_sdk, "targetSdkVersion")
    if analysis.target_sdk is None:
        analysis.target_sdk = analysis.min_sdk

    application = next(iter(root.find_all("application")), None)
    label = _str_attr(application, "label")
    analysis.label = "" if label.startswith("@") else label
    analysis.flags = {
        "debuggable": _bool_attr(application, "debuggable") or False,
        "allow_backup": _bool_attr(application, "allowBackup"),
        "uses_cleartext_traffic": _bool_attr(
            application, "usesCleartextTraffic"
        ),
        "test_only": _bool_attr(application, "testOnly") or False,
        "network_security_config": bool(
            _str_attr(application, "networkSecurityConfig")
        ),
    }

    permission_names: list[str] = []
    for tag in ("uses-permission", "uses-permission-sdk-23"):
        for element in root.find_all(tag):
            name = _str_attr(element, "name")
            if name and name not in permission_names:
                permission_names.append(name)
    described = [describe_permission(name) for name in permission_names]
    described.sort(key=lambda p: (-RISK_ORDER[p.risk], p.name))
    analysis.permissions = [p.to_dict() for p in described]


def _fill_components(analysis: Analysis, root: Element) -> None:
    kinds = {
        "activity": "activity",
        "activity-alias": "activity",
        "service": "service",
        "receiver": "receiver",
        "provider": "provider",
    }
    for tag, kind in kinds.items():
        for element in root.find_all(tag):
            exported = _bool_attr(element, "exported")
            if exported is None:
                # Pre-Android-12 default: intent-filter implies exported.
                has_filter = any(
                    child.tag == "intent-filter" for child in element.children
                )
                exported = True if has_filter else None
            analysis.components.append(Component(
                kind=kind,
                name=_str_attr(element, "name"),
                exported=exported,
                permission=_str_attr(element, "permission"),
            ))


def _fill_native_libraries(
    analysis: Analysis, archive: zipfile.ZipFile, names: list[str]
) -> None:
    for name in names:
        if name.startswith("lib/") and name.endswith(".so"):
            parts = name.split("/")
            abi = parts[1] if len(parts) > 2 else ""
            try:
                size = archive.getinfo(name).file_size
            except KeyError:
                size = 0
            analysis.native_libraries.append(
                {"name": parts[-1], "abi": abi, "size": size, "path": name}
            )
    analysis.native_libraries.sort(key=lambda lib: str(lib["path"]))


def _scan_dex(
    analysis: Analysis, archive: zipfile.ZipFile, names: list[str]
) -> tuple[list[str], list[str]]:
    dex_names = sorted(
        name for name in names
        if re.fullmatch(r"classes\d*\.dex", name)
    )[:MAX_DEX_FILES]
    analysis.dex_count = len(dex_names)
    all_strings: list[str] = []
    all_types: list[str] = []
    scanned = 0
    for name in dex_names:
        data = _read_entry(archive, name)
        if data is None:
            continue
        scanned += len(data)
        if scanned > MAX_TOTAL_SCAN_BYTES:
            break
        try:
            strings = dex_strings(data)
            all_strings.extend(strings)
            all_types.extend(dex_type_names(data, strings))
        except DexError:
            continue
    return all_strings, all_types


def _scan_network(analysis: Analysis, strings: list[str]) -> None:
    urls: Counter[str] = Counter()
    domains: Counter[str] = Counter()
    ips: Counter[str] = Counter()
    for text in strings:
        if len(text) > 4096:
            continue
        for match in _URL_RE.findall(text):
            urls[match.rstrip(".,);]")] += 1
        # Bare domains only when the string *is* a host (optionally with a
        # port/path) or contains a URL. This avoids Java package chains
        # such as "javax.net.ssl" being reported as network endpoints.
        candidates = _DOMAIN_RE.findall(text)
        for match in candidates:
            domain = match.lower()
            bare_host = text.strip()
            in_url = "://" in text and domain in text.lower()
            # A bare host string must already be lowercase: "Dispatchers.IO"
            # is a Kotlin class name, not a domain.
            is_host_string = bare_host == bare_host.lower() and (
                bare_host == domain
                or bare_host.startswith(
                    (domain + "/", domain + ":", domain + "?")
                )
            )
            if not (in_url or is_host_string):
                continue
            if domain not in _BORING_DOMAINS and not domain.endswith(".xml"):
                domains[domain] += 1
        for match in _IP_RE.findall(text):
            host = match.split(":")[0]
            octets = [int(o) if o.isdigit() else -1 for o in host.split(".")]
            if len(octets) != 4 or not all(0 <= o <= 255 for o in octets):
                continue
            private = (
                octets[0] in (0, 10, 127, 255)
                or (octets[0] == 172 and 16 <= octets[1] <= 31)
                or (octets[0] == 192 and octets[1] == 168)
                or (octets[0] == 169 and octets[1] == 254)
                or (octets[0] == 100 and 64 <= octets[1] <= 127)
            )
            if not private:
                ips[match] += 1
    analysis.urls = [url for url, _ in urls.most_common(60)]
    analysis.domains = [d for d, _ in domains.most_common(80)]
    analysis.ips = [ip for ip, _ in ips.most_common(40)]


def _scan_trackers(analysis: Analysis, type_names: list[str]) -> None:
    dotted = [
        name[1:-1].replace("/", ".")
        for name in type_names
        if name.startswith("L") and name.endswith(";")
    ]
    found: dict[str, str] = {}
    for prefix, display, category in _TRACKERS:
        if any(cls.startswith(prefix) for cls in dotted):
            found[display] = category
    analysis.trackers = [
        {"name": name, "category": category}
        for name, category in sorted(found.items())
    ]


def _scan_indicators(analysis: Analysis, strings: list[str]) -> None:
    joined_sample = strings  # membership checks below are per-string
    for needle, title_en, title_fa, score in _SENSITIVE_INDICATORS:
        hits = sum(1 for text in joined_sample if needle in text)
        if hits:
            analysis.indicators.append({
                "id": needle,
                "title": {"en": title_en, "fa": title_fa},
                "score": score,
                "hits": hits,
            })
    analysis.indicators.sort(key=lambda item: -int(item["score"]))


def _brand_check(analysis: Analysis) -> None:
    matches = brand_registry.match_brands(analysis.label, analysis.package)
    analysis.brand_matches = [m.to_dict() for m in matches]


def _score(analysis: Analysis, type_names: list[str], names: list[str]) -> None:
    findings: list[Finding] = []
    permission_names = [str(p["name"]) for p in analysis.permissions]
    # Some capabilities are declared on components, not as uses-permission:
    # an accessibility or VPN service is the classic example.
    for component in analysis.components:
        if component.permission in (
            "android.permission.BIND_ACCESSIBILITY_SERVICE",
            "android.permission.BIND_VPN_SERVICE",
            "android.permission.BIND_NOTIFICATION_LISTENER_SERVICE",
            "android.permission.BIND_DEVICE_ADMIN",
        ) and component.permission not in permission_names:
            permission_names.append(component.permission)
    perms = PermissionSet(permission_names)

    # Context-aware calibration: only an official-package brand match
    # earns its category's expected-permission profile. A fake claiming
    # the brand (wrong package) gets no discount at all, and critical
    # capabilities are never excused (NEVER_EXCUSED).
    official = [
        m for m in analysis.brand_matches
        if m["package_matches_official"] is True
    ]
    expected: frozenset[str] = frozenset()
    for match in official:
        expected |= brand_registry.expected_permissions(
            str(match["category_en"])
        )
    expected -= NEVER_EXCUSED

    combo_findings, stories = combination_findings(perms, expected)
    findings.extend(combo_findings)
    analysis.stories = stories

    # Individual critical/high permissions not already covered by a combo.
    covered = {
        "READ_SMS", "RECEIVE_SMS", "BIND_ACCESSIBILITY_SERVICE",
        "SYSTEM_ALERT_WINDOW", "BIND_NOTIFICATION_LISTENER_SERVICE",
        "REQUEST_INSTALL_PACKAGES", "BIND_DEVICE_ADMIN",
    }
    expected_present: list[str] = []
    for perm in analysis.permissions:
        short = str(perm["short"])
        if short in expected and perm["risk"] in ("critical", "high"):
            expected_present.append(short)
            continue
        if perm["risk"] in ("critical", "high") and short not in covered:
            findings.append(Finding(
                f"perm-{short.lower()}", str(perm["risk"]),
                int(perm["score"]) // 2,
                f"Requests: {perm['title']['en']}",  # type: ignore[index]
                f"درخواست: {perm['title']['fa']}",  # type: ignore[index]
                str(perm["plain"]["en"]),  # type: ignore[index]
                str(perm["plain"]["fa"]),  # type: ignore[index]
                [str(perm["name"])],
            ))

    if expected_present and official:
        brand_en = str(official[0]["brand_en"])
        brand_fa = str(official[0]["brand_fa"])
        category_en = str(official[0]["category_en"])
        category_fa = str(official[0]["category_fa"])
        findings.append(Finding(
            "expected-permissions", "info", 0,
            f"Permissions expected for a {category_en} app",
            f"مجوزهای مورد انتظار برای برنامه {category_fa}",
            f"The package matches the official {brand_en} app, and "
            "these permissions are normal for what a "
            f"{category_en} app does, so they are not scored as danger. "
            "They are still listed in the Expert view; grant each one "
            "only if you use the feature that needs it.",
            f"پکیج با برنامه رسمی {brand_fa} یکی است و این مجوزها برای "
            f"کاری که یک برنامه {category_fa} می‌کند طبیعی‌اند، پس "
            "به‌عنوان خطر امتیاز نمی‌گیرند. در نمای تخصصی همچنان فهرست "
            "شده‌اند؛ هرکدام را فقط وقتی بدهید که از قابلیتش "
            "استفاده می‌کنید.",
            sorted(expected_present),
        ))

    # Fake-app check.
    for match in analysis.brand_matches:
        brand_en = str(match["brand_en"])
        brand_fa = str(match["brand_fa"])
        if match["package_matches_official"] is False:
            findings.append(Finding(
                "fake-app", "critical", 34,
                f"Claims to be {brand_en}, but is not the official app",
                f"ادعا می‌کند {brand_fa} است، اما برنامه رسمی نیست",
                f"The name suggests {brand_en}, yet the package "
                f"({analysis.package}) is not the official one "
                f"({', '.join(match['official_packages'])}). "  # type: ignore[arg-type]
                "Impersonation is the oldest trick in SMS scams.",
                f"نام برنامه {brand_fa} را تداعی می‌کند، اما پکیج آن "
                f"({analysis.package}) رسمی نیست. جعل هویت قدیمی‌ترین "
                "ترفند کلاهبرداری پیامکی است.",
                [analysis.package, analysis.label],
            ))
            analysis.stories.insert(0, DangerStory(
                "story-fake-app", "critical",
                [f"Looks like {brand_en}", "But the package is unofficial",
                 "You log in", "Credentials go to the scammer"],
                [f"شبیه {brand_fa} به نظر می‌رسد", "اما پکیج رسمی نیست",
                 "وارد حساب می‌شوید", "اطلاعات ورود به کلاهبردار می‌رسد"],
                "The impersonation pattern.",
                "الگوی جعل هویت برنامه.",
            ))
        elif match["package_matches_official"] is None:
            findings.append(Finding(
                "brand-unverified", "medium", 6,
                f"Uses the {brand_en} name; authenticity unverified",
                f"از نام {brand_fa} استفاده می‌کند؛ اصالتش تأیید نشده",
                "Our small registry does not know this brand's official "
                "package, so we cannot confirm or deny it is genuine. "
                "Download banking apps only from the official store page.",
                "رجیستری کوچک ما پکیج رسمی این برند را نمی‌شناسد، پس "
                "نمی‌توانیم اصالتش را تأیید یا رد کنیم. برنامه بانکی را "
                "فقط از صفحه رسمی مارکت بگیرید.",
                [analysis.package],
            ))
        else:
            findings.append(Finding(
                "brand-package-ok", "info", 0,
                f"Package matches the official {brand_en} app",
                f"پکیج با برنامه رسمی {brand_fa} یکی است",
                "The package name matches the official one. We do not have "
                "a verified signer fingerprint for this brand, so the "
                "signature itself is not confirmed here.",
                "نام پکیج با نسخه رسمی یکی است. اثر انگشت امضای تأییدشده‌ای "
                "برای این برند نداریم، پس خود امضا اینجا تأیید نمی‌شود.",
                [analysis.package],
            ))

    # Signing.
    schemes = analysis.signing.get("schemes", [])
    certificates = analysis.signing.get("certificates", [])
    if not schemes:
        findings.append(Finding(
            "unsigned", "critical", 20,
            "No signature found",
            "امضایی پیدا نشد",
            "Android normally refuses unsigned apps. A missing signature "
            "means the file was tampered with or built carelessly.",
            "اندروید معمولاً برنامه بدون امضا را قبول نمی‌کند؛ نبود امضا "
            "یعنی فایل دستکاری شده یا بی‌دقت ساخته شده است.",
            [],
        ))
    for cert in certificates:  # type: ignore[union-attr]
        if cert.get("debug_key"):
            findings.append(Finding(
                "debug-key", "high", 12,
                "Signed with the Android debug key",
                "با کلید دیباگ اندروید امضا شده",
                "The debug key is public and shared by every developer. "
                "Real releases are never signed with it; treat this as a "
                "test build or a repackaged app.",
                "کلید دیباگ عمومی و بین همه توسعه‌دهنده‌ها مشترک است؛ "
                "نسخه واقعی هرگز با آن امضا نمی‌شود. این فایل نسخه آزمایشی "
                "یا بازبسته‌بندی‌شده است.",
                [str(cert.get("subject", ""))],
            ))
        if cert.get("expired"):
            findings.append(Finding(
                "cert-expired", "medium", 5,
                "Signing certificate has expired",
                "گواهی امضا منقضی شده است",
                "An expired certificate suggests an old or abandoned build.",
                "گواهی منقضی نشانه نسخه قدیمی یا رهاشده است.",
                [str(cert.get("not_after", ""))],
            ))

    # Manifest flags.
    if analysis.flags.get("debuggable"):
        findings.append(Finding(
            "debuggable", "high", 12,
            "App is debuggable",
            "برنامه قابل دیباگ است",
            "Debuggable apps let anyone with USB access inspect and modify "
            "their data. Production releases must never ship like this.",
            "برنامه قابل دیباگ به هر کس با دسترسی USB اجازه بررسی و تغییر "
            "داده می‌دهد؛ نسخه نهایی نباید این‌طور منتشر شود.",
            ["android:debuggable=true"],
        ))
    if analysis.flags.get("test_only"):
        findings.append(Finding(
            "test-only", "medium", 5,
            "Marked as test-only",
            "به‌عنوان فقط آزمایشی علامت خورده",
            "testOnly builds are meant for testing, not for users.",
            "نسخه testOnly برای تست است، نه برای کاربر.",
            ["android:testOnly=true"],
        ))
    if analysis.flags.get("uses_cleartext_traffic"):
        findings.append(Finding(
            "cleartext", "medium", 6,
            "Allows unencrypted HTTP traffic",
            "ترافیک رمزنگاری‌نشده HTTP را اجازه می‌دهد",
            "Cleartext traffic can be read and modified on the network path.",
            "ترافیک رمزنگاری‌نشده در مسیر شبکه خوانده و تغییر داده می‌شود.",
            ["usesCleartextTraffic=true"],
        ))
    if analysis.flags.get("allow_backup") is True:
        findings.append(Finding(
            "allow-backup", "low", 2,
            "App data can be backed up via ADB",
            "داده برنامه از طریق ADB قابل پشتیبان‌گیری است",
            "allowBackup=true can expose app data to anyone with the "
            "unlocked phone and a computer.",
            "allowBackup=true می‌تواند داده برنامه را در اختیار کسی با "
            "گوشی باز و کامپیوتر بگذارد.",
            ["allowBackup=true"],
        ))
    if analysis.target_sdk is not None and analysis.target_sdk < 26:
        findings.append(Finding(
            "old-target-sdk", "medium", 6,
            f"Targets very old Android (API {analysis.target_sdk})",
            f"اندروید بسیار قدیمی را هدف گرفته (API {analysis.target_sdk})",
            "Old target SDKs bypass modern permission and privacy "
            "protections. Malware often targets old APIs on purpose.",
            "هدف گرفتن API قدیمی از محافظت‌های جدید مجوز و حریم خصوصی "
            "عبور می‌کند؛ بدافزارها اغلب عمداً همین کار را می‌کنند.",
            [f"targetSdkVersion={analysis.target_sdk}"],
        ))

    # Exported components without permission protection.
    exposed = [
        c for c in analysis.components
        if c.exported and not c.permission and c.kind in ("provider", "service")
    ]
    if exposed:
        findings.append(Finding(
            "exported-components", "medium", min(4 + len(exposed), 10),
            f"{len(exposed)} exported service/provider component(s) "
            "without permission protection",
            f"{len(exposed)} سرویس/ارائه‌دهنده صادرشده بدون محافظت مجوز",
            "Other apps can talk to these components. Sometimes intended, "
            "often an information leak.",
            "برنامه‌های دیگر می‌توانند با این اجزا صحبت کنند؛ گاهی عمدی "
            "است و اغلب نشت اطلاعات است.",
            [c.name for c in exposed[:6]],
        ))

    # Sensitive code indicators (capped contribution).
    indicator_score = min(
        sum(int(i["score"]) for i in analysis.indicators), 14
    )
    if indicator_score:
        top = analysis.indicators[:4]
        findings.append(Finding(
            "code-indicators", "medium", indicator_score,
            "Sensitive capabilities found in code",
            "قابلیت‌های حساس در کد پیدا شد",
            "Static indicators are hints, not proof of use: "
            + "; ".join(str(i["title"]["en"]) for i in top) + ".",  # type: ignore[index]
            "نشانه‌های ایستا سرنخ‌اند، نه اثبات استفاده: "
            + "؛ ".join(str(i["title"]["fa"]) for i in top) + ".",  # type: ignore[index]
            [str(i["id"]) for i in top],
        ))

    # Obfuscation / packing.
    class_names = [
        name[1:-1].rsplit("/", 1)[-1]
        for name in type_names
        if name.startswith("L") and name.endswith(";") and "$" not in name
    ]
    if len(class_names) >= 200:
        short_ratio = (
            sum(1 for name in class_names if len(name) <= 2) / len(class_names)
        )
        if short_ratio > 0.55:
            findings.append(Finding(
                "obfuscated", "low", 3,
                "Code is heavily obfuscated",
                "کد به‌شدت مبهم‌سازی شده است",
                f"{short_ratio:.0%} of class names are 1–2 characters. "
                "Obfuscation is normal for commercial apps, but it also "
                "limits what static analysis can see.",
                f"{short_ratio:.0%} نام کلاس‌ها یک یا دو حرفی‌اند. "
                "مبهم‌سازی برای برنامه تجاری طبیعی است، اما دید تحلیل "
                "ایستا را هم محدود می‌کند.",
                [],
            ))
    haystack = " ".join(names) + " " + " ".join(type_names)
    for signature, label in _PACKER_SIGNATURES:
        if signature in haystack:
            findings.append(Finding(
                f"packer-{signature}", "info", 0,
                f"Built with / protected by: {label}",
                f"ساخته یا محافظت‌شده با: {label}",
                "Technology fingerprint from file and class names.",
                "اثر انگشت فناوری از نام فایل‌ها و کلاس‌ها.",
                [signature],
            ))

    # Trackers.
    if len(analysis.trackers) >= 4:
        findings.append(Finding(
            "many-trackers", "low", 3,
            f"{len(analysis.trackers)} tracker/ad SDKs inside",
            f"{len(analysis.trackers)} SDK ردیاب/تبلیغاتی داخل برنامه",
            "Each SDK can collect data about you. The list is in the report.",
            "هر SDK می‌تواند درباره شما داده جمع کند؛ فهرست در گزارش است.",
            [str(t["name"]) for t in analysis.trackers[:8]],
        ))

    # Raw IP endpoints.
    if analysis.ips:
        findings.append(Finding(
            "raw-ips", "medium", 5,
            "Talks to raw IP addresses",
            "با آدرس IP خام صحبت می‌کند",
            "Hard-coded IP endpoints avoid domain reputation checks and "
            "are common in malware command-and-control.",
            "نقطه پایانی IP ثابت از بررسی اعتبار دامنه فرار می‌کند و در "
            "سرور فرمان بدافزار رایج است.",
            analysis.ips[:6],
        ))

    cap_data_permission_evidence(findings)
    severity_rank = {"critical": 0, "high": 1, "medium": 2, "low": 3, "info": 4}
    findings.sort(key=lambda f: (severity_rank[f.severity], -f.score))
    analysis.findings = findings
    analysis.score = min(sum(f.score for f in findings), 100)
    analysis.verdict = verdict_for_score(analysis.score)
