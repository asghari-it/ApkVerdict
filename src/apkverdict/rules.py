"""Risk rules: dangerous combinations, findings and the verdict score.

Scoring is deliberately transparent: every point in the final score comes
from a named finding the user can read. There is no black-box model.
"""

from __future__ import annotations

from dataclasses import dataclass, field


@dataclass
class Finding:
    id: str
    severity: str  # critical | high | medium | low | info
    score: int
    title_en: str
    title_fa: str
    detail_en: str
    detail_fa: str
    evidence: list[str] = field(default_factory=list)

    def to_dict(self) -> dict[str, object]:
        return {
            "id": self.id,
            "severity": self.severity,
            "score": self.score,
            "title": {"en": self.title_en, "fa": self.title_fa},
            "detail": {"en": self.detail_en, "fa": self.detail_fa},
            "evidence": self.evidence,
        }


@dataclass
class DangerStory:
    """A visual chain: capability -> abuse -> exfiltration."""

    id: str
    severity: str
    steps_en: list[str]
    steps_fa: list[str]
    caption_en: str
    caption_fa: str

    def to_dict(self) -> dict[str, object]:
        return {
            "id": self.id,
            "severity": self.severity,
            "steps": {"en": self.steps_en, "fa": self.steps_fa},
            "caption": {"en": self.caption_en, "fa": self.caption_fa},
        }


def _short(permission: str) -> str:
    return permission.rsplit(".", 1)[-1]


class PermissionSet:
    def __init__(self, permissions: list[str]) -> None:
        self.full = set(permissions)
        self.short = {_short(p) for p in permissions}

    def has(self, *names: str) -> bool:
        return any(name in self.short for name in names)

    def has_all(self, *names: str) -> bool:
        return all(name in self.short for name in names)


# Capabilities that category context can never excuse. Even an official
# social app has no business reading SMS or controlling accessibility.
NEVER_EXCUSED = frozenset({
    "READ_SMS", "RECEIVE_SMS", "SEND_SMS", "BIND_ACCESSIBILITY_SERVICE",
    "SYSTEM_ALERT_WINDOW", "BIND_NOTIFICATION_LISTENER_SERVICE",
    "BIND_DEVICE_ADMIN", "REQUEST_INSTALL_PACKAGES",
})

# Data permissions whose *permission-only* evidence is capped (see
# cap_data_permission_evidence): heavy data access alone, with no critical
# combination, means "be careful", not "do not install".
DATA_PERMISSIONS = frozenset({
    "READ_CONTACTS", "READ_CALL_LOG", "ACCESS_FINE_LOCATION",
    "ACCESS_COARSE_LOCATION", "ACCESS_BACKGROUND_LOCATION",
    "RECORD_AUDIO", "CAMERA", "READ_MEDIA_IMAGES", "READ_MEDIA_VIDEO",
    "READ_MEDIA_AUDIO", "READ_EXTERNAL_STORAGE", "WRITE_EXTERNAL_STORAGE",
})
DATA_EVIDENCE_CAP = 28


def combination_findings(
    perms: PermissionSet,
    expected: frozenset[str] = frozenset(),
) -> tuple[list[Finding], list[DangerStory]]:
    """Dangerous-combination findings.

    ``expected`` holds permissions normal for this app's verified category
    (official package match only — the caller enforces that). Expected
    data permissions do not count toward the harvesting combination.
    Critical combinations ignore ``expected`` entirely.
    """
    expected = expected - NEVER_EXCUSED
    findings: list[Finding] = []
    stories: list[DangerStory] = []
    internet = perms.has("INTERNET")

    if perms.has("READ_SMS", "RECEIVE_SMS") and internet:
        findings.append(Finding(
            "combo-sms-internet", "critical", 24,
            "Can read your SMS and send data online",
            "می‌تواند پیامک شما را بخواند و آنلاین بفرستد",
            "This is the exact combination used to steal bank one-time codes: "
            "read the code from SMS, then send it to a server.",
            "این دقیقاً ترکیب دزدیدن کد تأیید بانکی است: خواندن کد از پیامک "
            "و فرستادن آن به یک سرور.",
            ["READ_SMS/RECEIVE_SMS", "INTERNET"],
        ))
        stories.append(DangerStory(
            "story-otp-theft", "critical",
            ["SMS arrives", "App reads the bank code", "Internet",
             "Code sent to an unknown server"],
            ["پیامک می‌رسد", "برنامه کد بانکی را می‌خواند", "اینترنت",
             "کد به سرور ناشناس فرستاده می‌شود"],
            "How one-time-code theft works with these permissions.",
            "دزدیدن کد تأیید با این مجوزها این‌طور انجام می‌شود.",
        ))

    if perms.has("BIND_ACCESSIBILITY_SERVICE"):
        findings.append(Finding(
            "combo-accessibility", "critical", 26,
            "Accessibility control requested",
            "کنترل دسترسی‌پذیری درخواست شده",
            "Accessibility can watch every screen and tap for you. Legitimate "
            "uses exist (screen readers, automation), but it is also the core "
            "of modern banking malware. Only grant it to apps you fully trust.",
            "دسترسی‌پذیری می‌تواند همه صفحه‌ها را ببیند و به‌جای شما بزند. "
            "کاربرد قانونی دارد، ولی هسته بدافزارهای بانکی مدرن هم هست. "
            "فقط به برنامه‌ای بدهید که کاملاً به آن اعتماد دارید.",
            ["BIND_ACCESSIBILITY_SERVICE"],
        ))
        stories.append(DangerStory(
            "story-accessibility", "critical",
            ["You open your bank app", "This app watches the screen",
             "It reads your balance and codes", "It can tap and confirm for you"],
            ["برنامه بانک را باز می‌کنید", "این برنامه صفحه را می‌بیند",
             "موجودی و کدها را می‌خواند", "می‌تواند به‌جای شما بزند و تأیید کند"],
            "What accessibility control makes possible.",
            "کنترل دسترسی‌پذیری چه چیزی را ممکن می‌کند.",
        ))

    if perms.has("SYSTEM_ALERT_WINDOW") and perms.has(
        "READ_SMS", "RECEIVE_SMS", "BIND_ACCESSIBILITY_SERVICE", "QUERY_ALL_PACKAGES"
    ):
        findings.append(Finding(
            "combo-overlay", "critical", 18,
            "Can draw fake screens over other apps",
            "می‌تواند صفحه جعلی روی برنامه‌های دیگر بکشد",
            "Drawing over other apps plus data access enables fake bank "
            "login screens that harvest passwords.",
            "نمایش روی برنامه‌های دیگر کنار دسترسی به داده، صفحه ورود "
            "جعلی بانکی برای دزدیدن رمز را ممکن می‌کند.",
            ["SYSTEM_ALERT_WINDOW"],
        ))
        stories.append(DangerStory(
            "story-overlay", "critical",
            ["You open your real bank app", "A fake login screen appears on top",
             "You type your password", "Password goes to the attacker"],
            ["برنامه واقعی بانک را باز می‌کنید", "صفحه ورود جعلی رویش می‌آید",
             "رمز را وارد می‌کنید", "رمز به دست مهاجم می‌رسد"],
            "The overlay phishing pattern.",
            "الگوی فیشینگ با صفحه رویی.",
        ))

    if perms.has("BIND_NOTIFICATION_LISTENER_SERVICE") and internet:
        findings.append(Finding(
            "combo-notifications", "critical", 20,
            "Reads all notifications and goes online",
            "همه اعلان‌ها را می‌خواند و آنلاین است",
            "Notification access reveals bank alerts and login codes even "
            "without SMS permission; internet lets it send them away.",
            "دسترسی به اعلان‌ها هشدار بانکی و کد ورود را حتی بدون مجوز "
            "پیامک نشان می‌دهد و اینترنت امکان فرستادنشان را می‌دهد.",
            ["BIND_NOTIFICATION_LISTENER_SERVICE", "INTERNET"],
        ))

    if perms.has("BIND_VPN_SERVICE"):
        findings.append(Finding(
            "combo-vpn", "medium", 4,
            "Can route your network traffic (VPN service)",
            "می‌تواند ترافیک شبکه شما را مسیریابی کند (سرویس VPN)",
            "A VPN service can see and redirect network traffic. That is "
            "the whole point of a VPN or DNS app — and a serious power in "
            "any other kind of app.",
            "سرویس VPN می‌تواند ترافیک شبکه را ببیند و منحرف کند. برای "
            "برنامه VPN یا DNS هدف اصلی همین است و در هر برنامه دیگری "
            "قدرت خطرناکی است.",
            ["BIND_VPN_SERVICE"],
        ))

    if perms.has("REQUEST_INSTALL_PACKAGES"):
        findings.append(Finding(
            "combo-installer", "high", 14,
            "Can install other apps",
            "می‌تواند برنامه‌های دیگر نصب کند",
            "An app that installs more apps can deliver a second, worse "
            "payload after you trust the first one.",
            "برنامه‌ای که برنامه دیگر نصب می‌کند می‌تواند بعد از اعتماد "
            "شما، بدافزار دوم و بدتری بیاورد.",
            ["REQUEST_INSTALL_PACKAGES"],
        ))

    if perms.has("BIND_DEVICE_ADMIN"):
        findings.append(Finding(
            "combo-device-admin", "high", 14,
            "Device administrator requested",
            "مدیر دستگاه درخواست شده",
            "Device admin can lock the phone and resist uninstalling. "
            "Ransomware uses exactly this.",
            "مدیر دستگاه می‌تواند گوشی را قفل کند و جلوی حذف خودش را "
            "بگیرد؛ باج‌افزار دقیقاً از همین استفاده می‌کند.",
            ["BIND_DEVICE_ADMIN"],
        ))

    data_perms = [
        name for name in (
            "READ_CONTACTS", "READ_CALL_LOG", "ACCESS_FINE_LOCATION",
            "RECORD_AUDIO", "CAMERA", "READ_MEDIA_IMAGES",
        ) if perms.has(name) and name not in expected
    ]
    if len(data_perms) >= 3 and internet:
        findings.append(Finding(
            "combo-data-harvest", "high", 12,
            "Collects lots of personal data and goes online",
            "داده شخصی زیادی جمع می‌کند و آنلاین است",
            "Contacts, location, microphone, camera and photos together, "
            "plus internet, is a data-harvesting profile. Ask why one app "
            "needs all of it.",
            "مخاطب، موقعیت، میکروفون، دوربین و عکس با هم و کنار اینترنت، "
            "پروفایل جمع‌آوری داده است. بپرسید یک برنامه چرا همه را می‌خواهد.",
            data_perms + ["INTERNET"],
        ))
        stories.append(DangerStory(
            "story-harvest", "high",
            ["Contacts + location + photos", "Collected quietly",
             "Internet", "Sold or leaked profile of your life"],
            ["مخاطب + موقعیت + عکس", "بی‌سروصدا جمع می‌شود",
             "اینترنت", "پروفایل زندگی شما فروخته یا لو می‌رود"],
            "The data-harvesting pattern.",
            "الگوی جمع‌آوری و فروش داده.",
        ))

    if (perms.has("ACCESS_BACKGROUND_LOCATION") and internet
            and "ACCESS_BACKGROUND_LOCATION" not in expected):
        findings.append(Finding(
            "combo-bg-location", "high", 10,
            "Tracks location in the background",
            "موقعیت را در پس‌زمینه دنبال می‌کند",
            "Background location plus internet can build a continuous map "
            "of where you live, work and travel.",
            "موقعیت پس‌زمینه کنار اینترنت می‌تواند نقشه پیوسته‌ای از "
            "خانه، محل کار و سفرهای شما بسازد.",
            ["ACCESS_BACKGROUND_LOCATION", "INTERNET"],
        ))

    if perms.has("QUERY_ALL_PACKAGES") and perms.has(
        "READ_SMS", "RECEIVE_SMS", "SYSTEM_ALERT_WINDOW",
        "BIND_ACCESSIBILITY_SERVICE",
    ):
        findings.append(Finding(
            "combo-targeting", "high", 10,
            "Can see your banking apps and act on them",
            "برنامه‌های بانکی شما را می‌بیند و روی آن‌ها عمل می‌کند",
            "Listing all installed apps helps malware wait until you open "
            "a specific bank app, then strike.",
            "دیدن همه برنامه‌ها به بدافزار کمک می‌کند صبر کند تا برنامه "
            "بانک خاصی را باز کنید و همان‌جا حمله کند.",
            ["QUERY_ALL_PACKAGES"],
        ))

    if perms.has("SEND_SMS") and perms.has("READ_CONTACTS"):
        findings.append(Finding(
            "combo-sms-worm", "high", 10,
            "Can message all your contacts",
            "می‌تواند به همه مخاطب‌هایتان پیام بدهد",
            "Reading contacts plus sending SMS is how scam links spread "
            "from a trusted number.",
            "خواندن مخاطب کنار ارسال پیامک راه پخش لینک کلاهبرداری از "
            "شماره مورد اعتماد است.",
            ["SEND_SMS", "READ_CONTACTS"],
        ))

    if perms.has("RECEIVE_BOOT_COMPLETED") and perms.has(
        "REQUEST_IGNORE_BATTERY_OPTIMIZATIONS"
    ):
        findings.append(Finding(
            "combo-persistence", "medium", 6,
            "Built to keep running forever",
            "برای همیشه روشن ماندن ساخته شده",
            "Starting at boot and ignoring battery limits is a persistence "
            "pattern. Some apps need it; many abusers want it.",
            "شروع هنگام روشن شدن و نادیده گرفتن محدودیت باتری الگوی "
            "ماندگاری است؛ بعضی برنامه‌ها لازمش دارند و خیلی از سوءاستفاده‌گرها "
            "می‌خواهندش.",
            ["RECEIVE_BOOT_COMPLETED", "REQUEST_IGNORE_BATTERY_OPTIMIZATIONS"],
        ))

    return findings, stories


def cap_data_permission_evidence(findings: list[Finding]) -> None:
    """Cap permission-only data evidence at DATA_EVIDENCE_CAP points.

    An unknown app asking for contacts, location, microphone and camera
    deserves "be careful" — but permissions alone, with no critical
    combination, impersonation or other evidence, must not reach
    "do not install". Other evidence still stacks on top of the cap.
    The reduction is applied to the largest data findings first and
    disclosed with an info finding, keeping scoring transparent.
    """
    def is_data(finding: Finding) -> bool:
        if finding.id in ("combo-data-harvest", "combo-bg-location"):
            return True
        return finding.id.startswith("perm-") and (
            finding.id[5:].upper() in DATA_PERMISSIONS
        )

    data = [f for f in findings if is_data(f) and f.score > 0]
    total = sum(f.score for f in data)
    if total <= DATA_EVIDENCE_CAP:
        return
    # Scale proportionally so every finding keeps a meaningful share
    # instead of the largest ones being zeroed out.
    scaled = [f.score * DATA_EVIDENCE_CAP // total for f in data]
    remainder = DATA_EVIDENCE_CAP - sum(scaled)
    order = sorted(range(len(data)), key=lambda i: -data[i].score)
    for index in order[:remainder]:
        scaled[index] += 1
    for finding, score in zip(data, scaled, strict=True):
        finding.score = score
    findings.append(Finding(
        "permission-evidence-cap", "info", 0,
        "Permission-only evidence capped",
        "شواهد صرفاً مجوزی سقف دارد",
        "Heavy data permissions alone, without a critical combination "
        "or other evidence, are capped so they mean \"be careful\" "
        "rather than \"do not install\". Other evidence still stacks.",
        "مجوزهای سنگین داده به‌تنهایی، بدون ترکیب بحرانی یا شواهد "
        "دیگر، سقف دارند تا معنایشان «مراقب باش» باشد نه «نصبش نکن». "
        "شواهد دیگر همچنان روی آن جمع می‌شود.",
        [],
    ))


def verdict_for_score(score: int) -> str:
    """Map the transparent score to an honest verdict band."""
    if score >= 40:
        return "high"
    if score >= 20:
        return "suspicious"
    return "low"


VERDICT_TEXT = {
    "high": {
        "en": "Do not install",
        "fa": "نصبش نکن",
        "sub_en": "Strong danger signs were found. Static analysis cannot "
                  "prove an app is malware, but this file has earned distrust.",
        "sub_fa": "نشانه‌های خطر قوی پیدا شد. تحلیل ایستا نمی‌تواند ثابت کند "
                  "برنامه بدافزار است، اما این فایل اعتماد را از دست داده است.",
    },
    "suspicious": {
        "en": "Be careful",
        "fa": "مراقب باش",
        "sub_en": "Some risky capabilities were found. Install only if you "
                  "know exactly why this app needs them and trust its source.",
        "sub_fa": "قابلیت‌های پرخطری پیدا شد. فقط وقتی نصب کنید که دقیقاً "
                  "بدانید چرا لازم‌اند و به منبعش اعتماد دارید.",
    },
    "low": {
        "en": "No strong danger signs",
        "fa": "نشانه خطر قوی دیده نشد",
        "sub_en": "Nothing alarming was found in what static analysis can "
                  "see. That is not a guarantee of safety.",
        "sub_fa": "در آنچه تحلیل ایستا می‌بیند چیز نگران‌کننده‌ای پیدا نشد؛ "
                  "این تضمین امنیت نیست.",
    },
}
