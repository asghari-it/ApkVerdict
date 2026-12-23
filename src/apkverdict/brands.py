"""Known-brand registry for the fake-app (impersonation) check.

Honesty rules, enforced in the wording of every finding:

* The registry is small and curated by hand. Absence from it proves nothing.
* When we know a brand's official package name and the APK claims the brand
  (in its label or package) but uses a different package, that is strong
  impersonation evidence.
* When the package matches, we still cannot prove the signer is genuine
  unless a fingerprint is registered — and we register none we have not
  verified ourselves. The report says exactly that.
"""

from __future__ import annotations

import re
from dataclasses import dataclass


@dataclass(frozen=True)
class Brand:
    name_en: str
    name_fa: str
    keywords: tuple[str, ...]  # matched against label + package, normalized
    official_packages: tuple[str, ...] = ()
    category_en: str = ""
    category_fa: str = ""


BRANDS: tuple[Brand, ...] = (
    # Iranian banks and payment apps (frequent SMS-scam impersonation targets)
    Brand("Bank Mellat", "بانک ملت", ("mellat", "ملت"), (), "bank", "بانک"),
    Brand("Bank Melli Iran", "بانک ملی ایران", ("bankmelli", "بانک ملی", "bmi"),
          (), "bank", "بانک"),
    Brand("Bank Saderat", "بانک صادرات", ("saderat", "صادرات"), (), "bank", "بانک"),
    Brand("Bank Tejarat", "بانک تجارت", ("tejarat", "تجارت"), (), "bank", "بانک"),
    Brand("Bank Sepah", "بانک سپه", ("sepah", "سپه"), (), "bank", "بانک"),
    Brand("Bank Pasargad", "بانک پاسارگاد", ("pasargad", "پاسارگاد"), (),
          "bank", "بانک"),
    Brand("Bank Parsian", "بانک پارسیان", ("parsian", "پارسیان"), (), "bank", "بانک"),
    Brand("Bank Ayandeh", "بانک آینده", ("ayandeh", "آینده"), (), "bank", "بانک"),
    Brand("Blu Bank", "بلوبانک", ("blubank", "بلوبانک", "بلو"), (), "bank", "بانک"),
    Brand("Asan Pardakht", "آسان پرداخت", ("asanpardakht", "آسان پرداخت"), (),
          "payment", "پرداخت"),
    Brand("Hamrah Card", "همراه کارت", ("hamrahcard", "همراه کارت"), (),
          "payment", "پرداخت"),
    Brand("724", "۷۲۴", ("724",), (), "payment", "پرداخت"),
    # Iranian platforms
    Brand("Snapp", "اسنپ", ("snapp", "اسنپ"), ("cab.snapp.passenger",),
          "ride hailing", "تاکسی اینترنتی"),
    Brand("Digikala", "دیجی‌کالا", ("digikala", "دیجی‌کالا", "دیجی کالا"),
          ("com.digikala",), "shopping", "فروشگاه"),
    Brand("Divar", "دیوار", ("divar", "دیوار"), ("ir.divar",),
          "classifieds", "آگهی"),
    Brand("Rubika", "روبیکا", ("rubika", "روبیکا"), ("app.rbmain.a",),
          "messenger", "پیام‌رسان"),
    Brand("Eitaa", "ایتا", ("eitaa", "ایتا"), ("ir.eitaa.messenger",),
          "messenger", "پیام‌رسان"),
    Brand("Bale", "بله", ("bale", "بله"), ("ir.nasim",), "messenger", "پیام‌رسان"),
    Brand("Myket", "مایکت", ("myket", "مایکت"), ("ir.mservices.market",),
          "app store", "مارکت"),
    Brand("Cafe Bazaar", "کافه بازار", ("cafebazaar", "کافه بازار", "bazaar"),
          ("com.farsitel.bazaar",), "app store", "مارکت"),
    Brand("Shad", "شاد", ("shad", "شاد"), (), "education", "آموزش"),
    Brand("Iran Post", "پست ایران", ("iranpost", "پست ایران", "پست"),
          (), "postal service", "پست"),
    Brand("Sahamyab / Sejam", "سجام", ("sejam", "سجام"), (), "finance", "مالی"),
    Brand("Edalat Saham", "سهام عدالت", ("edalat", "سهام عدالت"), (),
          "finance", "مالی"),
    Brand("Shaparak", "شاپرک", ("shaparak", "شاپرک"), (),
          "payment network", "شبکه پرداخت"),
    Brand("Sadad", "سداد", ("sadad", "سداد"), (), "payment", "پرداخت"),
    Brand("SEP", "پرداخت الکترونیک سامان", ("sep", "پرداخت الکترونیک سامان"),
          (), "payment", "پرداخت"),
    Brand("ZarinPal", "زرین‌پال", ("zarinpal", "زرین‌پال", "زرین پال"), (),
          "payment gateway", "درگاه پرداخت"),
    Brand("DigiPay", "دیجی‌پی", ("digipay", "دیجی‌پی", "دیجی پی"), (),
          "payment", "پرداخت"),
    Brand("SnappPay", "اسنپ‌پی", ("snapppay", "اسنپ‌پی"), (),
          "payment", "پرداخت"),
    Brand("Bank Shahr", "بانک شهر", ("bankshahr", "بانک شهر"), (),
          "bank", "بانک"),
    Brand("Bank Refah", "بانک رفاه", ("refah", "بانک رفاه"), (),
          "bank", "بانک"),
    Brand("Bank Keshavarzi", "بانک کشاورزی", ("keshavarzi", "بانک کشاورزی"),
          (), "bank", "بانک"),
    Brand("Bank Maskan", "بانک مسکن", ("maskan", "بانک مسکن"), (),
          "bank", "بانک"),
    Brand("Post Bank", "پست بانک", ("postbank", "پست بانک"), (),
          "bank", "بانک"),
    # Global brands
    Brand("Telegram", "تلگرام", ("telegram", "تلگرام"),
          ("org.telegram.messenger", "org.telegram.messenger.web"),
          "messenger", "پیام‌رسان"),
    Brand("WhatsApp", "واتس‌اپ", ("whatsapp", "واتساپ", "واتس‌اپ"),
          ("com.whatsapp", "com.whatsapp.w4b"), "messenger", "پیام‌رسان"),
    Brand("Instagram", "اینستاگرام", ("instagram", "اینستاگرام"),
          ("com.instagram.android",), "social", "شبکه اجتماعی"),
    Brand("Google Play", "گوگل‌پلی", ("googleplay", "گوگل پلی"),
          ("com.android.vending",), "app store", "مارکت"),
    Brand("Gmail", "جیمیل", ("gmail", "جیمیل"),
          ("com.google.android.gm",), "email", "ایمیل"),
    Brand("YouTube", "یوتیوب", ("youtube", "یوتیوب"),
          ("com.google.android.youtube",), "video", "ویدیو"),
    Brand("Binance", "بایننس", ("binance", "بایننس"),
          ("com.binance.dev",), "crypto exchange", "صرافی رمزارز"),
    Brand("Trust Wallet", "تراست ولت", ("trustwallet", "تراست ولت"),
          ("com.wallet.crypto.trustapp",), "crypto wallet", "کیف پول رمزارز"),
    Brand("MetaMask", "متامسک", ("metamask", "متامسک"),
          ("io.metamask",), "crypto wallet", "کیف پول رمزارز"),
)

# Permissions that are normal for a category, used ONLY when the package
# matches a known official brand package. A social app asking for the
# camera, microphone, photos, location and contacts is asking for what
# posts and stories need; scoring that as data harvesting is a false
# positive. Critical capabilities (SMS, accessibility, overlay,
# notification listener, device admin, installing packages) are never in
# any profile and are never excused by category — see rules.py.
_MEDIA = frozenset({
    "CAMERA", "RECORD_AUDIO", "READ_MEDIA_IMAGES", "READ_MEDIA_VIDEO",
    "READ_MEDIA_AUDIO", "READ_EXTERNAL_STORAGE", "WRITE_EXTERNAL_STORAGE",
})
_LOCATION = frozenset({"ACCESS_FINE_LOCATION", "ACCESS_COARSE_LOCATION"})
_NOTIFY = frozenset({"POST_NOTIFICATIONS"})

EXPECTED_PERMISSIONS: dict[str, frozenset[str]] = {
    "social": _MEDIA | _LOCATION | _NOTIFY | {"READ_CONTACTS"},
    "messenger": _MEDIA | _LOCATION | _NOTIFY | {"READ_CONTACTS"},
    "video": _MEDIA | _LOCATION | _NOTIFY,
    "email": _MEDIA | _NOTIFY | {"READ_CONTACTS", "READ_CALENDAR",
                                "WRITE_CALENDAR"},
    "ride hailing": _LOCATION | _NOTIFY | {
        "ACCESS_BACKGROUND_LOCATION", "CAMERA", "READ_CONTACTS",
    },
    "shopping": _MEDIA | _LOCATION | _NOTIFY,
    "classifieds": _MEDIA | _LOCATION | _NOTIFY | {"READ_CONTACTS"},
    "app store": _NOTIFY | {"QUERY_ALL_PACKAGES"},
    "bank": _NOTIFY | {"CAMERA", "ACCESS_COARSE_LOCATION",
                       "USE_BIOMETRIC", "USE_FINGERPRINT"},
    "payment": _NOTIFY | {"CAMERA", "ACCESS_COARSE_LOCATION",
                          "USE_BIOMETRIC", "USE_FINGERPRINT"},
    "payment network": _NOTIFY | {"CAMERA"},
    "payment gateway": _NOTIFY | {"CAMERA"},
    "finance": _NOTIFY | {"CAMERA", "USE_BIOMETRIC", "USE_FINGERPRINT"},
    "crypto exchange": _NOTIFY | {"CAMERA", "USE_BIOMETRIC",
                                  "USE_FINGERPRINT"},
    "crypto wallet": _NOTIFY | {"CAMERA", "USE_BIOMETRIC",
                                "USE_FINGERPRINT"},
    "education": _MEDIA | _NOTIFY,
    "postal service": _LOCATION | _NOTIFY | {"CAMERA"},
}


def expected_permissions(category_en: str) -> frozenset[str]:
    """Normal permissions for a brand category (empty if unprofiled)."""
    return EXPECTED_PERMISSIONS.get(category_en, frozenset())


def _normalize(text: str) -> str:
    text = text.lower()
    text = text.replace("ي", "ی").replace("ك", "ک").replace("‌", " ")
    return re.sub(r"[^a-z0-9\u0600-\u06FF]+", "", text)


@dataclass
class BrandMatch:
    brand: Brand
    matched_keyword: str
    package_matches_official: bool | None  # None = official package unknown

    def to_dict(self) -> dict[str, object]:
        return {
            "brand_en": self.brand.name_en,
            "brand_fa": self.brand.name_fa,
            "category_en": self.brand.category_en,
            "category_fa": self.brand.category_fa,
            "matched_keyword": self.matched_keyword,
            "official_packages": list(self.brand.official_packages),
            "package_matches_official": self.package_matches_official,
        }


def match_brands(label: str, package: str) -> list[BrandMatch]:
    """Find brands the APK appears to claim, by label or package name."""
    normalized_label = _normalize(label)
    package_segments = [
        _normalize(segment) for segment in package.lower().split(".")
    ]
    matches: list[BrandMatch] = []
    for brand in BRANDS:
        for keyword in brand.keywords:
            needle = _normalize(keyword)
            if not needle:
                continue
            # Label: substring match (labels are claims). Package: match a
            # whole segment, or a segment containing a long keyword, so
            # unrelated packages ("globalenergy" containing "bale") do not
            # false-positive.
            if len(needle) <= 4:
                tokens = set(re.split(r"\s+", label.lower()))
                hit = needle in tokens or needle in package_segments
            else:
                hit = needle in normalized_label or any(
                    needle in segment for segment in package_segments
                )
            if hit:
                if brand.official_packages:
                    matches_official = package in brand.official_packages
                else:
                    matches_official = None
                matches.append(BrandMatch(brand, keyword, matches_official))
                break
    return matches
