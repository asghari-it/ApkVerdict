"""Unit and integration tests for ApkVerdict."""

from __future__ import annotations

import io
import json
import os
import sys
import threading
import unittest
import urllib.request
import zipfile
from http.server import ThreadingHTTPServer
from pathlib import Path

sys.path.insert(0, str(Path(__file__).parent))
sys.path.insert(0, str(Path(__file__).parent.parent / "src"))

from helpers import build_apk, build_axml  # noqa: E402

from apkverdict import analyze_bytes, compare  # noqa: E402
from apkverdict.analyzer import AnalysisError  # noqa: E402
from apkverdict.axml import AxmlError, parse_axml  # noqa: E402
from apkverdict.brands import match_brands  # noqa: E402
from apkverdict.permissions import describe_permission  # noqa: E402
from apkverdict.report import render_card, render_html  # noqa: E402
from apkverdict.server import _Handler, _parse_multipart  # noqa: E402

SMS = "android.permission.READ_SMS"
INTERNET = "android.permission.INTERNET"


class TestAxml(unittest.TestCase):
    def test_round_trip(self) -> None:
        data = build_axml((
            "manifest", {"package": "com.x", "versionCode": 7},
            [("application", {"label": "برنامه", "debuggable": True}, [])],
        ))
        root = parse_axml(data)
        self.assertEqual(root.attr("package"), "com.x")
        self.assertEqual(root.attr("versionCode"), 7)
        app = root.find_all("application")[0]
        self.assertEqual(app.attr("label"), "برنامه")
        self.assertIs(app.attr("debuggable"), True)

    def test_garbage_rejected(self) -> None:
        with self.assertRaises(AxmlError):
            parse_axml(b"\x00\x01\x02\x03garbage")
        with self.assertRaises(AxmlError):
            parse_axml(b"")

    def test_truncated_rejected(self) -> None:
        data = build_apk()
        with self.assertRaises(AnalysisError):
            analyze_bytes(data[: len(data) // 2], "truncated.apk")


class TestAnalysis(unittest.TestCase):
    def test_benign_app_low_score(self) -> None:
        analysis = analyze_bytes(
            build_apk(permissions=[INTERNET]), "benign.apk"
        )
        self.assertEqual(analysis.package, "com.example.app")
        self.assertEqual(analysis.label, "Example")
        # Unsigned synthetic APK is the only serious finding.
        ids = {f.id for f in analysis.findings}
        self.assertIn("unsigned", ids)
        self.assertNotIn("combo-sms-internet", ids)

    def test_sms_combo_and_story(self) -> None:
        analysis = analyze_bytes(
            build_apk(permissions=[SMS, INTERNET]), "sms.apk"
        )
        ids = {f.id for f in analysis.findings}
        self.assertIn("combo-sms-internet", ids)
        self.assertTrue(any(s.id == "story-otp-theft" for s in analysis.stories))
        self.assertIn(analysis.verdict, ("suspicious", "high"))

    def test_fake_telegram(self) -> None:
        analysis = analyze_bytes(
            build_apk(package="com.fake.telegram", label="Telegram",
                      permissions=[SMS, INTERNET]),
            "fake.apk",
        )
        ids = {f.id for f in analysis.findings}
        self.assertIn("fake-app", ids)
        self.assertEqual(analysis.verdict, "high")
        self.assertTrue(
            any(s.id == "story-fake-app" for s in analysis.stories)
        )

    def test_official_package_not_fake(self) -> None:
        matches = match_brands("Telegram", "org.telegram.messenger")
        self.assertTrue(matches)
        self.assertIs(matches[0].package_matches_official, True)

    def test_unknown_brand_package_unverified(self) -> None:
        matches = match_brands("بانک ملت", "com.example.mellatclone")
        self.assertTrue(matches)
        self.assertIsNone(matches[0].package_matches_official)

    def test_not_an_apk(self) -> None:
        with self.assertRaises(AnalysisError):
            analyze_bytes(b"hello world, not a zip", "x.apk")

    def test_zip_without_manifest(self) -> None:
        buffer = io.BytesIO()
        with zipfile.ZipFile(buffer, "w") as archive:
            archive.writestr("readme.txt", "hi")
        with self.assertRaises(AnalysisError):
            analyze_bytes(buffer.getvalue(), "renamed.apk")

    def test_huge_string_does_not_crash(self) -> None:
        analysis = analyze_bytes(
            build_apk(dex_strings=["A" * 200_000, "https://evil.example.com/x"]),
            "huge.apk",
        )
        self.assertIn("evil.example.com", analysis.domains)

    def test_private_ip_not_flagged(self) -> None:
        analysis = analyze_bytes(
            build_apk(dex_strings=["10.0.0.2", "192.168.1.1"]), "lan.apk"
        )
        self.assertEqual(analysis.ips, [])

    def test_public_ip_flagged(self) -> None:
        analysis = analyze_bytes(
            build_apk(dex_strings=["http://203.0.113.9:8080/beacon"]),
            "c2.apk",
        )
        self.assertTrue(analysis.ips)
        self.assertIn("raw-ips", {f.id for f in analysis.findings})

    def test_tracker_detection(self) -> None:
        analysis = analyze_bytes(
            build_apk(type_names=[
                "Lcom/google/android/gms/ads/AdView;",
                "Lcom/appsflyer/AppsFlyerLib;",
                "Lcom/example/Main;",
            ]),
            "trackers.apk",
        )
        names = {t["name"] for t in analysis.trackers}
        self.assertIn("Google AdMob", names)
        self.assertIn("AppsFlyer", names)

    def test_debuggable_flagged(self) -> None:
        analysis = analyze_bytes(build_apk(debuggable=True), "debug.apk")
        self.assertIn("debuggable", {f.id for f in analysis.findings})

    def test_permission_catalog_bilingual(self) -> None:
        info = describe_permission(SMS)
        self.assertEqual(info.risk, "critical")
        self.assertTrue(info.plain_en and info.plain_fa)
        unknown = describe_permission("com.example.WEIRD")
        self.assertEqual(unknown.risk, "medium")


def _perm(name: str) -> str:
    return f"android.permission.{name}"


INSTAGRAM_PERMISSIONS = [
    _perm(name) for name in (
        "INTERNET", "ACCESS_NETWORK_STATE", "CAMERA", "RECORD_AUDIO",
        "READ_MEDIA_IMAGES", "READ_MEDIA_VIDEO", "ACCESS_FINE_LOCATION",
        "ACCESS_COARSE_LOCATION", "READ_CONTACTS", "POST_NOTIFICATIONS",
        "VIBRATE", "WAKE_LOCK",
    )
]


class TestContextCalibration(unittest.TestCase):
    """Legitimate context is respected; impersonation is not."""

    def test_official_instagram_permissions_not_danger(self) -> None:
        analysis = analyze_bytes(
            build_apk(package="com.instagram.android", label="Instagram",
                      permissions=INSTAGRAM_PERMISSIONS, signed=True),
            "instagram.apk",
        )
        ids = {f.id for f in analysis.findings}
        self.assertEqual(analysis.verdict, "low")
        self.assertNotIn("combo-data-harvest", ids)
        self.assertIn("expected-permissions", ids)
        self.assertFalse(any(i.startswith("perm-") for i in ids))
        # Still transparent: permissions remain listed for Expert view.
        shorts = {str(p["short"]) for p in analysis.permissions}
        self.assertIn("CAMERA", shorts)
        self.assertIn("READ_CONTACTS", shorts)

    def test_official_instagram_critical_combo_never_excused(self) -> None:
        analysis = analyze_bytes(
            build_apk(package="com.instagram.android", label="Instagram",
                      permissions=INSTAGRAM_PERMISSIONS + [
                          _perm("READ_SMS"),
                          _perm("SYSTEM_ALERT_WINDOW"),
                      ], signed=True),
            "instagram-sms.apk",
        )
        ids = {f.id for f in analysis.findings}
        self.assertIn("combo-sms-internet", ids)
        self.assertIn("combo-overlay", ids)
        self.assertEqual(analysis.verdict, "high")

    def test_fake_instagram_gets_no_discount(self) -> None:
        analysis = analyze_bytes(
            build_apk(package="com.fake.instagram", label="Instagram",
                      permissions=INSTAGRAM_PERMISSIONS + [
                          _perm("READ_SMS"),
                          _perm("SYSTEM_ALERT_WINDOW"),
                      ], signed=True),
            "fake-instagram.apk",
        )
        ids = {f.id for f in analysis.findings}
        self.assertIn("fake-app", ids)
        self.assertIn("combo-sms-internet", ids)
        self.assertIn("combo-overlay", ids)
        self.assertNotIn("expected-permissions", ids)
        self.assertEqual(analysis.verdict, "high")

    def test_unknown_heavy_permissions_suspicious_not_high(self) -> None:
        analysis = analyze_bytes(
            build_apk(package="com.example.flashlight", label="Flashlight",
                      permissions=[
                          _perm("INTERNET"), _perm("READ_CONTACTS"),
                          _perm("ACCESS_FINE_LOCATION"),
                          _perm("RECORD_AUDIO"), _perm("CAMERA"),
                          _perm("ACCESS_BACKGROUND_LOCATION"),
                      ], signed=True),
            "flashlight.apk",
        )
        self.assertEqual(analysis.verdict, "suspicious")
        self.assertLess(analysis.score, 40)


class TestCompareAndReport(unittest.TestCase):
    def test_compare_added_permission(self) -> None:
        old = analyze_bytes(build_apk(permissions=[INTERNET]), "old.apk")
        new = analyze_bytes(
            build_apk(permissions=[INTERNET, SMS], version_name="2.0",
                      version_code=2),
            "new.apk",
        )
        result = compare(old, new)
        self.assertIn(SMS, result["permissions_added"])
        self.assertGreater(result["score_delta"], 0)
        self.assertTrue(result["same_package"])

    def test_html_report_bilingual(self) -> None:
        analysis = analyze_bytes(
            build_apk(permissions=[SMS, INTERNET]), "sms.apk"
        )
        en = render_html(analysis, "en")
        fa = render_html(analysis, "fa")
        self.assertIn('dir="ltr"', en)
        self.assertIn('dir="rtl"', fa)
        self.assertIn("نصبش نکن", fa + en)  # verdict or subtitle present
        self.assertNotIn("<script", en)

    def test_report_simple_and_expert_layers(self) -> None:
        analysis = analyze_bytes(
            build_apk(package="com.fake.telegram", label="Telegram",
                      permissions=[SMS, INTERNET,
                                   "android.permission.SYSTEM_ALERT_WINDOW"]),
            "fake.apk",
        )
        en = render_html(analysis, "en")
        fa = render_html(analysis, "fa")
        for marker in ("Simple", "Expert", "The three things that matter most",
                       "Danger stories", "What to do next",
                       "Fake-app warning", "gauge-fill", "Raw analysis JSON"):
            self.assertIn(marker, en)
        for marker in ("ساده", "تخصصی", "داستان‌های خطر", "حالا چه کار کنید",
                       "هشدار برنامه جعلی"):
            self.assertIn(marker, fa)
        self.assertNotIn("<script", en + fa)

    def test_card(self) -> None:
        analysis = analyze_bytes(build_apk(), "x.apk")
        card = render_card(analysis, "fa")
        self.assertIn("APKVERDICT", card)
        self.assertIn('dir="rtl"', card)

    def test_json_serializable(self) -> None:
        analysis = analyze_bytes(build_apk(permissions=[SMS]), "x.apk")
        payload = json.dumps(analysis.to_dict(), ensure_ascii=False)
        self.assertIn("verdict", payload)


class TestServer(unittest.TestCase):
    def test_multipart_parser(self) -> None:
        body = (
            b"--BOUNDARY\r\n"
            b'Content-Disposition: form-data; name="apk"; filename="a.apk"\r\n'
            b"Content-Type: application/octet-stream\r\n\r\n"
            b"PK\x03\x04fake\r\n"
            b"--BOUNDARY--\r\n"
        )
        fields = _parse_multipart(body, "multipart/form-data; boundary=BOUNDARY")
        self.assertEqual(fields["apk"][0], "a.apk")
        self.assertTrue(fields["apk"][1].startswith(b"PK"))

    def test_http_endpoints(self) -> None:
        server = ThreadingHTTPServer(("127.0.0.1", 0), _Handler)
        thread = threading.Thread(target=server.serve_forever, daemon=True)
        thread.start()
        try:
            port = server.server_address[1]
            with urllib.request.urlopen(
                f"http://127.0.0.1:{port}/api/health", timeout=5
            ) as response:
                health = json.loads(response.read())
            self.assertTrue(health["ok"])

            apk = build_apk(permissions=[SMS, INTERNET])
            boundary = "----apkverdicttest"
            body = (
                f"--{boundary}\r\n"
                'Content-Disposition: form-data; name="apk"; '
                'filename="sms.apk"\r\n'
                "Content-Type: application/octet-stream\r\n\r\n"
            ).encode() + apk + f"\r\n--{boundary}--\r\n".encode()
            request = urllib.request.Request(
                f"http://127.0.0.1:{port}/api/analyze",
                data=body,
                headers={
                    "Content-Type": f"multipart/form-data; boundary={boundary}"
                },
                method="POST",
            )
            with urllib.request.urlopen(request, timeout=10) as response:
                payload = json.loads(response.read())
            self.assertEqual(payload["app"]["package"], "com.example.app")
            self.assertIn(payload["verdict"]["band"], ("suspicious", "high"))

            with urllib.request.urlopen(
                f"http://127.0.0.1:{port}/", timeout=5
            ) as response:
                page = response.read().decode("utf-8")
            self.assertIn("ApkVerdict", page)
        finally:
            server.shutdown()
            server.server_close()


@unittest.skipUnless(
    os.environ.get("APKVERDICT_REAL_APK"),
    "set APKVERDICT_REAL_APK to a real .apk path to run",
)
class TestRealApk(unittest.TestCase):
    def test_real_apk(self) -> None:
        from apkverdict import analyze_file

        analysis = analyze_file(os.environ["APKVERDICT_REAL_APK"])
        self.assertTrue(analysis.package)
        self.assertTrue(analysis.signing.get("certificates"))


if __name__ == "__main__":
    unittest.main()
