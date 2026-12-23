"""Local web server for ApkVerdict.

Binds to 127.0.0.1 only. The APK is posted from the user's own browser to
the user's own computer, analyzed in memory, and never written to disk or
sent anywhere. No telemetry, no accounts, no external requests.
"""

from __future__ import annotations

import json
import mimetypes
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path

from . import ai as ai_layer
from .analyzer import MAX_APK_BYTES, AnalysisError, analyze_bytes
from .compare import compare
from .report import render_card, render_html

WEB_DIR = Path(__file__).parent / "web"
_MAX_BODY = MAX_APK_BYTES + 1024 * 1024


def _parse_multipart(body: bytes, content_type: str) -> dict[str, tuple[str, bytes]]:
    """Minimal multipart/form-data parser returning {field: (filename, data)}."""
    boundary = None
    for part in content_type.split(";"):
        part = part.strip()
        if part.startswith("boundary="):
            boundary = part[len("boundary="):].strip('"')
    if not boundary:
        raise AnalysisError(
            "Upload was not multipart form data.",
            "آپلود به شکل درست ارسال نشد.",
        )
    delimiter = b"--" + boundary.encode("ascii", errors="ignore")
    fields: dict[str, tuple[str, bytes]] = {}
    for chunk in body.split(delimiter):
        if not chunk or chunk in (b"--", b"--\r\n", b"\r\n"):
            continue
        if chunk.startswith(b"\r\n"):
            chunk = chunk[2:]
        if chunk.endswith(b"\r\n"):
            chunk = chunk[:-2]
        if chunk.endswith(b"--"):
            chunk = chunk[:-2]
        header_end = chunk.find(b"\r\n\r\n")
        if header_end == -1:
            continue
        headers = chunk[:header_end].decode("utf-8", errors="replace")
        data = chunk[header_end + 4:]
        name = ""
        filename = ""
        for line in headers.split("\r\n"):
            if line.lower().startswith("content-disposition:"):
                for piece in line.split(";"):
                    piece = piece.strip()
                    if piece.startswith("name="):
                        name = piece[5:].strip('"')
                    elif piece.startswith("filename="):
                        filename = piece[9:].strip('"')
        if name:
            fields[name] = (filename, data)
    return fields


class _Handler(BaseHTTPRequestHandler):
    server_version = "ApkVerdict"
    protocol_version = "HTTP/1.1"

    # -- helpers ---------------------------------------------------------
    def _send(self, status: int, body: bytes, content_type: str) -> None:
        self.send_response(status)
        self.send_header("Content-Type", content_type)
        self.send_header("Content-Length", str(len(body)))
        self.send_header("X-Content-Type-Options", "nosniff")
        self.send_header("Cache-Control", "no-store")
        self.end_headers()
        self.wfile.write(body)

    def _send_json(self, status: int, payload: object) -> None:
        self._send(
            status,
            json.dumps(payload, ensure_ascii=False).encode("utf-8"),
            "application/json; charset=utf-8",
        )

    def _read_body(self) -> bytes:
        length = int(self.headers.get("Content-Length") or 0)
        if length <= 0 or length > _MAX_BODY:
            raise AnalysisError(
                "Upload is empty or larger than 512 MB.",
                "آپلود خالی است یا از ۵۱۲ مگابایت بزرگ‌تر است.",
            )
        return self.rfile.read(length)

    def log_message(self, format: str, *args: object) -> None:
        pass  # keep the terminal clean; this is a local tool

    # -- routes ----------------------------------------------------------
    def do_GET(self) -> None:  # noqa: N802 (http.server API)
        path = self.path.split("?", 1)[0]
        if path == "/":
            path = "/index.html"
        if path == "/api/health":
            self._send_json(200, {
                "ok": True,
                "ai_configured": ai_layer.ai_configured(),
            })
            return
        target = (WEB_DIR / path.lstrip("/")).resolve()
        if WEB_DIR.resolve() not in target.parents and target != WEB_DIR.resolve():
            self._send_json(404, {"error": {"en": "Not found", "fa": "پیدا نشد"}})
            return
        if not target.is_file():
            self._send_json(404, {"error": {"en": "Not found", "fa": "پیدا نشد"}})
            return
        content_type = (
            mimetypes.guess_type(target.name)[0]
            or "application/octet-stream"
        )
        if target.suffix in (".html", ".css", ".js"):
            content_type += "; charset=utf-8"
        self._send(200, target.read_bytes(), content_type)

    def do_POST(self) -> None:  # noqa: N802
        path = self.path.split("?", 1)[0]
        try:
            body = self._read_body()
            fields = _parse_multipart(
                body, self.headers.get("Content-Type", "")
            )
            if path == "/api/analyze":
                filename, data = self._require_file(fields, "apk")
                analysis = analyze_bytes(data, filename or "app.apk")
                self._send_json(200, analysis.to_dict())
            elif path == "/api/compare":
                old_name, old_data = self._require_file(fields, "old")
                new_name, new_data = self._require_file(fields, "new")
                result = compare(
                    analyze_bytes(old_data, old_name or "old.apk"),
                    analyze_bytes(new_data, new_name or "new.apk"),
                )
                self._send_json(200, result)
            elif path in ("/api/report", "/api/card"):
                filename, data = self._require_file(fields, "apk")
                lang = fields.get("lang", ("", b"en"))[1].decode(
                    "ascii", errors="ignore"
                )
                analysis = analyze_bytes(data, filename or "app.apk")
                renderer = render_html if path == "/api/report" else render_card
                self._send(
                    200,
                    renderer(analysis, lang).encode("utf-8"),
                    "text/html; charset=utf-8",
                )
            elif path == "/api/explain":
                filename, data = self._require_file(fields, "apk")
                lang = fields.get("lang", ("", b"en"))[1].decode(
                    "ascii", errors="ignore"
                )
                analysis = analyze_bytes(data, filename or "app.apk")
                self._send_json(200, {"text": ai_layer.explain(analysis, lang)})
            else:
                self._send_json(404, {
                    "error": {"en": "Unknown endpoint", "fa": "مسیر ناشناخته"}
                })
        except AnalysisError as exc:
            self._send_json(400, {"error": exc.to_dict()})
        except RuntimeError as exc:
            self._send_json(400, {"error": {"en": str(exc), "fa": str(exc)}})
        except Exception as exc:  # never leak a stack trace to the page
            self._send_json(500, {
                "error": {
                    "en": f"Unexpected error: {exc}",
                    "fa": "خطای غیرمنتظره رخ داد.",
                }
            })

    @staticmethod
    def _require_file(
        fields: dict[str, tuple[str, bytes]], name: str
    ) -> tuple[str, bytes]:
        if name not in fields or not fields[name][1]:
            raise AnalysisError(
                f"No APK file was provided in field '{name}'.",
                "فایل APK ارسال نشده است.",
            )
        return fields[name]


def serve(host: str = "127.0.0.1", port: int = 8765) -> None:
    """Run the local UI. Refuses non-loopback hosts by design."""
    if host not in ("127.0.0.1", "localhost", "::1"):
        raise SystemExit(
            "ApkVerdict only binds to localhost by design; "
            "the APK must never leave the user's computer."
        )
    server = ThreadingHTTPServer((host, port), _Handler)
    print(f"ApkVerdict is running at http://{host}:{port}")
    print("Your APK never leaves this computer. Press Ctrl+C to stop.")
    try:
        server.serve_forever()
    except KeyboardInterrupt:
        print("\nStopped.")
    finally:
        server.server_close()
