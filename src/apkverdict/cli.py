"""Command-line interface: ``apkverdict scan|compare|serve``."""

from __future__ import annotations

import argparse
import json
import sys
from pathlib import Path

from . import __version__
from .analyzer import Analysis, AnalysisError, analyze_file
from .compare import compare
from .report import render_card, render_html
from .server import serve

_SEVERITY_MARK = {
    "critical": "CRITICAL", "high": "HIGH", "medium": "MEDIUM",
    "low": "LOW", "info": "INFO",
}


def _print_analysis(analysis: Analysis, lang: str) -> None:
    data = analysis.to_dict()
    verdict = data["verdict"]  # type: ignore[assignment]
    print(f"ApkVerdict — {analysis.label or analysis.package}")
    print(f"  package : {analysis.package}")
    print(f"  version : {analysis.version_name} ({analysis.version_code})")
    print(f"  verdict : {verdict['title'][lang]}  "
          f"[{analysis.verdict}, score {analysis.score}/100]")
    print(f"  {verdict['subtitle'][lang]}")
    if analysis.stories:
        print("\nDanger stories:")
        for story in analysis.stories:
            steps = story.steps_fa if lang == "fa" else story.steps_en
            print("  " + " -> ".join(steps))
    if analysis.findings:
        print("\nFindings:")
        for finding in analysis.findings:
            title = finding.title_fa if lang == "fa" else finding.title_en
            print(f"  [{_SEVERITY_MARK[finding.severity]:8}] {title}")
    print(f"\nPermissions: {len(analysis.permissions)} · "
          f"trackers: {len(analysis.trackers)} · "
          f"domains: {len(analysis.domains)} · "
          f"signing: {', '.join(analysis.signing.get('schemes', [])) or 'none'}")  # type: ignore[arg-type]


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(
        prog="apkverdict",
        description="Should you install this APK? Local static-analysis "
                    "verdict in English and Persian. The file never leaves "
                    "your computer.",
    )
    parser.add_argument("--version", action="version",
                        version=f"apkverdict {__version__}")
    sub = parser.add_subparsers(dest="command")

    scan = sub.add_parser("scan", help="Analyze one APK")
    scan.add_argument("apk", help="Path to the .apk file")
    scan.add_argument("--lang", choices=("en", "fa"), default="en")
    scan.add_argument("--json", action="store_true",
                      help="Print the full report as JSON")
    scan.add_argument("--html", metavar="FILE",
                      help="Write a self-contained HTML report")
    scan.add_argument("--card", metavar="FILE",
                      help="Write the shareable family card (HTML)")
    scan.add_argument("--ai", action="store_true",
                      help="Add an AI explanation (needs APKVERDICT_AI_KEY)")
    scan.add_argument("--fail-on", choices=("suspicious", "high"),
                      help="Exit 1 if the verdict reaches this band (CI)")

    comp = sub.add_parser("compare", help="Compare two APK versions")
    comp.add_argument("old", help="Old .apk")
    comp.add_argument("new", help="New .apk")
    comp.add_argument("--json", action="store_true")

    web = sub.add_parser("serve", help="Start the local web UI (default)")
    web.add_argument("--port", type=int, default=8765)

    args = parser.parse_args(argv)
    command = args.command or "serve"

    try:
        if command == "serve":
            serve(port=getattr(args, "port", 8765))
            return 0
        if command == "scan":
            analysis = analyze_file(args.apk)
            if args.html:
                Path(args.html).write_text(
                    render_html(analysis, args.lang), encoding="utf-8"
                )
                print(f"HTML report written to {args.html}")
            if args.card:
                Path(args.card).write_text(
                    render_card(analysis, args.lang), encoding="utf-8"
                )
                print(f"Family card written to {args.card}")
            if args.json:
                print(json.dumps(analysis.to_dict(), ensure_ascii=False,
                                 indent=2))
            else:
                _print_analysis(analysis, args.lang)
            if args.ai:
                from . import ai as ai_layer

                print("\nAI explanation:")
                print(ai_layer.explain(analysis, args.lang))
            if args.fail_on:
                order = {"low": 0, "suspicious": 1, "high": 2}
                if order[analysis.verdict] >= order[args.fail_on]:
                    return 1
            return 0
        if command == "compare":
            result = compare(analyze_file(args.old), analyze_file(args.new))
            if args.json:
                print(json.dumps(result, ensure_ascii=False, indent=2))
            else:
                print(f"Old: {result['old']['version_name']} "
                      f"score {result['old']['score']}")
                print(f"New: {result['new']['version_name']} "
                      f"score {result['new']['score']} "
                      f"(delta {result['score_delta']:+d})")
                for warning in result["warnings"]:  # type: ignore[union-attr]
                    print(f"WARNING: {warning['en']}")
                for key in ("permissions_added", "permissions_removed",
                            "findings_added", "findings_resolved",
                            "domains_added", "trackers_added"):
                    values = result[key]  # type: ignore[index]
                    if values:
                        print(f"{key}: {', '.join(values)}")  # type: ignore[arg-type]
            return 0
    except AnalysisError as exc:
        print(f"Error: {exc.en}", file=sys.stderr)
        print(f"خطا: {exc.fa}", file=sys.stderr)
        return 2
    except RuntimeError as exc:
        print(f"Error: {exc}", file=sys.stderr)
        return 2
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
