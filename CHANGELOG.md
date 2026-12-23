# Changelog

## 1.0.0 — 2026-12-23

First release.

- Local web UI (English/Persian, RTL) with drag & drop and a two-layer
  result experience: Simple view (verdict stage with risk gauge, top
  reasons, danger-story timeline, next steps, family card HTML/PNG) and
  Expert view (identity, signer, findings, permissions, components,
  network, trackers, indicators, raw JSON)
- CLI: `scan`, `compare`, `serve`, JSON/HTML/card export, CI gate
- Binary AndroidManifest, DEX string/type and signing-certificate parsers
  written from scratch on the Python standard library (zero dependencies)
- Iranian brand impersonation detection with an honest curated registry
- 70+ bilingual permission explanations, dangerous-combination rules,
  tracker signatures, network indicator extraction, packer fingerprints
- Optional bring-your-own-key AI explanation layer
