# ApkVerdict architecture

## Design goals

1. **Answer one question well** — install or not, and why — for
   non-technical people, in English and Persian.
2. **Never endanger the user with the tool itself.** Analyzing a hostile
   file must be safe.
3. **Zero dependencies.** Python 3.11+ standard library only, so anyone can
   run it anywhere with `pip install -e .` and one command.
4. **Transparent scoring.** Every point comes from a named finding.

## Pipeline

```
bytes ─► zipfile (in memory, size-capped)
      ─► axml.parse_axml          identity, permissions, components, flags
      ─► dex.dex_strings/types    indicators, trackers, network, obfuscation
      ─► certs.extract_signing    schemes, signer identity, debug/expiry
      ─► brands.match_brands      impersonation check
      ─► rules.combination_*      danger stories + combination findings
      ─► analyzer._score          findings -> score -> verdict band
      ─► report / server / cli    HTML report, family card, JSON, terminal
```

## Parsers

All three parsers are written from format specifications and are defensive
by construction:

- **Binary AXML** (`axml.py`): string pools (UTF-8 and UTF-16), typed
  attribute values, element tree. Every offset/length is bounds-checked;
  string count, string size, element count and nesting depth are capped.
  Plain-text XML is accepted as a fallback for fixtures.
- **DEX** (`dex.py`): only the string table and type descriptors are read.
  No decompilation, no execution. Counts and string lengths are capped.
- **Certificates** (`certs.py`): APK Signature Scheme v2/v3 blocks and
  legacy v1 PKCS#7, parsed with a minimal bounds-checked ASN.1 DER reader.
  Identity facts only; full signature verification is out of scope and the
  report says so.

## Safety properties of the tool

- The APK is **never installed, executed, or extracted to disk**.
- Input size cap (512 MB), per-entry decompression cap (96 MB), total scan
  cap (256 MB) — zip bombs cannot exhaust memory.
- The web server binds to **127.0.0.1 only** and refuses other hosts.
  Uploads travel from the user's browser to the user's own computer and
  are analyzed in memory.
- No telemetry, no accounts, no external requests. The optional AI layer
  sends only the findings summary, only when the user configured their own
  API key.
- Report HTML escapes all APK-derived strings and contains no JavaScript.

## Scoring

Findings carry fixed points by severity and specificity (see
`rules.py` and `analyzer._score`). Bands: `0–19` low, `20–39` suspicious,
`40–100` high. Combination findings (capabilities that complete an attack
chain) score more than isolated permissions, because danger lives in
combinations. The fake-app finding is deliberately heavy: impersonation
plus any data access is the SMS-scam pattern.

## Brand registry policy

`brands.py` is hand-curated. Rules:

- Official package names are included only where confidently known.
- Where the official package is unknown, the result is **unverified**,
  never a guess in either direction.
- Signer fingerprints are not registered until verified first-hand; a
  matching package therefore never claims a verified signature.
- Matching avoids substring false positives inside unrelated package names.

## Internationalization

English is the default; Persian is a complete second language, not a
partial translation: UI strings, findings, stories, permission
explanations, reports and error messages all exist in both. The web UI
uses logical CSS properties, Vazirmatn (bundled, SIL OFL), Persian digits
and mirrored directional icons.
