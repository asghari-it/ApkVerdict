<div align="center">

<img src="assets/banner.svg" alt="ApkVerdict — Should you install this APK?" width="100%">

**English** · [فارسی](README.fa.md)

[![CI](https://github.com/asghari-it/ApkVerdict/actions/workflows/ci.yml/badge.svg)](https://github.com/asghari-it/ApkVerdict/actions/workflows/ci.yml)
[![Python](https://img.shields.io/badge/python-3.11%2B-blue)](https://www.python.org/)
[![License: MIT](https://img.shields.io/badge/license-MIT-green)](LICENSE)
[![Dependencies](https://img.shields.io/badge/dependencies-zero-brightgreen)](#quick-start)

</div>

## Should you install this APK?

Someone sends you an APK on Telegram: *"Your bank app needs an update."*
VirusTotal wants you to upload the file to a stranger's server and answers
with engine names. MobSF answers with a pentester's report.

**ApkVerdict answers the question you actually asked** — *install it or
not, and why* — in plain English and Persian, on your own computer.
The file is never uploaded, never installed, and never run.

![Verdict screen](assets/verdict-en.png)

## What makes it different

Local analysis and plain language exist elsewhere. This package does not:

| Capability | Why it matters |
|---|---|
| **Iranian brand impersonation detection** | Claims to be Bank Mellat, Snapp, Rubika, Telegram… but the package is not the official one? That is the SMS-scam pattern, flagged in red with the evidence. Registry limits are disclosed, never hidden. |
| **Danger-story diagram** | Not a permission table — a chain a parent understands in three seconds: *SMS arrives → app reads the bank code → internet → code sent to an unknown server.* |
| **Shareable family card** | One screen, one verdict, top reasons. Download as HTML or PNG and send it to your family: *"Do not install this file — here is why."* |
| **Full English + Persian report** | Every finding, permission and story in both languages, proper RTL with Vazirmatn. |
| **Compare two versions** | What did the "update" add? New permissions, new findings, new domains, changed signer — diffed and explained. |
| **Local and private by design** | Binds to `127.0.0.1` only, analyzes in memory, writes nothing, phones nowhere. Zero dependencies, zero telemetry, no account. |

![Danger story](assets/danger-story.svg)

## Quick start

Requires Python 3.11+. No other dependencies — the standard library is enough.

```bash
git clone https://github.com/asghari-it/ApkVerdict.git
cd ApkVerdict
pip install -e .
apkverdict            # opens the local web UI at http://127.0.0.1:8765
```

Drop an APK on the page. That is the whole workflow.

### Command line

```bash
apkverdict scan suspicious.apk                 # verdict in the terminal
apkverdict scan suspicious.apk --lang fa       # Persian verdict
apkverdict scan app.apk --html report.html     # self-contained HTML report
apkverdict scan app.apk --card card.html       # shareable family card
apkverdict scan app.apk --json                 # machine-readable report
apkverdict scan app.apk --fail-on high         # CI gate: exit 1 on high risk
apkverdict compare old.apk new.apk             # what changed between versions
```

## What it checks

- **Identity** — package, label, version, min/target Android API
- **Signing** — v1/v2/v3 schemes, signer certificate subject/issuer/validity,
  SHA-256 fingerprint, debug-key and expiry detection
- **Permissions** — 70+ permissions with risk level and a plain-language
  explanation in English and Persian
- **Dangerous combinations** — SMS + internet (OTP theft), accessibility
  control, overlay + data access (fake login screens), notification
  listener + internet, installer, device admin, data harvesting, and more
- **Fake-app check** — curated registry of Iranian banks/payment apps,
  Iranian platforms and global brands; package comparison with honest
  "unverified" states where the official package is unknown
- **Components** — activities, services, receivers, providers; exported
  components without permission protection; accessibility/VPN/notification
  services declared on components
- **Code indicators** — sensitive API names in DEX string tables
  (SMS sending, dynamic code loading, shell commands, device identifiers…)
- **Network** — domains, URLs and public IPs embedded in code, with
  Java-package false positives filtered out and private IPs ignored
- **Trackers** — 28 known ad/analytics/attribution SDK signatures
- **Packing & obfuscation** — known packer fingerprints, obfuscation ratio
- **Manifest posture** — debuggable, testOnly, cleartext traffic,
  allowBackup, ancient target SDK

Scoring is transparent: every point comes from a named finding you can read.
There is no black-box model, and the verdict wording is honest —
*"Do not install"*, *"Be careful"*, *"No strong danger signs"* — never a
fake guarantee in either direction.

Scoring is also context-aware, so legitimate apps are not punished for
doing their job. When the package matches a known official brand, the
permissions normal for its category — camera, microphone, photos,
location and contacts for a social app like Instagram — are reported as
*expected for the category* instead of stacking into a danger verdict;
they remain listed in the Expert view. Critical capabilities (SMS,
accessibility, overlay, notification listener, device admin, installing
packages) are never excused by category, a fake app claiming a brand
with the wrong package gets no discount at all, and heavy data
permissions alone — with no critical combination or other evidence —
are capped at "Be careful" rather than "Do not install".

## Optional AI explanation

The report is complete without AI. If you want a plain-language rewrite,
bring your own key:

```bash
export APKVERDICT_AI_KEY=...        # your key, never stored in the repo
# optional: APKVERDICT_AI_BASE, APKVERDICT_AI_MODEL (OpenAI-compatible)
apkverdict scan app.apk --ai
```

Only the findings summary is sent to the endpoint — never the APK.

## How it works

```
APK (ZIP) ──► binary AndroidManifest parser ──┐
          ──► DEX string/type tables          ├─► rules ─► findings
          ──► signing block + certificates    │        ─► danger stories
          ──► native libraries, trackers      ┘        ─► verdict + score
```

- `src/apkverdict/axml.py` — defensive binary-XML parser (bounds-checked,
  capped, fuzz-resistant)
- `src/apkverdict/dex.py` — DEX string/type reader, no decompilation
- `src/apkverdict/certs.py` — APK signature block + X.509 parsing with a
  minimal ASN.1 reader
- `src/apkverdict/rules.py` — combinations, danger stories, scoring
- `src/apkverdict/brands.py` — the impersonation registry
- `src/apkverdict/server.py` — localhost-only web UI (drag & drop)
- `src/apkverdict/report.py` — self-contained HTML report and family card

See [docs/architecture.md](docs/architecture.md) for the full design and
the security properties of the tool itself.

## Honest limitations

- **Static analysis only.** The app is never run, so runtime behavior,
  downloaded payloads and server-side logic are invisible. A low score is
  not a guarantee of safety; a high score is not proof of malware.
- **The brand registry is small and hand-curated.** Absence proves nothing.
  Where an official package is unknown, the report says "unverified"
  instead of guessing. Signer fingerprints are not registered, so a
  matching package is not proof of a genuine signature.
- **Obfuscated or packed code** limits what string analysis can see; the
  report flags heavy obfuscation instead of pretending otherwise.
- Certificate *identity* is reported; full cryptographic signature
  verification remains `apksigner`'s job.

## Development

```bash
pip install -e .
python -m unittest discover -s tests -v
APKVERDICT_REAL_APK=/path/to/real.apk python -m unittest discover -s tests
```

Tests build synthetic APKs from scratch (real binary AXML + DEX), cover
corrupt/truncated/renamed files, the fake-app check, comparisons, reports
and the HTTP endpoints.

## License

MIT — see [LICENSE](LICENSE). Built by
[Amirali Asghari](https://github.com/asghari-it) in Rasht, Iran.
Vazirmatn font is bundled under the SIL Open Font License.
