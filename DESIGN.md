# ApkVerdict — Design System

Direction (locked 2026-12-23): a forensic lab bench at night — deep ink
surfaces, one signal-amber accent, verdict colors that mean something,
monospaced evidence numbers, no decoration that does not carry information.

## Tokens

| Token | Value | Use |
|---|---|---|
| `--ink-950` | `#0B0E11` | page background |
| `--ink-900` | `#11161B` | panel background |
| `--ink-800` | `#182028` | raised panel / hover |
| `--line` | `#26313C` | hairline borders |
| `--text` | `#E8EDF1` | primary text |
| `--muted` | `#9AA7B4` | secondary text |
| `--amber` | `#FFB224` | brand accent, primary action, suspicious |
| `--red` | `#FF5A4E` | high risk / do not install |
| `--green` | `#3ECF8E` | low risk |
| `--radius` | `14px` panels, `10px` controls | |
| spacing | 4 / 8 / 12 / 16 / 24 / 32 / 48 | 4-point scale only |
| type | Inter/system for Latin, Vazirmatn for Persian, ui-monospace for evidence | |
| motion | 160–240ms transform/opacity only; `prefers-reduced-motion` respected | |

## Result experience (rebuilt 2026-12-23, Amir's verdict: previous result
screen rejected, home/upload kept)

Direction: a verdict stage, not a report dump — one huge answer first,
evidence second, raw detail last.

- Stage: full-width band tinted by verdict color (8% wash, 1px top rule in
  verdict color), eyebrow with app identity, verdict at clamp(44px,7vw,72px)
  weight 800, semicircular SVG risk gauge (240px, 14px stroke, tabular
  score) on the inline-end, four evidence stats under the subtitle.
- Mode toggle directly under the stage: segmented control, 56px tall,
  Simple (default) / Expert, both fully bilingual.
- Simple: top-3 reasons as numbered editorial rows (56px index numerals,
  hairline separators, no cards), danger story as centerpiece timeline
  (numbered nodes on a connected rail, final node in red), "what to do
  next" checklist, family-card preview panel with download actions.
- Expert: dense evidence sections — identity/signer, permissions table,
  findings with evidence, components, network, trackers, indicators,
  native libraries, flags, raw JSON. Mono for evidence, tables hairline.
- Motion: stage and sections fade/rise 240ms staggered on render;
  gauge arc animates stroke-dashoffset 700ms; reduced motion disables.
- Phone: stage stacks, gauge centers at 200px, story rail goes vertical,
  toggle full width, touch targets ≥48px.

## Rules

- No emoji anywhere. Icons are inline SVG, one stroke width (1.8), Lucide-style paths.
- No purple-blue gradient, no decorative glass cards, no identical card grid.
- Verdict banner is the loudest element on the result screen (squint test).
- Persian: `dir=rtl`, logical CSS properties, Vazirmatn, body ≥16px,
  line-height 1.9, letter-spacing 0, Persian digits in UI numbers.
- Every state designed: empty drop zone, analyzing, error, result, compare.
- Touch targets ≥48px; layout verified at 390px and 1280px widths.
