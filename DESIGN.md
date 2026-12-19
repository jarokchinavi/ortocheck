# Orto design

How Orto looks, in one page. Read this before you change a screen, the website or a colour.
The real values live in two files; if this page and a file disagree, the file wins. Then fix this page.

- App (dashboard): `STYLE`, `PALETTE_DARK` and `PALETTE_LIGHT` in `orto_api/app/dashboard.py`
- Website: `website/assets/orto.css`
- Logo files: `website/assets/brand/` (app copies in `orto_api/app/brand/`)
- Background notes: `_swarm/branding.md`, `OWNER/DESIGN-PROMPT.md`

## The feeling: a calm control room
Near-black, quiet, trustworthy. Thin light borders, frosted cards, lots of space.
No hacker look, no neon, no 3D effects in the app. Colour is rare, so when it appears it means something.

## Colours

### Colours that mean something (never use them for decoration)
| Meaning | Dark | Light (app) |
|---|---|---|
| Allowed | `#6fd48e` green | `#147a43` |
| Blocked | `#ff8a80` red | `#c0392b` |
| Waiting for a person | `#f0b35a` amber | `#9a6200` |

"Allowed, but cleaned" = green plus a grey "cleaned" tag.

### Brand and base (dark, the default)
| Name | Value | Use |
|---|---|---|
| Background | `#040706` | page (near-black, a hint of green) |
| Text | `#f3f6f5` | body text and headings |
| Soft text | `#c3cdcb` | menu links, second lines |
| Muted | `#8fa29b` app, `#8a9794` site | help text, labels |
| Orto teal | `rgb(45,224,194)` `#2de0c2` | brand moments, focus ring |
| Orto blue | `rgb(29,140,255)` `#1d8cff` | end of the brand gradient |
| Brand gradient | `linear-gradient(100deg, teal, blue)` | main buttons, the accent word |
| Card | `rgba(13,19,19,.62-.72)` + blur | cards and panels |
| Line / edge | `rgba(255,255,255,.085-.14)` | 1px borders |
| Text on teal | `#03140f` | text inside a main button |

The app also has a light mode (`PALETTE_LIGHT`, follows the computer's setting). The website is dark only.

## Type
- Website: system fonts only, nothing downloaded. One serif italic accent word per heading (`em.s`, white-to-teal-to-blue).
  Small labels in monospace, uppercase, wide letter spacing (`.mono`, `.tag`).
- App: headings "Space Grotesk", text "Inter", both with system fallbacks (no font files are loaded, so most
  computers show their own system font). Body 15px, line height 1.55.
- Big plain status words: "Blocked", "Allowed", "Waiting".

## Shapes
| Part | App | Website |
|---|---|---|
| Card corners | 14px | 20px |
| Buttons | 12px corners, at least 44px high | pill (fully round), at least 44px high |
| Main button | brand gradient, dark text | white pill with dark text (`.cta-s`) |
| Tags and pills | fully round, 1px border in the status colour | same |
| Borders | 1px, light, see-through | same |

## Behaviour
- Everything you can tap is at least 44px high.
- Keyboard focus: a 3px teal outline.
- Plain text shows no typing cursor; only boxes you type in do. Labels and buttons cannot be selected by a click.
- PIN boxes take at most 6 numbers and show a number keypad on phones.
- Motion: the website has the moving sky and gentle card glides; weak computers get a still sky automatically.
  The app only animates small switches. Both stop all motion when the computer asks for less motion.

## Hard rules
- Website: no inline scripts or styles (the safety rules block them), no outside requests, no trackers, no fonts from elsewhere.
- App: the only scripts are Orto's own small files from the same address.
- Accessibility: WCAG 2.2 AA (checked with axe on every website page).
- Words: plain English, short. Say "your own computer", never "your server". Never announce future features.
- Logo: "Scan line" (an O ring with a teal light line and a lit lower half). Small sizes use the simple version.

## Do and don't
- Do: one accent per screen, status colours only for status, one clear action per card.
- Don't: new colours, gradients on text other than the one accent word, shadows that glow, copying another product's look.
