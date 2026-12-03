# Keystore Studio website: design

How [keystore-studio.app](https://keystore-studio.app/) looks, moves and is put together. For files,
hosting and previewing see [README.md](README.md); for releases see [UPDATING.md](UPDATING.md).
This file is not deployed.

The stylesheets are the source of truth for values. If this file and the CSS disagree, the CSS wins
and this file needs fixing.

## Contents

1. [Principles](#1-principles)
2. [Pages and navigation](#2-pages-and-navigation)
3. [Colour and theming](#3-colour-and-theming)
4. [Typography](#4-typography)
5. [Layout, spacing and breakpoints](#5-layout-spacing-and-breakpoints)
6. [Motion](#6-motion)
7. [Components](#7-components)
8. [Imagery](#8-imagery)
9. [Isometric scenes](#9-isometric-scenes)
10. [The 404 page and its games](#10-the-404-page-and-its-games)
11. [About page assets](#11-about-page-assets)
12. [Accessibility](#12-accessibility)
13. [Technical constraints](#13-technical-constraints)
14. [Adding things](#14-adding-things)

## 1. Principles

| Principle | In practice |
| --- | --- |
| Monochrome, like the app | Ink on paper in light, paper on true black in dark. The brand colour is the text colour. |
| Hue means status | Green, amber and red mark health or risk. Blue marks links, focus and information. Nothing is coloured for decoration. |
| Show the real thing | Screenshots come from the app; command examples mirror what the app suggests. |
| Local and private | No web fonts, CDNs, analytics or tracking. Every file a page loads is served from the site. |
| Plain front-end | Hand-written HTML, CSS and JavaScript. No build step and no dependencies. |
| Motion explains | Animation shows structure or state, uses `transform` and `opacity` where it can, and respects reduced motion. |
| Claims stay checkable | Pages describe only what the published release does. |

## 2. Pages and navigation

| Page | Purpose | Sections, in order |
| --- | --- | --- |
| `/` | Product story | `top` (hero), `why`, `convert`, `audit`, `vault`, `new`, `formats`, `interop`, `privacy`, `more`, `shortcuts`, `specs`, `faq`, `author`, `download` |
| `/downloads/` | Get the app | hero, `get` (platform picker), `files`, `platforms`, `source`, `requirements`, `data`, `whats-new`, closing |
| `/changelog/` | Releases | latest card, one article per release, `road`, `next` |
| `/privacy/` | Privacy | long-form text with a table of contents: `no-accounts` to `contact` |
| `/apps/` | Developer's other apps | hero, `windows`, `vscode`, `cli` |
| `/about/` | Author and assets | `author`, `assets` (animations, then `games`) |
| `/feedback/` | Contact | `write`, `before` |
| `/support/` | Help | hero, `where` (`app`, `site`, `contact`), `problems`, `report`, `security` |
| any missing path | Not found | message, a game, links onward |

**Primary navigation** (every page except 404): brand, Features, Privacy, Specs, Changelog, Support,
More apps, About, GitHub, theme button, Download button. The current page carries `aria-current="page"`; on the
landing page the link for the section in view is marked as it scrolls past.

**Footer:** brand blurb plus four link columns (Product, Get it, Trust, Open source), then author
credit and trademark notes. Navigation and footer are repeated in each HTML file, so a change to
either must be made on every page.

**Local navigation:** the downloads page has a second sticky bar (`.subnav`) that follows the section
in view. The privacy page has a sticky table of contents (`.toc`) with reading progress.

## 3. Colour and theming

Tokens live on `:root` in `assets/css/base.css`.

| Token | Light | Dark | Use |
| --- | --- | --- | --- |
| `--bg` | `#fbfbfd` | `#000000` | Page |
| `--bg-2` | `#f5f5f7` | `#0b0b0c` | Tinted sections, footer |
| `--bg-3` | `#ececf0` | `#161618` | Hover fills, inline code |
| `--surface` | `#ffffff` | `#0f0f10` | Cards |
| `--ink` | `#1d1d1f` | `#f5f5f7` | Headings, body |
| `--ink-2` | `#424245` | `#d2d2d7` | Secondary text |
| `--muted` | `#6e6e73` | `#a1a1a6` | Ledes, notes |
| `--faint` | `#86868b` | `#86868b` | Hints |
| `--brand` / `--on-brand` | `#1d1d1f` / `#ffffff` | `#f5f5f7` / `#000000` | Primary buttons |
| `--line` / `--line-strong` | black 8% / 14% | white 9% / 16% | Hairlines, outlines |
| `--ok` | `#1f9d55` | `#34d399` | Healthy, available |
| `--warn` | `#c77700` | `#fbbf24` | Attention |
| `--bad` | `#d92d20` | `#f87171` | Error, expired |
| `--info` / `--link` | `#0a66d9` | `#60a5fa` / `#6cb4ff` | Information, links, focus |

Each status colour has a `-soft` tint for backgrounds. `--glass` and `--glass-strong` are the
translucent fills behind blurred bars.

**Isometric shading** uses one token per face: `--iso-top`, `--iso-left`, `--iso-right` for paper
solids and `--iso-ink-top`, `--iso-ink-left`, `--iso-ink-right` for ink solids. In dark theme the two
sets swap roles, so ink solids turn light.

**Theme choice** is System, Light or Dark, cycled by the button in the navigation.

- System follows `prefers-color-scheme`. Light and Dark set `data-theme` on `<html>`.
- Every token block is written three ways: `:root`, the dark media query guarded by
  `:root:not([data-theme="light"])`, and `:root[data-theme="dark"]`.
- `assets/js/theme-init.js` applies a saved choice before first paint.
- The choice is stored (`ks-theme`) only after the visitor accepts the consent banner.
- A change fires a `ks:theme` event, which canvas drawings listen for.

## 4. Typography

System fonts only: SF Pro on Apple devices, Segoe UI Variable on Windows, then `system-ui`.
Headings use `--font-display`, text `--font-sans`, code `--font-mono`.

| Class | Size | Line height | Tracking | Use |
| --- | --- | --- | --- | --- |
| `.display-xl` | 48–112px | 1.02 | −0.045em | Landing headline, closing call |
| `.display-l` | 40–80px | 1.04 | −0.038em | Page title |
| `.display-m` | 32–56px | 1.07 | −0.03em | Section title |
| `.display-s` | 24–32px | 1.15 | −0.022em | Sub-section, card headline |
| `.title` | 21px | 1.3 | −0.016em | Card title |
| `.lede` | 19–24px | 1.42 | −0.016em | Intro paragraph, muted |
| body | 17px | 1.47 | −0.012em | Text |
| `.small` | 14px | 1.43 | — | Notes |
| `.eyebrow` | 13px uppercase | 1 | 0.02em | Label above a title, with a small diamond |

Display sizes scale with the viewport through `clamp()`. The site uses no italics: `<em>` renders as
semibold.

## 5. Layout, spacing and breakpoints

| Token | Value |
| --- | --- |
| `--page-max` / `--page-wide` | 1200px / 1440px |
| `--gutter` | 16–40px |
| `--section-y` | 88–168px vertical padding per section |
| `--nav-h` | 56px |
| Radius `xs` to `xl` | 8, 12, 18, 28, 36px; pills use 999px |
| Shadows | `--shadow-sm`, `--shadow-md`, `--shadow-lg` |

- `.container` centres content at `--page-max` with the gutter as padding.
- `.section` sets the vertical rhythm; `.section-tint` alternates the background.
- `.section-head` is a centred eyebrow, title and lede; `.left` aligns it left.

| Width | What changes |
| --- | --- |
| 1000px and below | Landing sections drop to fewer columns. Support path cards stack |
| 901–1180px | Navigation links tighten to stay on one line. From 901–980px the type is 13px |
| 900px and below | Navigation becomes a menu; the footer goes to two columns |
| 820px and below | About animation grid becomes one column |
| 980px / 640px | About game grid goes to two, then one column |
| 560px and below | Isometric scenes switch to compact labels (measured on the scene, not the window) |

Pages must not scroll sideways down to 320px.

## 6. Motion

| Token | Value | Typical use |
| --- | --- | --- |
| `--dur-1` | 160ms | Hover, press |
| `--dur-2` | 320ms | Theme, menu |
| `--dur-3` | 640ms | Entrances |
| `--dur-4` | 1100ms | Scroll reveal |
| `--ease-out` | `cubic-bezier(0.22, 1, 0.36, 1)` | Default |
| `--ease-in-out` | `cubic-bezier(0.65, 0, 0.35, 1)` | Moves with two ends |
| `--ease-spring` | `cubic-bezier(0.34, 1.36, 0.64, 1)` | Slight overshoot |

- **Reveal:** `.reveal` rises 28px and fades in once it enters the view; `.reveal-scale` grows from
  94%. `style="--i: n"` staggers siblings by 70ms. Without JavaScript everything is visible.
- **Buttons** lift 1px on hover and shrink to 98% on press.
- **Landing page:** screenshot windows tilt and settle with scroll (`data-tilt`), a sticky tour swaps
  screenshots, and statistics count up.
- **Reduced motion:** transitions and CSS animations are effectively removed, reveals are shown at
  once, isometric scenes hold a still pose, and the games' idle animation stops.

## 7. Components

| Component | Class | Notes |
| --- | --- | --- |
| Button | `.btn`, `.btn-secondary`, `.btn-sm`, `.btn-lg` | Pill, 48px high (34 small, 56 large). One primary action per group. |
| Text link | `.text-link` with `.chev` | The chevron nudges right on hover. |
| Chip link | `.chip-link` | Small outlined pill with an icon, for secondary actions. |
| Status pill | `.status-ok`, `.status-warn`, `.dot` | Colour plus a word, never colour alone. |
| Card | `.card` and page variants | Surface, hairline, large radius. |
| App window | `.win` (`.win-dark`) | Frame around screenshots, with light and dark image pairs. |
| Terminal | `.term`, `.term-tabs`, `.copy-btn` | Dark block with a copy button; tabs open on the visitor's OS. |
| Table | `.spec-table` in `.table-wrap` | The wrapper scrolls on narrow screens. |
| Callout | `.callout-info`, `.callout-warn` | A note that must not be missed. |
| Platform picker | `.os-switch`, `.pick-card` | Detects the OS; phones are told it is a desktop app. |
| FAQ | `.faq-list`, `.qa` | Expandable answers. |
| Consent banner | `.consent` | Asks before storing the theme. Accept or Decline. |

Icons are inline SVG symbols declared once per page and used with `<use>`: 24px grid, round caps,
stroke about 1.8.

## 8. Imagery

- **App icon:** one black mark, inverted by CSS in dark theme (`.app-icon`).
- **Screenshots:** copies of `docs/screenshots/`, managed by `scripts/website.py sync`, which stamps a
  content hash on each URL. Light and dark versions use `.shot-light` and `.shot-dark`.
- **Other apps' icons:** self-hosted in `assets/img/apps/`.
- **Social card:** `assets/img/og.png`, 1200×630, drawn by `og.html`.

## 9. Isometric scenes

The site's signature illustrations: real CSS 3D built by `assets/js/iso.js` and styled by
`assets/css/iso.css`. A page adds `<div class="iso-scene" data-scene="NAME"></div>`.

**Geometry**

- True isometric camera: `rotateX(54.7356deg) rotateZ(45deg)`.
- World axes: x runs down-right, y down-left, z up.
- Everything is a cuboid or a flat plane. By default only the top, front and right faces are built.
- Faces take theme tokens only, so a theme change needs no redraw.

**Behaviour shared by all scenes**

- Each scene has a fixed aspect ratio and scales to its column's width.
- Labels sit in an unscaled layer, so text stays readable at any size.
- One shared animation loop; scenes pause off screen and in hidden tabs.
- Under 560px the scene gets `.is-compact`: tighter chips, fewer lines.
- Interactive parts respond to hover and tap; the hero also works from the keyboard.
- Every scene has an `aria-label` (override with `data-label`).
- `?motion=reduce` on `iso-lab.html` previews the still poses.

| Scene | Where | Design size | Shows | Interaction |
| --- | --- | --- | --- | --- |
| `hero` | Home | 720×640 | App icon as a frame holding three entries | Pointer tilt; scroll spreads the slabs; click a slab |
| `convert` | Home | 720×500 (compact 720×760) | JKS to PKCS#12 to PEM on a conveyor | Loops |
| `audit` | Home | 720×520 | Key health columns and score | Hover a column |
| `vault` | Home | 640×540 | A safe | Hover or click to open |
| `formats` | Home | 720×470 | Format tiles with a wave | Hover a tile |
| `local` | Home, privacy block | 760×520 | Computer and the endpoints it can contact | Hover an endpoint |
| `platforms` | Downloads | 780×460 | Windows, macOS and Linux pedestals | `data-active` set from the picker |
| `apps` | More apps | 600×470 | A shelf per platform, a block per app | Hover names, click jumps (`iso:pick`) |
| `changelog` | Changelog | 420×380 | Milestone stack | Hover slides a slab out (`iso:hot`); `data-active` |
| `feedback` | Feedback | 480×340 | Envelope and letter | `data-state` open or sent; `data-type` on the letter |

## 10. The 404 page and its games

`404.html` is served with a 404 status for any missing path. It carries its own styles and uses
root-absolute paths, so it renders correctly at any depth. Its colour tokens are a copy of the ones in
`base.css`: change both together.

**Layout, top to bottom**

1. "404", a headline and the missing address.
2. Game card:
   - **Top bar:** game name, score, lives, then **Play** (primary) and **Another game**.
   - **Screen:** a canvas that is never covered. It is as wide as the card, 340–540px tall depending on
     the window, and 4:3 on narrow screens.
   - **Bottom:** the result of the last game, the goal, and the controls.
3. Links to Home, Downloads, Privacy and the other pages.

The card is at most 960px wide. In windows 900px tall or less the heading tightens, so the screen and
the description can be seen together.

**States**

| State | Button | Screen |
| --- | --- | --- |
| ready | Play | The game runs by itself |
| play | Restart | The visitor's game, with keyboard focus |
| over | Play again | The last board for 1.8s, then it runs by itself again; the result stays below |

- One of the five games is picked at random; `?game=<id>` picks one. "Another game" always changes it.
- Start with Play, a tap or click on the screen, or Space or Enter. A 700ms pause after losing stops
  a stray press from restarting. A swipe does not start a game.
- Arrow keys and W A S D move; tapping works for every game.
- With reduced motion the idle screen is a still picture and the last board stays up.
- Nothing is saved or sent. The best score lasts until the page is left.
- Visiting `/404` on purpose (the About page's Play links) swaps the "not found" wording.

**Drawing** (`assets/js/games.js`): a 600×450 play area scaled to the canvas height and centred in any
extra width (pixel ratio capped at 2), 30° isometric projection, boxes with three shaded faces, drawn back to front. Colours are read from
the page's tokens.

| Id | Name | Rules | Ends when |
| --- | --- | --- | --- |
| `chain` | Build the chain | Drop a sliding block on the one below; overhang is cut off. Near-perfect drops snap. Speeds up with height. | A block misses |
| `rotate` | Rotate the keys | Hop on all 15 blocks of a pyramid. A red block chases, faster each round. 3 lives. | Lives run out |
| `network` | Cross the network | Cross six lanes of traffic to the server, resting on safe strips. Faster after each delivery. 3 lives. | Lives run out |
| `certs` | Catch the certificates | Catch green ✓, avoid red ✕. A missed valid one costs a life. Falls speed up. 3 lives. | Lives run out |
| `vault` | Vault combination | Repeat a sequence of four pads that grows by one each round. | First mistake |

## 11. About page assets

- **Animations:** every scene from section 9, live. Wide scenes span both columns. "Download .html"
  (`assets/js/about.js`) assembles one self-contained file in the browser from `base.css`, `iso.css`
  and `iso.js`, with a licence notice. It follows the system theme and works offline.
- **404 games:** a card per game showing it running by itself (`canvas[data-preview="<id>"]`), with a
  Play link to `404.html?game=<id>`. Previews animate only while on screen. They are not downloads.

## 12. Accessibility

- A "Skip to content" link, one `h1` per page and labelled sections.
- Visible focus: 2px `--link` outline.
- Controls are real buttons and links; toggles report `aria-pressed`, tabs use the tab roles.
- Status is always a word or symbol as well as a colour (the games use ✓ and ✕, pads are numbered).
- Drawings have text labels; decorative icons are `aria-hidden`.
- Games announce results through a live region. They rely on sight and timing, so the page's message
  and links never depend on them.
- Content is readable without JavaScript.

This list describes intent and markup. It is not a record of a screen reader or contrast audit.

## 13. Technical constraints

- **Content Security Policy** (`_headers`): everything same-origin, no inline scripts, no plugins.
  Inline `style` attributes are allowed. Put new behaviour in a file under `assets/js/`.
- **Script order:** `theme-init.js` in `<head>`; `site.js`, then page scripts, deferred. The 404 page
  skips `site.js`.
- **Stylesheets:** `base.css` everywhere; `iso.css` where a scene appears; `sections.css` for the
  landing page; `pages.css` for secondary pages; `extra.css` for More apps, Changelog, Feedback,
  About and Support.
- **Caching:** images for 7 days, CSS and JavaScript for an hour.
- **Search:** each page has a title, description, canonical URL and social tags; add new pages to
  `sitemap.xml`.

## 14. Adding things

**A page:** copy the head, navigation and footer from an existing page, set `aria-current`, add it to
every navigation and footer, `sitemap.xml` and the README file map, then run
`python3 scripts/website.py check`.

**A component:** use existing tokens, support both themes, check keyboard use, reduced motion and a
phone-width window.

**An isometric scene:** add a builder to `iso.js` and `BUILDERS`, an aspect ratio in `iso.css`, a
section in `iso-lab.html`, a card on the About page and a row in section 9.

**A game:** add its factory and an entry in `GAMES` (including `loop` and `still` for the idle
animation) in `games.js`, a card on the About page, its id in the README and a row in section 10.
