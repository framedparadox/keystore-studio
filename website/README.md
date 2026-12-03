# Keystore Studio website

**Releasing a new version? Follow [UPDATING.md](UPDATING.md).**
Colours, type, components, scenes and games are described in [design.md](design.md).

A static site: plain HTML, CSS and JavaScript. No build step, no frameworks, no CDNs, no web fonts,
no tracking cookies and no analytics. Every file the pages load is in this folder.
The consent banner (`assets/js/site.js`) gates the one stored preference, the theme.

## Preview locally

```bash
cd website
python3 -m http.server 8000
# open http://localhost:8000/
```

Open it through a server rather than as `file://` so the relative links and `site.webmanifest`
behave as they will when hosted. Python's server shows its own error page for missing files: open
<http://localhost:8000/404.html> to see ours, or run `npx wrangler dev` to serve it for any missing path.

## File map

| Path | What it is |
| --- | --- |
| `index.html` | Landing page, including the `#new` section (this release's screenshot gallery) and `#author`. Its `<head>` holds the title, description, Open Graph/Twitter tags and the JSON-LD graph (website, app, author, publisher). |
| `downloads/index.html` | Downloads: OS-aware build card (Windows, macOS, Linux), every release file (`#files`), platform cards, build from source (`#source`), requirements, data folders, release notes. Download links open the release page on GitHub. |
| `downloads/Keystore Studio_1.0.0_x64-setup.exe` | Leftover 1.0.0 installer, tracked with Git LFS. Not deployed and not linked. |
| `privacy/index.html` | Privacy page (app and website). |
| `changelog/index.html` | Changelog: one `<article id="v<version>">` per release (categorised entries, known limitations, pull requests), the "Road to 1.0" timeline from the commit history, and "Coming next". |
| `changelog/feed.xml` | Atom feed of releases, linked from the changelog's `<head>`. One `<entry>` per release. |
| `apps/index.html` | More apps: the developer's other Windows apps, VS Code extensions and MCP/CLI packages. |
| `about/index.html` | About: the author (`#author`) and `#assets`: every isometric animation, each downloadable as one self-contained HTML file, and running previews of the five 404 games. |
| `feedback/index.html` | Feedback form. It builds a `mailto:hello@keystore-studio.app` link in the browser and opens the visitor's mail app; there is no backend or form service. |
| `support/index.html` | Support: in-app help, common problems, what to include in a bug report, and how to report a security issue in private. |
| `404.html` | Not-found page, served for any missing path, with one of five isometric games picked at random (`?game=chain\|rotate\|network\|certs\|vault` picks one). Self-contained styles and root-absolute paths, so it renders at any path. |
| `assets/js/404.js`, `assets/js/games.js` | The 404 page's requested-path line and its games (canvas; nothing stored or sent). `games.js` also draws the previews on the About page. |
| `design.md` | Design reference for the site. Not deployed. |
| `og.html` | Development page that is the source of `assets/img/og.png`. Not linked; `noindex`. |
| `assets/css/base.css` | Tokens, type, buttons, nav, footer, reveal utilities. Shared by every page. |
| `assets/css/sections.css`, `assets/js/sections.js` | Landing-page sections. |
| `assets/css/iso.css`, `assets/js/iso.js` | Isometric 3D scenes (`<div class="iso-scene" data-scene="…">`), including `apps`, `changelog` and `feedback` for the pages below. Preview them all on `iso-lab.html`. |
| `assets/css/extra.css`, `assets/js/extra.js` | More apps, Changelog, Feedback and Support pages (layout, scene links, the feedback form's mailto builder). Loaded after `pages.css`/`pages.js`, whose tabs and table of contents they reuse. The Support page loads the stylesheet only. |
| `assets/js/about.js` | About page downloads: builds each HTML file in the browser from `base.css`, `iso.css` and `iso.js`. Its page styles are in `extra.css`. |
| `assets/img/apps/` | Icons of the developer's other apps, self-hosted so the pages make no third-party requests. |
| `assets/css/pages.css`, `assets/js/pages.js` | Downloads and privacy pages. |
| `assets/js/site.js` | Theme, nav, reveal on scroll, copy buttons, `:root[data-os]` detection. |
| `assets/img/` | App icon, favicon, social card (`og.png`), app screenshots (`shots/`): copies of the files in `docs/screenshots/` that the pages use, and no others. Managed by `python3 scripts/website.py sync`, which also stamps each image URL with `?v=<content hash>` so replaced pictures get past the 7-day cache. |
| `robots.txt`, `sitemap.xml`, `site.webmanifest` | Crawling and install metadata. |
| `assets/js/theme-init.js` | Applies the saved theme before first paint; load it in `<head>` on every page. |
| `wrangler.jsonc`, `.assetsignore`, `_headers`, `_redirects` | Cloudflare hosting config (see Hosting). |

## Installers

Every download link on `downloads/index.html` opens the latest GitHub release page
(`https://github.com/framedparadox/keystore-studio/releases/tag/v<version>`), where visitors pick the
file. The page names each file and its size but never links to a file directly. The installers are
built by `.github/workflows/release-download.yml` for Windows, macOS and Linux. The Windows and macOS
links on the landing page still point at the release files.

The R2 route (`downloads.keystore-studio.app`, `.github/workflows/website-installers.yml`) is set up
but no page links to it, and it handles only some of the formats.

## Releasing the next version

Follow [UPDATING.md](UPDATING.md). Check the site at any time with
`python3 scripts/website.py check`.

## Hosting

The site is a Cloudflare Worker with static assets only (`wrangler.jsonc`), on
`keystore-studio.app` and `www.keystore-studio.app`.

- **Deploys:** `.github/workflows/website.yml` runs `wrangler deploy` from this folder on every push
  to the `website` branch that touches `website/`. By hand: `cd website && npx wrangler deploy`.
- **Not deployed:** `.assetsignore` keeps out the installers (Workers assets cap files at 25 MiB),
  the dev pages (`iso-lab.html`, `og.html`), this README, `UPDATING.md`, `design.md` and the Wrangler config.
- **Headers and redirects:** `_headers` sets a strict CSP (same-origin only, no inline scripts) and
  security headers; `_redirects` adds short URLs such as `/download` and `/releases`. If you add a third-party
  resource, a form backend or analytics, loosen the CSP for exactly that and update the privacy page.
- **One-time Cloudflare setup:**
  1. Enable R2 in the dashboard, create the bucket `keystore-studio-downloads`, and connect the
     custom domain `downloads.keystore-studio.app` to it (Bucket → Settings → Custom Domains).
  2. Create an API token with *Workers Scripts: Edit*, *Workers Routes: Edit* on the
     `keystore-studio.app` zone and *R2: Edit*, and add it with your account ID as the repository
     secrets `CLOUDFLARE_API_TOKEN` and `CLOUDFLARE_ACCOUNT_ID`.
  3. Run the `website` workflow (Actions → Run workflow).
  4. For feedback mail, route `hello@keystore-studio.app` to your inbox with Cloudflare Email Routing.
- **404:** `404.html` uses root-absolute paths (`/assets/…`, `/downloads/`) because it is served at
  any missing path. Locally it only renders correctly when served from the site root.

## Regenerating the social card

```bash
python3 -m http.server 8000 &
"<path to Chrome>" --headless=new --hide-scrollbars --force-device-scale-factor=1 \
  --window-size=1200,630 --screenshot=assets/img/og.png "http://localhost:8000/og.html"
```
