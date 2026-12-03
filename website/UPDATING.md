# Updating the website for a release

Work through this from top to bottom for every release. Replace `X.Y.Z` with the new version.
Background on the files and hosting is in [README.md](README.md). This file is not deployed.

## 0. Rules

- **Release first, website second.** The pages may only describe files that are already on the
  GitHub release.
- **Verify, don't carry over.** Signing, sizes, platforms and requirements can change between
  releases. In 1.0.1 the Windows installer went from signed to unsigned and from 302 MB to 4.5 MB.
- **Run the check before and after deploying** (steps 4 and 6). It is not a substitute for reading
  the pages: it cannot tell whether a sentence is still true.

Between releases, mark a feature that is in the source but not in the download with
`<span class="ver">X.Y.Z</span>`. The check fails if the mark survives the release.

## 1. Gather the facts

```bash
gh release view vX.Y.Z -R framedparadox/keystore-studio --json publishedAt,isDraft,assets,body \
  --jq '.publishedAt, .isDraft, (.assets[] | "\(.size)\t\(.digest)\t\(.name)"), .body'
git log --oneline vPREVIOUS..vX.Y.Z
```

- [ ] The release is published, not a draft, and every expected file is there.
- [ ] The release notes name the right versions (the compare link too).
- [ ] The release date. The site uses the local (US Eastern) date; the feed uses the exact UTC time.
- [ ] Download the files into an empty folder and check how they are signed:

| Platform | Command |
| --- | --- |
| Windows (in PowerShell) | `Get-AuthenticodeSignature .\*.exe, .\*.msi, .\*.msix \| Format-List Path, Status, SignerCertificate` |
| macOS app | `codesign -dv --verbose=4 "Keystore Studio.app"` and `spctl -a -vv "Keystore Studio.app"` |
| macOS .pkg | `pkgutil --check-signature <file>.pkg` |

- [ ] An MSIX is only offered if it is signed (Windows refuses unsigned ones).
- [ ] Requirements: `minimumSystemVersion` and `webviewInstallMode` in `src-tauri/tauri.conf.json`,
      the base image in `scripts/installers/linux/Dockerfile`, and the package dependencies.
- [ ] New or changed network requests, stored data or third-party services since the last release
      (compare with `src/components/PrivacyPolicy.tsx`).

## 2. Screenshots

```bash
pnpm screenshots                  # regenerates docs/screenshots/ (only if the UI changed)
python3 scripts/website.py sync   # copies the used ones, deletes unused ones, stamps ?v=<hash>
```

- [ ] If the README shows a new picture, add it to a page. The check fails until you do.
- [ ] Update the `alt` text and captions to match what the new picture shows.
- [ ] Never copy a picture by hand without running `sync`. Browsers cache images for 7 days
      (`_headers`), so an image replaced under the same URL keeps showing the old version. The
      `?v=` stamp is what forces the new one.
- [ ] `assets/img/og.png` changes only if the tagline or platforms change (see README.md).

## 3. Edit the pages

### `index.html`
- [ ] JSON-LD: `softwareVersion`, `dateModified`, `operatingSystem`.
- [ ] Hero: version label, the "New in" link, platform line.
- [ ] Feature tour and feature sections: new behaviour, limits that no longer apply.
- [ ] `#new` gallery: replace with this release's features, and its "Also in" chips.
- [ ] Formats table and marquee.
- [ ] Privacy block: the number of network requests, the list, what is stored.
- [ ] `#specs`: heading, three platform cards, the spec list.
- [ ] `#faq`: installers, signing warnings, "Should I update?", answers that start with "No".
- [ ] Closing call to action: version.

### `downloads/index.html`
- [ ] `<title>`, description, Open Graph and Twitter tags.
- [ ] Hero buttons, security note, version.
- [ ] Sub-navigation title and the "What's new" link.
- [ ] Every download link goes to `releases/tag/vX.Y.Z`, never to `releases/download/…`.
- [ ] Three platform panels: file names, sizes (decimal MB), signing notes, install steps.
- [ ] `#files`: every file on the release, with sizes and install commands.
- [ ] Platform cards, build-from-source commands, requirements table.
- [ ] Data folders and uninstall steps.
- [ ] `#whats-new`: summary, release date, known limitations.

### `changelog/index.html` and `changelog/feed.xml`
- [ ] Meta descriptions.
- [ ] "Latest" card and version index.
- [ ] New `<article id="vX.Y.Z">` at the top, with Security first if anything affects older versions,
      then Added, Changed, Fixed, Known limitations, Pull requests.
- [ ] Move the "Latest" badge; remove the previous article's "Get" button.
- [ ] "Coming next": drop what shipped.
- [ ] Feed: new `<entry>` on top with `published`; update the feed's `<updated>`.
- [ ] Leave older entries, "Road to 1.0" and its illustration alone: they are history.

### Everything else
- [ ] `privacy/index.html`: version, "Last updated" date, network requests and their count, stored
      data. A policy change must also be in the app (`PrivacyPolicy.tsx`).
- [ ] `feedback/index.html`: default value of the version field.
- [ ] `support/index.html`: common problems and contact paths, if the behaviour they describe changed.
- [ ] `apps/index.html`: closing sentence and link; any new app.
- [ ] `about/index.html`: add a card under `#assets` for any new isometric scene.
- [ ] `assets/js/iso.js`: `VERSION` and the platform list in `platforms()`.
- [ ] `assets/js/pages.js`: the platform-picker note.
- [ ] `sitemap.xml`: `lastmod` of the pages you changed; add new pages.
- [ ] `README.md` in this folder, if files or the process changed.
- [ ] `design.md`, if colours, type, components, scenes or games changed.

### Outside this folder (visitors reach these from the site)
- [ ] Root `README.md`: download table, signing notes, requirements, release workflow description.
- [ ] `docs/screenshots/README.md`: the version and picture count at the top (edited by hand).
- [ ] `scripts/installers/linux/io.keystorestudio.desktop.metainfo.xml`: add the `<release>`.
- [ ] GitHub release notes.

## 4. Check

```bash
python3 scripts/website.py check
```

It must end with "Website is in step with X.Y.Z." It compares the pages with the app version, the
screenshots and the published release (needs `gh`; add `--offline` to skip that), and checks internal
links, XML and JSON-LD. Read the list of older version numbers it prints: each must be meant
historically.

## 5. Preview

```bash
cd website && python3 -m http.server 8000    # http://localhost:8000/
```

- [ ] All seven pages, in light and dark, on a wide and a phone-width window.
- [ ] Downloads: switch between Windows, macOS and Linux; each download link opens the new release.
- [ ] No console errors.

## 6. Deploy and verify

Ask whoever owns the site before deploying. Then either:

```bash
cd website && npx wrangler deploy
```

or push to the `website` branch, which runs `.github/workflows/website.yml`. That branch did not
exist on GitHub at the time of the 1.0.1 update; create it from the commit you want live, or run the
workflow by hand.

```bash
python3 scripts/website.py check --live      # deployed files match this checkout
```

## 7. Tell search engines

After every deploy, in [Google Search Console](https://search.google.com/search-console):

- [ ] **Sitemaps:** `https://keystore-studio.app/sitemap.xml` shows "Success".
- [ ] **URL inspection → Request indexing** for the home, downloads and changelog pages.
- [ ] **Pages** report: no unexpected exclusions.

One-time setup:

1. Add a **Domain** property for `keystore-studio.app`. The domain already has a
   `google-site-verification` DNS TXT record; if it belongs to another Google account, add the new
   record Google shows (Cloudflare → DNS). Keep verification records in place.
2. Submit the sitemap and request indexing as above.
3. In [Bing Webmaster Tools](https://www.bing.com/webmasters), import the site from Search Console.

### Showing up for the author's names

The names to cover are **Ajay Kontham**, **ajaykontham**, **Framed Paradox** and **framedparadox**.

On the site (keep these when editing):

- Home `<title>`, description and `<meta name="author">`.
- The visible "Who makes it" section, the matching FAQ answer and the footer credit.
- JSON-LD `Person` (with the other names in `alternateName`) and `Organization`, linked to the app.
- `sameAs` may list only profiles that really belong to the author. Don't repeat names as keyword
  lists or hidden text; Google treats that as spam.

Off the site (links from other pages count for a lot, and only the author can add them):

- [ ] `ajaykontham.com`: a link to `https://keystore-studio.app/` with text such as
      "Keystore Studio by Ajay Kontham".
- [ ] `framedparadox.com`: the same link, naming Framed Paradox.
- [ ] GitHub repository description, for example "Keystore Studio by Ajay Kontham (framedparadox):
      desktop app for Java keystores, PKCS#12 and X.509 certificates".
- [ ] GitHub profiles `ajaykontham` and `framedparadox`: full name, website, and a profile README
      that links the app.
- [ ] Other places the author publishes (Marketplace publisher page, social profiles, articles).

Validate structured data with the [Schema Markup Validator](https://validator.schema.org/). Google's
software rich result also needs a rating or review; add one only if real ratings exist.

Indexing usually takes from a few days to a few weeks, and no change guarantees a position. Check
progress with a `site:keystore-studio.app` search and the Search Console **Performance** report,
filtered by query.
