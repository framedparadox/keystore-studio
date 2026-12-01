/* Keystore Studio website — About page: saves an isometric animation as one self-contained HTML file.
   The file is assembled in the browser from the stylesheets and script the site itself uses, so it
   always matches what is on screen. */
(() => {
  "use strict";

  const buttons = [...document.querySelectorAll("[data-asset]")];
  if (!buttons.length || !window.fetch || !window.KSIso) return;
  const status = document.querySelector("[data-asset-status]");
  const SOURCES = ["../assets/css/base.css", "../assets/css/iso.css", "../assets/js/iso.js"];
  let loading = null;

  const load = () => {
    loading ||= Promise.all(
      SOURCES.map(async (url) => {
        const res = await fetch(url);
        if (!res.ok) throw new Error(`${url}: ${res.status}`);
        return res.text();
      })
    ).catch((err) => {
      loading = null; // let the next click try again
      throw err;
    });
    return loading;
  };

  const escape = (s) => s.replace(/&/g, "&amp;").replace(/</g, "&lt;").replace(/"/g, "&quot;");

  const build = (scene, title, [base, iso, script]) => {
    const copy = ["<", "/script"].join("");
    const data = scene.dataset.type ? ` data-type="${escape(scene.dataset.type)}"` : "";
    return `<!doctype html>
<!--
  ${title}: an isometric animation from https://keystore-studio.app/about/
  Copyright (c) 2026 Ajay Kontham (ajaykontham). MIT License:
  https://github.com/framedparadox/keystore-studio/blob/main/LICENSE
-->
<html lang="en">
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<title>${escape(title)}</title>
<style>
${base}
${iso}
body { min-height: 100vh; margin: 0; padding: 24px; display: grid; place-items: center; }
.asset-frame { width: min(100%, 960px, 120vh); }
</style>
</head>
<body>
<div class="asset-frame"><div class="iso-scene" data-scene="${scene.dataset.scene}"${data}></div></div>
<script>
${script.split(copy).join("<\\/script")}
${copy}>
</body>
</html>
`;
  };

  buttons.forEach((btn) => {
    btn.hidden = false; // only offered when this script can do the work
    btn.addEventListener("click", async () => {
      const name = btn.dataset.asset;
      const scene = document.querySelector(`.iso-scene[data-scene="${name}"]`);
      if (status) status.textContent = "";
      try {
        const html = build(scene, btn.dataset.assetTitle, await load());
        const a = document.createElement("a");
        a.href = URL.createObjectURL(new Blob([html], { type: "text/html" }));
        a.download = `keystore-studio-${name}.html`;
        document.body.appendChild(a);
        a.click();
        a.remove();
        window.setTimeout(() => URL.revokeObjectURL(a.href), 10000);
        if (status) status.textContent = `Saved ${a.download}.`;
      } catch (err) {
        console.error(err);
        if (status) status.textContent = "The download failed. Check your connection and try again.";
      }
    });
  });
})();
