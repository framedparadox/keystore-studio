/* 404 page: show the requested path, or greet visitors who came to play (links on the About page). */
(function () {
  var el = document.getElementById("nf-path");
  if (!el || !location.pathname) return;
  if (/^\/404(\.html)?$/.test(location.pathname)) {
    document.querySelector("h1").textContent = "Pick up a game.";
    el.parentNode.textContent = "This is the screen a broken link leads to. Play a round.";
    return;
  }
  var path = location.pathname;
  try { path = decodeURIComponent(path); } catch (e) {}
  el.textContent = path.slice(0, 120);
})();
