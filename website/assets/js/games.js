/* Keystore Studio website — five small isometric games.
   404 page ([data-game]): one is picked at random and ?game=<id> picks a given one.
   About page (canvas[data-preview="<id>"]): each game is shown running by itself.
   Drawn on a canvas with the page's theme colours. No dependencies, nothing stored, nothing sent. */
(() => {
  "use strict";

  const root = document.querySelector("[data-game]");
  const previews = [...document.querySelectorAll("canvas[data-preview]")];
  if (!root && !previews.length) return;
  let ctx; /* the canvas being drawn */
  const reduceMotion = window.matchMedia("(prefers-reduced-motion: reduce)");

  const W = 600; /* logical play area; canvases are this shape or wider */
  const H = 450;
  const C = Math.cos(Math.PI / 6);
  const clamp = (v, a, b) => Math.min(b, Math.max(a, v));
  const rand = (n) => Math.floor(Math.random() * n);
  const STEP = { up: [0, -1], down: [0, 1], left: [-1, 0], right: [1, 0] };

  /* ---------- Colours (CSS custom properties, so light and dark both work) ---------- */
  let col = {};
  const readColours = () => {
    const css = getComputedStyle(document.documentElement);
    const v = (n) => css.getPropertyValue(n).trim();
    col = {
      paper: [v("--iso-top"), v("--iso-left"), v("--iso-right")],
      ink: [v("--iso-ink-top"), v("--iso-ink-left"), v("--iso-ink-right")],
      edge: v("--iso-edge"),
      text: v("--ink"),
      onInk: v("--on-brand"),
      muted: v("--muted"),
      ok: v("--ok"),
      warn: v("--warn"),
      bad: v("--bad"),
      info: v("--info"),
    };
  };

  /* ---------- Isometric drawing. x runs down-right, y down-left, z up. ---------- */
  const view = { ox: W / 2, oy: H / 2, u: 40 };
  const at = (x, y, z = 0) => [view.ox + (x - y) * C * view.u, view.oy + ((x + y) / 2 - z) * view.u];
  /* Screen point back to the floor plane at height z. */
  const floorAt = ([sx, sy], z = 0) => {
    const a = (sx - view.ox) / (C * view.u);
    const b = ((sy - view.oy) / view.u + z) * 2;
    return [(a + b) / 2, (b - a) / 2];
  };
  const poly = (points, fill, shade) => {
    ctx.beginPath();
    points.forEach(([x, y], i) => (i ? ctx.lineTo(x, y) : ctx.moveTo(x, y)));
    ctx.closePath();
    ctx.fillStyle = fill;
    ctx.fill();
    if (shade) {
      ctx.fillStyle = `rgba(0,0,0,${shade})`;
      ctx.fill();
    }
    ctx.strokeStyle = col.edge;
    ctx.lineWidth = 1;
    ctx.stroke();
  };
  /* A box with its minimum corner at (x, y, z). mat: paper, ink, ok, warn, bad or info. */
  function box(x, y, z, w, d, h, mat = "paper") {
    const solid = Array.isArray(col[mat]);
    const face = (i) => (solid ? col[mat][i] : col[mat]);
    const shade = (a) => (solid ? 0 : a);
    const t = z + h;
    poly([at(x, y + d, t), at(x + w, y + d, t), at(x + w, y + d, z), at(x, y + d, z)], face(1), shade(0.18));
    poly([at(x + w, y, t), at(x + w, y + d, t), at(x + w, y + d, z), at(x + w, y, z)], face(2), shade(0.34));
    poly([at(x, y, t), at(x + w, y, t), at(x + w, y + d, t), at(x, y + d, t)], face(0));
  }
  /* Text lying on a horizontal face, centred on (x, y, z). */
  function label(text, x, y, z, size, colour) {
    const [sx, sy] = at(x, y, z);
    ctx.save();
    ctx.translate(sx, sy);
    ctx.transform(C, 0.5, -C, 0.5, 0, 0);
    ctx.fillStyle = colour;
    ctx.font = `700 ${size}px -apple-system, BlinkMacSystemFont, "Segoe UI", system-ui, sans-serif`;
    ctx.textAlign = "center";
    ctx.textBaseline = "middle";
    ctx.fillText(text, 0, 0);
    ctx.restore();
  }
  /* Which of the four isometric directions a tap lies in, seen from a screen point. */
  const towards = ([tx, ty], [fx, fy]) => (tx >= fx ? (ty < fy ? "up" : "right") : ty < fy ? "left" : "down");

  /* =====================================================================
     1. Build the chain — drop sliding blocks on top of each other.
     ===================================================================== */
  function stack(api) {
    const BH = 0.55;
    const tower = [{ x: 0, y: 0, w: 4, d: 4 }];
    let cuts = [];
    let t = 0;
    let moving;
    const next = () => {
      const top = tower[tower.length - 1];
      const axis = tower.length % 2 ? "x" : "y";
      t = 0;
      moving = { ...top, axis };
      moving[axis] = top[axis] - 5;
    };
    next();
    let lift = 0;
    const drop = () => {
      const top = tower[tower.length - 1];
      const a = moving.axis;
      const size = a === "x" ? "w" : "d";
      let off = moving[a] - top[a];
      if (Math.abs(off) < 0.14) off = 0;
      const keep = top[size] - Math.abs(off);
      if (keep <= 0) return api.over("The block missed the chain.");
      const placed = { x: top.x, y: top.y, w: top.w, d: top.d };
      placed[a] = top[a] + Math.max(0, off);
      placed[size] = keep;
      if (off) {
        const cut = { ...placed, z: tower.length * BH, v: 0, behind: off < 0 };
        cut[a] = off < 0 ? top[a] + off : top[a] + top[size];
        cut[size] = Math.abs(off);
        cuts.push(cut);
      }
      tower.push(placed);
      api.score(tower.length - 1);
      api.say(off ? `Block ${tower.length - 1}.` : `Block ${tower.length - 1}, a perfect fit.`);
      next();
    };
    return {
      update(dt) {
        t += dt;
        const top = tower[tower.length - 1];
        const speed = Math.min(1.7 + tower.length * 0.07, 3.4);
        /* Back and forth between -5 and +5 around the block below, starting at -5. */
        const phase = (t * speed * 0.2) % 2;
        moving[moving.axis] = top[moving.axis] + (phase < 1 ? 10 * phase - 5 : 15 - 10 * phase);
        cuts.forEach((c) => {
          c.v += 18 * dt;
          c.z -= c.v * dt;
        });
        cuts = cuts.filter((c) => c.z > -12);
        lift += (Math.max(0, tower.length - 5) * BH - lift) * Math.min(1, dt * 5);
      },
      draw() {
        Object.assign(view, { ox: W / 2, u: 38, oy: 250 + lift * 38 });
        const mat = (i) => (i % 2 ? "paper" : "ink");
        cuts.filter((c) => c.behind).forEach((c) => box(c.x - 2, c.y - 2, c.z, c.w, c.d, BH, "warn"));
        box(-2, -2, -3, 4, 4, 3 + BH, "ink");
        tower.forEach((b, i) => i && box(b.x - 2, b.y - 2, i * BH, b.w, b.d, BH, mat(i)));
        cuts.filter((c) => !c.behind).forEach((c) => box(c.x - 2, c.y - 2, c.z, c.w, c.d, BH, "warn"));
        box(moving.x - 2, moving.y - 2, tower.length * BH, moving.w, moving.d, BH, "info");
      },
      input(e) {
        if (e.tap || e.key === "act") drop();
      },
    };
  }

  /* =====================================================================
     2. Rotate the keys — hop over a pyramid and turn every top, avoiding
        the expired certificate that follows you.
     ===================================================================== */
  function pyramid(api) {
    const N = 5;
    const on = (i, j) => i >= 0 && j >= 0 && i + j < N;
    const key = (i, j) => `${i},${j}`;
    const zOf = (i, j) => N - (i + j);
    let done;
    let me;
    let foe;
    let wait;
    let level = 0;
    let lives = 3;
    let score = 0;
    const actor = (i, j) => ({ i, j, fi: i, fj: j, t: 1 });
    const place = () => {
      me = actor(0, 0);
      const corner = Math.random() < 0.5 ? N - 1 : 0;
      foe = actor(corner, N - 1 - corner);
      wait = 1.8;
    };
    const round = () => {
      level += 1;
      done = new Set([key(0, 0)]);
      place();
    };
    round();
    api.lives(lives);
    const hop = (a, i, j) => Object.assign(a, { fi: a.i, fj: a.j, i, j, t: 0 });
    const caught = () => {
      if (me.i !== foe.i || me.j !== foe.j) return false;
      lives -= 1;
      api.lives(lives);
      if (!lives) api.over("The expired certificate caught you.");
      else {
        api.say(`Caught. ${lives} ${lives === 1 ? "life" : "lives"} left.`);
        place();
      }
      return true;
    };
    const drawActor = (a, mat) => {
      const k = clamp(a.t, 0, 1);
      const i = a.fi + (a.i - a.fi) * k;
      const j = a.fj + (a.j - a.fj) * k;
      const z = zOf(a.fi, a.fj) + (zOf(a.i, a.j) - zOf(a.fi, a.fj)) * k + Math.sin(k * Math.PI) * 0.7;
      box(i + 0.27, j + 0.27, z, 0.46, 0.46, 0.55, mat);
    };
    return {
      update(dt) {
        me.t += dt * 7;
        foe.t += dt * 5;
        wait -= dt;
        if (wait > 0) return;
        wait = Math.max(0.42, 1.05 - level * 0.12);
        const moves = Object.values(STEP)
          .map(([x, y]) => [foe.i + x, foe.j + y])
          .filter(([i, j]) => on(i, j));
        const dist = ([i, j]) => Math.abs(i - me.i) + Math.abs(j - me.j);
        moves.sort((a, b) => dist(a) - dist(b));
        /* Mostly chases, sometimes wanders, so it can be shaken off. */
        const [i, j] = Math.random() < 0.7 ? moves[0] : moves[rand(moves.length)];
        hop(foe, i, j);
        caught();
      },
      draw() {
        Object.assign(view, { ox: W / 2, oy: 290, u: 48 });
        for (let sum = 0; sum < N; sum++) {
          for (let i = 0; i <= sum; i++) {
            const j = sum - i;
            const z = zOf(i, j);
            box(i, j, 0, 1, 1, z - 0.14, "paper");
            box(i, j, z - 0.14, 1, 1, 0.14, done.has(key(i, j)) ? "ink" : "paper");
          }
        }
        drawActor(foe, "bad");
        drawActor(me, "ok");
      },
      input(e) {
        const dir = e.tap ? towards(e.tap, at(me.i + 0.5, me.j + 0.5, zOf(me.i, me.j) + 0.3)) : e.key;
        const s = STEP[dir];
        if (!s || me.t < 0.7) return;
        const i = me.i + s[0];
        const j = me.j + s[1];
        if (!on(i, j)) return;
        hop(me, i, j);
        if (caught()) return;
        if (!done.has(key(i, j))) {
          done.add(key(i, j));
          api.score((score += 1));
        }
        if (done.size === (N * (N + 1)) / 2) {
          api.say(`All keys rotated. Round ${level + 1}.`);
          round();
        }
      },
    };
  }

  /* =====================================================================
     3. Cross the network — take your key through the traffic.
     ===================================================================== */
  function traffic(api) {
    const COLS = 7;
    const ROWS = 9;
    const SAFE = new Set([0, 4, ROWS - 1]);
    const SPAN = COLS + 4;
    let lanes;
    let me;
    let lives = 3;
    let score = 0;
    const home = () => (me = { x: 3, y: ROWS - 1 });
    const build = () => {
      lanes = [];
      for (let y = 1; y < ROWS - 1; y++) {
        if (SAFE.has(y)) continue;
        const speed = (0.8 + Math.random() * 0.8 + score * 0.18) * (y % 2 ? 1 : -1);
        const n = Math.random() < 0.5 ? 2 : 3;
        const start = Math.random() * SPAN;
        lanes.push({ y, speed, cars: Array.from({ length: n }, (_, k) => (start + (k * SPAN) / n) % SPAN) });
      }
    };
    build();
    home();
    api.lives(lives);
    const LEN = 1.4;
    const carX = (c) => c - 2;
    const hit = () => {
      const lane = lanes.find((l) => l.y === me.y);
      if (!lane || !lane.cars.some((c) => carX(c) < me.x + 0.75 && carX(c) + LEN > me.x + 0.25)) return;
      lives -= 1;
      api.lives(lives);
      if (!lives) api.over("Your key was lost in traffic.");
      else {
        api.say(`Hit. ${lives} ${lives === 1 ? "life" : "lives"} left.`);
        home();
      }
    };
    return {
      update(dt) {
        lanes.forEach((l) => (l.cars = l.cars.map((c) => (((c + l.speed * dt) % SPAN) + SPAN) % SPAN)));
        hit();
      },
      draw() {
        Object.assign(view, { ox: 333, oy: 88, u: 38 });
        for (let y = 0; y < ROWS; y++) box(0, y, -0.4, COLS, 1, 0.4, y === 0 ? "ok" : SAFE.has(y) ? "paper" : "ink");
        label("SERVER", COLS / 2, 0.5, 0, 20, "#fff");
        for (let y = 0; y < ROWS; y++) {
          const lane = lanes.find((l) => l.y === y);
          const things = lane
            ? lane.cars.map((c) => {
                /* Cars are cut off at the board's edges. */
                const a = Math.max(0, carX(c));
                const b = Math.min(COLS, carX(c) + LEN);
                return { x: a, draw: () => b > a && box(a, y + 0.18, 0, b - a, 0.64, 0.5, y % 2 ? "warn" : "bad") };
              })
            : [];
          if (me.y === y) {
            things.push({
              x: me.x,
              draw: () => {
                box(me.x + 0.25, y + 0.25, 0, 0.5, 0.5, 0.6, "info");
                label("KEY", me.x + 0.5, y + 0.5, 0.6, 9, "#fff");
              },
            });
          }
          things.sort((a, b) => a.x - b.x).forEach((t) => t.draw());
        }
      },
      input(e) {
        const dir = e.tap ? towards(e.tap, at(me.x + 0.5, me.y + 0.5, 0.3)) : e.key;
        const s = STEP[dir];
        if (!s) return;
        me.x = clamp(me.x + s[0], 0, COLS - 1);
        me.y = clamp(me.y + s[1], 0, ROWS - 1);
        if (me.y === 0) {
          api.score((score += 1));
          api.say(`Delivered ${score}. The traffic speeds up.`);
          build();
          home();
        } else hit();
      },
    };
  }

  /* =====================================================================
     4. Catch the certificates — collect valid ones, dodge expired ones.
     ===================================================================== */
  function catcher(api) {
    const N = 5;
    const TOP = 5;
    const me = { x: 2, y: 2 };
    let drops = [];
    let wait = 0.4;
    let lives = 3;
    let score = 0;
    let last = { x: 2, y: 2 };
    api.lives(lives);
    const spawn = () => {
      const valid = Math.random() < 0.72;
      let x;
      let y;
      /* A valid one lands within reach of the one before it. */
      do {
        x = rand(N);
        y = rand(N);
      } while ((valid && Math.abs(x - last.x) + Math.abs(y - last.y) > 3) || drops.some((d) => d.x === x && d.y === y));
      if (valid) last = { x, y };
      drops.push({ x, y, z: TOP, valid, v: Math.min(1.7 + score * 0.07, 3.6) });
    };
    const lose = (why) => {
      lives -= 1;
      api.lives(lives);
      if (!lives) api.over(why);
      else api.say(`${why} ${lives} ${lives === 1 ? "life" : "lives"} left.`);
    };
    return {
      update(dt) {
        wait -= dt;
        if (wait <= 0) {
          spawn();
          wait = Math.max(0.95, 1.8 - score * 0.045);
        }
        for (const d of drops) {
          d.z -= d.v * dt;
          if (d.z > 0.4) continue;
          const here = d.x === me.x && d.y === me.y;
          if (!here && d.z > 0) continue;
          d.gone = true;
          if (here && d.valid) api.score((score += 1));
          else if (here) lose("You caught an expired certificate.");
          else if (d.valid) lose("A valid certificate slipped past.");
          if (!lives) break;
        }
        drops = drops.filter((d) => !d.gone);
      },
      draw() {
        Object.assign(view, { ox: W / 2, oy: 178, u: 45 });
        box(-0.2, -0.2, -0.6, N + 0.4, N + 0.4, 0.45, "ink");
        for (let s = 0; s <= (N - 1) * 2; s++) {
          for (let x = 0; x < N; x++) {
            const y = s - x;
            if (y < 0 || y >= N) continue;
            box(x + 0.03, y + 0.03, -0.15, 0.94, 0.94, 0.15, "paper");
          }
        }
        /* Landing markers, then the tray and the falling certificates from back to front. */
        drops.forEach((d) => {
          ctx.globalAlpha = clamp(1 - d.z / TOP, 0.2, 0.75);
          const m = d.valid ? "ok" : "bad";
          poly([at(d.x + 0.15, d.y + 0.15), at(d.x + 0.85, d.y + 0.15), at(d.x + 0.85, d.y + 0.85), at(d.x + 0.15, d.y + 0.85)], col[m]);
          ctx.globalAlpha = 1;
        });
        const things = drops.map((d) => ({
          order: d.x + d.y + 0.1,
          draw: () => {
            box(d.x + 0.2, d.y + 0.2, d.z, 0.6, 0.6, 0.16, d.valid ? "ok" : "bad");
            label(d.valid ? "✓" : "✕", d.x + 0.5, d.y + 0.5, d.z + 0.16, 20, "#fff");
          },
        }));
        things.push({ order: me.x + me.y, draw: () => box(me.x + 0.12, me.y + 0.12, 0, 0.76, 0.76, 0.35, "ink") });
        things.sort((a, b) => a.order - b.order).forEach((t) => t.draw());
      },
      input(e) {
        if (e.tap) {
          const [x, y] = floorAt(e.tap).map(Math.floor);
          if (x >= 0 && y >= 0 && x < N && y < N) Object.assign(me, { x, y });
          return;
        }
        const s = STEP[e.key];
        if (!s) return;
        me.x = clamp(me.x + s[0], 0, N - 1);
        me.y = clamp(me.y + s[1], 0, N - 1);
      },
    };
  }

  /* =====================================================================
     5. Vault combination — watch the pads light up, then repeat them.
     ===================================================================== */
  function vault(api) {
    /* Listed by where they appear on screen. */
    const PADS = [
      { n: 1, name: "Top", key: "up", x: 0, y: 0, mat: "info" },
      { n: 2, name: "Right", key: "right", x: 1, y: 0, mat: "ok" },
      { n: 3, name: "Left", key: "left", x: 0, y: 1, mat: "warn" },
      { n: 4, name: "Bottom", key: "down", x: 1, y: 1, mat: "bad" },
    ];
    const GAP = 2.2;
    const code = [];
    let phase = "show";
    let t = -0.6;
    let step = 0;
    let said = -1;
    let flash = null;
    const grow = () => {
      code.push(rand(4));
      phase = "show";
      t = -0.7;
      said = -1;
    };
    grow();
    const beat = () => Math.max(0.42, 0.78 - code.length * 0.035);
    const lit = () => {
      if (phase === "show") {
        if (t < 0) return null;
        const i = Math.floor(t / beat());
        return i < code.length && t % beat() < beat() * 0.65 ? code[i] : null;
      }
      return flash && flash.t > 0 ? flash.pad : null;
    };
    return {
      update(dt) {
        if (flash) flash.t -= dt;
        if (phase === "show") {
          t += dt;
          const i = Math.floor(t / beat());
          if (t >= 0 && i < code.length && i !== said) {
            said = i;
            api.say(`${PADS[code[i]].name}.`);
          }
          if (t >= code.length * beat()) {
            phase = "play";
            step = 0;
            api.say("Your turn.");
          }
        } else if (phase === "pause") {
          t += dt;
          if (t > 0.5) grow();
        }
      },
      draw() {
        Object.assign(view, { ox: W / 2, oy: 130, u: 56 });
        box(-0.35, -0.35, -0.8, 4.4, 4.4, 0.8, "ink");
        const on = lit();
        PADS.forEach((p, i) => {
          const x = p.x * GAP;
          const y = p.y * GAP;
          const h = on === i ? 0.22 : 0.55;
          box(x, y, 0, 1.5, 1.5, h, on === i ? p.mat : "paper");
          label(String(p.n), x + 0.75, y + 0.75, h, 34, on === i ? "#fff" : col.text);
        });
        ctx.fillStyle = col.muted;
        ctx.font = '600 17px -apple-system, BlinkMacSystemFont, "Segoe UI", system-ui, sans-serif';
        ctx.textAlign = "center";
        ctx.fillText(phase === "play" ? `Your turn: ${step} of ${code.length}` : "Watch…", W / 2, 36);
      },
      input(e) {
        if (phase !== "play") return;
        let i = -1;
        if (e.tap) {
          const [x, y] = floorAt(e.tap, 0.55);
          i = PADS.findIndex((p) => x >= p.x * GAP && x <= p.x * GAP + 1.5 && y >= p.y * GAP && y <= p.y * GAP + 1.5);
        } else i = PADS.findIndex((p) => p.key === e.key || String(p.n) === e.key);
        if (i < 0) return;
        flash = { pad: i, t: 0.22 };
        if (i !== code[step]) return api.over(`Wrong pad. It was ${PADS[code[step]].name.toLowerCase()}.`);
        step += 1;
        if (step === code.length) {
          api.score(code.length);
          phase = "pause";
          t = 0;
        }
      },
    };
  }

  const GAMES = [
    {
      id: "chain",
      loop: 12,
      still: 1,
      name: "Build the chain",
      goal: "Stack each block on the one below. Overhang is cut off.",
      controls: "Tap, click or press Space to drop.",
      make: stack,
    },
    {
      id: "rotate",
      loop: 10,
      still: 2.2,
      auto: 0.5, /* idle screen: a random hop this often, in seconds */
      name: "Rotate the keys",
      goal: "Hop on every block to darken its top. Stay clear of the red one.",
      controls: "Arrow keys, or tap in the direction you want to hop.",
      make: pyramid,
    },
    {
      id: "network",
      loop: 12,
      still: 1,
      name: "Cross the network",
      goal: "Take the key through the traffic to the server.",
      controls: "Arrow keys, or tap in the direction you want to move.",
      make: traffic,
    },
    {
      id: "certs",
      loop: 10,
      still: 1.4,
      name: "Catch the certificates",
      goal: "Catch the green ✓ ones. Dodge the red ✕ ones.",
      controls: "Arrow keys, or tap a tile.",
      make: catcher,
    },
    {
      id: "vault",
      loop: 2.6,
      still: 0.9,
      name: "Vault combination",
      goal: "Watch the pads, then press them in the same order.",
      controls: "Tap the pads, or use keys 1–4 or the arrows.",
      make: vault,
    },
  ];

  /* ---------- Drawing a game on a canvas ---------- */
  const render = (game, canvas) => {
    ctx = canvas.getContext("2d");
    if (!ctx) return;
    ctx.setTransform(1, 0, 0, 1, 0, 0);
    ctx.clearRect(0, 0, canvas.width, canvas.height);
    /* The play area keeps its shape and sits in the middle of a wider canvas. */
    const k = canvas.height / H;
    ctx.setTransform(k, 0, 0, k, (canvas.width - W * k) / 2, 0);
    game.draw();
  };
  const fit = (canvas) => {
    const r = canvas.getBoundingClientRect();
    if (!r.width) return;
    const dpr = Math.min(window.devicePixelRatio || 1, 2);
    canvas.width = Math.round(r.width * dpr);
    canvas.height = Math.round(r.height * dpr);
  };
  const watchSize = (canvas, redraw) => {
    const apply = () => {
      fit(canvas);
      redraw();
    };
    if ("ResizeObserver" in window) new ResizeObserver(apply).observe(canvas);
    else window.addEventListener("resize", apply);
    apply();
  };
  /* Colours follow the system theme and the site's theme button. */
  const onTheme = (redraw) => {
    const apply = () => {
      readColours();
      redraw();
    };
    window.matchMedia("(prefers-color-scheme: dark)").addEventListener?.("change", apply);
    window.addEventListener("ks:theme", apply);
  };

  /* A game running by itself: no score, no messages, and a fresh board when it ends or after meta.loop
     seconds. It starts meta.still seconds in, so a motionless picture still shows the game under way. */
  const demo = (meta) => {
    let inner;
    let age;
    let ended;
    let nextMove;
    const restart = () => {
      age = 0;
      nextMove = meta.auto;
      ended = false;
      inner = meta.make({ score() {}, lives() {}, say() {}, over: () => (ended = true) });
    };
    const update = (dt) => {
      age += dt;
      if (ended || age > meta.loop) restart();
      if (meta.auto && age > nextMove) {
        nextMove += meta.auto;
        inner.input({ key: Object.keys(STEP)[rand(4)] });
      }
      inner.update(dt);
    };
    restart();
    for (let i = 0; i < meta.still * 60; i++) update(1 / 60);
    return { update, draw: () => inner.draw() };
  };

  readColours();

  /* ---------- About page: previews that run while they are on screen ---------- */
  if (previews.length) {
    const shown = previews
      .map((canvas) => ({ canvas, meta: GAMES.find((g) => g.id === canvas.dataset.preview), visible: false }))
      .filter((p) => p.meta);
    shown.forEach((p) => (p.game = demo(p.meta)));
    let raf = 0;
    let last = 0;
    const frame = (now) => {
      const dt = Math.min(0.05, Math.max(0, (now - last) / 1000));
      last = now;
      const active = reduceMotion.matches ? [] : shown.filter((p) => p.visible);
      active.forEach((p) => {
        p.game.update(dt);
        render(p.game, p.canvas);
      });
      raf = active.length ? requestAnimationFrame(frame) : 0;
    };
    const run = () => {
      if (raf) return;
      last = performance.now();
      raf = requestAnimationFrame(frame);
    };
    shown.forEach((p) => watchSize(p.canvas, () => render(p.game, p.canvas)));
    onTheme(() => shown.forEach((p) => render(p.game, p.canvas)));
    reduceMotion.addEventListener?.("change", run);
    if ("IntersectionObserver" in window) {
      const io = new IntersectionObserver((entries) => {
        entries.forEach((e) => (shown.find((p) => p.canvas === e.target).visible = e.isIntersecting));
        run();
      });
      shown.forEach((p) => io.observe(p.canvas));
    } else {
      shown.forEach((p) => (p.visible = true));
      run();
    }
  }
  if (!root) return;

  /* ---------- 404 page: picking, loop and input ----------
     The screen is never covered. Before Play and after a game ends it shows the game running by
     itself; the Play button sits above it and the description below. */
  const $ = (name) => root.querySelector(`[data-${name}]`);
  const stage = $("stage");
  const canvas = $("canvas");
  if (!canvas.getContext) return;
  const LABELS = { ready: "Play", play: "Restart", over: "Play again" };
  let meta;
  let game; /* what is on screen: the visitor's game, or a demo */
  let isDemo = true;
  let state = "ready"; /* ready, play, over */
  let score = 0;
  const best = {};
  let raf = 0;
  let last = 0;
  let overAt = 0;
  let rest = 0;

  const draw = () => render(game, canvas);
  const moving = () => state === "play" || (isDemo && !reduceMotion.matches);
  const frame = (now) => {
    const dt = Math.min(0.05, Math.max(0, (now - last) / 1000));
    last = now;
    if (moving()) game.update(dt);
    draw();
    raf = moving() ? requestAnimationFrame(frame) : 0;
  };
  const run = () => {
    if (raf) return;
    last = performance.now();
    raf = requestAnimationFrame(frame);
  };
  const setState = (s) => {
    state = s;
    stage.dataset.state = s;
    $("play").textContent = LABELS[s];
  };
  const showDemo = () => {
    game = demo(meta);
    isDemo = true;
    draw();
    run();
  };
  const api = {
    score(n) {
      score = n;
      $("score").textContent = n;
    },
    lives(n) {
      $("lives-box").hidden = false;
      $("lives").textContent = n;
    },
    say(text) {
      $("live").textContent = text;
    },
    over(why) {
      if (state !== "play") return;
      setState("over");
      overAt = performance.now();
      best[meta.id] = Math.max(best[meta.id] || 0, score);
      const result = `Game over. ${why} Score ${score}, best this visit ${best[meta.id]}.`;
      $("result").textContent = result;
      $("result").hidden = false;
      api.say(result);
      /* Leave the last board up for a moment, then set the screen moving again. */
      if (!reduceMotion.matches) rest = window.setTimeout(showDemo, 1800);
    },
  };
  const clear = () => {
    window.clearTimeout(rest);
    $("lives-box").hidden = true;
    $("result").hidden = true;
    api.score(0);
    api.say("");
  };
  const pick = (next) => {
    meta = next;
    clear();
    setState("ready");
    $("name").textContent = meta.name;
    $("text").textContent = meta.goal;
    $("help").textContent = `${meta.controls} To start, press Play, tap the screen or press Space.`;
    canvas.setAttribute("aria-label", `${meta.name}, an isometric game. ${meta.goal} ${meta.controls}`);
    stage.dataset.id = meta.id;
    showDemo();
  };
  const play = () => {
    clear();
    setState("play");
    game = meta.make(api);
    isDemo = false;
    stage.focus({ preventScroll: true });
    draw();
    run();
  };
  /* A short pause after losing, so a last tap or key press doesn't restart at once. */
  const start = () => {
    if (state !== "over" || performance.now() - overAt > 700) play();
  };

  $("play").addEventListener("click", start);
  $("next").addEventListener("click", () => {
    const others = GAMES.filter((g) => g !== meta);
    pick(others[rand(others.length)]);
  });
  canvas.addEventListener("pointerdown", (e) => {
    if (state !== "play" || e.button > 0) return;
    e.preventDefault();
    stage.focus({ preventScroll: true });
    const r = canvas.getBoundingClientRect();
    const k = r.height / H;
    game.input({ tap: [(e.clientX - r.left - (r.width - W * k) / 2) / k, (e.clientY - r.top) / k] });
    draw();
  });
  /* click, not pointerdown: swiping over the screen to scroll must not start a game. */
  canvas.addEventListener("click", () => {
    if (state !== "play") start();
  });
  const KEYS = { ArrowUp: "up", ArrowDown: "down", ArrowLeft: "left", ArrowRight: "right", w: "up", s: "down", a: "left", d: "right", " ": "act", Enter: "act", 1: "1", 2: "2", 3: "3", 4: "4" };
  document.addEventListener("keydown", (e) => {
    if (e.ctrlKey || e.metaKey || e.altKey) return;
    const key = KEYS[e.key] || KEYS[e.key.toLowerCase()];
    if (!key) return;
    if (state !== "play") {
      if (key !== "act" || !(e.target === document.body || stage.contains(e.target))) return;
      e.preventDefault();
      if (!e.repeat) start();
      return;
    }
    /* Links and buttons keep their own Enter and Space. */
    if (key === "act" && e.target.closest("a, button")) return;
    e.preventDefault();
    if (!e.repeat) game.input({ key });
    draw();
  });

  root.hidden = false;
  const wanted = new URLSearchParams(location.search).get("game");
  pick(GAMES.find((g) => g.id === wanted) || GAMES[rand(GAMES.length)]);
  watchSize(canvas, draw);
  onTheme(draw);
  reduceMotion.addEventListener?.("change", run);
})();
