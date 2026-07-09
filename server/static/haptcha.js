// haptcha widget. Embed:
//   <script type="module" src="https://your-console/haptcha.js"></script>
//   <form><div class="haptcha" data-sitekey="…" data-api="…"></div>…</form>
//
// Auto-renders every `.haptcha` div on DOMContentLoaded. On verify the widget writes the
// opaque token into per-widget hidden inputs named BOTH `h-captcha-response` AND
// `g-recaptcha-response`, so existing hCaptcha/reCAPTCHA server code works unchanged.
// Your backend verifies server-to-server: POST {api}/siteverify {secret, token}.
//
// The SERVER decides the challenge — variant, difficulty, everything. Configure it in the
// console; the widget just renders whatever GET {api}/challenge returns
// ({nonce, difficulty, variant, exp}). There is no client-side knob for the challenge: a
// dumb client is the point (anything the client could decide, an attacker forges).
//
// data- attributes:
//   data-sitekey            public site key (required)
//   data-api                API base URL (required)
//   data-callback           global fn name, called with the token on verify
//   data-expired-callback   global fn name, called when the token expires (2 min TTL)
//   data-error-callback     global fn name, called on network/server errors
//   data-behavior           "off" disables the optional /behavior analytics POST
//
// (data-variant / data-difficulty exist for the demo/playground sandbox only and are
// ignored by the server for real sites — not a public knob, deliberately undocumented here.)
//
// JS API (window.haptcha): render(elOrId, params) -> widgetId, reset(widgetIdOrEl),
// getResponse(widgetIdOrEl), execute(widgetIdOrEl).
//
// Events: the host div dispatches CustomEvent "haptcha" with detail
// {type: "challenge"|"progress"|"verified"|"fail"|"error"|"expired", widgetId, …} —
// used by the demo playground for timers and the PoW hash counter.
//
// Privacy: during a challenge a @haptcha/client Collector captures a de-identified trace
// (relative pointer deltas, physical key codes — never characters, values, or absolute
// coordinates) and sends it with POST {api}/token for server-side behavioral scoring.
// Correct-answer gating in interactive variants is client-side UX only — the server
// scores the trace; nothing the client decides is trusted.


// ../haptcha-client/dist/collector/collector.js
function emptyTrace() {
  return { pointer: [], keys: [], clicks: [], scroll: [], focus: [] };
}
function fieldId(target) {
  const el = target;
  return el?.id || el?.name || "";
}
var Collector = class {
  constructor() {
    this.trace = emptyTrace();
    this.lastX = null;
    this.lastY = null;
    this.onMouseMove = null;
    this.onMouseDown = null;
    this.onMouseUp = null;
    this.onWheel = null;
    this.onKeyDown = null;
    this.onKeyUp = null;
    this.onFocusIn = null;
    this.onFocusOut = null;
    this.target = null;
  }
  // start attaches passive listeners and begins recording. Timestamps are
  // performance.now() (monotonic, page-relative). Calling start twice without stop
  // is a no-op after the first (guards against double-attach).
  start(target = window) {
    if (this.target !== null)
      return;
    this.target = target;
    this.lastX = null;
    this.lastY = null;
    this.onMouseMove = (e) => {
      const t2 = performance.now();
      if (this.trace.pointer.length >= 5e3)
        this.trace.pointer.shift();
      if (this.lastX === null || this.lastY === null) {
        this.trace.pointer.push({ tMs: t2, dx: 0, dy: 0 });
      } else {
        this.trace.pointer.push({ tMs: t2, dx: e.clientX - this.lastX, dy: e.clientY - this.lastY });
      }
      this.lastX = e.clientX;
      this.lastY = e.clientY;
    };
    this.onMouseDown = (e) => {
      this.trace.clicks.push({ tMs: performance.now(), down: true, button: e.button });
    };
    this.onMouseUp = (e) => {
      this.trace.clicks.push({ tMs: performance.now(), down: false, button: e.button });
    };
    this.onWheel = (e) => {
      this.trace.scroll.push({ tMs: performance.now(), dx: e.deltaX, dy: e.deltaY });
    };
    this.onKeyDown = (e) => {
      if (e.repeat || !e.code)
        return;
      this.trace.keys.push({ tMs: performance.now(), down: true, code: e.code });
    };
    this.onKeyUp = (e) => {
      if (!e.code)
        return;
      this.trace.keys.push({ tMs: performance.now(), down: false, code: e.code });
    };
    this.onFocusIn = (e) => {
      this.trace.focus.push({ tMs: performance.now(), kind: "focus", field: fieldId(e.target) });
    };
    this.onFocusOut = (e) => {
      this.trace.focus.push({ tMs: performance.now(), kind: "blur", field: fieldId(e.target) });
    };
    const t = target;
    t.addEventListener("mousemove", this.onMouseMove, { passive: true });
    t.addEventListener("mousedown", this.onMouseDown, { passive: true });
    t.addEventListener("mouseup", this.onMouseUp, { passive: true });
    t.addEventListener("wheel", this.onWheel, { passive: true });
    t.addEventListener("keydown", this.onKeyDown, { passive: true });
    t.addEventListener("keyup", this.onKeyUp, { passive: true });
    t.addEventListener("focusin", this.onFocusIn, { passive: true });
    t.addEventListener("focusout", this.onFocusOut, { passive: true });
  }
  // stop detaches all listeners and returns the collected trace. The collector is
  // reset to an empty trace so it can be reused. Safe to call when not started.
  stop() {
    const t = this.target;
    if (t !== null) {
      if (this.onMouseMove)
        t.removeEventListener("mousemove", this.onMouseMove);
      if (this.onMouseDown)
        t.removeEventListener("mousedown", this.onMouseDown);
      if (this.onMouseUp)
        t.removeEventListener("mouseup", this.onMouseUp);
      if (this.onWheel)
        t.removeEventListener("wheel", this.onWheel);
      if (this.onKeyDown)
        t.removeEventListener("keydown", this.onKeyDown);
      if (this.onKeyUp)
        t.removeEventListener("keyup", this.onKeyUp);
      if (this.onFocusIn)
        t.removeEventListener("focusin", this.onFocusIn);
      if (this.onFocusOut)
        t.removeEventListener("focusout", this.onFocusOut);
    }
    this.target = null;
    this.onMouseMove = this.onMouseDown = this.onMouseUp = this.onWheel = null;
    this.onKeyDown = this.onKeyUp = this.onFocusIn = this.onFocusOut = null;
    const collected = this.trace;
    this.trace = emptyTrace();
    this.lastX = null;
    this.lastY = null;
    return collected;
  }
};

// ../haptcha-client/dist/pow/pow.js
async function sha256(s) {
  const buf = await crypto.subtle.digest("SHA-256", new TextEncoder().encode(s));
  return new Uint8Array(buf);
}
function leadingZeroBits(bytes) {
  let n = 0;
  for (const x of bytes) {
    if (x === 0) {
      n += 8;
      continue;
    }
    n += Math.clz32(x) - 24;
    break;
  }
  return n;
}
async function solvePow(nonce, difficulty, opts = {}) {
  for (let i = 0; ; i++) {
    if (opts.signal?.aborted) {
      throw new Error("haptcha: PoW solving aborted");
    }
    const solution = String(i);
    const digest = await sha256(nonce + solution);
    opts.onProgress?.(i + 1);
    if (leadingZeroBits(digest) >= difficulty) {
      return solution;
    }
  }
}

// src/widget.ts
var VERSION = "2.0";
var TOKEN_TTL_MS = 12e4;
var SOLVE_DEADLINE_MS = 3e4;
var LOAD_DEADLINE_MS = 1e4;
var widgets = /* @__PURE__ */ new Map();
var byEl = /* @__PURE__ */ new WeakMap();
var seq = 0;
function attr(w, name) {
  return w.el.getAttribute(name) || "";
}
function apiOf(w) {
  return attr(w, "data-api").replace(/\/$/, "");
}
function bodyOf(w) {
  return w.box.querySelector(".haptcha-body") || w.box;
}
function setStatus(w, text) {
  w.live.textContent = text;
}
function setToken(w, token) {
  for (const i of w.inputs) i.value = token;
}
function fireCb(w, name, ...args) {
  const fn = globalThis[attr(w, name)];
  if (typeof fn === "function") {
    try {
      fn(...args);
    } catch {
    }
  }
}
function emit(w, type, detail = {}) {
  w.el.dispatchEvent(new CustomEvent("haptcha", { bubbles: true, detail: { type, widgetId: w.id, ...detail } }));
}
function later(w, fn, ms) {
  const t = setTimeout(fn, ms);
  w.cleanup.push(() => clearTimeout(t));
}
function every(w, fn, ms) {
  const t = setInterval(fn, ms);
  const clear = () => clearInterval(t);
  w.cleanup.push(clear);
  return clear;
}
function teardown(w) {
  for (const f of w.cleanup.splice(0)) {
    try {
      f();
    } catch {
    }
  }
  w.collector = null;
}
function ri(a, b) {
  return a + Math.floor(Math.random() * (b - a + 1));
}
function rr(ctx, x, y, wd, ht, r) {
  ctx.beginPath();
  ctx.moveTo(x + r, y);
  ctx.arcTo(x + wd, y, x + wd, y + ht, r);
  ctx.arcTo(x + wd, y + ht, x, y + ht, r);
  ctx.arcTo(x, y + ht, x, y, r);
  ctx.arcTo(x, y, x + wd, y, r);
  ctx.closePath();
}
function shipBehavior(w, challenge, signal) {
  fetch(`${apiOf(w)}/behavior`, {
    method: "POST",
    headers: { "content-type": "application/json" },
    body: JSON.stringify({ sitekey: attr(w, "data-sitekey"), challenge, trace: { signal } })
  }).catch(() => {
  });
}
async function load(w) {
  teardown(w);
  const ep = ++w.epoch;
  setToken(w, "");
  w.state = "loading";
  w.box.className = boxBase(w, "haptcha-tap");
  w.box.setAttribute("data-state", "loading");
  w.box.innerHTML = `<div class="haptcha-state"><span class="haptcha-spin"></span><span class="haptcha-idle-text">Loading challenge\u2026</span></div>`;
  setStatus(w, "Loading challenge");
  const ac = new AbortController();
  const deadline = setTimeout(() => ac.abort(), LOAD_DEADLINE_MS);
  w.cleanup.push(() => {
    clearTimeout(deadline);
    ac.abort();
  });
  try {
    let url = `${apiOf(w)}/challenge?sitekey=${encodeURIComponent(attr(w, "data-sitekey"))}&sdk=${VERSION}`;
    const vHint = attr(w, "data-variant"), dHint = attr(w, "data-difficulty");
    if (vHint) url += `&variant=${encodeURIComponent(vHint)}`;
    if (dHint) url += `&difficulty=${encodeURIComponent(dHint)}`;
    const res = await fetch(url, { signal: ac.signal });
    if (!res.ok) throw new Error(`challenge ${res.status}`);
    const ch = await res.json();
    if (ep !== w.epoch) return;
    if (typeof ch.nonce !== "string") throw new Error("malformed challenge");
    clearTimeout(deadline);
    w.ch = {
      nonce: ch.nonce,
      difficulty: typeof ch.difficulty === "number" ? ch.difficulty : 0,
      variant: typeof ch.variant === "string" && ch.variant in VARIANTS ? ch.variant : "pow",
      theme: ch.theme === "light" || ch.theme === "dark" ? ch.theme : "auto",
      size: ch.size === "compact" ? "compact" : "normal",
      // ponytail: exp is not watched proactively — an expired nonce comes back as
      // invalid-nonce from POST /token and lands in the same error/retry UI.
      exp: typeof ch.exp === "number" ? ch.exp : 0
    };
    w.state = "challenge";
    const col = new Collector();
    col.start(window);
    w.collector = col;
    w.cleanup.push(() => {
      col.stop();
    });
    VARIANTS[w.ch.variant](w);
    applyTheme();
    setStatus(w, "Challenge ready");
    emit(w, "challenge", { variant: w.ch.variant, difficulty: w.ch.difficulty });
  } catch {
    if (ep === w.epoch && w.state === "loading") errorState(w, "Couldn't load challenge");
  }
}
async function submit(w, signal) {
  if (w.state !== "challenge" || !w.ch) return;
  const ch = w.ch;
  const ep = w.epoch;
  w.state = "solving";
  const trace = w.collector ? w.collector.stop() : { pointer: [], keys: [], clicks: [], scroll: [], focus: [] };
  w.collector = null;
  if (ch.variant !== "pow" && attr(w, "data-behavior") !== "off") shipBehavior(w, ch.variant, signal);
  w.box.setAttribute("data-state", "solving");
  w.box.querySelector(".haptcha-regen")?.setAttribute("disabled", "");
  bodyOf(w).innerHTML = `<div class="haptcha-state"><span class="haptcha-spin"></span><span class="haptcha-idle-text">Verifying\u2026</span></div>`;
  setStatus(w, "Verifying");
  const ac = new AbortController();
  const deadline = setTimeout(() => ac.abort(), SOLVE_DEADLINE_MS);
  w.cleanup.push(() => {
    clearTimeout(deadline);
    ac.abort();
  });
  try {
    let attempts = 0;
    const solution = ch.difficulty > 0 ? await solvePow(ch.nonce, ch.difficulty, {
      signal: ac.signal,
      onProgress: (n) => {
        attempts = n;
        if ((n & 63) === 0) emit(w, "progress", { attempts: n });
      }
    }) : "";
    emit(w, "progress", { attempts });
    const res = await fetch(`${apiOf(w)}/token`, {
      method: "POST",
      headers: { "content-type": "application/json" },
      body: JSON.stringify({ sitekey: attr(w, "data-sitekey"), nonce: ch.nonce, solution, trace, sdk: VERSION }),
      signal: ac.signal
    });
    const data = await res.json();
    clearTimeout(deadline);
    if (ep !== w.epoch) return;
    if (!data.token) {
      errorState(w, data.error === "invalid-nonce" ? "Challenge expired" : "Verification failed");
      return;
    }
    verified(w, data.token);
  } catch {
    clearTimeout(deadline);
    if (ep === w.epoch) errorState(w, ac.signal.aborted ? "Verification timed out" : "Network error");
  }
}
function verified(w, token) {
  w.state = "done";
  setToken(w, token);
  w.box.setAttribute("data-state", "done");
  w.box.querySelector(".haptcha-regen")?.removeAttribute("disabled");
  bodyOf(w).innerHTML = `<div class="haptcha-ok"><span class="haptcha-ok-icon">${checkSvg()}</span><span><span class="haptcha-ok-text">Verified</span><br><span class="haptcha-ok-sub">token issued \xB7 2 min</span></span></div>`;
  setStatus(w, "Verified");
  emit(w, "verified", { token });
  fireCb(w, "data-callback", token);
  later(w, () => expire(w), TOKEN_TTL_MS);
}
function expire(w) {
  if (w.state !== "done") return;
  w.state = "expired";
  setToken(w, "");
  w.box.setAttribute("data-state", "error");
  bodyOf(w).innerHTML = `<div class="haptcha-err"><span class="haptcha-err-icon">\u25F7</span><span><span class="haptcha-err-text">Verification expired</span><br><button type="button" class="haptcha-err-sub" data-regen>verify again \u2192</button></span></div>`;
  setStatus(w, "Verification expired \u2014 verify again");
  emit(w, "expired");
  fireCb(w, "data-expired-callback");
}
function errorState(w, msg) {
  w.state = "error";
  setToken(w, "");
  showError(w, msg);
  emit(w, "error", { message: msg });
  fireCb(w, "data-error-callback");
}
function fail(w, msg) {
  w.state = "error";
  setToken(w, "");
  showError(w, msg);
  emit(w, "fail", { message: msg });
}
function showError(w, msg) {
  teardown(w);
  w.box.setAttribute("data-state", "error");
  w.box.querySelector(".haptcha-regen")?.removeAttribute("disabled");
  bodyOf(w).innerHTML = errorBlock(msg);
  setStatus(w, msg);
  if (w.el.contains(document.activeElement)) bodyOf(w).querySelector("[data-regen]")?.focus();
}
function errorBlock(msg) {
  return `<div class="haptcha-err"><span class="haptcha-err-icon">\u2715</span><span><span class="haptcha-err-text">${msg}</span><br><button type="button" class="haptcha-err-sub" data-regen>try another challenge \u2192</button></span></div>`;
}
function checkSvg() {
  return `<svg width="14" height="14" viewBox="0 0 16 16" fill="none" aria-hidden="true"><path d="M3 8.5l3.2 3.2L13 5" stroke="currentColor" stroke-width="2.4" stroke-linecap="round" stroke-linejoin="round"/></svg>`;
}
function frame(w) {
  w.box.className = boxBase(w);
  w.box.removeAttribute("data-state");
  w.box.innerHTML = `<div class="haptcha-header"><span class="haptcha-logo">haptcha</span><span class="haptcha-tools"><button type="button" class="haptcha-regen" data-regen title="New challenge" aria-label="New challenge">\u21BB</button><span class="haptcha-badge">PROTECTED</span></span></div><div class="haptcha-body"></div><div class="haptcha-footer"><span class="haptcha-footer-link">haptcha.com</span><span class="haptcha-footer-link">v${VERSION}</span></div>`;
  return w.box.querySelector(".haptcha-body");
}
function label(glyph, title, desc) {
  return `<div class="haptcha-lab">${glyph} ${title}</div><div class="haptcha-desc">${desc}</div>`;
}
function vPow(w) {
  w.box.className = boxBase(w, "haptcha-tap");
  w.box.setAttribute("data-state", "idle");
  w.box.innerHTML = `<button type="button" class="haptcha-idle-inner" data-tap><span class="haptcha-checkbox" aria-hidden="true"></span><span class="haptcha-idle-text">Verify you're human</span><span class="haptcha-logo" aria-hidden="true">haptcha</span></button>`;
  w.box.querySelector("[data-tap]").addEventListener("click", () => {
    void submit(w, null);
  });
}
function vSlider(w) {
  const body = frame(w);
  const TOL = 5;
  const target = ri(12, 88);
  let startVal = ri(0, 100);
  while (Math.abs(startVal - target) < 25) startVal = ri(0, 100);
  let moves = 0;
  body.innerHTML = label("\u229F", "Precision slider", "Drag the handle onto the marker") + `<div class="haptcha-track"><div class="haptcha-band" style="left:${target - TOL}%;width:${TOL * 2}%" aria-hidden="true"></div><div class="haptcha-tgt" style="left:${target}%" aria-hidden="true">\u25BC</div><div class="haptcha-tick" style="left:${target}%"></div><input type="range" min="0" max="100" value="${startVal}" class="haptcha-range" aria-label="Precision slider \u2014 drag the handle onto the marker"></div><div class="haptcha-scale"><span>0%</span><b class="haptcha-val" data-val>drag \u2192</b><span>100%</span></div><button type="button" class="haptcha-lock">Lock position</button>`;
  const range = body.querySelector(".haptcha-range");
  const val = body.querySelector("[data-val]");
  const onMark = () => Math.abs(+range.value - target) <= TOL;
  const paint = () => {
    val.textContent = onMark() ? "on the marker \u2713" : "keep going\u2026";
    val.classList.toggle("hit", onMark());
  };
  range.addEventListener("input", () => {
    moves++;
    paint();
  });
  body.querySelector(".haptcha-lock").addEventListener("click", () => {
    if (!onMark()) {
      fail(w, "Off target");
      return;
    }
    void submit(w, { target, value: +range.value, moves });
  });
}
function vMouse(w) {
  const body = frame(w);
  let secs = 4;
  body.innerHTML = label("\u25CE", "Mouse dynamics", "Move your cursor inside the box") + `<div class="haptcha-timer"><div class="haptcha-timer-fill" data-bar style="width:100%"></div></div><div class="haptcha-zone" data-zone><span class="haptcha-hint" data-hint>move here\u2026</span><span class="haptcha-dot" data-dot></span></div><button type="button" class="haptcha-lock" data-continue>Continue \u2192</button>`;
  const zone = body.querySelector("[data-zone]");
  const dot = body.querySelector("[data-dot]");
  const hint = body.querySelector("[data-hint]");
  const bar = body.querySelector("[data-bar]");
  zone.addEventListener("mousemove", (e) => {
    const r = zone.getBoundingClientRect();
    dot.style.left = e.clientX - r.left + "px";
    dot.style.top = e.clientY - r.top + "px";
    dot.style.opacity = "1";
    hint.style.opacity = "0";
  });
  const stop = every(w, () => {
    secs--;
    bar.style.width = secs / 4 * 100 + "%";
    if (secs <= 0) finish();
  }, 1e3);
  const finish = () => {
    stop();
    void submit(w, { seconds: 4 - Math.max(secs, 0) });
  };
  body.querySelector("[data-continue]").addEventListener("click", finish);
}
function vReaction(w) {
  const body = frame(w);
  let phase = "wait";
  let lit = "stop";
  let misses = 0, greenAt = 0, done = false;
  const MAX_MISS = 3;
  const render = () => {
    const cls = phase === "wait" ? "wait" : lit;
    const big = phase === "wait" ? `<span class="haptcha-hint">get ready\u2026</span>` : lit === "go" ? `<span class="haptcha-react-go">CLICK!</span>` : `<span class="haptcha-react-stop">STOP</span>`;
    const msg = phase === "wait" ? "Wait \u2014 click only when it turns GREEN" : "Click on GREEN, never red";
    body.innerHTML = label("\u25C9", "Reaction time", msg) + `<button type="button" class="haptcha-react ${cls}" data-zone aria-label="${msg}">${big}</button><div class="haptcha-mini">misses left: ${MAX_MISS - misses}</div>`;
    body.querySelector("[data-zone]").addEventListener("click", () => {
      if (done) return;
      if (phase === "blink" && lit === "go") {
        done = true;
        void submit(w, { rtMs: Math.round(performance.now() - greenAt), misses });
        return;
      }
      misses++;
      if (misses >= MAX_MISS) {
        done = true;
        fail(w, phase === "wait" ? "Too early" : "Clicked on red");
        return;
      }
      render();
    });
    if (phase === "blink") body.querySelector("[data-zone]")?.focus();
  };
  const tick = () => {
    if (done) return;
    lit = lit === "go" ? "stop" : "go";
    if (lit === "go") greenAt = performance.now();
    render();
    later(w, tick, ri(600, 1e3));
  };
  render();
  later(w, () => {
    if (done) return;
    phase = "blink";
    lit = "go";
    greenAt = performance.now();
    render();
    later(w, tick, ri(600, 1e3));
  }, ri(900, 2200));
}
function vTrack(w) {
  const body = frame(w);
  const N = 4, R = 9, HIT = 34, H = 118;
  const REVEAL_MS = 900, GOAL_MS = 2e3, FAIL_MS = 12e3;
  body.innerHTML = label("\u2299", "Motion tracking", "Follow the glowing dot with your cursor") + `<div class="haptcha-arena" data-arena style="height:${H}px">` + Array.from({ length: N }, (_, i) => `<span class="haptcha-dot2" data-i="${i}"></span>`).join("") + `<div class="haptcha-prog" data-prog></div></div><div class="haptcha-mini" data-msg>find the highlighted dot\u2026</div>`;
  const arena = body.querySelector("[data-arena]");
  const prog = body.querySelector("[data-prog]");
  const msg = body.querySelector("[data-msg]");
  const dots = Array.from(arena.querySelectorAll(".haptcha-dot2"));
  const Wd = arena.clientWidth || 240;
  const S = dots.map(() => {
    const a = Math.random() * Math.PI * 2, sp = 44 + Math.random() * 46;
    return { x: R + Math.random() * (Wd - 2 * R), y: R + Math.random() * (H - 2 * R), vx: Math.cos(a) * sp, vy: Math.sin(a) * sp };
  });
  const target = ri(0, N - 1);
  dots[target].classList.add("target");
  const place = () => S.forEach((s, i) => {
    dots[i].style.left = s.x + "px";
    dots[i].style.top = s.y + "px";
  });
  place();
  let phase = "reveal";
  let onTarget = 0, elapsed = 0, last = 0, stopped = false, raf = 0;
  const cur = { x: -999, y: -999 };
  const stop = () => {
    stopped = true;
    cancelAnimationFrame(raf);
  };
  w.cleanup.push(stop);
  arena.addEventListener("pointermove", (e) => {
    const r = arena.getBoundingClientRect();
    cur.x = e.clientX - r.left;
    cur.y = e.clientY - r.top;
  });
  const step = (now) => {
    if (stopped) return;
    if (!arena.isConnected) {
      stop();
      return;
    }
    const dt = last ? Math.min((now - last) / 1e3, 0.05) : 0;
    last = now;
    for (const s of S) {
      s.x += s.vx * dt;
      s.y += s.vy * dt;
      if (s.x < R) {
        s.x = R;
        s.vx = Math.abs(s.vx);
      } else if (s.x > Wd - R) {
        s.x = Wd - R;
        s.vx = -Math.abs(s.vx);
      }
      if (s.y < R) {
        s.y = R;
        s.vy = Math.abs(s.vy);
      } else if (s.y > H - R) {
        s.y = H - R;
        s.vy = -Math.abs(s.vy);
      }
    }
    place();
    elapsed += dt * 1e3;
    if (phase === "reveal" && elapsed >= REVEAL_MS) {
      phase = "track";
      msg.textContent = "keep on the glowing dot\u2026";
    }
    if (phase === "track") {
      const t = S[target];
      const on = Math.hypot(cur.x - t.x, cur.y - t.y) <= HIT;
      onTarget = on ? onTarget + dt * 1e3 : Math.max(0, onTarget - dt * 1e3 * 0.6);
      prog.style.width = Math.min(100, onTarget / GOAL_MS * 100) + "%";
      arena.classList.toggle("on", on);
      if (onTarget >= GOAL_MS) {
        stop();
        void submit(w, { onTargetMs: Math.round(onTarget), goalMs: GOAL_MS, dots: N });
        return;
      }
      if (elapsed - REVEAL_MS >= FAIL_MS) {
        stop();
        fail(w, "Lost the target");
        return;
      }
    }
    raf = requestAnimationFrame(step);
  };
  raf = requestAnimationFrame(step);
}
var SYMBOLS = ["\u25C6", "\u25CF", "\u25B2", "\u25A0", "\u2605", "\u2B1F"];
function vSequence(w) {
  const body = frame(w);
  const len = 3;
  const seqArr = Array.from({ length: len }, () => SYMBOLS[ri(0, SYMBOLS.length - 1)]);
  const opts = [.../* @__PURE__ */ new Set([...seqArr, ...SYMBOLS.filter((s) => !seqArr.includes(s)).slice(0, 2)])].sort(() => Math.random() - 0.5);
  const answer = [];
  const start = performance.now();
  const reveal = () => {
    body.innerHTML = label("\u25C8", "Sequence recall", "Memorise the order shown") + `<canvas class="haptcha-stage" data-cv></canvas>`;
    const cv = body.querySelector("[data-cv]");
    const Wd = body.clientWidth || 300;
    cv.width = Wd;
    cv.height = 92;
    cv.style.width = "100%";
    cv.style.height = "92px";
    const ctx = cv.getContext("2d");
    const slot = Wd / len;
    seqArr.forEach((sym, i) => {
      const cx = slot * i + slot / 2;
      ctx.fillStyle = "#9a9aa6";
      ctx.font = "600 12px ui-monospace,Menlo,monospace";
      ctx.textAlign = "center";
      ctx.textBaseline = "middle";
      ctx.fillText(String(i + 1), cx, 16);
      ctx.save();
      ctx.fillStyle = "#6a3cff";
      ctx.shadowColor = "rgba(106,60,255,.5)";
      ctx.shadowBlur = 16;
      ctx.font = "600 40px system-ui,sans-serif";
      ctx.fillText(sym, cx, 58);
      ctx.restore();
    });
    later(w, renderInput, 2600);
  };
  const renderInput = () => {
    body.innerHTML = label("\u25C8", "Sequence recall", "Reproduce in order") + `<div class="haptcha-slots">${seqArr.map((_, i) => `<span class="haptcha-slot ${answer[i] ? "filled" : ""}">${answer[i] || ""}</span>`).join("")}</div><div class="haptcha-opts">${opts.map((s) => `<button type="button" class="haptcha-opt" aria-label="symbol ${s}">${s}</button>`).join("")}</div>`;
    body.querySelectorAll(".haptcha-opt").forEach((btn) => btn.addEventListener("click", () => {
      answer.push(btn.textContent || "");
      if (answer.length === seqArr.length) {
        if (answer.every((s, i) => s === seqArr[i])) void submit(w, { correct: true, ms: Math.round(performance.now() - start) });
        else fail(w, "Wrong order");
      } else renderInput();
    }));
  };
  reveal();
}
function vGrid(w) {
  const body = frame(w);
  const n = ri(3, 5);
  const targets = [];
  while (targets.length < n) {
    const r = ri(0, 15);
    if (!targets.includes(r)) targets.push(r);
  }
  let selected = [];
  const start = performance.now();
  const reveal = () => {
    body.innerHTML = label("\u25A6", "Visual memory", `Memorise the ${n} lit cells`) + `<canvas class="haptcha-gridcv" data-cv></canvas>`;
    const cv = body.querySelector("[data-cv]");
    const Wd = body.clientWidth || 300, gap = 6, cell = (Wd - gap * 3) / 4;
    cv.width = Wd;
    cv.height = cell * 4 + gap * 3;
    cv.style.width = "100%";
    const ctx = cv.getContext("2d");
    const at = (idx) => [idx % 4 * (cell + gap), Math.floor(idx / 4) * (cell + gap)];
    for (let idx = 0; idx < 16; idx++) {
      const [x, y] = at(idx);
      rr(ctx, x, y, cell, cell, 7);
      ctx.fillStyle = "rgba(130,130,160,.16)";
      ctx.fill();
    }
    for (const t of targets) {
      const [x, y] = at(t);
      ctx.save();
      ctx.shadowColor = "rgba(106,60,255,.8)";
      ctx.shadowBlur = 18;
      rr(ctx, x, y, cell, cell, 7);
      ctx.fillStyle = "#6a3cff";
      ctx.fill();
      ctx.restore();
    }
    later(w, select, 2200);
  };
  const select = () => {
    body.innerHTML = label("\u25A6", "Visual memory", `Select the ${n} cells`) + `<div class="haptcha-grid" role="group" aria-label="4 by 4 grid">${Array.from({ length: 16 }, (_, i) => `<button type="button" class="haptcha-cell ${selected.includes(i) ? "sel" : ""}" data-i="${i}" aria-label="cell ${i + 1}" aria-pressed="${selected.includes(i)}"></button>`).join("")}</div><button type="button" class="haptcha-lock" data-confirm>Confirm</button>`;
    body.querySelectorAll(".haptcha-cell").forEach((c) => c.addEventListener("click", () => {
      const i = +(c.dataset["i"] || 0);
      selected = selected.includes(i) ? selected.filter((x) => x !== i) : [...selected, i];
      select();
    }));
    body.querySelector("[data-confirm]").addEventListener("click", () => {
      const hits = selected.filter((i) => targets.includes(i)).length;
      const fp = selected.filter((i) => !targets.includes(i)).length;
      if (hits === n && fp === 0) void submit(w, { hits, falsePositives: fp, target: n, ms: Math.round(performance.now() - start) });
      else fail(w, "Wrong cells");
    });
  };
  reveal();
}
var VARIANTS = {
  pow: vPow,
  slider: vSlider,
  mouse: vMouse,
  reaction: vReaction,
  track: vTrack,
  sequence: vSequence,
  grid: vGrid
};
function pageTheme() {
  const dt = document.documentElement.getAttribute("data-theme");
  if (dt === "dark" || dt === "light") return dt;
  return matchMedia("(prefers-color-scheme: dark)").matches ? "dark" : "light";
}
function themeClass() {
  return "haptcha-" + pageTheme();
}
function wTheme(w) {
  const t = w.ch?.theme;
  return t === "dark" || t === "light" ? t : pageTheme();
}
function boxBase(w, extra) {
  return "haptcha-box " + (extra ? extra + " " : "") + "haptcha-" + wTheme(w) + (w.ch?.size === "compact" ? " haptcha-compact" : "");
}
function applyTheme() {
  for (const w of widgets.values()) {
    const dark = wTheme(w) === "dark";
    w.box.classList.toggle("haptcha-dark", dark);
    w.box.classList.toggle("haptcha-light", !dark);
    w.box.classList.toggle("haptcha-compact", w.ch?.size === "compact");
  }
}
var themeWatched = false;
function watchTheme() {
  if (themeWatched) return;
  themeWatched = true;
  new MutationObserver(applyTheme).observe(document.documentElement, { attributes: true, attributeFilter: ["data-theme"] });
  matchMedia("(prefers-color-scheme: dark)").addEventListener("change", applyTheme);
}
var CSS = `
:host{display:inline-block}
.haptcha-box{--hpurple:#5020ee;--hteal:#00eebb;--herr:#ff4060;
  width:300px;display:inline-block;vertical-align:top;position:relative;overflow:hidden;
  border-radius:10px;font:14px/1.4 system-ui,-apple-system,"Segoe UI",sans-serif;user-select:none;
  background:#0c0c18;border:1px solid #1e1e38;color:#e9edf3}
.haptcha-box::before{content:"";position:absolute;top:0;left:-100%;width:50%;height:1px;
  background:linear-gradient(90deg,transparent,var(--hpurple),var(--hteal),transparent);animation:hap-scan 4s linear infinite}
@keyframes hap-scan{to{left:200%}}
.haptcha-box button{font-family:inherit}
.haptcha-box button:focus-visible,.haptcha-box input:focus-visible{outline:2px solid var(--hteal);outline-offset:2px}
.haptcha-live{position:absolute;width:1px;height:1px;margin:-1px;overflow:hidden;clip:rect(0 0 0 0);white-space:nowrap}
.haptcha-header{display:flex;align-items:center;justify-content:space-between;padding:12px 14px 9px;border-bottom:1px solid #1e1e38}
.haptcha-logo{font-weight:800;font-size:15px;letter-spacing:-.01em;background:linear-gradient(135deg,var(--hpurple),#fc5c7d);-webkit-background-clip:text;background-clip:text;-webkit-text-fill-color:transparent}
.haptcha-tools{display:flex;align-items:center;gap:9px}
.haptcha-badge{font:9px ui-monospace,Menlo,monospace;color:#7777aa;letter-spacing:.14em}
.haptcha-regen{width:20px;height:20px;padding:0;line-height:1;border:1px solid #2a2a44;border-radius:6px;background:#111128;color:#9999bb;font-size:12px;cursor:pointer;transition:.15s}
.haptcha-regen:hover{border-color:var(--hpurple);color:#fff}
.haptcha-regen:disabled{opacity:.4;cursor:default}
.haptcha-body{padding:15px;min-height:56px}
.haptcha-footer{display:flex;align-items:center;justify-content:space-between;padding:8px 14px;border-top:1px solid #1e1e38}
.haptcha-footer-link{font:9px ui-monospace,Menlo,monospace;color:#6666aa;letter-spacing:.1em;text-decoration:none}
.haptcha-lab{font:9px ui-monospace,Menlo,monospace;letter-spacing:.16em;text-transform:uppercase;color:var(--hpurple);margin-bottom:8px}
.haptcha-desc{font-size:12px;color:#9999bb;margin-bottom:13px}
.haptcha-mini{font:10px ui-monospace,Menlo,monospace;color:#6a6a95;margin-top:8px;text-align:center}
.haptcha-box.haptcha-tap{width:auto;min-width:250px;max-width:300px;background:transparent;border:none;padding:0}
.haptcha-box.haptcha-tap::before{display:none}
.haptcha-tap .haptcha-idle-text{flex:1;text-align:left}
.haptcha-tap .haptcha-logo{font-size:13px}
.haptcha-idle-inner{display:flex;width:100%;align-items:center;gap:12px;padding:11px 14px;border:1px solid #2a2a44;border-radius:8px;background:#111128;cursor:pointer;transition:.2s;color:inherit;font:inherit}
.haptcha-idle-inner:hover{border-color:var(--hpurple);background:#141430}
.haptcha-checkbox{width:20px;height:20px;flex:0 0 auto;border:2px solid #3a3a5a;border-radius:4px;transition:.2s}
.haptcha-idle-text{font-size:14px;color:#ccccdd;font-weight:500}
.haptcha-state{display:flex;align-items:center;gap:12px;padding:11px 14px;border:1px solid #2a2a44;border-radius:8px;background:#111128}
.haptcha-light .haptcha-state{background:#f5f5f8;border-color:#d8d8e0}
.haptcha-spin{width:18px;height:18px;flex:0 0 auto;border:2px solid #2a2a44;border-top-color:var(--hteal);border-radius:50%;animation:hap-rot .7s linear infinite}
@keyframes hap-rot{to{transform:rotate(360deg)}}
.haptcha-ok{display:flex;align-items:center;gap:12px;padding:9px 12px;border-radius:7px;background:rgba(0,238,187,.07);border:1px solid rgba(0,238,187,.28)}
.haptcha-ok-icon{width:24px;height:24px;flex:0 0 auto;border-radius:50%;background:var(--hteal);color:#00120c;display:flex;align-items:center;justify-content:center}
.haptcha-ok-text{font-size:13px;font-weight:600;color:var(--hteal)}
.haptcha-ok-sub{font:10px ui-monospace,Menlo,monospace;color:#7777aa}
.haptcha-err{display:flex;align-items:center;gap:12px;padding:9px 12px;border-radius:7px;background:rgba(255,64,96,.07);border:1px solid rgba(255,64,96,.28)}
.haptcha-err-icon{width:24px;height:24px;flex:0 0 auto;border-radius:50%;background:var(--herr);color:#fff;font-size:12px;display:flex;align-items:center;justify-content:center}
.haptcha-err-text{font-size:13px;font-weight:600;color:var(--herr)}
.haptcha-err-sub{font:10px ui-monospace,Menlo,monospace;color:#9999bb;cursor:pointer;text-decoration:underline;background:none;border:none;padding:0}
.haptcha-err-sub:hover{color:#fff}
.haptcha-timer{height:2px;border-radius:1px;background:#1a1a2e;margin-bottom:9px}
.haptcha-timer-fill{height:100%;border-radius:1px;background:var(--hteal);transition:width 1s linear}
.haptcha-zone{position:relative;height:100px;border:1px dashed #2a2a44;border-radius:7px;overflow:hidden;cursor:crosshair;
  display:flex;align-items:center;justify-content:center;
  background:repeating-linear-gradient(45deg,transparent,transparent 16px,rgba(80,32,238,.03) 16px,rgba(80,32,238,.03) 32px)}
.haptcha-dot{position:absolute;left:50%;top:50%;width:8px;height:8px;border-radius:50%;background:var(--hteal);
  transform:translate(-50%,-50%);opacity:0;pointer-events:none;box-shadow:0 0 9px rgba(0,238,187,.4)}
.haptcha-hint{font:10px ui-monospace,Menlo,monospace;color:#6666aa;pointer-events:none}
.haptcha-track{position:relative;height:4px;border-radius:2px;background:#1a1a2e;margin:26px 0 8px}
.haptcha-tgt{position:absolute;top:-15px;transform:translateX(-50%);font-size:10px;color:var(--hteal)}
.haptcha-tick{position:absolute;top:0;bottom:0;width:2px;background:var(--hteal);transform:translateX(-50%)}
.haptcha-band{position:absolute;top:-3px;bottom:-3px;background:rgba(0,238,187,.16);border-radius:3px}
.haptcha-val.hit{color:var(--hteal)}
.haptcha-light .haptcha-band{background:rgba(0,180,120,.16)}
.haptcha-range{position:absolute;top:-9px;left:0;width:100%;-webkit-appearance:none;appearance:none;background:transparent;cursor:pointer;margin:0}
.haptcha-range::-webkit-slider-thumb{-webkit-appearance:none;width:18px;height:18px;border-radius:4px;background:var(--hpurple);border:2px solid #7040ff}
.haptcha-range::-moz-range-thumb{width:16px;height:16px;border-radius:4px;background:var(--hpurple);border:2px solid #7040ff}
.haptcha-scale{display:flex;align-items:center;justify-content:space-between;font:9px ui-monospace,Menlo,monospace;color:#55557a;margin-bottom:4px}
.haptcha-val{font:13px system-ui;font-weight:700;color:#fff}
.haptcha-react{width:100%;height:96px;background:transparent;color:inherit;border:2px solid #2a2a44;border-radius:9px;display:flex;align-items:center;justify-content:center;cursor:pointer;transition:background .08s,border-color .08s,box-shadow .08s}
.haptcha-react.wait{background:rgba(120,120,150,.06);border-color:#2a2a44}
.haptcha-react.go{background:rgba(0,201,120,.16);border-color:#00c978;box-shadow:0 0 20px rgba(0,201,120,.3)}
.haptcha-react.stop{background:rgba(255,64,96,.16);border-color:var(--herr);box-shadow:0 0 18px rgba(255,64,96,.22)}
.haptcha-react-go{font-size:22px;font-weight:800;letter-spacing:.04em;color:#00c978}
.haptcha-react-stop{font-size:22px;font-weight:800;letter-spacing:.06em;color:var(--herr)}
.haptcha-light .haptcha-react.go{background:rgba(0,180,110,.14);border-color:#00b46e}
.haptcha-light .haptcha-react.stop{background:rgba(215,45,70,.12);border-color:#d72d46}
.haptcha-light .haptcha-react-go{color:#0a9c5e}.haptcha-light .haptcha-react-stop{color:#c33025}
.haptcha-arena{position:relative;border:1px solid #2a2a44;border-radius:7px;overflow:hidden;cursor:crosshair;touch-action:none;
  background:repeating-linear-gradient(45deg,transparent,transparent 16px,rgba(80,32,238,.03) 16px,rgba(80,32,238,.03) 32px);transition:border-color .2s}
.haptcha-arena.on{border-color:var(--hteal);box-shadow:inset 0 0 14px rgba(0,238,187,.14)}
.haptcha-dot2{position:absolute;width:18px;height:18px;margin:-9px 0 0 -9px;border-radius:50%;background:#5a5a80;pointer-events:none;transition:background .2s,box-shadow .2s,transform .2s}
.haptcha-dot2.target{background:var(--hteal);box-shadow:0 0 12px rgba(0,238,187,.7);transform:scale(1.3)}
.haptcha-prog{position:absolute;left:0;bottom:0;height:3px;width:0;background:var(--hteal);border-radius:2px;transition:width .08s linear}
.haptcha-stage{display:block;width:100%;height:88px;margin:6px 0}
.haptcha-pips{display:flex;gap:8px;justify-content:center;margin:2px 0 4px}
.haptcha-pip{width:8px;height:8px;border-radius:50%;background:#2a2a44;transition:.2s}
.haptcha-pip.on{background:var(--hpurple)}
.haptcha-light .haptcha-pip{background:#d0d0dd}.haptcha-light .haptcha-pip.on{background:var(--hpurple)}
.haptcha-gridcv{display:block;width:100%;margin:6px 0 12px}
.haptcha-syms,.haptcha-slots{display:flex;gap:6px;justify-content:center;margin:8px 0}
.haptcha-sym{width:44px;height:44px;border:1px solid #2a2a44;border-radius:5px;display:flex;align-items:center;justify-content:center;font-size:20px;color:#00eebb;background:rgba(0,238,187,.05)}
.haptcha-slot{width:40px;height:40px;border:1px solid #2a2a44;border-radius:5px;display:flex;align-items:center;justify-content:center;font-size:17px;color:var(--hpurple);transition:.15s}
.haptcha-slot.filled{border-color:var(--hpurple);color:#fff}
.haptcha-opts{display:flex;flex-wrap:wrap;gap:6px;justify-content:center;margin-top:10px}
.haptcha-opt{width:44px;height:44px;border:1px solid #2a2a44;border-radius:5px;background:#111128;color:#9999bb;font-size:18px;cursor:pointer;display:flex;align-items:center;justify-content:center;transition:.15s}
.haptcha-opt:hover{border-color:var(--hpurple);color:#fff;background:rgba(80,32,238,.12)}
.haptcha-opt:disabled{opacity:.4;cursor:default}
.haptcha-grid{display:grid;grid-template-columns:repeat(4,1fr);gap:5px;margin:6px 0 12px}
.haptcha-cell{aspect-ratio:1;padding:0;border:1px solid #3a3a5a;border-radius:5px;background:#161630;cursor:pointer;transition:.12s}
.haptcha-cell:hover{border-color:#505077;background:#1e1e40}
.haptcha-cell.lit{background:var(--hpurple);border-color:#7040ff;box-shadow:0 0 9px rgba(80,32,238,.38)}
.haptcha-cell.sel{background:rgba(0,238,187,.14);border-color:var(--hteal)}
.haptcha-cell:disabled{cursor:default}
.haptcha-lock{width:100%;margin-top:11px;padding:10px;border:none;border-radius:7px;background:var(--hpurple);color:#fff;
  font:12px system-ui;font-weight:700;letter-spacing:.06em;cursor:pointer;transition:background .2s}
.haptcha-lock:hover{background:#6535f5}
.haptcha-lock:disabled{background:#1a1a2e;color:#555577;cursor:default}
@media (prefers-reduced-motion:reduce){.haptcha-box::before,.haptcha-react.active,.haptcha-spin{animation:none}.haptcha-timer-fill{transition:none}}

/* compact size (site appearance = compact) */
.haptcha-box.haptcha-compact{width:250px}
.haptcha-compact .haptcha-header{padding:9px 12px 7px}
.haptcha-compact .haptcha-body{padding:11px}
.haptcha-compact .haptcha-footer{padding:6px 12px}
.haptcha-compact .haptcha-arena{height:96px}

/* light theme */
.haptcha-box.haptcha-light{background:#fff;border-color:#e2e2e8;color:#0e141b}
.haptcha-box.haptcha-light::before{background:linear-gradient(90deg,transparent,var(--hpurple),#00c9a0,transparent)}
.haptcha-light .haptcha-header,.haptcha-light .haptcha-footer{border-color:#e2e2e8}
.haptcha-light .haptcha-badge,.haptcha-light .haptcha-footer-link{color:#9a9aad}
.haptcha-light .haptcha-desc{color:#666}
.haptcha-light .haptcha-mini{color:#9a9aad}
.haptcha-light .haptcha-regen{background:#f5f5f8;border-color:#d8d8e0;color:#666}
.haptcha-light .haptcha-idle-inner{background:#f5f5f8;border-color:#d8d8e0}
.haptcha-light .haptcha-idle-inner:hover{border-color:var(--hpurple);background:#f0eefb}
.haptcha-light .haptcha-checkbox{border-color:#c0c0cc}
.haptcha-light .haptcha-idle-text{color:#333}
.haptcha-light .haptcha-zone{border-color:#d0d0dd;background:repeating-linear-gradient(45deg,transparent,transparent 16px,rgba(80,32,238,.04) 16px,rgba(80,32,238,.04) 32px)}
.haptcha-light .haptcha-hint{color:#aaa}
.haptcha-light .haptcha-dot{background:#00c9a0;box-shadow:0 0 9px rgba(0,201,160,.4)}
.haptcha-light .haptcha-track,.haptcha-light .haptcha-timer{background:#e0e0e8}
.haptcha-light .haptcha-tick,.haptcha-light .haptcha-timer-fill{background:#00c9a0}
.haptcha-light .haptcha-tgt{color:#00a080}
.haptcha-light .haptcha-val{color:#111}
.haptcha-light .haptcha-scale{color:#aab}
.haptcha-light .haptcha-arena{border-color:#d0d0dd;background:repeating-linear-gradient(45deg,transparent,transparent 16px,rgba(80,32,238,.04) 16px,rgba(80,32,238,.04) 32px)}
.haptcha-light .haptcha-arena.on{border-color:#00c9a0;box-shadow:inset 0 0 14px rgba(0,201,160,.16)}
.haptcha-light .haptcha-dot2{background:#b3b8c6}
.haptcha-light .haptcha-dot2.target{background:#00c9a0;box-shadow:0 0 12px rgba(0,201,160,.6)}
.haptcha-light .haptcha-prog{background:#00c9a0}
.haptcha-light .haptcha-react{border-color:#d0d0dd}
.haptcha-light .haptcha-react.active{background:rgba(0,201,160,.08);border-color:#00c9a0}
.haptcha-light .haptcha-sym{border-color:#d0d0dd;background:rgba(80,32,238,.05);color:var(--hpurple)}
.haptcha-light .haptcha-slot{border-color:#d0d0dd}
.haptcha-light .haptcha-slot.filled{color:#111}
.haptcha-light .haptcha-opt{border-color:#d0d0dd;background:#f5f5f8;color:#555}
.haptcha-light .haptcha-opt:hover{border-color:var(--hpurple);color:#111;background:rgba(80,32,238,.06)}
.haptcha-light .haptcha-cell{border-color:#d0d0dd;background:#f0f0f4}
.haptcha-light .haptcha-cell:hover{background:#e8e8f0}
.haptcha-light .haptcha-cell.sel{background:rgba(0,201,160,.15);border-color:#00c9a0}
.haptcha-light .haptcha-ok{background:rgba(0,201,160,.09);border-color:rgba(0,201,160,.3)}
.haptcha-light .haptcha-ok-icon{background:#00c9a0}
.haptcha-light .haptcha-ok-text{color:#00a080}
.haptcha-light .haptcha-ok-sub{color:#888}
.haptcha-light .haptcha-err-sub{color:#888}
.haptcha-light .haptcha-err-sub:hover{color:#111}
.haptcha-light .haptcha-box button:focus-visible{outline-color:var(--hpurple)}
`;
function mount(el) {
  const existing = byEl.get(el);
  if (existing) return existing.id;
  watchTheme();
  const id = "haptcha-" + seq++;
  const host = document.createElement("div");
  const shadow = host.attachShadow({ mode: "open" });
  const style = document.createElement("style");
  style.textContent = CSS;
  shadow.appendChild(style);
  const box = document.createElement("div");
  box.className = "haptcha-box " + themeClass();
  shadow.appendChild(box);
  const live = document.createElement("span");
  live.className = "haptcha-live";
  live.setAttribute("role", "status");
  live.setAttribute("aria-live", "polite");
  shadow.appendChild(live);
  const inputs = ["h-captcha-response", "g-recaptcha-response"].map((name) => {
    const input = document.createElement("input");
    input.type = "hidden";
    input.name = name;
    el.appendChild(input);
    return input;
  });
  el.appendChild(host);
  el.setAttribute("data-widget-id", id);
  const w = { id, el, box, live, inputs, state: "loading", cleanup: [], collector: null, ch: null, epoch: 0 };
  widgets.set(id, w);
  byEl.set(el, w);
  box.addEventListener("click", (e) => {
    if (!e.target.closest?.("[data-regen]")) return;
    e.preventDefault();
    if (w.state === "loading" || w.state === "solving") return;
    void load(w);
  });
  void load(w);
  return id;
}
function resolve(ref) {
  if (typeof ref === "string") return widgets.get(ref);
  if (ref && typeof ref === "object") return byEl.get(ref) || byEl.get(ref.closest?.(".haptcha"));
  return widgets.values().next().value;
}
var haptcha = {
  // render(container, {sitekey, api, variant, difficulty, callback, "expired-callback",
  // "error-callback"}) -> widgetId. Params map onto the data- attributes.
  render(el, params) {
    const target = typeof el === "string" ? document.getElementById(el) : el;
    if (!target) throw new Error("haptcha: render target not found");
    if (params) for (const [k, v] of Object.entries(params)) target.setAttribute(k.startsWith("data-") ? k : "data-" + k, v);
    return mount(target);
  },
  reset(ref) {
    const w = resolve(ref);
    if (w) void load(w);
  },
  getResponse(ref) {
    return resolve(ref)?.inputs[0]?.value || "";
  },
  execute(ref) {
    void ref;
  }
};
function init(root = document) {
  root.querySelectorAll(".haptcha").forEach(mount);
}
if (typeof window !== "undefined") {
  window["haptcha"] = haptcha;
}
if (typeof document !== "undefined") {
  if (document.readyState === "loading") document.addEventListener("DOMContentLoaded", () => init());
  else init();
}
export {
  haptcha,
  init
};
