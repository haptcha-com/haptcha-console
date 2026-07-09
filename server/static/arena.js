// haptcha arena — a self-contained "you vs the bot" playground component.
//
// Mount: <div id="arena" data-api="…" data-sitekey="…" data-verify="/x?sitekey={sitekey}&token={token}"></div>
// then <script type="module" src="/arena.js"></script>.
//
// It builds its own markup and styles (scoped to .hqa-*), reads CSS variables the host
// page already defines (--human --bot --card --hair --ink --muted --sink --faint), and
// drives a REAL round against the public API: the human lane renders the widget; the bot
// lane runs the same challenge → PoW → machine-perfect trace → verdict, so the score you
// see is the server's, not a mock. data-verify is a URL template ({sitekey},{token}) that
// redeems the token server-side (the secret never reaches the browser). data-sitekey is
// read fresh each round, so a host-page site picker can just rewrite the attribute.

const root = document.getElementById("arena");
if (root) init(root);

async function init(root) {
  const api = root.dataset.api || "";
  const verifyTpl = root.dataset.verify || "/demo/verify?token={token}";
  const GATE = parseFloat(root.dataset.gate || "0.5");
  const showTune = root.dataset.tune !== "off";

  injectStyles();
  root.classList.add("hqa");
  root.innerHTML = markup(showTune);

  const $ = s => root.querySelector(s);
  const fmtMs = ms => ms < 1000 ? Math.round(ms) + "ms" : (ms / 1000).toFixed(2) + "s";
  const fmtN = n => n >= 1048576 ? (n / 1048576).toFixed(1) + "M" : n >= 1000 ? (n / 1000).toFixed(1) + "k" : String(n);
  const lz = b => { let n = 0; for (const x of b) { if (x === 0) { n += 8; continue; } n += Math.clz32(x) - 24; break; } return n; };
  const sleep = ms => new Promise(r => setTimeout(r, ms));
  async function solve(nonce, difficulty, onTick) {
    const enc = new TextEncoder();
    for (let i = 0; ; i++) {
      const h = new Uint8Array(await crypto.subtle.digest("SHA-256", enc.encode(nonce + i)));
      if (onTick && i % 64 === 0) onTick(i);
      if (lz(h) >= difficulty) { if (onTick) onTick(i + 1); return String(i); }
    }
  }
  const sitekey = () => root.dataset.sitekey || "";
  // Per-round challenge hints. A host page can set data-variants (csv) + data-difficulty
  // as a live draft; with several variants the arena rotates client-side (one per round).
  // The server honors these only for the demo site or a session-owned site. Falls back to
  // the tune panel (public demo) or to nothing (site config decides).
  function hints() {
    const dv = root.dataset.variants, dd = root.dataset.difficulty;
    if (dv !== undefined && dv !== "") {
      const set = dv.split(",").filter(Boolean);
      return { variant: set.length ? set[Math.floor(Math.random() * set.length)] : "", difficulty: dd ? +dd : 0 };
    }
    if (showTune) return { variant: cfg.variant, difficulty: cfg.difficulty };
    return { variant: "", difficulty: 0 };
  }
  const verifyURL = token => api + verifyTpl.replace("{sitekey}", encodeURIComponent(sitekey())).replace("{token}", encodeURIComponent(token));

  // ---- config (sandbox hints; honored by the server only for sites that allow it) ----
  let cfg = { variant: "pow", difficulty: 10 };
  if (showTune) {
    const VARIANTS = [["pow", "one tap"], ["slider", "drag"], ["mouse", "just move"], ["reaction", "wait & click"], ["track", "trace a path"], ["sequence", "memorise"], ["grid", "recall"]];
    const varsEl = $(".hqa-vars");
    for (const [v, d] of VARIANTS) {
      const b = document.createElement("button");
      b.type = "button"; b.className = "hqa-var"; b.setAttribute("aria-pressed", String(v === cfg.variant));
      b.innerHTML = `<span class="hqa-vn">${v}</span><span class="hqa-vd">${d}</span>`;
      b.addEventListener("click", () => { cfg.variant = v; varsEl.querySelectorAll(".hqa-var").forEach(x => x.setAttribute("aria-pressed", "false")); b.setAttribute("aria-pressed", "true"); updCfg(); });
      varsEl.appendChild(b);
    }
    $(".hqa-diff").addEventListener("input", e => { cfg.difficulty = +e.target.value; updCfg(); });
    updCfg();
  }
  function updCfg() {
    const tries = Math.pow(2, cfg.difficulty);
    const c = $(".hqa-cost"); if (c) c.textContent = `~${fmtN(tries)} hashes expected`;
    const t = $(".hqa-cfg"); if (t) t.textContent = `${cfg.variant} · difficulty ${cfg.difficulty}`;
  }

  // ---- scoreline (per-mount localStorage) ----
  const S_KEY = "haptcha-arena-" + (root.dataset.scope || "demo");
  let S = { you: 0, bots: 0, best: 0 };
  try { S = Object.assign(S, JSON.parse(localStorage.getItem(S_KEY) || "{}")); } catch {}
  function paintScore() {
    $(".hqa-scyou").textContent = S.you; $(".hqa-scbot").textContent = S.bots;
    $(".hqa-beat").textContent = S.best ? `your best verified run: ${fmtMs(S.best)} — beat it` : "";
    try { localStorage.setItem(S_KEY, JSON.stringify(S)); } catch {}
  }
  paintScore();

  function setVerdict(el, fillEl, kind, score, note) {
    el.className = "hqa-verdict " + (kind === "pass" ? "pass" : kind === "block" ? "block" : "");
    if (kind === "wait") { el.textContent = note; return; }
    const s = score >= 0 ? score.toFixed(2) : "—";
    el.innerHTML = `<b>${kind === "pass" ? "HUMAN ✓" : "BLOCKED ✗"}</b><span class="hqa-sc">score ${s}${note ? " · " + note : ""}</span>`;
    if (fillEl && score >= 0) fillEl.style.width = Math.round(score * 100) + "%";
  }

  // ---- human lane ----
  const mount = $(".hqa-mount"), hFill = $(".hqa-hfill");
  const hTime = $(".hqa-htime"), hHash = $(".hqa-hhash"), hVerdict = $(".hqa-hverdict");
  let t0 = 0, raf = 0, running = false, round = 0;
  function tick() { if (!running) return; hTime.textContent = fmtMs(performance.now() - t0); raf = requestAnimationFrame(tick); }

  mount.addEventListener("haptcha", async e => {
    const d = e.detail;
    if (d.type === "challenge") {
      hHash.textContent = "0"; hFill.style.width = "0";
      t0 = performance.now(); running = true; cancelAnimationFrame(raf); tick();
      setVerdict(hVerdict, null, "wait", 0, "solve it like a person — the clock is running");
    } else if (d.type === "progress") {
      hHash.textContent = fmtN(d.attempts);
    } else if (d.type === "verified") {
      running = false; cancelAnimationFrame(raf);
      const ms = performance.now() - t0; hTime.textContent = fmtMs(ms);
      const token = mount.querySelector('input[name="h-captcha-response"]')?.value || "";
      setVerdict(hVerdict, null, "wait", 0, "token issued — asking the server for the verdict…");
      try {
        const v = await (await fetch(verifyURL(token))).json();
        const score = typeof v.score === "number" ? v.score : -1;
        const pass = v.success && (score < 0 || score >= GATE);
        setVerdict(hVerdict, hFill, pass ? "pass" : "block", score, fmtMs(ms));
        if (pass) { S.you++; if (!S.best || ms < S.best) S.best = Math.round(ms); paintScore(); }
      } catch { setVerdict(hVerdict, null, "wait", 0, "verdict fetch failed — network?"); }
    } else if (d.type === "fail") {
      setVerdict(hVerdict, null, "wait", 0, "missed — hit ↻ in the widget for another try");
    } else if (d.type === "error") {
      running = false; cancelAnimationFrame(raf);
      setVerdict(hVerdict, null, "wait", 0, "error: " + (d.message || "network") + " — retry in the widget");
    } else if (d.type === "expired") {
      setVerdict(hVerdict, null, "wait", 0, "token expired (2 min) — verify again");
    }
  });

  // ---- bot lane ----
  const blog = $(".hqa-botlog"), bFill = $(".hqa-bfill");
  const bTime = $(".hqa-btime"), bHash = $(".hqa-bhash"), bVerdict = $(".hqa-bverdict");
  function blogLine(html, dim) {
    const s = document.createElement("span"); s.className = "hqa-ln" + (dim ? " dim" : ""); s.innerHTML = html;
    blog.appendChild(s); while (blog.children.length > 9) blog.removeChild(blog.firstChild);
  }
  async function botRun(myRound, h) {
    blog.innerHTML = ""; bFill.style.width = "0"; bHash.textContent = "0"; bTime.textContent = "—";
    setVerdict(bVerdict, null, "wait", 0, "bot is working…");
    const bt0 = performance.now();
    try {
      let q = `sitekey=${encodeURIComponent(sitekey())}`;
      if (h.variant) q += `&variant=${h.variant}`;
      if (h.difficulty) q += `&difficulty=${h.difficulty}`;
      blogLine(`$ GET /challenge?${q.replace(encodeURIComponent(sitekey()), "…")}`, true);
      const ch = await (await fetch(`${api}/challenge?${q}`)).json();
      if (myRound !== round) return;
      blogLine(`← nonce ${(ch.nonce || "").slice(0, 12)}… · <b>${ch.variant}</b> · d${ch.difficulty}`);
      await sleep(320);
      blogLine(`$ brute-forcing SHA-256, ${Math.pow(2, ch.difficulty) >= 1024 ? "~" + fmtN(Math.pow(2, ch.difficulty)) : "a few"} tries…`, true);
      const sol = await solve(ch.nonce, ch.difficulty, n => { if (myRound === round) bHash.textContent = fmtN(n); });
      if (myRound !== round) return;
      bTime.textContent = fmtMs(performance.now() - bt0);
      blogLine(`← solved in <b>${fmtMs(performance.now() - bt0)}</b> — faster than any human`);
      await sleep(380);
      blogLine(`$ POST /token with a machine-perfect trace (constant dt/dx)`, true);
      const trace = { v: 1, t0: Date.now() - 960, pointer: Array.from({ length: 60 }, () => ({ dt: 16, dx: 5, dy: 0 })), keys: [], clicks: [] };
      const tok = await (await fetch(`${api}/token`, { method: "POST", headers: { "content-type": "application/json" }, body: JSON.stringify({ sitekey: sitekey(), nonce: ch.nonce, solution: sol, trace }) })).json();
      if (myRound !== round) return;
      if (!tok.token) { blogLine(`← rejected: ${tok.error || "no token"}`); setVerdict(bVerdict, null, "block", -1, "gate refused"); S.bots++; paintScore(); return; }
      blogLine(`← token issued · now the verdict:`);
      await sleep(320);
      const v = await (await fetch(verifyURL(tok.token))).json();
      if (myRound !== round) return;
      const score = typeof v.score === "number" ? v.score : -1;
      const blocked = !v.success || (score >= 0 && score < GATE);
      blogLine(blocked ? `← score <b>${score.toFixed(2)}</b> — motion too perfect. <b>Blocked.</b>` : `← score <b>${score.toFixed(2)}</b> — it slipped through?!`);
      setVerdict(bVerdict, bFill, blocked ? "block" : "pass", score, fmtMs(performance.now() - bt0));
      if (blocked) { S.bots++; paintScore(); }
    } catch {
      if (myRound === round) { blogLine("× network error — round aborted", true); setVerdict(bVerdict, null, "wait", 0, "bot errored — start another round"); }
    }
  }

  // ---- rounds ----
  let widget;
  try { widget = (await import(`${api}/haptcha.js`)).haptcha; } catch { widget = window.haptcha; }
  function deal() {
    round++;
    const t = $(".hqa-tune"); if (t) t.open = false;
    const h = hints();
    const hint = h.variant ? `data-variant="${h.variant}"${h.difficulty ? ` data-difficulty="${h.difficulty}"` : ""}` : "";
    mount.innerHTML = `<div class="haptcha" data-sitekey="${sitekey()}" data-api="${api}" ${hint} data-behavior="off"></div>`;
    if (widget) widget.render(mount.firstChild);
    botRun(round, h);
    $(".hqa-start").textContent = "New round";
  }
  $(".hqa-start").addEventListener("click", deal);
}

function markup(showTune) {
  return `
  <div class="hqa-scoreline" aria-live="polite">
    <span><span class="hqa-sc-big hu hqa-scyou">0</span> <span class="hqa-lbl">you</span></span>
    <span class="hqa-mid">·</span>
    <span><span class="hqa-sc-big bo hqa-scbot">0</span> <span class="hqa-lbl">bots blocked</span></span>
  </div>
  <p class="hqa-beat"></p>
  <div class="hqa-startrow"><button class="hqa-start" type="button">Start round</button></div>
  <div class="hqa-grid">
    <div class="hqa-lane you">
      <div class="hqa-lanehead"><h3 class="hqa-who"><i></i>You</h3><span class="hqa-stat"><span class="hqa-htime">—</span> · <span class="hqa-hhash">0</span> hashes</span></div>
      <div class="hqa-mount"><p class="hqa-hint">Press <b>Start round</b> to deal a challenge.</p></div>
      <div class="hqa-meter"><div class="hqa-fill hqa-hfill" style="background:var(--human)"></div><div class="hqa-mark"></div></div>
      <div class="hqa-verdict hqa-hverdict">waiting for a round…</div>
    </div>
    <div class="hqa-lane bot">
      <div class="hqa-lanehead"><h3 class="hqa-who bot"><i></i>Scripted bot</h3><span class="hqa-stat"><span class="hqa-btime">—</span> · <span class="hqa-bhash">0</span> hashes</span></div>
      <div class="hqa-botlog"><span class="hqa-ln dim">// headless script, same public API, no special access
// fetch a challenge, brute the PoW, submit a machine-perfect trace</span></div>
      <div class="hqa-meter"><div class="hqa-fill hqa-bfill" style="background:var(--bot)"></div><div class="hqa-mark"></div></div>
      <div class="hqa-verdict hqa-bverdict">waiting for a round…</div>
    </div>
  </div>
  ${showTune ? `<details class="hqa-tune"><summary>Tune the challenge <span class="hqa-cfg">pow · difficulty 10</span></summary>
    <div class="hqa-tunebody">
      <p class="hqa-eyebrow">Variant (sandbox hint)</p>
      <div class="hqa-vars"></div>
      <div class="hqa-sliderrow"><label>Proof-of-work difficulty</label><input class="hqa-diff" type="range" min="1" max="20" value="10"><span class="hqa-cost"></span></div>
    </div></details>` : ""}`;
}

function injectStyles() {
  if (document.getElementById("hqa-styles")) return;
  const s = document.createElement("style"); s.id = "hqa-styles";
  s.textContent = `
  .hqa{--h:var(--human);--b:var(--bot);}
  .hqa-scoreline{display:flex;justify-content:center;align-items:baseline;gap:18px;font-family:var(--mono);padding:4px 0 6px}
  .hqa-sc-big{font-size:32px;font-weight:700;letter-spacing:-.02em}.hqa-sc-big.hu{color:var(--human)}.hqa-sc-big.bo{color:var(--bot)}
  .hqa-lbl{font-size:11px;letter-spacing:.1em;text-transform:uppercase;color:var(--muted)}.hqa-mid{color:var(--faint);font-size:20px}
  .hqa-beat{text-align:center;font-family:var(--mono);font-size:12px;color:var(--muted);margin:0 0 12px;min-height:16px}
  .hqa-startrow{display:flex;justify-content:center;margin:0 0 18px}
  .hqa-start{font-size:14px;font-weight:650;padding:10px 22px;border-radius:10px;border:1px solid var(--ink);background:var(--ink);color:var(--card);cursor:pointer;font-family:var(--sans,inherit)}
  .hqa-start:hover{opacity:.85}
  .hqa-grid{display:grid;grid-template-columns:1fr 1fr;gap:16px;align-items:stretch}
  @media(max-width:760px){.hqa-grid{grid-template-columns:1fr}}
  .hqa-lane{border:1px solid var(--hair);border-radius:14px;background:var(--card);padding:18px;display:flex;flex-direction:column;min-height:340px}
  .hqa-lane.you{border-top:3px solid var(--human)}.hqa-lane.bot{border-top:3px solid var(--bot)}
  .hqa-lanehead{display:flex;justify-content:space-between;align-items:center;margin-bottom:12px}
  .hqa-who{font-size:15px;font-weight:650;margin:0;display:inline-flex;align-items:center;gap:7px}
  .hqa-who i{width:9px;height:9px;border-radius:50%;background:var(--human)}.hqa-who.bot i{background:var(--bot)}
  .hqa-stat{font-family:var(--mono);font-size:12px;color:var(--muted);font-variant-numeric:tabular-nums}
  .hqa-mount{display:flex;justify-content:center;align-items:center;flex:1;padding:8px 0}
  .hqa-hint{color:var(--muted)}
  .hqa-botlog{flex:1;font-family:var(--mono);font-size:12px;line-height:1.85;color:var(--muted);background:var(--sink);border-radius:10px;padding:12px 14px;overflow:hidden;min-height:150px}
  .hqa-ln{display:block}.hqa-ln.dim{color:var(--faint)}.hqa-ln b{color:var(--ink);font-weight:600}
  .hqa-meter{height:8px;border-radius:4px;background:var(--sink);position:relative;margin-top:10px}
  .hqa-fill{height:100%;border-radius:4px;width:0;transition:width .8s ease}
  .hqa-mark{position:absolute;top:-3px;bottom:-3px;left:50%;border-left:2px dashed var(--faint)}
  .hqa-mark::after{content:"0.5";position:absolute;top:-15px;left:-9px;font-family:var(--mono);font-size:10px;color:var(--faint)}
  .hqa-verdict{margin-top:12px;border-radius:10px;padding:11px 13px;font-family:var(--mono);font-size:13px;display:flex;justify-content:space-between;align-items:center;gap:10px;min-height:44px;border:1px dashed var(--hair);color:var(--muted)}
  .hqa-verdict.pass{border:1px solid color-mix(in srgb,var(--human) 45%,transparent);color:var(--human);background:color-mix(in srgb,var(--human) 7%,transparent)}
  .hqa-verdict.block{border:1px solid color-mix(in srgb,var(--bot) 45%,transparent);color:var(--bot);background:color-mix(in srgb,var(--bot) 8%,transparent)}
  .hqa-verdict b{font-size:15px;letter-spacing:.04em}.hqa-sc{font-variant-numeric:tabular-nums}
  .hqa-tune{margin:18px 0 0;border:1px solid var(--hair);border-radius:12px;background:var(--card)}
  .hqa-tune summary{cursor:pointer;padding:14px 18px;font-weight:650;font-size:14px;list-style:none;display:flex;justify-content:space-between;align-items:center}
  .hqa-tune summary::-webkit-details-marker{display:none}
  .hqa-cfg{font-family:var(--mono);font-size:12px;color:var(--muted);font-weight:400}
  .hqa-tunebody{padding:2px 18px 18px;border-top:1px solid var(--hair)}
  .hqa-eyebrow{font-size:11px;font-weight:600;letter-spacing:.09em;text-transform:uppercase;color:var(--muted);margin:12px 0 8px}
  .hqa-vars{display:grid;grid-template-columns:repeat(auto-fill,minmax(120px,1fr));gap:8px}
  .hqa-var{border:1px solid var(--hair);border-radius:10px;background:var(--card);padding:9px 11px;text-align:left;cursor:pointer;color:var(--ink);font-family:var(--sans,inherit)}
  .hqa-vn{font-weight:650;font-size:13px;display:block}.hqa-vd{font-size:11.5px;color:var(--muted)}
  .hqa-var[aria-pressed="true"]{border-color:var(--human);box-shadow:0 0 0 1px var(--human)}
  .hqa-sliderrow{display:flex;align-items:center;gap:14px;margin:16px 0 2px;flex-wrap:wrap}
  .hqa-sliderrow label{font-weight:600;font-size:13px}.hqa-sliderrow input{flex:1;min-width:160px;accent-color:var(--human)}
  .hqa-cost{font-family:var(--mono);font-size:12px;color:var(--muted);min-width:190px}
  @media(prefers-reduced-motion:reduce){.hqa-fill{transition:none}}`;
  document.head.appendChild(s);
}
