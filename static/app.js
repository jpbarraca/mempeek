"use strict";

const $ = (id) => document.getElementById(id);
const TOKEN = new URLSearchParams(location.search).get("token");
const wsUrl = (location.protocol === "https:" ? "wss://" : "ws://") + location.host + "/" +
  (TOKEN ? "?token=" + encodeURIComponent(TOKEN) : "");
const TOKEN_HINT = "no/invalid token — open the URL printed by the server (…/?token=…)";

let ws = null;
let backoff = 500;          // reconnect backoff ms
let cmdSeq = 0;
let lastSnap = null;
let lastState = null;
let codeView = localStorage.getItem("mempeek.codeview") === "asm" ? "asm" : "src";
let srcShown = null;          // path currently rendered
let srcLineEls = null;        // Map(line|addr -> element) for the shown listing
let lastBps = [];            // breakpoints from the latest state message
let asmShown = null;        // function whose disassembly is rendered
let selLevel = 0;          // frame shown in the memory diagram

/* ------------------------------------------------------------------ */
/* websocket                                                          */
/* ------------------------------------------------------------------ */
let everOpened = false, failures = 0;
function showHint() {
  const el = $("flashbadge");
  el.textContent = TOKEN_HINT;
  el.hidden = false;
  clearTimeout(flashTimer);   // stay visible: this is not transient
}

function connect() {
  if (!TOKEN) { setBadge($("wsbadge"), "no token", "err"); showHint(); return; }
  setBadge($("wsbadge"), "connecting…", "warn");
  try {
    ws = new WebSocket(wsUrl);
  } catch (e) {
    scheduleReconnect();
    return;
  }
  ws.onopen = () => { backoff = 500; everOpened = true; failures = 0; setBadge($("wsbadge"), "connected", "ok"); updateConInput(); send("heapview", { on: true }); };
  ws.onclose = () => {
    setBadge($("wsbadge"), "disconnected", "err");
    ws = null;
    updateConInput();
    if (!everOpened && ++failures >= 3) { showHint(); return; }  // refused: stop hammering
    scheduleReconnect();
  };
  ws.onerror = () => {};
  ws.onmessage = (ev) => {
    let msg;
    try { msg = JSON.parse(ev.data); } catch (e) { return; }
    switch (msg.type) {
      case "hello":      $("target").textContent = msg.target || ""; break;
      case "snapshot":   onSnapshot(msg); break;
      case "state":      onState(msg); break;
      case "ack":        onAck(msg); break;
      case "output":     onOutput(msg); break;
      case "diagnostic": if (msg.severity !== "info") flash(`${msg.severity}: ${msg.message}`); break;
    }
  };
}
function scheduleReconnect() { setTimeout(connect, backoff); backoff = Math.min(backoff * 2, 5000); }

/* ------------------------------------------------------------------ */
/* commands                                                           */
/* ------------------------------------------------------------------ */
function send(cmd, args) {
  const id = "c" + (++cmdSeq);
  const msg = { type: "command", id, cmd, args: args || {} };
  if (ws && ws.readyState === 1) ws.send(JSON.stringify(msg));
  else flash("not connected — command dropped");
  return id;
}

/* ------------------------------------------------------------------ */
/* snapshot rendering                                                 */
/* ------------------------------------------------------------------ */
function onSnapshot(snap) {
  const prev = lastSnap;
  lastSnap = snap;
  $("seqbadge").textContent =
    `seq ${snap.seq}${snap.stop_reason ? " · " + snap.stop_reason : ""}`;

  updateSource(snap);

  const frames = snap.frames || [];
  const cards = [];
  frames.forEach((fr, i) => {
    const p = prev && prev.frames ? prev.frames[i] : null;
    const sameFrame = p && p.func === fr.func && p.level === fr.level;
    const card = buildCard(fr, p, sameFrame);
    if (!sameFrame) card.classList.add("new");
    cards.push(card);
  });
  if (prev && prev.frames && frames.length < prev.frames.length && cards[0]) {
    cards[0].classList.add("returned");
  }
  const host = $("frames");
  host.replaceChildren(...cards);
  if (selLevel >= frames.length) selLevel = 0;
  cards.forEach((c, i) => {
    c.addEventListener("click", () => { selLevel = i; markSel(); renderMem(lastSnap); });
  });
  markSel();
  renderMem(snap);
  renderRegs(snap, prev);
  renderHeap(snap, prev);
}

const REG_ORDER = ["rax", "rbx", "rcx", "rdx", "rsi", "rdi", "rbp", "rsp",
  "r8", "r9", "r10", "r11", "r12", "r13", "r14", "r15", "rip", "eflags",
  "cs", "ss", "ds", "es", "fs", "gs"];

/* ------------------------------------------------------------------ */
/* console: gdb results + program output                               */
/* ------------------------------------------------------------------ */
const CON_MAX_ROWS = 5000;
let progRow = null;                 // open (no newline yet) program-output row
let outOff = 0;                     // chars of program output already shown
const consolePending = new Map();   // command id -> line
const conHistory = [];
let conHistIdx = 0;
let conMode = "gdb";               // "gdb" | "stdin": where Enter sends the line
const inHistory = [];
let inHistIdx = 0;

const conAtBottom = (out) => out.scrollHeight - out.scrollTop - out.clientHeight < 6;

/* Trim to the row cap; follow the tail only if the user was at the bottom. */
function conTrim(out, stick) {
  while (out.children.length > CON_MAX_ROWS) out.removeChild(out.firstChild);
  if (stick) out.scrollTop = out.scrollHeight;
}

function conAppend(cls, text) {
  const out = $("conout");
  const stick = conAtBottom(out);
  const row = document.createElement("div");
  row.className = cls;
  row.textContent = text;
  out.appendChild(row);
  progRow = null;               // a gdb row closes any partial program line
  conTrim(out, stick);
}

const ANSI_RE = /\x1b\[[0-9;?]*[A-Za-z]/g;

/* Program output: chunks may split lines; offsets de-duplicate replays. */
function onOutput(msg) {
  const off = msg.off || 0;
  let text = msg.text || "";
  const end = off + text.length;
  if (end <= outOff) return;                       // already shown (replay)
  if (off < outOff) text = text.slice(outOff - off);
  outOff = end;
  text = text.replace(ANSI_RE, "");
  const out = $("conout");
  const stick = conAtBottom(out);
  const pieces = text.split("\n");
  pieces.forEach((piece, i) => {
    const last = i === pieces.length - 1;
    if (last && piece === "") { progRow = null; return; }   // text ended with \n
    if (!progRow) {
      progRow = document.createElement("div");
      progRow.className = "crow-prog";
      out.appendChild(progRow);
    }
    progRow.textContent += piece;
    if (!last) progRow = null;                     // newline closes the row
  });
  conTrim(out, stick);
}


function consoleSend(line) {
  if (!line.trim()) return;
  conHistory.push(line);
  conHistIdx = conHistory.length;
  conAppend("crow-cmd", "(gdb) " + line);
  const id = send("gdb", { line });
  consolePending.set(id, line);
}

/* Program input: sent exactly as typed plus a newline.  Echo is off in the
   program's terminal, so show the line ourselves — inline after an unfinished
   prompt ("name? world"), like a real terminal. */
function inputSend(line) {
  if (line !== "") inHistory.push(line);   // empty lines are sent but not remembered
  inHistIdx = inHistory.length;
  if (progRow) {
    const span = document.createElement("span");
    span.className = "in-inline";
    span.textContent = line;
    progRow.appendChild(span);
    progRow = null;
    conTrim($("conout"), true);
  } else {
    conAppend("crow-in", line === "" ? "⏎" : line);
  }
  const id = send("stdin", { text: line + "\n" });
  consolePending.set(id, line);
}

function sendEof() {
  conAppend("crow-in", "⏎ end of file (Ctrl-D)");
  const id = send("stdin", { eof: true });
  consolePending.set(id, "EOF");
}

/* Enable/disable the console input.  GDB commands need an idle session; the
   program-input box stays usable while the program runs (it may be waiting
   for input) and is off only once the program has exited or the link is down. */
function updateConInput() {
  const linked = !!(ws && ws.readyState === 1);
  const st = lastState;
  const live = linked && !!st && st.state !== "exited";
  const stdin = conMode === "stdin";
  $("conin").disabled = !(stdin ? live : sessionIdle());
  $("con-eof").disabled = !live;
  $("con-eof").hidden = !stdin;
  $("conin").placeholder = stdin
    ? "text for the program's stdin… (Enter sends it with a newline)"
    : (st && st.busy ? "program running — switch to Program input to type to it"
                     : "gdb command… (Enter to run, ↑/↓ history)");
}

function setConMode(m) {
  conMode = m;
  $("con-mode-gdb").classList.toggle("active", m === "gdb");
  $("con-mode-stdin").classList.toggle("active", m === "stdin");
  updateConInput();
  $("conin").focus();
}

function consoleResult(a) {
  consolePending.delete(a.id);
  if (a.output) conAppend("crow-out", a.output.replace(/\n$/, ""));
  if (!a.ok) conAppend("crow-err", a.error || "command failed");
}

function wireConsole() {
  $("con-clear").addEventListener("click", () => { $("conout").replaceChildren(); progRow = null; });
  $("con-mode-gdb").addEventListener("click", () => setConMode("gdb"));
  $("con-mode-stdin").addEventListener("click", () => setConMode("stdin"));
  $("con-eof").addEventListener("click", sendEof);
  $("conin").addEventListener("keydown", (e) => {
    const stdin = conMode === "stdin";
    const hist = stdin ? inHistory : conHistory;
    let idx = stdin ? inHistIdx : conHistIdx;
    if (e.key === "Enter") {
      const v = $("conin").value;
      $("conin").value = "";
      if (stdin) inputSend(v); else consoleSend(v);
      return;
    } else if (e.key === "ArrowUp") {
      e.preventDefault();
      if (idx > 0) $("conin").value = hist[--idx];
    } else if (e.key === "ArrowDown") {
      e.preventDefault();
      idx = Math.min(idx + 1, hist.length);
      $("conin").value = hist[idx] || "";
    } else {
      return;
    }
    if (stdin) inHistIdx = idx; else conHistIdx = idx;
  });
}

function renderRegs(snap, prev) {
  const r = snap.regs, pr = prev && prev.regs;
  const host = $("regs");
  if (!r) { host.replaceChildren(); $("flagsline").textContent = ""; return; }
  $("flagsline").textContent = (r.flags || []).join(" ");
  const cells = REG_ORDER.map(name => {
    const cell = document.createElement("div");
    cell.className = "rcell r-" + name;
    const n = document.createElement("span"); n.className = "rn"; n.textContent = name;
    const v = document.createElement("span");
    v.className = "rv hexval" + (pr && pr[name] !== r[name] ? " changed" : "");
    v.textContent = r[name] || "—";
    cell.append(n, v);
    return cell;
  });
  host.replaceChildren(...cells);
}

function markSel() {
  [...$("frames").children].forEach((c, i) => c.classList.toggle("sel", i === selLevel));
}

/* ------------------------------------------------------------------ */
/* stack memory diagram                                               */
/* ------------------------------------------------------------------ */
const hexBytes = (h) => (h ? h.match(/../g) || [] : []);
const toAddr = (h) => (h ? BigInt(h) : null);

function renderMem(snap) {
  const host = $("memmap");
  const fr = snap && snap.frames && snap.frames[selLevel];
  if (!fr || !fr.rbp) {
    host.replaceChildren(Object.assign(document.createElement("div"),
      { className: "memph", textContent: "no frame" }));
    $("memtitle").textContent = "";
    return;
  }
  $("memtitle").textContent = `#${fr.level} ${fr.func}`;
  const rbp = toAddr(fr.rbp);
  const cells = new Map();   // addr(BigInt) -> {b, cls, label}
  const put = (addr, bytes, cls, label) => {
    bytes.forEach((b, i) => cells.set(addr + BigInt(i), { b, cls, label }));
  };
  let lo = rbp;
  [...(fr.args || []), ...(fr.locals || [])].forEach((v, i) => {
    const a = toAddr(v.addr), bytes = hexBytes(v.bytes);
    if (a === null || !bytes.length) return;
    put(a, bytes, "mk-v" + (i % 2), v.name);
    if (a < lo) lo = a;
  });
  if (fr.canary) {
    const a = toAddr(fr.canary.addr);
    put(a, hexBytes(fr.canary.bytes), "mk-canary", "canary");
    if (a < lo) lo = a;
  }
  if (fr.saved_rbp) {
    put(rbp, hexBytes(BigInt(fr.saved_rbp).toString(16).padStart(16, "0")).reverse(),
        "mk-rbp", "saved RBP");
  }
  if (fr.ret_addr) {
    put(rbp + 8n, hexBytes(BigInt(fr.ret_addr).toString(16).padStart(16, "0")).reverse(),
        "mk-rip", "return RIP");
  }
  const top = rbp + 16n;
  lo = lo - (lo % 8n);
  const rows = [];
  for (let a = top - 8n; a >= lo; a -= 8n) {
    const row = document.createElement("div");
    row.className = "mrow";
    const addr = document.createElement("span");
    addr.className = "maddr";
    addr.textContent = "0x" + a.toString(16).slice(-8);
    const label = document.createElement("span");
    label.className = "mlabel";
    const bytes = document.createElement("span");
    bytes.className = "mbytes";
    const ascii = document.createElement("span");
    ascii.className = "mascii";
    const names = [];
    let asc = "";
    for (let i = 0n; i < 8n; i++) {
      const c = cells.get(a + i);
      const el = document.createElement("span");
      el.className = "mbyte " + (c ? c.cls : "mk-pad");
      el.textContent = c ? c.b : "··";
      bytes.appendChild(el);
      if (c && !names.includes(c.label)) names.push(c.label);
      const n = c ? parseInt(c.b, 16) : 0;
      asc += c && n >= 32 && n < 127 ? String.fromCharCode(n) : "·";
    }
    label.textContent = names.join(" / ");
    if (a === rbp) label.textContent += " ◂ RBP";
    ascii.textContent = asc;
    row.append(addr, label, bytes, ascii);
    rows.push(row);
  }
  host.replaceChildren(...rows);
}

function buildCard(fr, p, sameFrame) {
  const card = document.createElement("div");
  card.className = "card";

  const head = document.createElement("div");
  head.className = "card-head";
  const title = document.createElement("span");
  title.className = "func";
  title.textContent = `#${fr.level} ${fr.func}`;
  head.appendChild(title);
  if (fr.rip_sym) {
    const sym = document.createElement("span");
    sym.className = "sym";
    sym.textContent = fr.rip_sym;
    head.appendChild(sym);
  }
  if (fr.file) {
    const src = document.createElement("span");
    src.className = "src";
    src.textContent = `${fr.file}${fr.line ? ":" + fr.line : ""}`;
    head.appendChild(src);
  }
  card.appendChild(head);

  const regs = document.createElement("div");
  regs.className = "regs";
  regs.appendChild(regSpan("RIP", fr.rip, sameFrame && p.rip !== fr.rip));
  regs.appendChild(regSpan("RBP", fr.rbp));
  regs.appendChild(regSpan("RSP", fr.rsp));
  regs.appendChild(regSpan("RET", fr.ret_addr));
  card.appendChild(regs);

  if (fr.args && fr.args.length) {
    card.appendChild(table("args", fr.args, sameFrame ? p.args : null));
  }
  if (fr.locals && fr.locals.length) {
    card.appendChild(table("locals", fr.locals, sameFrame ? p.locals : null));
  }
  return card;
}

function regSpan(label, value, changed) {
  const s = document.createElement("span");
  s.className = "reg";
  s.appendChild(document.createTextNode(label + " "));
  const v = document.createElement("span");
  v.className = "hexval" + (changed ? " changed" : "");
  v.textContent = value || "—";
  s.appendChild(v);
  return s;
}

function table(kind, rows, prevRows) {
  const wrap = document.createElement("div");
  wrap.className = "vtable " + kind;
  const cap = document.createElement("div");
  cap.className = "vtcap";
  cap.textContent = kind;
  wrap.appendChild(cap);
  const prevMap = {};
  if (prevRows) prevRows.forEach(r => { prevMap[r.name] = r.value; });
  rows.forEach(r => {
    const row = document.createElement("div");
    row.className = "vrow";
    const n = document.createElement("span"); n.className = "vname"; n.textContent = r.name;
    const t = document.createElement("span"); t.className = "vtype"; t.textContent = r.type;
    const v = document.createElement("span");
    v.className = "vvalue" + (r.name in prevMap && prevMap[r.name] !== r.value ? " changed" : "");
    v.textContent = r.value;
    if (r.heap_chunk) v.appendChild(heapBadge(r.heap_chunk));
    const l = document.createElement("span"); l.className = "vloc"; l.textContent = r.loc;
    row.append(n, t, v, l);
    wrap.appendChild(row);
  });
  return wrap;
}

/* ------------------------------------------------------------------ */
/* state + controls                                                   */
/* ------------------------------------------------------------------ */
function onState(st) {
  lastState = st;
  lastBps = st.bps || [];
  markBreakpoints();
  setBadge($("statebadge"), st.busy ? "running…" : st.state,
           st.busy ? "busy" : (st.state === "exited" ? "err" : "ok"));
  const linked = ws && ws.readyState === 1;
  const idle = linked && !st.busy && st.state !== "exited";
  ["btn-continue", "btn-step", "btn-next", "btn-break", "btn-quit"]
    .forEach(id => { $(id).disabled = !idle; });
  // re-run stays available after the program exits: that is the usual reason
  // to press it (gdb allows 'run' again once the inferior is gone)
  $("btn-run").disabled = !(linked && !st.busy);
  $("auto-toggle").disabled = !idle;
  updateConInput();
  $("btn-pause").disabled = !(linked && !st.busy && st.mode === "auto");
  $("speed").disabled = !idle;
  if (st.mode) $("auto-toggle").checked = st.mode === "auto";
}

function onAck(a) {
  if (consolePending.has(a.id)) { consoleResult(a); return; }
  if (!a.ok) flash(`✗ ${a.error || "command failed"}`);
}

/* ------------------------------------------------------------------ */
/* transient error badge                                             */
/* ------------------------------------------------------------------ */
let flashTimer = null;
function flash(text) {
  const el = $("flashbadge");
  el.textContent = text;
  el.hidden = false;
  clearTimeout(flashTimer);
  flashTimer = setTimeout(() => { el.hidden = true; }, 4000);
}

/* ------------------------------------------------------------------ */
/* misc                                                               */
/* ------------------------------------------------------------------ */
function setBadge(el, text, kind) {
  el.textContent = text;
  el.className = "badge" + (kind ? " " + kind : "");
}

function wireControls() {
  $("view-src").addEventListener("click", () => setCodeView("src"));
  $("view-asm").addEventListener("click", () => setCodeView("asm"));
  setCodeView(codeView);
  $("btn-continue").onclick = () => send("continue");
  $("btn-run").onclick = () => send("run");
  $("btn-step").onclick = () => send("step");
  $("btn-next").onclick = () => send("next");
  $("btn-break").onclick = () => {
    const v = $("bp-input").value.trim();
    if (v) send("break", { symbol: v });
  };
  $("bp-input").addEventListener("keydown", (e) => {
    if (e.key === "Enter") $("btn-break").onclick();
  });
  $("auto-toggle").onchange = () => send("auto", {
    on: $("auto-toggle").checked, delay_ms: +$("speed").value });
  $("btn-pause").onclick = () => send("pause");
  $("btn-quit").onclick = () => send("quit");
  $("speed").oninput = () => {
    $("speed-val").textContent = $("speed").value + "ms";
    if ($("auto-toggle").checked) send("speed", { delay_ms: +$("speed").value });
  };
  document.addEventListener("keydown", (e) => {
    if (e.target.tagName === "INPUT" || e.target.tagName === "TEXTAREA") return;
    if (e.key === "s") send("step");
    else if (e.key === "n") send("next");
    else if (e.key === "c") send("continue");
    else if (e.key === "r") send("run");
    else if (e.key === " ") {
      e.preventDefault();
      if (lastState && lastState.mode === "auto") send("pause");
      else send("auto", { on: true, delay_ms: +$("speed").value });
    }
  });
}

/* ------------------------------------------------------------------ */
/* stack | heap tabs and the heap view                                 */
/* ------------------------------------------------------------------ */
const VIEW_KEY = "mempeek.view";
let view = localStorage.getItem(VIEW_KEY) === "heap" ? "heap" : "stack";
let selChunk = null;           // chunk address selected in the heap view

function setView(v) {
  view = v === "heap" ? "heap" : "stack";
  try { localStorage.setItem(VIEW_KEY, view); } catch (e) {}
  $("stackview").hidden = view !== "stack";
  $("heapview").hidden = view !== "heap";
  $("tab-stack").classList.toggle("active", view === "stack");
  $("tab-heap").classList.toggle("active", view === "heap");
  $("tab-stack").setAttribute("aria-selected", view === "stack");
  $("tab-heap").setAttribute("aria-selected", view === "heap");
  if (view === "heap" && lastSnap) renderHeap(lastSnap, null);
}

function wireTabs() {
  $("tab-stack").addEventListener("click", () => setView("stack"));
  $("tab-heap").addEventListener("click", () => setView("heap"));
  setView(view);
}

function heapBadge(chunk) {
  const b = document.createElement("span");
  b.className = "heapbadge";
  b.textContent = "heap";
  b.title = "pointer into the heap chunk at " + chunk + " — click to inspect";
  b.addEventListener("click", () => selectChunk(chunk));
  return b;
}

function selectChunk(addr) {
  selChunk = addr;
  setView("heap");
  const el = document.querySelector(`.chunk[data-addr="${addr}"]`);
  markChunk();
  if (el) el.scrollIntoView({ block: "center" });
}

function markChunk() {
  document.querySelectorAll("#chunklist .chunk").forEach(
    (c) => c.classList.toggle("sel", c.dataset.addr === selChunk));
}

const hexAscii = (h) => hexBytes(h).map((b) => {
  const c = parseInt(b, 16);
  return c >= 32 && c < 127 ? String.fromCharCode(c) : ".";
}).join("");

function chunkRow(c, pc) {
  const row = document.createElement("div");
  row.className = "chunk st-" + c.state;
  row.dataset.addr = c.addr;
  if (!pc || pc.state !== c.state || pc.size !== c.size) row.classList.add("changed");
  const head = document.createElement("div");
  head.className = "chead";
  const a = document.createElement("span"); a.className = "caddr"; a.textContent = c.addr;
  const z = document.createElement("span"); z.className = "csize";
  z.textContent = "0x" + c.size.toString(16);
  const st = document.createElement("span"); st.className = "cstate st-" + c.state;
  st.textContent = c.state === "tcache-struct" ? "tcache struct" : c.state;
  head.append(a, z, st);
  row.appendChild(head);
  if (c.data) {
    const d = document.createElement("div");
    d.className = "cdata";
    d.textContent = hexBytes(c.data).join(" ") + "  " + hexAscii(c.data);
    row.appendChild(d);
  }
  if (c.refs && c.refs.length) {
    const r = document.createElement("div");
    r.className = "crefs";
    r.textContent = "← " + c.refs.map((x) => x.frame ? `${x.frame}: ${x.name}` : x.name).join(", ");
    row.appendChild(r);
  }
  row.addEventListener("click", () => { selChunk = c.addr; markChunk(); });
  return row;
}

function chain(label, addrs, size) {
  const wrap = document.createElement("div");
  wrap.className = "hchain";
  const l = document.createElement("span");
  l.className = "hl";
  l.textContent = label;
  wrap.appendChild(l);
  addrs.forEach((a, i) => {
    if (i) wrap.appendChild(document.createTextNode("→"));
    const k = document.createElement("span");
    k.className = "hlink";
    k.textContent = a;
    k.addEventListener("click", () => selectChunk(a));
    wrap.appendChild(k);
  });
  return wrap;
}

function infoSection(title, ...kids) {
  const sec = document.createElement("div");
  sec.className = "hinfo-sec";
  const h = document.createElement("h3");
  h.textContent = title;
  sec.append(h, ...kids);
  return sec;
}

function kv(k, v) {
  const row = document.createElement("div");
  row.className = "hkv";
  const a = document.createElement("span"); a.className = "k"; a.textContent = k;
  const b = document.createElement("span"); b.textContent = v;
  row.append(a, b);
  return row;
}

const hsz = (n) => "0x" + n.toString(16);

function renderHeap(snap, prev) {
  if (view !== "heap") return;       // the Stack tab pays nothing for it
  const list = $("chunklist"), info = $("heapinfo");
  const hp = snap.heap;
  const note = (text) => {
    const n = document.createElement("div");
    n.className = "hnote";
    n.textContent = text;
    return n;
  };
  if (!hp) {
    $("heaptitle").textContent = "";
    list.replaceChildren(note(snap.stop_reason === "exited" ? "program exited" : "waiting for heap data…"));
    info.replaceChildren();
    return;
  }
  $("heaptitle").textContent = hp.range ? `${hp.range[0]} – ${hp.range[1]}` : "";
  if (!hp.range) {
    list.replaceChildren(note(hp.note || "no heap yet"));
    info.replaceChildren();
    return;
  }
  const before = {};
  if (prev && prev.heap) prev.heap.chunks.forEach((c) => { before[c.addr] = c; });
  const havePrev = !!(prev && prev.heap && prev.heap.range);
  list.replaceChildren(...hp.chunks.map((c) => chunkRow(c, havePrev ? before[c.addr] || null : c)));
  markChunk();

  const secs = [];
  const sm = hp.summary || {};
  secs.push(infoSection("arena",
    kv("heap", `${hp.range[0]} – ${hp.range[1]}`),
    kv("arena", hp.arena || "not found"),
    kv("layout", hp.layout === "v2" ? "glibc ≥ 2.43" : "glibc ≤ 2.42"),
    kv("top", hp.top ? `${hp.top.addr}  size ${hsz(hp.top.size)}` : "—"),
    kv("in use", `${sm.inuse_bytes || 0} bytes`),
    kv("free", `${sm.free_bytes || 0} bytes`),
    kv("chunks", String(sm.chunks || 0) + (sm.truncated ? " (truncated)" : ""))));
  if (hp.note) secs.push(infoSection("note", note(hp.note)));
  const tc = hp.tcache || [];
  secs.push(infoSection("tcache", ...(tc.length
    ? tc.map((b) => chain(`${hsz(b.size)} ×${b.count}`, b.chunks)) : [note("empty")])));
  const bins = hp.bins || {};
  const group = (title, lst, labelOf) => infoSection(title, ...(lst && lst.length
    ? lst.map((b) => chain(labelOf(b), b.chunks)) : [note("empty")]));
  secs.push(group("fastbins", bins.fast, (b) => hsz(b.size)));
  secs.push(group("unsorted", bins.unsorted, () => "unsorted"));
  secs.push(group("small bins", bins.small, (b) => hsz(b.size)));
  secs.push(group("large bins", bins.large, () => "large"));
  // thread arenas: one info block each (segments, top, tcache, bins)
  (hp.arenas || []).forEach((v, i) => {
    const vs = v.summary || {};
    const segs = (v.segments || []).map((s) => `${s[0]} – ${s[1]}`).join(", ");
    secs.push(infoSection(`thread arena ${i + 1}`,
      kv("arena", v.arena || "—"),
      kv("layout", v.layout === "v2" ? "glibc ≥ 2.43" : "glibc ≤ 2.42"),
      kv("segments", segs || "—"),
      kv("top", v.top ? `${v.top.addr}  size ${hsz(v.top.size)}` : "—"),
      kv("in use", `${vs.inuse_bytes || 0} bytes`),
      kv("free", `${vs.free_bytes || 0} bytes`),
      kv("chunks", String(vs.chunks || 0) + (vs.truncated ? " (truncated)" : ""))));
    const vtc = v.tcache || [];
    if (vtc.length)
      secs.push(infoSection(`arena ${i + 1} tcache`,
        ...vtc.map((b) => chain(`${hsz(b.size)} ×${b.count}`, b.chunks))));
    const vb = v.bins || {};
    const vgroup = (title, lst, labelOf) => lst && lst.length
      ? infoSection(`arena ${i + 1} ${title}`,
          ...lst.map((b) => chain(labelOf(b), b.chunks)))
      : null;
    [vgroup("fastbins", vb.fast, (b) => hsz(b.size)),
     vgroup("unsorted", vb.unsorted, () => "unsorted"),
     vgroup("small bins", vb.small, (b) => hsz(b.size)),
     vgroup("large bins", vb.large, () => "large")]
      .filter(Boolean).forEach((s) => secs.push(s));
  });
  info.replaceChildren(...secs);
}

/* ------------------------------------------------------------------ */
/* resizable columns                                                  */
/* ------------------------------------------------------------------ */
const COL_KEY = "mempeek.cols";
const COL_MIN = { code: 220, frames: 260 };
const MEM_MIN = 360;
const SPLIT_W = 5;

function loadCols() {
  try { return JSON.parse(localStorage.getItem(COL_KEY)) || {}; } catch (e) { return {}; }
}
const colState = loadCols();   // shared by all splitters
function applyCols(c) {
  const root = document.documentElement.style;
  if (c.code) root.setProperty("--w-code", c.code + "px");
  if (c.frames) root.setProperty("--w-frames", c.frames + "px");
  if (c.regs) root.setProperty("--h-regs", c.regs + "px");
  if (c.console) root.setProperty("--h-console", c.console + "px");
}
function wireSplitters() {
  const cols = colState;
  applyCols(cols);
  const main = document.querySelector("main");
  const widthOf = (id) => $(id).getBoundingClientRect().width;
  // [splitter, panel it resizes, key, panel that must keep room]
  const defs = [
    ["split-code", "leftarea", "code", () => (cols.frames || 440) + MEM_MIN + SPLIT_W, () => main],
    ["split-frames", "frames", "frames", () => MEM_MIN, () => $("rightarea")],
    ["split-heap", "heapmap", "frames", () => MEM_MIN, () => $("rightarea")],
  ];
  defs.forEach(([sid, elId, key, reserve, boxOf]) => {
    const sp = $(sid);
    sp.addEventListener("pointerdown", (ev) => {
      ev.preventDefault();
      sp.setPointerCapture(ev.pointerId);
      sp.classList.add("drag");
      document.body.classList.add("resizing");
      const x0 = ev.clientX, w0 = widthOf(elId);
      const move = (e) => {
        const max = boxOf().getBoundingClientRect().width - reserve() - 2 * SPLIT_W;
        cols[key] = Math.round(Math.max(COL_MIN[key], Math.min(max, w0 + e.clientX - x0)));
        applyCols(cols);
      };
      const up = () => {
        sp.classList.remove("drag");
        document.body.classList.remove("resizing");
        sp.removeEventListener("pointermove", move);
        sp.removeEventListener("pointerup", up);
        try { localStorage.setItem(COL_KEY, JSON.stringify(cols)); } catch (e) {}
      };
      sp.addEventListener("pointermove", move);
      sp.addEventListener("pointerup", up);
    });
  });
}

/* Horizontal splitter above a bottom panel: dragging up grows the panel. */
function wireRowSplitter(splitId, panelId, containerId, key, minPanel, minRest) {
  const cols = colState;
  const sp = $(splitId);
  sp.addEventListener("pointerdown", (ev) => {
    ev.preventDefault();
    sp.setPointerCapture(ev.pointerId);
    sp.classList.add("drag");
    document.body.classList.add("resizing-row");
    const y0 = ev.clientY, h0 = $(panelId).getBoundingClientRect().height;
    const move = (e) => {
      const max = $(containerId).getBoundingClientRect().height - minRest - 5;
      cols[key] = Math.round(Math.max(minPanel, Math.min(max, h0 - (e.clientY - y0))));
      applyCols(cols);
    };
    const up = () => {
      sp.classList.remove("drag");
      document.body.classList.remove("resizing-row");
      sp.removeEventListener("pointermove", move);
      sp.removeEventListener("pointerup", up);
      try { localStorage.setItem(COL_KEY, JSON.stringify(cols)); } catch (e) {}
    };
    sp.addEventListener("pointermove", move);
    sp.addEventListener("pointerup", up);
  });
}

function wireRegSplitter() {
  wireRowSplitter("split-regs", "regpanel", "rightcol", "regs", 100, 120);
  wireRowSplitter("split-console", "conpanel", "leftarea", "console", 90, 150);
}

wireControls();
wireTabs();
wireConsole();
wireSplitters();
wireRegSplitter();
connect();

/* ------------------------------------------------------------------ */
/* syntax highlighting (client-side, no libraries)                     */
/* ------------------------------------------------------------------ */
const C_KW = new Set(("if else for while do switch case default break continue return goto sizeof " +
  "typedef struct union enum static extern const volatile register inline auto").split(" "));
const C_TY = new Set(("int char short long float double void signed unsigned size_t ssize_t " +
  "uint8_t uint16_t uint32_t uint64_t int8_t int16_t int32_t int64_t bool FILE NULL").split(" "));
const C_TOKEN = /\/\/.*|"(?:\\.|[^"\\])*"|'(?:\\.|[^'\\])+'|\b(?:0[xX][0-9a-fA-F]+|\d+\.?\d*)[uUlLfF]*\b|[A-Za-z_]\w*/g;

function tk(parent, text, cls) {
  if (!text) return;
  if (!cls) { parent.appendChild(document.createTextNode(text)); return; }
  const s = document.createElement("span");
  s.className = "tk-" + cls;
  s.textContent = text;
  parent.appendChild(s);
}

/* Highlight C lines; returns one DocumentFragment per line.  Block-comment
   state is carried across lines. */
function highlightC(lines) {
  let inBlock = false;
  return lines.map(line => {
    const f = document.createDocumentFragment();
    let i = 0;
    if (!inBlock && /^\s*#/.test(line)) { tk(f, line, "pp"); return f; }
    while (i < line.length) {
      if (inBlock) {
        const e = line.indexOf("*/", i);
        if (e < 0) { tk(f, line.slice(i), "cm"); i = line.length; }
        else { tk(f, line.slice(i, e + 2), "cm"); i = e + 2; inBlock = false; }
        continue;
      }
      const o = line.indexOf("/*", i);
      const seg = o < 0 ? line.slice(i) : line.slice(i, o);
      let last = 0, m;
      C_TOKEN.lastIndex = 0;
      while ((m = C_TOKEN.exec(seg))) {
        tk(f, seg.slice(last, m.index));
        const t = m[0];
        let cls = null;
        if (t.startsWith("//")) cls = "cm";
        else if (t[0] === '"' || t[0] === "'") cls = "str";
        else if (/^\d/.test(t)) cls = "num";
        else if (C_KW.has(t)) cls = "kw";
        else if (C_TY.has(t)) cls = "ty";
        else if (seg[m.index + t.length] === "(") cls = "fn";
        tk(f, t, cls);
        last = m.index + t.length;
      }
      tk(f, seg.slice(last));
      i += seg.length;
      if (o >= 0) { inBlock = true; tk(f, "/*", "cm"); i = o + 2; }
    }
    return f;
  });
}

const ASM_PREFIX = new Set(["rep", "repz", "repnz", "repe", "repne", "lock", "bnd", "notrack"]);
const ASM_REG = "r(?:ax|bx|cx|dx|si|di|bp|sp|ip|8|9|1[0-5])[dwb]?|e(?:ax|bx|cx|dx|si|di|bp|sp|ip)" +
  "|[abcd][xlh]|[sd]il|[sb]pl|[sd]i|[sb]p|[xyz]mm\\d+|[cdefgs]s|st\\(\\d\\)";
const ASM_TOKEN = new RegExp([
  "#.*",                                   // trailing comment
  "<[^>]*>",                               // <symbol+off>
  "\\b(?:BYTE|WORD|DWORD|QWORD|TBYTE|XMMWORD|YMMWORD|ZMMWORD|PTR|OFFSET)\\b",
  "\\b(?:" + ASM_REG + ")\\b",
  "\\b0[xX][0-9a-fA-F]+\\b|\\b\\d+\\b",
].join("|"), "g");

/* Highlight one Intel-syntax instruction ("mov    DWORD PTR [rbp-0x14],edi"). */
function highlightAsm(text) {
  const f = document.createDocumentFragment();
  const m0 = /^(\s*)([A-Za-z][\w.]*)(\s+)?/.exec(text);
  let rest = text;
  if (m0) {
    tk(f, m0[1]);
    tk(f, m0[2], "mn");
    tk(f, m0[3] || "");
    rest = text.slice(m0[0].length);
    if (ASM_PREFIX.has(m0[2])) {
      const m1 = /^([A-Za-z][\w.]*)(\s+)?/.exec(rest);
      if (m1) { tk(f, m1[1], "mn"); tk(f, m1[2] || ""); rest = rest.slice(m1[0].length); }
    }
  }
  let last = 0, m;
  ASM_TOKEN.lastIndex = 0;
  while ((m = ASM_TOKEN.exec(rest))) {
    tk(f, rest.slice(last, m.index));
    const t = m[0];
    let cls = "reg";
    if (t[0] === "#") cls = "cm";
    else if (t[0] === "<") cls = "sym";
    else if (/^(?:BYTE|WORD|DWORD|QWORD|TBYTE|[XYZ]MMWORD|PTR|OFFSET)$/.test(t)) cls = "sz";
    else if (/^(?:0[xX][0-9a-fA-F]+|\d+)$/.test(t)) cls = "num";
    tk(f, t, cls);
    last = m.index + t.length;
  }
  tk(f, rest.slice(last));
  return f;
}

/* ------------------------------------------------------------------ */
/* source listing — code view with the current PC line highlighted      */
/* ------------------------------------------------------------------ */
const srcCache = new Map();   // src_path -> lines[] (null = unavailable/in-flight)

/* ------------------------------------------------------------------ */
/* click-to-toggle breakpoints                                         */
/* ------------------------------------------------------------------ */
function sessionIdle() {
  return !!(ws && ws.readyState === 1 && lastState && !lastState.busy &&
            lastState.state !== "exited");
}

function toggleLineBp(line) {
  const f0 = lastSnap && lastSnap.frames && lastSnap.frames[0];
  if (!sessionIdle() || !f0 || !f0.file) return;
  send("break", { file: f0.file, line });
}

function toggleAddrBp(addr) {
  if (!sessionIdle()) return;
  send("break", { addr });
}

/* Gutter markers on the rows of the shown listing: source rows by
   file:line, assembly rows by resolved address. */
function markBreakpoints() {
  if (!srcLineEls) return;
  let keys;
  if (codeView === "asm") {
    keys = new Set(lastBps.filter(b => b.addr).map(b => b.addr));
  } else {
    const f0 = lastSnap && lastSnap.frames && lastSnap.frames[0];
    keys = new Set(lastBps.filter(b => b.line && f0 && b.file === f0.file).map(b => b.line));
  }
  srcLineEls.forEach((el, k) => el.classList.toggle("bp", keys.has(k)));
}

function setCodeView(v) {
  codeView = v;
  try { localStorage.setItem("mempeek.codeview", v); } catch (e) {}
  $("view-src").classList.toggle("active", v === "src");
  $("view-asm").classList.toggle("active", v === "asm");
  srcShown = null; asmShown = null; srcLineEls = null;
  $("srclist").replaceChildren();
  if (lastSnap) updateSource(lastSnap);
}

function updateAsm(snap) {
  const frames = snap.frames || [];
  const a = snap.asm;
  if (!a || !a.insns || !a.insns.length) {
    clearCurrentLine();
    $("srcname").textContent = snap.stop_reason === "exited" ? "— program exited" : "—";
    setSrcMessage("disassembly unavailable");
    asmShown = null;
    return;
  }
  $("srcname").textContent = `${a.func || "?"} @ ${a.start}`;
  const key = a.func + "@" + a.start;
  if (asmShown !== key) {
    asmShown = key;
    srcShown = null;
    const host = $("srclist");
    host.replaceChildren();
    srcLineEls = new Map();
    a.insns.forEach(ins => {
      const row = document.createElement("div");
      row.className = "sline asm";
      const n = document.createElement("span");
      n.className = "ln";
      n.textContent = ins.addr;
      const c = document.createElement("span");
      c.className = "lc";
      c.appendChild(highlightAsm(ins.text));
      row.append(n, c);
      row.title = "click to toggle breakpoint";
      row.addEventListener("click", () => toggleAddrBp(ins.addr));
      srcLineEls.set(ins.addr, row);
      host.appendChild(row);
    });
  }
  const cur = frames[0] && frames[0].rip;
  const marks = new Set(frames.slice(1).map(fr => fr.rip));
  srcLineEls.forEach((el, addr) => {
    el.classList.toggle("cur", addr === cur);
    el.classList.toggle("fmark", addr !== cur && marks.has(addr));
  });
  const el = srcLineEls.get(cur);
  if (el) el.scrollIntoView({ block: "center" });
  markBreakpoints();
}

function updateSource(snap) {
  if (codeView === "asm") { updateAsm(snap); return; }
  const frames = snap.frames || [];
  const f0 = frames[0];
  if (!f0 || !f0.src_path || !f0.line) {
    clearCurrentLine();
    $("srcname").textContent =
      snap.stop_reason === "exited" ? "— program exited" : "—";
    return;
  }
  $("srcname").textContent = `${f0.file}:${f0.line}`;
  const marks = new Set();
  frames.forEach(fr => {
    if (fr.src_path === f0.src_path && fr.line) marks.add(fr.line);
  });
  ensureSource(f0.src_path).then(lines => {
    if (!lines) {
      clearCurrentLine();
      setSrcMessage("source unavailable: " + f0.src_path);
      return;
    }
    if (srcShown !== f0.src_path) renderSource(f0.src_path, lines);
    highlightLine(f0.line, marks);
  });
}

function ensureSource(path) {
  if (srcCache.has(path)) return Promise.resolve(srcCache.get(path));
  srcCache.set(path, null); // in-flight marker
  return fetch("/src?path=" + encodeURIComponent(path))
    .then(r => r.json())
    .then(j => {
      const lines = j.ok ? j.lines : null;
      srcCache.set(path, lines);
      return lines;
    })
    .catch(() => null);
}

function renderSource(path, lines) {
  srcShown = path;
  const host = $("srclist");
  host.replaceChildren();
  srcLineEls = new Map();
  const hlLines = highlightC(lines);
  lines.forEach((text, i) => {
    const row = document.createElement("div");
    row.className = "sline";
    const n = document.createElement("span");
    n.className = "ln";
    n.textContent = i + 1;
    const c = document.createElement("span");
    c.className = "lc";
    if (text === "") c.textContent = " ";
    else c.appendChild(hlLines[i]);
    row.append(n, c);
    row.title = "click to toggle breakpoint";
    row.addEventListener("click", () => toggleLineBp(i + 1));
    srcLineEls.set(i + 1, row);
    host.appendChild(row);
  });
}

function highlightLine(line, marks) {
  if (!srcLineEls) return;
  srcLineEls.forEach((el, n) => {
    el.classList.toggle("cur", n === line);
    el.classList.toggle("fmark", n !== line && marks.has(n));
  });
  const el = srcLineEls.get(line);
  if (el) el.scrollIntoView({ block: "center" });
  markBreakpoints();
}

function clearCurrentLine() {
  if (!srcLineEls) return;
  srcLineEls.forEach(el => el.classList.remove("cur", "fmark"));
}

function setSrcMessage(text) {
  srcShown = null;
  srcLineEls = null;
  const host = $("srclist");
  host.replaceChildren();
  const p = document.createElement("div");
  p.className = "srcph";
  p.textContent = text;
  host.appendChild(p);
}
