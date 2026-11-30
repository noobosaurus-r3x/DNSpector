"""Self-contained HTML report: one file, no external assets, vanilla JavaScript only.

Layout: sidebar navigation, a top bar with a report-wide search, then overview (key facts and small charts), findings
grouped by severity, assets (one row per host, filters, sorting, exports), screenshots and collapsible module details.
Clicking a host opens a panel with everything known about it. Each screenshot is embedded once and reused everywhere.
"""

from __future__ import annotations

import base64
import json
import os
import re
from collections import Counter
from datetime import datetime, timezone
from html import escape
from typing import Any

from dnspector import __version__, sources

CSS = """:root{color-scheme:light;--bg:#f5f6f8;--surface:#fff;--surface-2:#f9fafb;--border:#e4e7ec;--border-strong:#d0d5dd;--text:#101828;--text-2:#475467;
--muted:#667085;--accent:#0e7490;--accent-weak:#e0f2f7;--focus:#0ea5e9;--code:#f2f4f7;--ok:#067647;--warn:#b54708;--bad:#b42318;
--sev-critical:#912018;--sev-high:#d92d20;--sev-medium:#dc6803;--sev-low:#0086c9;--sev-info:#667085;--t-cdn:#7a5af8;--t-cloud:#0086c9;--t-other:#b54708;
--radius:10px;--shadow:0 1px 2px rgba(16,24,40,.06);--mono:ui-monospace,SFMono-Regular,Menlo,Consolas,monospace}
@media (prefers-color-scheme:dark){:root:not([data-theme=light]){color-scheme:dark;--bg:#0c111d;--surface:#161b26;--surface-2:#121722;--border:#252b37;
--border-strong:#333a47;--text:#f5f5f6;--text-2:#cecfd2;--muted:#94969c;--accent:#22d3ee;--accent-weak:#0e2a33;--code:#1f242f;--ok:#47cd89;--warn:#fdb022;
--bad:#f97066;--sev-info:#85888e;--shadow:none}}
:root[data-theme=dark]{color-scheme:dark;--bg:#0c111d;--surface:#161b26;--surface-2:#121722;--border:#252b37;--border-strong:#333a47;--text:#f5f5f6;
--text-2:#cecfd2;--muted:#94969c;--accent:#22d3ee;--accent-weak:#0e2a33;--code:#1f242f;--ok:#47cd89;--warn:#fdb022;--bad:#f97066;--sev-info:#85888e;--shadow:none}
*{box-sizing:border-box}html{scroll-behavior:smooth;scroll-padding-top:72px}
body{margin:0;background:var(--bg);color:var(--text);font:14px/1.5 system-ui,-apple-system,"Segoe UI",Roboto,sans-serif;-webkit-font-smoothing:antialiased}
a{color:var(--accent);text-decoration:none}a:hover{text-decoration:underline}
:focus-visible{outline:2px solid var(--focus);outline-offset:2px;border-radius:4px}
.app{display:grid;grid-template-columns:232px minmax(0,1fr);min-height:100vh}
aside.nav{position:sticky;top:0;height:100vh;overflow:auto;border-right:1px solid var(--border);background:var(--surface-2);padding:20px 12px}
.brand{font-weight:700;font-size:15px;padding:0 8px}.brand small{display:block;color:var(--muted);font-weight:400;font-size:12px;margin-top:2px}
.nav .target{font-weight:600;font-size:13px;margin:18px 8px 6px;word-break:break-all}
.nav .group{color:var(--muted);font-size:11px;font-weight:600;text-transform:uppercase;letter-spacing:.06em;margin:14px 8px 4px}
.nav a{display:flex;justify-content:space-between;gap:8px;padding:5px 8px;border-radius:6px;color:var(--text-2);font-size:13px}
.nav a:hover{background:var(--accent-weak);color:var(--text);text-decoration:none}.nav a span{color:var(--muted);font-size:12px}
main{min-width:0}
.topbar{position:sticky;top:0;z-index:20;display:flex;align-items:center;gap:12px;padding:12px 28px;background:color-mix(in srgb,var(--bg) 88%,transparent);
backdrop-filter:blur(8px);border-bottom:1px solid var(--border)}
.search{flex:1;max-width:520px;position:relative}.search input{width:100%;padding:8px 12px 8px 34px;border:1px solid var(--border-strong);border-radius:8px;
background:var(--surface);color:var(--text);font:inherit}
.search::before{content:"⌕";position:absolute;left:12px;top:50%;transform:translateY(-52%);color:var(--muted);font-size:16px}
.search kbd{position:absolute;right:8px;top:50%;transform:translateY(-50%)}
kbd{font:11px var(--mono);border:1px solid var(--border-strong);border-bottom-width:2px;border-radius:4px;padding:1px 5px;color:var(--muted);background:var(--surface)}
.topbar .spacer{flex:1}.content{padding:24px 28px 96px;max-width:1360px}
button,.btn{font:inherit;font-size:12.5px;border:1px solid var(--border-strong);background:var(--surface);color:var(--text);border-radius:7px;padding:5px 10px;cursor:pointer;
line-height:1.4}button:hover{border-color:var(--accent)}button.on{background:var(--accent);border-color:var(--accent);color:#fff}
.linklike{border:0;background:none;padding:0;color:var(--accent);cursor:pointer;font:inherit;text-align:left}.linklike:hover{text-decoration:underline}
header.page{display:flex;justify-content:space-between;gap:16px;flex-wrap:wrap;align-items:flex-end;margin:4px 0 20px}
h1{font-size:24px;line-height:1.2;margin:0}h2{font-size:15px;margin:0}h3{font-size:11.5px;margin:20px 0 8px;color:var(--muted);text-transform:uppercase;letter-spacing:.06em}
.meta{color:var(--muted);font-size:12.5px;margin-top:4px}
.card{background:var(--surface);border:1px solid var(--border);border-radius:var(--radius);box-shadow:var(--shadow);margin:0 0 16px}
.card>.head,.card>summary{display:flex;align-items:center;gap:10px;padding:14px 18px;list-style:none}.card>summary{cursor:pointer}
.card>summary::-webkit-details-marker{display:none}
.card>summary::before{content:"";width:6px;height:6px;border-right:2px solid var(--muted);border-bottom:2px solid var(--muted);transform:rotate(-45deg);transition:transform .15s;margin:0 4px 0 2px}
.card[open]>summary::before{transform:rotate(45deg)}.card .note{color:var(--muted);font-size:12.5px;margin-left:auto;text-align:right}
.card .body{padding:0 18px 18px;overflow-x:auto}
.grid2{display:grid;grid-template-columns:repeat(auto-fit,minmax(300px,1fr));gap:16px}
.charts{columns:300px;column-gap:32px;margin-top:20px}.charts>div{break-inside:avoid;margin-bottom:20px}
.callout{border:1px solid color-mix(in srgb,var(--warn) 45%,transparent);background:color-mix(in srgb,var(--warn) 9%,var(--surface));border-radius:8px;padding:12px 14px;margin:0 0 16px}
.callout ul{margin:6px 0 8px;padding-left:20px}.callout li{margin:2px 0}
.srcs{list-style:none;margin:0;padding:0;display:grid;grid-template-columns:repeat(auto-fill,minmax(260px,1fr));gap:0 24px}
.srcs li{display:flex;align-items:baseline;gap:8px;padding:6px 0;border-bottom:1px solid var(--border)}
.srcs i{flex:none;width:8px;height:8px;border-radius:50%;background:var(--ok)}
.srcs .src-failed i{background:var(--bad)}.srcs .src-partial i,.srcs .src-cached i{background:var(--warn)}
.srcs small{display:block;color:var(--muted);font-size:11.5px}
.srcs .res{margin-left:auto;text-align:right;font-size:12.5px;color:var(--text-2)}
.srcs .src-failed .res{color:var(--bad)}.srcs .src-partial .res,.srcs .src-cached .res{color:var(--warn)}
.facts{display:grid;grid-template-columns:repeat(auto-fill,minmax(230px,1fr));gap:10px}
.fact{border:1px solid var(--border);border-radius:8px;padding:10px 12px}.fact .k{color:var(--muted);font-size:11.5px}.fact .v{margin-top:2px;word-break:break-word}
.kpis{display:flex;gap:10px;flex-wrap:wrap;margin:16px 0 4px}.kpi{flex:1;min-width:120px;border:1px solid var(--border);border-radius:8px;padding:10px 14px}
.kpi b{display:block;font-size:22px;line-height:1.2}.kpi span{color:var(--muted);font-size:12px}
a.kpi{color:inherit;text-decoration:none}a.kpi:hover{border-color:var(--accent);text-decoration:none}a.kpi:hover span{color:var(--accent)}
.bars{display:grid;grid-template-columns:minmax(80px,max-content) 1fr 3ch;gap:6px 10px;align-items:center;font-size:12.5px}
.bars .label{color:var(--text-2);overflow:hidden;text-overflow:ellipsis;white-space:nowrap;max-width:220px}
.bars .track{display:block;background:var(--code);border-radius:99px;height:8px;overflow:hidden}.bars .fill{display:block;height:100%;background:var(--accent);border-radius:99px}
.bars .n{color:var(--muted);text-align:right;font-variant-numeric:tabular-nums}
.stack{display:flex;height:10px;border-radius:99px;overflow:hidden;background:var(--code);margin:8px 0 10px}
.legend{display:flex;gap:14px;flex-wrap:wrap;font-size:12.5px;color:var(--text-2)}.legend i{display:inline-block;width:9px;height:9px;border-radius:3px;margin-right:6px}
table{border-collapse:collapse;width:100%;font-size:13px}
th,td{text-align:left;padding:8px 10px;border-bottom:1px solid var(--border);vertical-align:top}
th{background:var(--surface);font-size:11.5px;color:var(--muted);font-weight:600;white-space:nowrap;user-select:none}
th[data-sortable]{cursor:pointer}th[data-sortable]:hover{color:var(--text)}th[aria-sort=ascending]::after{content:" ▲"}th[aria-sort=descending]::after{content:" ▼"}
tbody tr:hover td{background:var(--surface-2)}td:first-child{white-space:nowrap}.num{text-align:right;font-variant-numeric:tabular-nums}
.mono{font-family:var(--mono);font-size:12.5px;overflow-wrap:anywhere}td:first-child .mono{overflow-wrap:normal}
.badge{display:inline-block;min-width:64px;text-align:center;padding:2px 8px;border-radius:6px;font-size:11px;font-weight:700;letter-spacing:.03em;color:#fff}
.CRITICAL{background:var(--sev-critical)}.HIGH{background:var(--sev-high)}.MEDIUM{background:var(--sev-medium)}.LOW{background:var(--sev-low)}.INFO{background:var(--sev-info)}
.chip{display:inline-block;padding:1px 8px;margin:2px 4px 2px 0;border-radius:99px;background:var(--code);font-size:12px;white-space:nowrap;color:var(--text-2)}
.chip.risk{background:var(--bad);color:#fff}.chip.warn{background:color-mix(in srgb,var(--warn) 18%,transparent);color:var(--warn)}
button.chip{border:1px solid transparent;cursor:pointer}button.chip.on{background:var(--accent);color:#fff}
.ok{color:var(--ok)}.bad{color:var(--bad);font-weight:600}.warn{color:var(--warn)}.muted{color:var(--muted)}.small{font-size:12px}
.status{font-family:var(--mono);font-size:12.5px;font-weight:600;white-space:nowrap}.s2{color:var(--ok)}.s3{color:var(--accent)}.s4{color:var(--warn)}.s5{color:var(--bad)}
.gA,.gB{color:var(--ok);font-weight:700}.gC,.gD{color:var(--warn);font-weight:700}.gF{color:var(--bad);font-weight:700}
.t-cdn{color:var(--t-cdn)}.t-cloud{color:var(--t-cloud)}.t-other{color:var(--t-other)}.t-private{color:var(--muted)}
.kv{display:grid;grid-template-columns:max-content 1fr;gap:6px 20px;margin:0}.kv dt{color:var(--muted)}.kv dd{margin:0;word-break:break-word}
.toolbar{display:flex;gap:6px;flex-wrap:wrap;align-items:center;margin:0 0 12px}.toolbar .sep{width:1px;height:20px;background:var(--border);margin:0 4px}
.toolbar input{flex:1;min-width:180px;max-width:300px;padding:6px 10px;border:1px solid var(--border-strong);border-radius:7px;background:var(--surface);color:var(--text);font:inherit;font-size:13px}
.toolbar .count{color:var(--muted);font-size:12.5px;margin-left:auto}
.fgroup>summary{list-style:none;cursor:pointer;display:flex;align-items:center;gap:8px;padding:8px 0;font-weight:600}.fgroup>summary::-webkit-details-marker{display:none}
.finding{display:grid;grid-template-columns:76px 104px 1fr auto;gap:12px;padding:10px 0;border-top:1px solid var(--border);align-items:start}
.finding .mod{color:var(--muted);font-size:12px;padding-top:2px}.finding .t{font-weight:600}.finding .d{color:var(--text-2);font-size:13px;margin-top:2px}
.finding .hosts{margin-top:4px}
.copy{font-size:11.5px;padding:3px 8px;white-space:nowrap}.cmd{display:flex;gap:8px;align-items:center;margin-top:6px}
.cmd code{font:12px var(--mono);background:var(--code);padding:3px 8px;border-radius:6px;overflow-wrap:anywhere}
.net{border:1px solid var(--border);border-radius:8px;padding:10px 12px;margin:8px 0}
.net .ips{display:flex;flex-wrap:wrap;gap:6px;margin-top:6px}.net .ip{background:var(--code);border-radius:6px;padding:4px 8px;font-size:12px}
.empty{color:var(--muted);font-style:italic}
pre.list{background:var(--code);border-radius:8px;padding:10px 12px;white-space:pre-wrap;word-break:break-all;margin:6px 0;font:12px/1.55 var(--mono)}
pre.robots{max-height:460px;overflow:auto}details>summary{cursor:pointer;margin:6px 0}
.clip{display:inline-block;max-width:240px;overflow:hidden;text-overflow:ellipsis;white-space:nowrap;vertical-align:bottom}.nowrap{white-space:nowrap}
td .ips div{white-space:nowrap}
table.names .clip{display:block;max-width:360px}
table.assets td:nth-child(1){min-width:190px;max-width:300px;white-space:normal}table.assets td:nth-child(1) .mono{overflow-wrap:break-word;word-break:break-word}
table.assets td:nth-child(3){max-width:170px}
table.assets .clip{display:block;max-width:180px}table.assets td:nth-child(5){max-width:260px}
img.thumb{display:block;width:116px;aspect-ratio:16/10;object-fit:cover;object-position:top;border-radius:6px;border:1px solid var(--border);cursor:zoom-in;background:var(--code)}
.gallery{display:grid;grid-template-columns:repeat(auto-fill,minmax(250px,1fr));gap:14px}
.gallery figure{margin:0;background:var(--surface-2);border:1px solid var(--border);border-radius:10px;overflow:hidden;display:flex;flex-direction:column}
.gallery img{display:block;width:100%;aspect-ratio:16/10;object-fit:cover;object-position:top;cursor:zoom-in;background:var(--code)}
.gallery figcaption{padding:9px 11px;font-size:12.5px;display:grid;gap:2px}.gallery figcaption .title{color:var(--text-2);overflow:hidden;text-overflow:ellipsis;white-space:nowrap}
.overlay{position:fixed;inset:0;background:rgba(10,13,18,.55);z-index:40;display:none}.overlay.on{display:block}
#lightbox{position:fixed;inset:0;z-index:60;background:rgba(10,13,18,.85);display:none;align-items:center;justify-content:center;padding:24px;cursor:zoom-out}
#lightbox.on{display:flex}#lightbox img{max-width:100%;max-height:100%;border-radius:8px;box-shadow:0 20px 50px rgba(0,0,0,.5)}
.drawer{position:fixed;top:0;right:0;bottom:0;width:min(560px,100vw);z-index:50;background:var(--surface);border-left:1px solid var(--border);
box-shadow:-12px 0 32px rgba(16,24,40,.18);transform:translateX(105%);transition:transform .18s ease;display:flex;flex-direction:column}
.drawer.on{transform:none}.drawer header{display:flex;align-items:flex-start;gap:10px;padding:16px 18px;border-bottom:1px solid var(--border)}
.drawer header h2{font:600 15px var(--mono);word-break:break-all}.drawer .body{padding:4px 18px 24px;overflow:auto}
.drawer img{width:100%;border-radius:8px;border:1px solid var(--border);margin-top:12px;cursor:zoom-in}
@media (max-width:960px){.app{grid-template-columns:1fr}aside.nav{display:none}.topbar,.content{padding-left:16px;padding-right:16px}
.search{min-width:0}.search kbd,#expand{display:none}.topbar{gap:8px}
.finding{grid-template-columns:70px 1fr}.finding .mod{display:none}.finding .act{grid-column:2}th{top:0}}
@media print{aside.nav,.topbar,.toolbar,.drawer,.overlay,button{display:none!important}.app{display:block}.card{break-inside:avoid;box-shadow:none}
details.card>.body{display:block}.content{padding:0;max-width:none}}"""

JS = r"""(function () {
  'use strict';
  const $ = (s, r = document) => r.querySelector(s);
  const $$ = (s, r = document) => Array.from(r.querySelectorAll(s));
  const esc = s => String(s == null ? '' : s).replace(/[&<>"']/g, c => ({'&': '&amp;', '<': '&lt;', '>': '&gt;', '"': '&quot;', "'": '&#39;'}[c]));
  const readJSON = id => { const el = document.getElementById(id); try { return el ? JSON.parse(el.textContent) : {}; } catch (e) { return {}; } };
  const SHOTS = readJSON('shots-data');   // image id -> data URI (each image is stored once)
  const HOSTS = readJSON('hosts-data');   // target index -> host -> details for the host panel

  $$('img[data-shot]').forEach(img => { const src = SHOTS[img.dataset.shot]; if (src) img.src = src; });

  const root = document.documentElement;
  try { const saved = localStorage.getItem('dnspector-theme'); if (saved) root.dataset.theme = saved; } catch (e) {}
  const themeBtn = $('#theme');
  if (themeBtn) themeBtn.addEventListener('click', () => {
    const dark = root.dataset.theme ? root.dataset.theme === 'dark' : matchMedia('(prefers-color-scheme: dark)').matches;
    root.dataset.theme = dark ? 'light' : 'dark';
    try { localStorage.setItem('dnspector-theme', root.dataset.theme); } catch (e) {}
  });

  const lightbox = $('#lightbox');
  document.addEventListener('click', ev => {
    const img = ev.target.closest('img.zoom');
    if (img && img.src) { lightbox.querySelector('img').src = img.src; lightbox.classList.add('on'); }
  });
  lightbox.addEventListener('click', () => lightbox.classList.remove('on'));

  // Filters: a [data-scope-root] holds rows ([data-row]), an optional text input and toggle chips.
  function applyScope(scope) {
    if (!scope) return 0;
    const input = scope.querySelector('input[data-filter]');
    const q = input ? input.value.trim().toLowerCase() : '';
    const active = group => $$(`button.chip.on[data-group="${group}"]`, scope).map(b => b.dataset.value);
    const status = active('status'), sev = active('sev'), mod = active('module'), need = active('require');
    const hideNoise = !!scope.querySelector('button.chip.on[data-group="hide"]');
    let shown = 0, total = 0;
    $$('[data-row]', scope).forEach(row => {
      total += 1;
      const d = row.dataset, flags = (d.flags || '').split(' ');
      let ok = !q || (d.search || row.textContent).toLowerCase().includes(q);
      if (ok && status.length) ok = status.includes(d.status || 'none');
      if (ok && sev.length) ok = sev.includes(d.sev);
      if (ok && mod.length) ok = mod.includes(d.module);
      if (ok && need.length) ok = need.every(f => flags.includes(f));
      if (ok && hideNoise) ok = !flags.includes('noise');
      row.hidden = !ok;
      if (ok) shown += 1;
    });
    const count = scope.querySelector('.count');
    if (count) count.textContent = shown === total ? `${total} shown` : `${shown} of ${total} shown`;
    $$('.fgroup', scope).forEach(g => { g.hidden = !g.querySelector('[data-row]:not([hidden])'); });
    return shown;
  }
  ['input', 'search'].forEach(type => document.addEventListener(type, ev => {
    const i = ev.target.closest && ev.target.closest('input[data-filter]');
    if (i) applyScope(i.closest('[data-scope-root]'));
  }));
  document.addEventListener('click', ev => {
    const chip = ev.target.closest('button.chip[data-group]');
    if (!chip) return;
    chip.classList.toggle('on');
    chip.setAttribute('aria-pressed', chip.classList.contains('on'));
    applyScope(chip.closest('[data-scope-root]'));
  });
  $$('[data-scope-root]').forEach(applyScope);

  // Sorting: click a column header; numbers sort numerically, text naturally.
  document.addEventListener('click', ev => {
    const th = ev.target.closest('th[data-sortable]');
    if (!th) return;
    const table = th.closest('table'), body = table.tBodies[0], index = Array.from(th.parentNode.children).indexOf(th);
    const dir = th.getAttribute('aria-sort') === 'ascending' ? 'descending' : 'ascending';
    $$('th', table).forEach(h => h.removeAttribute('aria-sort'));
    th.setAttribute('aria-sort', dir);
    const key = r => { const c = r.children[index]; return c ? (c.dataset.sort !== undefined ? c.dataset.sort : c.textContent.trim()) : ''; };
    const rows = Array.from(body.rows);
    const numeric = rows.every(r => key(r) === '' || !isNaN(parseFloat(key(r))));
    rows.sort((a, b) => {
      const r = numeric ? (parseFloat(key(a)) || 0) - (parseFloat(key(b)) || 0) : key(a).localeCompare(key(b), undefined, {numeric: true});
      return dir === 'ascending' ? r : -r;
    });
    rows.forEach(r => body.appendChild(r));
  });

  // Exports of the rows currently shown.
  function download(name, text, type) {
    const a = document.createElement('a');
    a.href = URL.createObjectURL(new Blob([text], {type}));
    a.download = name;
    document.body.appendChild(a); a.click();
    setTimeout(() => { URL.revokeObjectURL(a.href); a.remove(); }, 500);
  }
  document.addEventListener('click', ev => {
    const b = ev.target.closest('button[data-export]');
    if (!b) return;
    const scope = b.closest('[data-scope-root]'), info = HOSTS[scope.dataset.target] || {}, name = scope.dataset.name || 'dnspector';
    const hosts = $$('[data-row]', scope).filter(r => !r.hidden).map(r => r.dataset.host).filter(Boolean);
    if (b.dataset.export === 'hosts') download(`${name}-hosts.txt`, hosts.join('\n') + '\n', 'text/plain');
    if (b.dataset.export === 'names') download(`${name}-subdomains.txt`, hosts.join('\n') + '\n', 'text/plain');
    if (b.dataset.export === 'copy') b.dataset.copy = hosts.join('\n');  // the copy handler below sends it
    if (b.dataset.export === 'urls') download(`${name}-urls.txt`, hosts.map(h => (info[h] || {}).url).filter(Boolean).join('\n') + '\n', 'text/plain');
    if (b.dataset.export === 'csv') {
      const cols = ['host', 'ips', 'network', 'asn', 'status', 'url', 'title', 'tech', 'tls_days', 'flags'];
      const cell = v => { v = Array.isArray(v) ? v.join(' ') : (v == null ? '' : String(v)); return /[",\n]/.test(v) ? '"' + v.replace(/"/g, '""') + '"' : v; };
      const lines = [cols.join(',')].concat(hosts.map(h => cols.map(c => cell((info[h] || {})[c])).join(',')));
      download(`${name}-assets.csv`, lines.join('\n') + '\n', 'text/csv');
    }
  });

  document.addEventListener('click', async ev => {
    const b = ev.target.closest('button[data-copy]');
    if (!b) return;
    try { await navigator.clipboard.writeText(b.dataset.copy); }
    catch (e) { const t = document.createElement('textarea'); t.value = b.dataset.copy; document.body.appendChild(t); t.select(); try { document.execCommand('copy'); } catch (x) {} t.remove(); }
    const label = b.textContent; b.textContent = 'Copied'; setTimeout(() => { b.textContent = label; }, 1200);
  });

  // A link to a folded section (sidebar, overview figures) opens it.
  const openTarget = id => { const el = id && document.getElementById(id); if (el && el.tagName === 'DETAILS') el.open = true; };
  document.addEventListener('click', ev => { const a = ev.target.closest('a[href^="#"]'); if (a) openTarget(decodeURIComponent(a.getAttribute('href').slice(1))); });
  openTarget(decodeURIComponent(location.hash.slice(1)));

  // Host panel: everything known about one host, in one place.
  const drawer = $('#drawer'), overlay = $('#overlay');
  const kv = rows => { rows = rows.filter(r => r[1]); return rows.length ? '<dl class="kv">' + rows.map(([k, v]) => `<dt>${esc(k)}</dt><dd>${v}</dd>`).join('') + '</dl>' : ''; };
  const chips = a => (a || []).map(x => `<span class="chip">${esc(x)}</span>`).join('');
  const mono = v => v ? `<span class="mono">${esc(v)}</span>` : '';
  function openHost(target, host, opener) {
    const h = (HOSTS[target] || {})[host];
    if (!h) return;
    let html = kv([['Addresses', mono((h.ips || []).join(', '))], ['CNAME', mono(h.cname)],
      ['Network', h.network ? `<span class="t-${esc(h.network_type || '')}">${esc(h.network)}</span>${h.asn ? ` <span class="muted">AS${esc(h.asn)}</span>` : ''}` : ''],
      ['Open ports', mono((h.ports || []).join(', '))], ['Found by', chips(h.sources)], ['Flags', chips(h.flags)]]);
    if (h.status !== undefined && h.status !== null) {
      const tls = h.tls ? (h.tls.valid === false ? `<span class="bad">${esc(h.tls.error || 'invalid')}</span>`
        : `${esc(h.tls.issuer || '')} <span class="muted">${esc(h.tls.days_left)} days ${esc(h.tls.protocol || '')}</span>`) : '';
      html += '<h3>Web</h3>' + kv([['Status', `<span class="status s${String(h.status)[0]}">${esc((h.chain || []).join(' → '))}</span>`],
        ['URL', h.url ? `<a class="mono" href="${esc(h.url)}" target="_blank" rel="noreferrer noopener">${esc(h.url)}</a>` : ''],
        ['Title', esc(h.title || '')], ['Technologies', chips(h.tech)],
        ['Headers', h.grade ? `<span class="g${esc(h.grade)}">${esc(h.grade)}</span>${(h.missing_headers || []).length ? ` <span class="muted">missing ${esc(h.missing_headers.join(', '))}</span>` : ''}` : ''],
        ['TLS', tls], ['CSP', (h.csp || []).map(i => `<div>${esc(i)}</div>`).join('')], ['Cookies', (h.cookies || []).map(i => `<div class="mono">${esc(i)}</div>`).join('')]]);
    }
    if ((h.findings || []).length) html += '<h3>Findings</h3>' + h.findings.map(f => `<div style="margin:6px 0"><span class="badge ${esc(f.severity)}">${esc(f.severity)}</span> ${esc(f.title)}</div>`).join('');
    if (h.shot && SHOTS[h.shot]) html += `<h3>Screenshot</h3><img class="zoom" src="${SHOTS[h.shot]}" alt="Screenshot of ${esc(host)}">` + (h.similar ? `<div class="muted small">Same page as ${esc(h.similar)} other host(s)</div>` : '');
    drawer.querySelector('h2').textContent = host;
    drawer.querySelector('.body').innerHTML = html || '<p class="empty">No details.</p>';
    drawer.classList.add('on'); overlay.classList.add('on');
    drawer.lastOpener = opener;
    drawer.querySelector('button.close').focus();
  }
  function closeDrawer() { drawer.classList.remove('on'); overlay.classList.remove('on'); if (drawer.lastOpener) drawer.lastOpener.focus(); }
  document.addEventListener('click', ev => { const t = ev.target.closest('[data-open-host]'); if (t) { ev.preventDefault(); openHost(t.dataset.target, t.dataset.openHost, t); } });
  overlay.addEventListener('click', closeDrawer);
  drawer.querySelector('button.close').addEventListener('click', closeDrawer);

  // One search box for the whole report: it feeds every filter and opens sections with matches.
  const search = $('#global-search');
  function globalSearch() {
    $$('[data-scope-root]').forEach(scope => {
      const input = scope.querySelector('input[data-filter]');
      if (!input) return;
      input.value = search.value;
      const n = applyScope(scope), card = scope.closest('details.card');
      if (card && search.value && n) card.open = true;
    });
  }
  if (search) ['input', 'search', 'change'].forEach(type => search.addEventListener(type, globalSearch));
  document.addEventListener('keydown', ev => {
    const typing = /input|textarea/i.test(document.activeElement.tagName);
    if ((ev.ctrlKey || ev.metaKey) && ev.key.toLowerCase() === 'k') { ev.preventDefault(); search.focus(); search.select(); }
    else if (ev.key === '/' && !typing) { ev.preventDefault(); search.focus(); }
    else if (ev.key === 'Escape') {
      if (lightbox.classList.contains('on')) lightbox.classList.remove('on');
      else if (drawer.classList.contains('on')) closeDrawer();
      else if (document.activeElement === search) { search.value = ''; globalSearch(); search.blur(); }
    }
  });

  const expand = $('#expand');
  if (expand) expand.addEventListener('click', () => {
    const open = expand.dataset.open !== '1';
    $$('details.card').forEach(d => { d.open = open; });
    expand.dataset.open = open ? '1' : '0';
    expand.textContent = open ? 'Collapse all' : 'Expand all';
  });
})();"""

SEVERITIES = ("CRITICAL", "HIGH", "MEDIUM", "LOW", "INFO")
RISKY = ("takeover", "dangling", "lame")


def e(value: Any) -> str:
    return escape(str(value if value is not None else ""))


def mono(value: Any) -> str:
    return f'<span class="mono">{e(value)}</span>'


def chips(items: list[str], cls: str = "") -> str:
    return "".join(f'<span class="chip {cls}">{e(i)}</span>' for i in items)


def badge(severity: str) -> str:
    return f'<span class="badge {e(severity)}">{e(severity)}</span>'


def kv(rows: list[tuple[str, str]]) -> str:
    return '<dl class="kv">' + "".join(f"<dt>{e(k)}</dt><dd>{v}</dd>" for k, v in rows if v not in (None, "")) + "</dl>"


def copy_button(text: str, label: str = "Copy") -> str:
    return f'<button type="button" class="copy" data-copy="{e(text)}" aria-label="Copy {e(text)}">{e(label)}</button>'


def status_class(status: Any) -> str:
    return f"{str(status)[0]}xx" if isinstance(status, int) and 100 <= status < 600 else "none"


# ---- images: every screenshot is embedded once, then referenced by id ---------------------------
_IMAGE_IDS: dict[str, str] = {}
_IMAGE_DATA: dict[str, str] = {}


def image_id(path: str | None, limit: int = 800_000) -> str | None:
    """Embed a local image once (never linked by path: sharing the report must not leak local folders)."""
    if not path:
        return None
    if path in _IMAGE_IDS:
        return _IMAGE_IDS[path]
    if not os.path.isfile(path) or os.path.getsize(path) > limit:
        return None
    kind = "png" if path.endswith(".png") else "jpeg"
    with open(path, "rb") as handle:
        uri = f"data:image/{kind};base64," + base64.b64encode(handle.read()).decode()
    ident = f"i{len(_IMAGE_IDS) + 1}"
    _IMAGE_IDS[path], _IMAGE_DATA[ident] = ident, uri
    return ident


def img(path: str | None, cls: str, alt: str) -> str:
    ident = image_id(path)
    return f'<img class="{cls} zoom" data-shot="{ident}" alt="{e(alt)}" loading="lazy">' if ident else ""



# ---- generic building blocks --------------------------------------------------------------------
def table(headers: list[str], rows: list[list[str]], scope: str = "", filterable: bool = False, cls: str = "",
          row_attrs: list[str] | None = None) -> str:
    if not rows:
        return '<p class="empty">Nothing found.</p>'
    filterable = filterable or len(rows) > 12
    head = "".join(f'<th scope="col" data-sortable>{e(h)}</th>' for h in headers)
    attrs = row_attrs or [""] * len(rows)
    body = "".join(f"<tr data-row {a}>" + "".join(f"<td>{c}</td>" for c in row) + "</tr>" for row, a in zip(rows, attrs))
    inner = f'<table class="{cls}"><thead><tr>{head}</tr></thead><tbody>{body}</tbody></table>'
    if not filterable:
        return f"<div data-scope-root>{inner}</div>"
    return (f'<div data-scope-root><div class="toolbar"><input data-filter type="search" placeholder="Filter…" aria-label="Filter rows">'
            f'<span class="count"></span></div>{inner}</div>')


def card(anchor: str, title: str, note: str, body: str, open_: bool = True, collapsible: bool = True) -> str:
    if not collapsible:
        return (f'<section class="card" id="{anchor}"><div class="head"><h2>{e(title)}</h2><span class="note">{e(note)}</span></div>'
                f'<div class="body">{body}</div></section>')
    return (f'<details class="card" id="{anchor}"{" open" if open_ else ""}><summary><h2>{e(title)}</h2>'
            f'<span class="note">{e(note)}</span></summary><div class="body">{body}</div></details>')


def host_button(host: str, index: int, label: str | None = None) -> str:
    return (f'<button type="button" class="linklike mono" data-open-host="{e(host)}" data-target="{index}" '
            f'title="Show everything about {e(host)}">{e(label or host)}</button>')


def bars(items: list[tuple[str, int]], color: str = "var(--accent)") -> str:
    if not items:
        return '<p class="empty">No data.</p>'
    top = max(n for _, n in items) or 1
    return '<div class="bars">' + "".join(
        f'<span class="label" title="{e(label)}">{e(label)}</span><span class="track"><span class="fill" '
        f'style="width:{max(2, round(100 * n / top))}%;background:{color}"></span></span><span class="n">{n}</span>'
        for label, n in items) + "</div>"


# ---- reproduction commands for findings ---------------------------------------------------------
COMMANDS: list[tuple[str, str]] = [  # title regex -> command template ({domain} and named groups)
    (r"^Zone transfer allowed on (?P<ns>\S+) \((?P<ip>[^)]+)\)", "dig AXFR {domain} @{ip}"),
    (r"^Dangling CNAME: (?P<host>\S+) -> (?P<target>\S+)", "dig +short CNAME {host} && dig A {target}"),
    (r"^(Subdomain takeover candidate|Possible subdomain takeover \(edge case\)): (?P<host>\S+) -> ", "curl -skL https://{host}/ | head -40"),
    (r"^(NS delegation takeover candidate|Lame delegation): (?P<zone>\S+)", "dig +trace NS {zone}"),
    (r"^Referenced domain (?P<name>\S+) is", "whois {name}"),
    (r"^No SPF record|^SPF ", "dig +short TXT {domain}"),
    (r"^No DMARC record|^DMARC ", "dig +short TXT _dmarc.{domain}"),
    (r"^No CAA record", "dig +short CAA {domain}"),
    (r"^No MTA-STS policy|^MTA-STS ", "dig +short TXT _mta-sts.{domain}"),
    (r"^DNSSEC NSEC zone walking", "dig +dnssec NSEC {domain}"),
    (r"^Nameserver (?P<ns>\S+) is an open resolver", "dig A example.org @{ns}"),
    (r"^Firebase Realtime Database is world-readable: (?P<url>\S+)", "curl -s '{url}/.json?shallow=true'"),
]


def reproduce(finding: dict[str, Any], domain: str) -> str | None:
    for pattern, template in COMMANDS:
        match = re.search(pattern, finding["title"])
        if match:
            return template.format(domain=domain, **{k: v for k, v in match.groupdict().items() if v})
    if "http.favicon.hash:" in finding.get("detail", ""):
        return re.search(r"http\.favicon\.hash:-?\d+", finding["detail"]).group(0)
    return None


def finding_hosts(finding: dict[str, Any], hosts: list[str]) -> list[str]:
    """Hosts named in a finding, as whole names: example.com does not match inside api.example.com or example.com.evil.io."""
    text = f"{finding['title']} {finding.get('detail', '')}"
    return [host for host in hosts if re.search(rf"(?<![\w.-]){re.escape(host)}(?![\w-]|\.[\w-])", text)]


# ---- host data for the panel and the exports ------------------------------------------------------
def hosts_data(result: dict[str, Any]) -> dict[str, dict[str, Any]]:
    http_rows = {r["host"]: r for r in (result.get("http") or {}).get("hosts", [])}
    shots: dict[str, tuple[str, int]] = {}
    for shot in (result.get("screenshots") or {}).get("shots", []):
        if shot.get("file"):
            for host in [shot["host"], *shot.get("similar", [])]:
                shots.setdefault(host, (shot.get("thumb") or shot["file"], len(shot.get("similar", []))))
    names = sorted((a["host"] for a in result.get("assets") or []), key=len, reverse=True)
    per_host: dict[str, list[dict[str, str]]] = {}
    for finding in result.get("findings", []):
        for host in finding_hosts(finding, names):
            per_host.setdefault(host, []).append({"severity": finding["severity"], "title": finding["title"]})
    data: dict[str, dict[str, Any]] = {}
    for a in result.get("assets") or []:
        http = a.get("http") or {}
        row = http_rows.get(a["host"], {})
        tls = row.get("tls") or {}
        entry: dict[str, Any] = {
            "host": a["host"], "ips": a["ips"], "cname": a.get("cname", ""), "network": a.get("network", ""),
            "network_type": a.get("network_type", ""), "asn": a.get("asn"), "ports": a.get("ports", []),
            "sources": a.get("sources", []), "flags": a.get("flags", []), "findings": per_host.get(a["host"], []),
        }
        if http:
            entry.update({"status": http["status"], "chain": http.get("chain", []), "url": http.get("url", ""), "title": http.get("title", ""),
                          "tech": http.get("tech", []), "grade": http.get("grade"),
                          "missing_headers": [k for k, v in (row.get("headers") or {}).items() if not v],
                          "csp": [f"{i['severity'].lower()}: {i['issue']}" for i in row.get("csp_issues", []) if i["severity"] != "LOW"],
                          "cookies": [f"{c['name']}: {', '.join(c['issues'])}" for c in row.get("cookies", []) if c["issues"]]})
        if tls:
            entry["tls"] = {k: tls.get(k) for k in ("issuer", "days_left", "valid", "error", "protocol")}
            entry["tls_days"] = tls.get("days_left")
        if a["host"] in shots:
            entry["shot"] = image_id(shots[a["host"]][0])
            entry["similar"] = shots[a["host"]][1]
        data[a["host"]] = entry
    return data


# ---- summary blocks ----------------------------------------------------------------------------------
def overview_block(result: dict[str, Any], index: int = 0) -> str:
    data = result.get("overview") or {}
    facts = "".join(f'<div class="fact"><div class="k">{e(k)}</div><div class="v">{e(v)}</div></div>' for k, v in data.get("facts", []))
    links = {"subdomains": f"#t{index}-subdomain-list", "live hosts": f"#t{index}-assets", "web services": f"#t{index}-assets"}
    kpis = "".join(f'<a class="kpi" href="{links[k]}"><b>{e(v)}</b><span>{e(k)}</span></a>' if k in links else
                   f'<div class="kpi"><b>{e(v)}</b><span>{e(k)}</span></div>' for k, v in (data.get("surface") or {}).items())
    findings = result.get("findings", [])
    counts = Counter(f["severity"] for f in findings)
    total = sum(counts.values()) or 1
    stack = "".join(f'<span style="width:{100 * counts[s] / total:.2f}%;background:var(--sev-{s.lower()})" title="{counts[s]} {s.lower()}"></span>'
                    for s in SEVERITIES if counts[s])
    legend = "".join(f'<span><i style="background:var(--sev-{s.lower()})"></i>{counts[s]} {s.lower()}</span>' for s in SEVERITIES if counts[s])
    assets = result.get("assets") or []
    statuses = Counter(status_class((a.get("http") or {}).get("status")) for a in assets if a.get("http"))
    networks = Counter(a.get("network") for a in assets if a.get("network") and a.get("network_type") != "private")
    tech = Counter(t for a in assets for t in (a.get("http") or {}).get("tech", []))
    charts = []
    if findings:
        charts.append(f'<div><h3>Findings by severity</h3><div class="stack">{stack}</div><div class="legend">{legend}</div></div>')
    if statuses:
        order = ["2xx", "3xx", "4xx", "5xx"]
        charts.append("<div><h3>Web responses</h3>" + bars([(k, statuses[k]) for k in order if statuses[k]]) + "</div>")
    if networks:
        charts.append("<div><h3>Hosting (hosts per network)</h3>" + bars(networks.most_common(6)) + "</div>")
    if tech:
        charts.append("<div><h3>Technologies</h3>" + bars(tech.most_common(8)) + "</div>")
    callout, source_list = sources_block(result.get("data_sources") or sources.collect(result))
    body = callout + (f'<div class="facts">{facts}</div>' if facts else "") + (f'<div class="kpis">{kpis}</div>' if kpis else "")
    body += f'<div class="charts">{"".join(charts)}</div>' if charts else ""
    body += source_list
    return body or '<p class="empty">No data.</p>'


def source_result(row: dict[str, Any]) -> str:
    unit = row["unit"][:-1] if row["count"] == 1 and row["unit"].endswith("s") else row["unit"]
    amount = f"{row['count']} {unit}".strip() if row["count"] is not None else "answered"
    if row["state"] == "ok":
        return amount
    if row["state"] == "cached":
        return f"{amount}, from the cache"
    return row["reason"] or row["state"]


def sources_block(rows: list[dict[str, Any]]) -> tuple[str, str]:
    """A warning naming every platform that did not answer, and the list of all platforms used."""
    if not rows:
        return "", ""
    bad = sources.problems(rows)
    callout = ""
    if bad:
        items = "".join(f'<li><b>{e(r["source"])}</b> <span class="muted">({e(r["used_for"])})</span>: {e(r["reason"] or r["state"])}</li>'
                        for r in bad)
        title = "Incomplete results" if any(r["state"] != "cached" for r in bad) else "Some results come from the cache"
        callout = (f'<div class="callout" role="status"><b>{title}.</b> {len(bad)} data source{"s" if len(bad) > 1 else ""} '
                   f'did not answer fully:<ul>{items}</ul><span class="muted small">Running the scan again later usually fills the gap. '
                   'A passive source that fails reuses its last result for 30 days.</span></div>')
    items = "".join(f'<li class="src-{e(r["state"])}" title="{e(r["reason"])}"><i></i><span>{e(r["source"])}<small>{e(r["used_for"])}</small></span>'
                    f'<span class="res">{e(source_result(r))}</span></li>' for r in rows)
    return callout, f'<div><h3>Data sources</h3><ul class="srcs">{items}</ul></div>'


def findings_block(findings: list[dict[str, Any]], index: int, domain: str, host_names: list[str]) -> str:
    if not findings:
        return '<p class="ok">Nothing to report.</p>'
    counts = Counter(f["severity"] for f in findings)
    modules = Counter(f.get("module", "") for f in findings if f.get("module"))
    sev_chips = "".join(f'<button type="button" class="chip" data-group="sev" data-value="{s}" aria-pressed="false">{s.lower()} {counts[s]}</button>'
                        for s in SEVERITIES if counts[s])
    mod_chips = "".join(f'<button type="button" class="chip" data-group="module" data-value="{e(m)}" aria-pressed="false">{e(m)}</button>'
                        for m, _ in modules.most_common())
    names = sorted(host_names, key=len, reverse=True)
    groups = []
    for severity in SEVERITIES:
        items = [f for f in findings if f["severity"] == severity]
        if not items:
            continue
        rows = []
        for f in items:
            hosts = finding_hosts(f, names)
            host_links = ('<div class="hosts">' + " ".join(host_button(h, index) for h in hosts[:8])
                          + (f' <span class="muted small">+{len(hosts) - 8} more</span>' if len(hosts) > 8 else "") + "</div>") if hosts else ""
            command = reproduce(f, domain)
            cmd = f'<div class="cmd"><code>{e(command)}</code>{copy_button(command)}</div>' if command else ""
            detail = f'<div class="d">{e(f.get("detail", ""))}</div>' if f.get("detail") else ""
            rows.append(f'<div class="finding" data-row data-sev="{e(severity)}" data-module="{e(f.get("module", ""))}">'
                        f'<div>{badge(severity)}</div><div class="mod">{e(f.get("module", ""))}</div>'
                        f'<div><div class="t">{e(f["title"])}</div>{detail}{host_links}{cmd}</div><div class="act"></div></div>')
        opened = " open" if severity != "INFO" or len(findings) == len(items) else ""
        groups.append(f'<details class="fgroup"{opened}><summary>{badge(severity)} <span class="muted">{len(items)}</span></summary>{"".join(rows)}</details>')
    return (f'<div data-scope-root data-target="{index}"><div class="toolbar">{sev_chips}<span class="sep"></span>{mod_chips}'
            f'<input data-filter type="search" placeholder="Filter findings…" aria-label="Filter findings"><span class="count"></span></div>'
            f'{"".join(groups)}</div>')


def assets_block(assets: list[dict[str, Any]], index: int, domain: str) -> str:
    with_shots = any(a.get("screenshot") for a in assets)
    rows, attrs = [], []
    for a in assets:
        http = a.get("http") or {}
        status = http.get("status")
        web = ""
        if http:
            web = (f'<span class="status s{str(status)[0]}">{e(" → ".join(str(c) for c in http.get("chain", [])))}</span>'
                   + (f'<div class="muted" title="Security headers grade">headers <span class="g{e(http.get("grade"))}">{e(http.get("grade"))}</span></div>'
                      if http.get("grade") else ""))
        title = (e(http.get("title", "")) + (f'<br>{chips(http.get("tech", [])[:4])}' if http.get("tech") else "")) if http else ""
        tls = a.get("tls") or {}
        days = tls.get("days_left")
        tls_cell = ('<span class="bad">invalid</span>' if tls.get("valid") is False else
                    (f'<span class="{"bad" if days is not None and days < 14 else "warn" if days is not None and days < 30 else "muted"}">{e(days)} d</span>'
                     if days is not None else "")) if tls else ""
        network = (f'<span class="t-{e(a.get("network_type", ""))}">{e(a.get("network", ""))}</span>'
                   + (f'<br><span class="muted small">AS{e(a["asn"])}</span>' if a.get("asn") else ""))
        address = '<div class="ips mono">' + "".join(f"<div>{e(ip)}</div>" for ip in a["ips"][:3]) + (
            f'<div class="muted">+{len(a["ips"]) - 3}</div>' if len(a["ips"]) > 3 else "") + "</div>"
        if a.get("cname"):
            address += f'<span class="muted mono clip" title="{e(a["cname"])}">→ {e(a["cname"])}</span>'
        flags = "".join(chips([f], "risk" if f.startswith(RISKY) else "warn") for f in a["flags"])
        row = [host_button(a["host"], index) + f'<div class="muted small">{e(", ".join(a["sources"]))}</div>', address, network,
               web, title, tls_cell, flags]
        if with_shots:
            row.append(img(a.get("screenshot"), "thumb", f"Screenshot of {a['host']}"))
        rows.append(row)
        risky = any(f.startswith(RISKY) for f in a["flags"])
        noise = "wildcard zone" in a["flags"] or a.get("network_type") == "private" or not a["ips"]
        markers = " ".join(m for m, on in (("shot", bool(a.get("screenshot"))), ("risk", risky), ("cdn", a.get("network_type") == "cdn"), ("noise", noise)) if on)
        attrs.append(f'data-host="{e(a["host"])}" data-status="{status_class(status) if http else "none"}" data-flags="{markers}"')
    statuses = Counter(status_class((a.get("http") or {}).get("status")) if a.get("http") else "none" for a in assets)
    status_chips = "".join(f'<button type="button" class="chip" data-group="status" data-value="{s}" aria-pressed="false">{s if s != "none" else "no web"} {statuses[s]}</button>'
                           for s in ("2xx", "3xx", "4xx", "5xx", "none") if statuses[s])
    toggles = "".join(f'<button type="button" class="chip" data-group="{g}" data-value="{v}" aria-pressed="false">{label}</button>'
                      for g, v, label in (("require", "risk", "risk flags"), ("require", "shot", "with screenshot"), ("require", "cdn", "behind a CDN"),
                                          ("hide", "noise", "hide noise")))
    exports = ('<button type="button" data-export="csv">CSV</button><button type="button" data-export="urls">URLs</button>'
               '<button type="button" data-export="hosts">Hosts</button>')
    headers = ["Host", "Address", "Network", "Web", "Title / technologies", "TLS", "Flags"] + (["Preview"] if with_shots else [])
    head = "".join(f'<th scope="col" data-sortable>{h}</th>' for h in headers)
    body = "".join(f"<tr data-row {a}>" + "".join(f"<td>{c}</td>" for c in r) + "</tr>" for r, a in zip(rows, attrs))
    return (f'<div data-scope-root data-target="{index}" data-name="{e(domain)}"><div class="toolbar">'
            f'<input data-filter type="search" placeholder="Filter hosts…" aria-label="Filter hosts">{status_chips}<span class="sep"></span>{toggles}'
            f'<span class="sep"></span>{exports}<span class="count"></span></div>'
            f'<table class="assets"><thead><tr>{head}</tr></thead><tbody>{body}</tbody></table></div>')


NAME_STATES = {"live": "resolves", "dangling": "dangling CNAME", "wildcard": "wildcard answer", "none": "no address", "unknown": "not checked"}


def subdomain_list(result: dict[str, Any], index: int, domain: str) -> tuple[str, str]:
    """Every name found for the domain, whatever the source: where it points, or that it does not resolve."""
    subs = result.get("subdomains") or {}
    resolved, host_sources = subs.get("resolved") or {}, subs.get("host_sources") or {}
    assets = {a["host"]: a for a in result.get("assets") or []}
    names = sorted({h for h in [*subs.get("subdomains", []), *assets] if h.endswith("." + domain)})
    if not names:
        return "", ""
    rows, attrs, counts = [], [], Counter()
    for name in names:
        asset, info = assets.get(name) or {}, resolved.get(name) or {}
        ips = asset.get("ips") or info.get("a", []) + info.get("aaaa", [])
        cname = asset.get("cname") or info.get("cname", "")
        if info.get("wildcard") or "wildcard zone" in asset.get("flags", []):
            state = "wildcard"
        elif ips:
            state = "live"
        elif cname:
            state = "dangling"
        else:
            state = "none" if resolved or asset else "unknown"
        counts[state] += 1
        address = "".join(f"<div>{e(ip)}</div>" for ip in ips[:2]) + (f'<div class="muted">+{len(ips) - 2}</div>' if len(ips) > 2 else "")
        if cname:
            address += f'<span class="muted clip" title="{e(cname)}">→ {e(cname)}</span>'
        if not ips:
            address += f'<div class="{"warn" if state == "dangling" else "muted"}">{e(NAME_STATES[state])}</div>'
        found_by = sorted(set(asset.get("sources", [])) | set(host_sources.get(name, [])))
        rows.append([host_button(name, index) if asset else mono(name), f'<div class="ips mono">{address}</div>', e(", ".join(found_by))])
        attrs.append(f'data-host="{e(name)}" data-status="{state}"')
    chips_html = "".join(f'<button type="button" class="chip" data-group="status" data-value="{k}" aria-pressed="false">{v} {counts[k]}</button>'
                         for k, v in NAME_STATES.items() if counts[k])
    head = "".join(f'<th scope="col" data-sortable>{h}</th>' for h in ("Name", "Points to", "Found by"))
    body = "".join(f"<tr data-row {a}>" + "".join(f"<td>{c}</td>" for c in r) + "</tr>" for r, a in zip(rows, attrs))
    note = f"{len(names)} names" + "".join(f" · {counts[k]} {w}" for k, w in (("live", "resolve"), ("none", "without an address")) if counts[k])
    return note, (f'<div data-scope-root data-target="{index}" data-name="{e(domain)}"><div class="toolbar">'
                  f'<input data-filter type="search" placeholder="Filter names…" aria-label="Filter names">{chips_html}<span class="sep"></span>'
                  '<button type="button" data-export="copy" data-copy="">Copy</button><button type="button" data-export="names">Download .txt</button>'
                  f'<span class="count"></span></div><table class="names"><thead><tr>{head}</tr></thead><tbody>{body}</tbody></table></div>')


def gallery_block(data: dict[str, Any], index: int) -> tuple[str, str]:
    shots = data.get("shots", [])
    taken = [x for x in shots if x.get("file")]
    if data.get("error"):
        return "unavailable", f'<p class="bad">{e(data["error"])}</p>'
    figures = []
    for x in taken:
        picture = img(x.get("thumb") or x["file"], "", f"Screenshot of {x['host']}")
        if not picture:
            continue
        similar = x.get("similar", [])
        status = x.get("status")
        status_html = f'<span class="status s{str(status)[0]}">{e(status)}</span>' if status else ""
        partial = '<span class="muted">partial capture</span>' if x.get("partial") else ""
        also = (f'<details class="small"><summary class="warn">+{len(similar)} identical host(s)</summary>'
                + " ".join(host_button(h, index) for h in similar) + "</details>") if similar else ""
        figures.append(f'<figure data-row data-host="{e(x["host"])}" data-status="{status_class(status)}" '
                       f'data-search="{e(" ".join([x["host"], x.get("title", ""), *similar]))}">{picture}<figcaption>'
                       f'<span>{host_button(x["host"], index)} {status_html}</span>'
                       f'<span class="title" title="{e(x.get("title", ""))}">{e(x.get("title", "")) or "&nbsp;"}</span>'
                       f'{partial}{also}</figcaption></figure>')
    statuses = Counter(status_class(x.get("status")) for x in taken)
    status_chips = "".join(f'<button type="button" class="chip" data-group="status" data-value="{s}" aria-pressed="false">{s} {statuses[s]}</button>'
                           for s in ("2xx", "3xx", "4xx", "5xx") if statuses[s])
    notes = ""
    if data.get("not_captured_limit"):
        notes += f'<p class="warn">{data["not_captured_limit"]} more distinct page(s) were not captured because of --shot-limit.</p>'
    if data.get("backend") == "chromium-cli":
        notes += '<p class="warn">Captured with command-line Chromium: requests to private addresses were not filtered.</p>'
    if data.get("warning"):
        notes += f'<p class="warn">{e(data["warning"])}</p>'
    if data.get("note"):
        notes += f'<p class="muted small">{e(data["note"])}</p>'
    failed = [x for x in shots if not x.get("file")]
    if failed:
        notes += "<h3>Not captured</h3>" + "".join(f'<div class="muted small">{e(x["host"])}: {e(x.get("error", "failed"))}</div>' for x in failed)
    body = (f'<div data-scope-root data-target="{index}"><div class="toolbar"><input data-filter type="search" placeholder="Filter screenshots…" '
            f'aria-label="Filter screenshots">{status_chips}<span class="count"></span></div><div class="gallery">{"".join(figures)}</div></div>'
            if figures else '<p class="empty">No screenshot.</p>') + notes
    grouped = sum(len(x.get("similar", [])) for x in shots)
    return f'{len(taken)} distinct pages · {grouped} identical hosts grouped · {data.get("backend", "")}', body


# ---- module details -----------------------------------------------------------------------------------
def _records(data: dict[str, Any]) -> tuple[str, str]:
    rows = [[f"<b>{e(t)}</b>", e(r.get("ttl", "")), "<br>".join(mono(v) for v in r["records"])] for t, r in data.items() if r.get("records")]
    empty = [t for t, r in data.items() if r.get("status") == "NOERROR"]
    note = f"{sum(len(r.get('records', [])) for r in data.values())} records"
    return note, table(["Type", "TTL", "Values"], rows) + (f'<p class="muted">No records: {e(", ".join(empty))}</p>' if empty else "")


def _email(data: dict[str, Any]) -> tuple[str, str]:
    missing = '<span class="bad">missing</span>'
    mx = [m.split()[-1].rstrip(".") for m in data.get("mx", [])]
    policy = data.get("mta_sts_policy") or {}
    mta = ("none" if not data.get("mta_sts") else (f'<span class="bad">{e(policy["error"])}</span>' if policy.get("error")
           else f'mode <b>{e(policy.get("mode"))}</b>, mx {chips(policy.get("mx", []))}, max_age {e(policy.get("max_age"))}'))
    rows = [("MX", "null MX (accepts no mail)" if mx and not any(mx) else (chips(mx) or "none")),
            ("SPF", (mono(data["spf"]) + f' <span class="muted">({data.get("spf_dns_lookups", 0)}/10 lookups)</span>') if data.get("spf") else missing),
            ("DMARC", mono(data["dmarc"]) if data.get("dmarc") else missing),
            ("DKIM", "<br>".join(f"{mono(k)} {e(v)}" for k, v in (data.get("dkim_selectors") or {}).items()) or '<span class="muted">no common selector</span>'),
            ("MTA-STS", mta), ("TLS-RPT", e(data.get("tls_rpt") or "none")), ("BIMI", e(data.get("bimi") or "none")),
            ("DANE", "<br>".join(f"{mono(mx_host)}: {e(', '.join(recs))}" for mx_host, recs in (data.get("tlsa") or {}).items()) or "none")]
    return f'DMARC {(data.get("dmarc_tags") or {}).get("p", "missing")}', kv(rows)


def _intel(data: dict[str, Any]) -> tuple[str, str]:
    rows = [[e(s.get("category", "")), e(s["service"]) + (f'<br><span class="warn">→ {e(s["hint"])}</span>' if s.get("hint") else ""),
             "<br>".join(f'<span class="mono muted">{e(x)}</span>' for x in s["evidence"][:3])] for s in data.get("services", [])]
    out = table(["Category", "Service", "Evidence"], rows)
    if data.get("emails"):
        out += "<h3>Exposed email addresses</h3>" + table(["Email", "Sources"], [[("<b>" if m.get("on_domain") else "") + e(m["email"]) + ("</b>" if m.get("on_domain") else ""), chips(m["sources"])] for m in data["emails"]])
    caa = data.get("caa", {})
    out += "<h3>CAA</h3>" + (kv([("issue", e(", ".join(caa.get("issue", [])) or "-")), ("issuewild", e(", ".join(caa.get("issuewild", [])) or "-")),
                                 ("iodef", e(", ".join(caa.get("iodef", [])) or "-"))]) if caa.get("present") else '<p class="warn">No CAA record: any certificate authority may issue.</p>')
    if data.get("unclassified_txt"):
        out += "<h3>Other TXT records</h3>" + "".join(f'<div class="mono muted">{e(t)}</div>' for t in data["unclassified_txt"])
    return f'{len(data.get("services", []))} services', out


def _whois(data: dict[str, Any]) -> tuple[str, str]:
    if data.get("error"):
        return "failed", f'<p class="bad">{e(data["error"])}</p>'
    rows = [(k.replace("_", " ").capitalize(), e(data.get(k))) for k in ("registrar", "registrar_abuse_email", "creation_date", "updated_date", "expiration_date", "dnssec") if data.get(k)]
    rows += [("Name servers", chips(data.get("name_servers", []))), ("Status", chips([s.split(" http")[0] for s in data.get("status", [])]))]
    rows += [(f"Registrant {k}", e(v)) for k, v in (data.get("registrant") or {}).items()]
    return (data.get("source") or "").upper(), kv(rows)


def _srv(data: dict[str, Any]) -> tuple[str, str]:
    rows = [[mono(i["name"]), e(i["service"]), mono(", ".join(f"{r['target']}:{r['port']}" for r in i["records"]))] for i in data.get("srv", [])]
    rows += [[mono(i["name"]), e(i["meaning"]), f'<span class="mono muted">{e(i.get("cname") or ", ".join(i.get("a", [])))}</span>'] for i in data.get("hosts", [])]
    rows += [[mono(i["name"]), e(i["meaning"]), f'<span class="mono muted">{e("; ".join(i["values"][:2]))}</span>'] for i in data.get("txt", [])]
    return f"{len(rows)} found", table(["Name", "Meaning", "Target"], rows)


def _cloud(data: dict[str, Any]) -> tuple[str, str]:
    ms = data.get("microsoft") or {}
    out = (kv([("Microsoft 365", f'<b>{e(ms["namespace"])} tenant</b>'), ("Tenant ID", mono(ms.get("tenant_id", "?"))),
               ("Region", e(ms.get("tenant_region") or "?")), ("Brand", e(ms.get("brand") or "-")),
               ("Federation", f'<span class="warn mono">{e(ms["federation_url"])}</span>' if ms.get("federation_url") else "")])
           if ms.get("namespace") in ("Managed", "Federated") else f'<p class="muted">Microsoft 365: {e(ms.get("error") or "not registered in Entra ID")}</p>')
    if data.get("saas"):
        out += f'<h3>Probable SaaS tenants (guessed from “{e(", ".join(data.get("brands", [])))}”)</h3>' + table(
            ["Platform", "Tenant", "Meaning", "Check"], [[e(s["platform"]), mono(s["url"]), e(s["meaning"]), e(s["method"])] for s in data["saas"]])
    for fb in data.get("firebase", []):
        out += f'<h3>Firebase {e(fb["project"])}</h3>' + table(["Resource", "State"], [
            [mono(k), f'<span class="{"bad" if "PUBLIC" in v else "ok" if v == "locked" else "muted"}">{e(v)}</span>'] for k, v in {**fb["database"], **fb["storage"]}.items()])
    return f'Entra {ms.get("namespace", "?")} · {len(data.get("saas", []))} SaaS', out


def _propagation(data: dict[str, Any]) -> tuple[str, str]:
    cons = data.get("consistency", {})
    rows = []
    for r in data["resolvers"]:
        cells = []
        for t in ("A", "AAAA", "MX", "NS"):
            answer = r["answers"].get(t)
            cells.append('<span class="muted">-</span>' if r["status"] != "OK" and not answer else
                         ('<span class="ok">✓</span>' if answer == cons.get(t, {}).get("majority") else f'<span class="warn mono">{e(", ".join(answer or ["∅"]))}</span>'))
        status = '<span class="ok">OK</span>' if r["status"] == "OK" else f'<span class="bad">{e(r["status"])}</span>'
        rows.append([f'{e(r["resolver"])} <span class="muted mono">{e(r["ip"])}</span>', e(r["country"]), e(r["ms"]), *cells, status])
    note = f'{data["responding"]}/{data["responding"] + data["failed"]} answered · ' + " ".join(f'{t} {c["agree"]}/{c["total"]}' for t, c in cons.items())
    return note, table(["Resolver", "CC", "ms", "A", "AAAA", "MX", "NS", "Status"], rows)


def _axfr(data: list[dict[str, Any]], scope: str) -> tuple[str, str]:
    out = table(["Nameserver", "IP", "Result"], [[e(a.get("nameserver")), mono(a.get("ip")), f'<span class="bad">ALLOWED · {a.get("record_count", 0)} records</span>' if a.get("success")
                                                   else f'<span class="ok">refused</span> <span class="muted">{e(a.get("error", ""))}</span>'] for a in data])
    leaked = next((a for a in data if a.get("success")), None)
    if leaked:
        rows = [[mono(p[0]), e(p[1]), e(p[3]), mono(p[4])] for p in (line.split(None, 4) for line in leaked.get("records", [])) if len(p) == 5]
        out += "<h3>Zone content</h3>" + table(["Name", "TTL", "Type", "Value"], rows, scope, True)
    allowed = sum(1 for a in data if a.get("success"))
    return f"{allowed}/{len(data)} servers allow it", out


def _zone_walk(data: dict[str, Any], scope: str) -> tuple[str, str]:
    names = data.get("names", {})
    if not names:
        return data.get("mode", ""), f'<p class="muted">{e(data.get("note") or data.get("error") or "Zone is not signed.")}</p>'
    resolved = data.get("resolved", {})
    rows = [[mono(n), chips([t for t in types if t not in ("NSEC", "RRSIG")]), mono(", ".join(resolved.get(n, [])))] for n, types in names.items()]
    return f'{len(names)} names · {"complete" if data.get("complete") else "partial"}', table(["Name", "Types", "Address"], rows, scope, True)


def _delegations(data: dict[str, Any]) -> tuple[str, str]:
    rows = [[mono(d["zone"]), '<span class="ok">ok</span>' if d["healthy"] else '<span class="bad">broken</span>',
             e(f'{d["provider"]} ({d["claimable"]})' if d.get("provider") else ""),
             "<br>".join(f'{mono(s["ns"])} <span class="muted">{e(s["status"])}</span>' for s in d["servers"])] for d in data.get("delegations", [])]
    broken = sum(1 for d in data.get("delegations", []) if not d["healthy"])
    return f'{len(rows)} delegated · {broken} broken · {data.get("checked", 0)} names checked', table(["Zone", "State", "Provider", "Nameservers"], rows)


def _expired(data: dict[str, Any]) -> tuple[str, str]:
    rows = [[mono(r["domain"]), f'<span class="{"ok" if r["state"] == "registered" else "bad"}">{e(r["state"])}</span>', chips(r["kinds"]),
             mono(", ".join(r["hosts"][:5]))] for r in data.get("domains", [])]
    bad = sum(1 for r in data.get("domains", []) if r["state"] != "registered")
    return f'{len(rows)} external domains · {bad} not registered', table(["Domain", "State", "Referenced as", "Hosts"], rows)


def _subdomains(data: dict[str, Any], scope: str) -> tuple[str, str]:
    errors, cached, chips_html = data.get("source_errors") or {}, data.get("cached") or {}, []
    for name, count in sorted(data.get("sources", {}).items(), key=lambda kv: -kv[1]):
        if name in cached:
            chips_html.append(f'<span class="chip warn" title="{e(errors.get(name, ""))}">{e(name)} <b>{count}</b> · cached {e(cached[name])}</span>')
        elif name in errors:
            chips_html.append(f'<span class="chip risk" title="{e(errors[name])}">{e(name)} ✗ {e(sources.reason(errors[name]))}</span>')
        else:
            chips_html.append(f'<span class="chip">{e(name)} <b>{count}</b></span>')
    body = (f'<div>{" ".join(chips_html)}</div><p class="muted small">The full list, with the address of each name, is in '
            f'<a href="#{e(scope.split("-")[0])}-subdomain-list">Subdomains</a>.</p>')
    return f'{data["count"]} names', body


def _found_list(found: dict[str, Any], extra_col: str | None = None) -> str:
    rows = [[mono(h), mono(", ".join(i.get("a", []))), mono(i.get("cname", ""))] + ([e(i.get(extra_col, "apex"))] if extra_col else []) for h, i in sorted(found.items())]
    return table(["Host", "Address", "CNAME"] + (["Found under"] if extra_col else []), rows)


def _bruteforce(data: dict[str, Any]) -> tuple[str, str]:
    found = {**data["found"], **(data.get("recursive") or {})}
    notes = ""
    if data.get("wildcard_ips"):
        notes += f'<p class="warn">Wildcard {e(", ".join(data["wildcard_ips"]))}: {data["filtered_wildcard"]} hits filtered</p>'
    if data.get("wildcard_parents"):
        notes += f'<p class="warn">Wildcard sub-zones: {e(", ".join(data["wildcard_parents"]))}</p>'
    return f'{len(found)} found / {data["tried"]} tried', notes + _found_list(found, "parent")


def _permutations(data: dict[str, Any]) -> tuple[str, str]:
    note = ""
    if data.get("wildcard_zones"):
        note = (f'<p class="warn">Wildcard zones skipped ({data.get("skipped_wildcard", 0)} guesses not sent, any name resolves there): '
                f'{mono(", ".join(data["wildcard_zones"]))}</p>')
    return f'{len(data["found"])} found / {data["tried"]} tried', note + _found_list(data["found"])


def _ips(data: dict[str, Any], scope: str) -> tuple[str, str]:
    by_asn: dict[str, list[dict[str, Any]]] = {}
    for row in data.get("ips", []):
        by_asn.setdefault(f"AS{row['asn']}" if row.get("asn") else row["type"], []).append(row)
    nets = []
    for a in data.get("asns", []):
        ips = "".join(f'<div class="ip"><b class="mono">{e(r["ip"])}</b> <span class="muted">{e(r.get("country", ""))}</span><br>'
                      f'<span class="muted">{e(", ".join(r["hosts"][:3]))}{" +" + str(len(r["hosts"]) - 3) if len(r["hosts"]) > 3 else ""}</span></div>'
                      for r in by_asn.get(a["asn"], []))
        nets.append(f'<div class="net"><b>{e(a["asn"])}</b> {e(a.get("org", ""))} <span class="t-{e(a["type"])}">· {e(a["type"])}</span>'
                    f' <span class="muted">· {a["ips"]} IPs · {a["hosts"]} hosts</span><div class="ips">{ips}</div></div>')
    rows = []
    for r in data.get("ips", []):
        idb = r.get("internetdb") or {}
        vulns = f' <span class="bad">{len(idb["vulns"])} CVE</span>' if idb.get("vulns") else ""
        rows.append([mono(r["ip"]), e(f"AS{r['asn']}" if r.get("asn") else "-"), e(r.get("org", "")), e(r.get("country", "")),
                     f'<span class="t-{e(r["type"])}">{e(r.get("provider") or r["type"])}</span>', mono(", ".join(map(str, idb.get("ports", [])))) + vulns,
                     mono(r.get("ptr", "")), mono(", ".join(r["hosts"]))])
    origin = f'<p class="warn">Possible origin IPs: {mono(", ".join(data["origin_candidates"]))}</p>' if data.get("origin_candidates") else ""
    return (f'{len(data.get("ips", []))} IPs · {len(data.get("asns", []))} networks',
            origin + "<h3>Infrastructure map</h3>" + "".join(nets) + "<h3>All IPs</h3>" +
            table(["IP", "ASN", "Organization", "CC", "Type", "Ports (Shodan)", "PTR", "Hosts"], rows, scope, True))


def _netblocks(data: dict[str, Any], scope: str) -> tuple[str, str]:
    out = table(["CIDR", "Source", "Owner"], [[mono(r["cidr"]), e(r["source"]), e(r.get("owner", ""))] for r in data.get("ranges", [])])
    by_name: dict[str, list[str]] = {}
    for ip, names in data.get("ptr", {}).items():
        for name in names:
            by_name.setdefault(name, []).append(ip)
    in_domain = set(data.get("hosts_in_domain", []))
    if by_name:
        rows = [[mono(n) if n not in in_domain else f"<b>{mono(n)}</b>", mono(ips[0] if len(ips) == 1 else f"{ips[0]} … {ips[-1]} ({len(ips)})")]
                for n, ips in sorted(by_name.items(), key=lambda kv: (kv[0] not in in_domain, kv[0]))]
        out += f'<h3>Reverse DNS ({data.get("swept", 0)} IPs swept)</h3>' + table(["PTR name", "IPs"], rows, scope, True)
    return f'{len(data.get("ranges", []))} ranges · {len(data.get("ptr", {}))} PTR', out


def _http(data: dict[str, Any], scope: str) -> tuple[str, str]:
    rows = []
    for r in sorted(data.get("hosts", []), key=lambda x: ("status" not in x, x["host"])):
        if "status" not in r:
            continue
        csp = "".join(f'<div>{badge(i["severity"])} {e(i["issue"])}</div>' for i in r.get("csp_issues", []) if i["severity"] != "LOW")
        cookies = "".join(f'<div class="mono">{e(c["name"])} <span class="warn">{e(", ".join(c["issues"]))}</span></div>' for c in r.get("cookies", []) if c["issues"])
        missing = [k for k, v in (r.get("headers") or {}).items() if not v]
        grade = f'<span class="g{e(r.get("grade"))}">{e(r.get("grade"))}</span>' + (f'<br><span class="muted">no {e(", ".join(missing))}</span>' if missing else "")
        rows.append([mono(r["host"]), grade, csp + cookies or '<span class="muted">-</span>'])
    out = "<h3>Security headers, CSP and cookies</h3>" + table(["Host", "Headers", "CSP / cookies"], rows, scope, True)
    extras = data.get("extras") or {}
    origin_rows = []
    for o in extras.get("origins", []):
        if not any(o.get(k) for k in ("security_txt", "robots", "sitemap", "favicon", "favicon_declared")):
            continue
        sec = o.get("security_txt") or {}
        sec_cell = ("<br>".join(e(c) for c in sec.get("contact", [])[:2]) + (f'<br>{chips(sec["bug_bounty"])}' if sec.get("bug_bounty") else "")
                    + ('<br><span class="bad">expired</span>' if sec.get("expired") else "")) if sec else '<span class="muted">-</span>'
        robots = o.get("robots") or {}
        robots_cell = (f'{robots["disallow_count"]} disallow' + (f'<br><span class="warn mono">{e(", ".join(robots["interesting"][:12]))}</span>' if robots.get("interesting") else "")) if robots else '<span class="muted">-</span>'
        hashes = [str(o[k]["hash"]) for k in ("favicon", "favicon_declared") if o.get(k)]
        origin_rows.append([mono(o["origin"]), sec_cell, robots_cell, e(f'{o["sitemap"]["urls"]} URLs') if o.get("sitemap") else '<span class="muted">-</span>',
                            mono(" / ".join(hashes)) if hashes else '<span class="muted">-</span>'])
    if origin_rows:
        out += "<h3>Origin files</h3>" + table(["Origin", "security.txt", "robots.txt", "Sitemap", "Favicon hash"], origin_rows)
    out += _robots_files(extras.get("origins", []))
    if extras.get("favicon_groups"):
        out += "<h3>Favicon pivots</h3>" + table(["Shodan", "FOFA", "Origins"], [[mono(g["shodan"]), mono(g["fofa"]), e(", ".join(g["origins"]))] for g in extras["favicon_groups"]])
    names = data.get("new_names_from_certs", []) + extras.get("new_hosts", [])
    if names:
        out += "<h3>New names (certificates, sitemaps)</h3>" + chips(names)
    if data.get("skipped_private"):
        out += f'<p class="muted">Not probed (private or loopback addresses): {e(", ".join(data["skipped_private"]))}</p>'
    if data.get("skipped"):
        out = f'<p class="warn">{data["skipped"]} live host(s) were not probed because of --http-limit {data.get("probed", 0)}.</p>' + out
    return f'{data.get("alive", 0)}/{data.get("probed", 0)} answered', out


def _robots_files(origins: list[dict[str, Any]]) -> str:
    groups: dict[str, list[dict[str, Any]]] = {}
    for o in origins:
        if (o.get("robots") or {}).get("raw"):
            groups.setdefault(o["robots"]["raw"], []).append(o)
    if not groups:
        return ""
    blocks = []
    for raw, owners in groups.items():
        robots = owners[0]["robots"]
        interesting = set(robots.get("interesting", []))
        lines = []
        for line in raw.splitlines():
            value = line.split(":", 1)[1].split("#", 1)[0].strip() if ":" in line else ""
            cls = "muted" if line.lstrip().startswith("#") else ("warn" if value in interesting else "")
            lines.append(f'<span class="{cls}">{e(line)}</span>' if cls else e(line))
        summary = (f'{mono(", ".join(o["origin"] for o in owners))} <span class="muted">· {robots["lines"]} lines · '
                   f'{robots["disallow_count"]} disallow{f" · {len(interesting)} sensitive-looking" if interesting else ""}</span>')
        blocks.append(f'<details open><summary>{summary}</summary><pre class="list robots">{chr(10).join(lines)}</pre>'
                      f'{"<p class=muted>File truncated at 100 KB.</p>" if robots.get("truncated") else ""}</details>')
    return "<h3>robots.txt</h3>" + "".join(blocks)


def _js(data: dict[str, Any], scope: str) -> tuple[str, str]:
    out = ""
    if data.get("secrets"):
        out += "<h3>Secrets (masked)</h3>" + table(["Type", "Value", "Severity", "File"], [[e(s["type"]), mono(s["value"]), badge(s["severity"]), mono(s["file"])] for s in data["secrets"]])
    if data.get("endpoints"):
        out += "<h3>Endpoints</h3>" + table(["Path", "Seen in"], [[mono(x["path"]), f'<span class="muted mono">{e(x["file"])}</span>'] for x in data["endpoints"]], scope, True)
    for title, key in (("Hostnames in the target domain", "hosts"), ("Cloud storage", "buckets"), ("Exposed source maps", "source_maps"), ("Third-party hosts", "external_hosts")):
        if data.get(key):
            out += f"<h3>{e(title)}</h3>" + chips(data[key][:150])
    return f'{data.get("analysed", 0)} files · {len(data.get("endpoints", []))} endpoints · {len(data.get("secrets", []))} secrets', out or '<p class="empty">Nothing found.</p>'


def _buckets(data: dict[str, Any]) -> tuple[str, str]:
    rows = [[e(b["provider"]), mono(b["name"]), f'<span class="{"bad" if b["state"] == "PUBLIC LIST" else "muted"}">{e(b["state"])}</span>',
             e(b.get("source", "")), mono(b["url"])] for b in sorted(data.get("found", []), key=lambda b: (b.get("source") != "referenced by the target", b["state"] != "PUBLIC LIST", b["name"]))]
    note = '<p class="muted">Buckets guessed from the brand may belong to anyone: only those referenced by the target are attributed to it.</p>'
    return f'{len(rows)} found / {data.get("tested", 0)} names', note + table(["Provider", "Name", "State", "Source", "URL"], rows, "buckets-tbl", True)


def _related(data: dict[str, Any]) -> tuple[str, str]:
    rows = [[mono(r["domain"]), e(r["source"]), chips(r["evidence"]) or '<span class="muted">-</span>', mono(", ".join(r["ns"][:2]))] for r in data.get("domains", [])]
    crt = "; ".join(f"{k}: {v}" for k, v in (data.get("crtsh") or {}).items())
    note = f'<p class="muted">crt.sh organisation search: {e(crt or "no organisation name available")}</p>'
    likely = sum(1 for r in data.get("domains", []) if r["evidence"])
    return f'{likely} likely · {len(rows)} registered', note + table(["Domain", "Source", "Ownership evidence", "NS"], rows)


def _archive(data: dict[str, Any], scope: str) -> tuple[str, str]:
    if data.get("error"):
        return "unavailable", f'<p class="muted">{e(data["error"])}</p>'
    out = f'<p class="warn">{e(data["partial"])}</p>' if data.get("partial") else ""
    if data.get("sensitive"):
        out += "<h3>Sensitive-looking files</h3>" + table(["URL", "Status"], [[mono(u["url"]), e(u["status"])] for u in data["sensitive"]], scope + "-s", True)
    if data.get("admin"):
        out += "<h3>Admin and debug paths</h3>" + table(["URL", "Status"], [[mono(u["url"]), e(u["status"])] for u in data["admin"]], scope + "-a", True)
    if data.get("interesting_params"):
        out += "<h3>Interesting parameters</h3>" + chips([f"{k} ({v})" for k, v in data["interesting_params"].items()])
    if data.get("api_endpoints"):
        out += f'<h3>API paths</h3><pre class="list">{e(chr(10).join(data["api_endpoints"]))}</pre>'
    return f'{data.get("urls", 0)} URLs · {len(data.get("sensitive", []))} sensitive', out or '<p class="empty">Nothing notable.</p>'


def _checks(data: dict[str, Any]) -> tuple[str, str]:
    wc, ds = data.get("wildcard", {}), data.get("dnssec", {})
    sig = ds.get("signature") or {}
    out = kv([("Wildcard", f'<span class="warn">yes → {e(", ".join(wc.get("answers", [])))}</span>' if wc.get("detected") else "no"),
              ("DNSSEC", (f'<span class="ok">signed</span>, algorithm {e(", ".join(map(str, ds.get("algorithms", []))))}'
                          + (f', signatures valid {sig["remaining_hours"]:.0f} more hours' if sig else "")) if ds.get("signed") else '<span class="warn">not signed</span>'),
              ("Parent NS", chips(data.get("delegation", {}).get("parent_ns", []))), ("Zone NS", chips(data.get("delegation", {}).get("child_ns", [])))])
    rows = [[mono(n["name"]), mono(", ".join(n.get("ips", [])[:3])),
             ('<span class="ok">yes</span>' if n.get("authoritative") else '<span class="bad">no</span>') if n.get("reachable") else f'<span class="bad">{e(n.get("error", "unreachable"))}</span>',
             '<span class="bad">OPEN</span>' if n.get("recursion_available") else '<span class="ok">closed</span>', e(n.get("soa_serial", "-"))] for n in data.get("nameservers", [])]
    out += "<h3>Nameservers</h3>" + table(["Nameserver", "IPs", "Authoritative", "Recursion", "SOA serial"], rows)
    if data.get("cname_targets"):
        trows = []
        for host, info in data["cname_targets"].items():
            verdict = (info.get("takeover") or {}).get("verdict", "-")
            cls = "bad" if verdict in ("likely", "fingerprint") or info.get("dangling") else ("warn" if verdict == "edge case" else "muted")
            trows.append([mono(host), mono(info["target"]), e("NXDOMAIN" if info.get("dangling") else info.get("target_status", "")),
                          f'<span class="{cls}">{e(verdict)}</span>', e(info.get("service_hint", ""))])
        out += "<h3>CNAME targets and takeover checks</h3>" + table(["Host", "Target", "Target status", "Takeover", "Hint"], trows)
    if data.get("reverse_dns"):
        out += "<h3>Reverse DNS of the apex</h3>" + table(["IP", "PTR"], [[mono(ip), mono(", ".join(p) or "-")] for ip, p in data["reverse_dns"].items()])
    return "DNSSEC " + ("signed" if ds.get("signed") else "not signed"), out


def _diff(data: dict[str, Any]) -> tuple[str, str]:
    if not data.get("previous_scan"):
        return "baseline", '<p class="muted">No previous scan: this one becomes the baseline.</p>'
    changes = data.get("changes", {})
    rows = []
    for key, change in changes.items():
        for sign, items, cls in (("+", change["added"], "ok"), ("-", change["removed"], "bad")):
            if items:
                rows.append([e(key), f'<span class="{cls}">{sign}{len(items)}</span>', "<br>".join(mono(i) for i in items[:60])])
    return f'since {str(data["previous_scan"])[:16].replace("T", " ")}', table(["What", "Change", "Items"], rows) if rows else '<p class="ok">Nothing changed.</p>'


# ---- page assembly -----------------------------------------------------------------------


# ---- page assembly -----------------------------------------------------------------------------------
SECTIONS: list[tuple[str, str, str, Any, bool]] = [  # group, key, title, renderer, renderer takes a scope id
    ("DNS", "records", "DNS records", _records, False), ("DNS", "intel", "Services seen in DNS", _intel, False),
    ("DNS", "srv", "SRV & well-known names", _srv, False), ("DNS", "propagation", "Propagation", _propagation, False),
    ("DNS", "zone_transfer", "Zone transfer (AXFR)", _axfr, True), ("DNS", "zone_walk", "NSEC zone walking", _zone_walk, True),
    ("DNS", "delegations", "Sub-zone delegations", _delegations, False), ("DNS", "expired", "Referenced domains", _expired, False),
    ("DNS", "checks", "DNS posture", _checks, False),
    ("Mail", "email", "Mail security", _email, False),
    ("Discovery", "subdomains", "Subdomain sources", _subdomains, True), ("Discovery", "bruteforce", "Brute force", _bruteforce, False),
    ("Discovery", "permutations", "Permutations", _permutations, False), ("Discovery", "archive", "Archived URLs", _archive, True),
    ("Discovery", "related", "Related domains", _related, False),
    ("Infrastructure", "ips", "Networks & IPs", _ips, True), ("Infrastructure", "netblocks", "Organisation netblocks", _netblocks, True),
    ("Infrastructure", "cloud", "Cloud tenants & SaaS", _cloud, False), ("Infrastructure", "buckets", "Cloud buckets", _buckets, False),
    ("Web", "http", "Web details", _http, True), ("Web", "js", "JavaScript", _js, True),
    ("Registration", "whois", "Registration", _whois, False),
]


def _target(result: dict[str, Any], index: int) -> tuple[str, str, dict[str, Any]]:
    p = f"t{index}-"
    domain = result["target"]
    findings = result.get("findings", [])
    assets = result.get("assets") or []
    hosts = hosts_data(result)
    counts = Counter(f["severity"] for f in findings)
    sev_row = " ".join(f'{badge(s)} <span class="muted">{counts[s]}</span>' for s in SEVERITIES if counts[s])
    nav = [f'<div class="target">{e(domain)}</div><div class="group">Summary</div>', f'<a href="#{p}overview">Overview</a>',
           f'<a href="#{p}findings">Findings <span>{len(findings)}</span></a>']
    parts = [f'<header class="page" id="{p}top"><div><h1>{e(domain)}</h1>'
             f'<div class="meta">{e(result.get("started", "")[:16].replace("T", " "))} UTC · resolver {e(", ".join(result.get("resolver", [])[:2]))}'
             f'{" · domain does not exist (NXDOMAIN)" if result.get("exists") is False else ""}</div></div><div>{sev_row}</div></header>',
             card(f"{p}overview", "Overview", "", overview_block(result, index), collapsible=False),
             card(f"{p}findings", "Findings", f"{len(findings)} total · click a host to see everything about it",
                  findings_block(findings, index, domain, list(hosts)), collapsible=False)]
    if assets:
        nav.append(f'<a href="#{p}assets">Assets <span>{len(assets)}</span></a>')
        parts.append(card(f"{p}assets", "Assets", f'{len(assets)} hosts · {sum(1 for a in assets if a.get("http"))} web services',
                          assets_block(assets, index, domain), collapsible=False))
    names_note, names_body = subdomain_list(result, index, domain)
    if names_body:
        nav.append(f'<a href="#{p}subdomain-list">Subdomains <span>{names_note.split()[0]}</span></a>')
        parts.append(card(f"{p}subdomain-list", "Subdomains", names_note, names_body, open_=False))
    if "screenshots" in result:
        note, body = gallery_block(result["screenshots"], index)
        nav.append(f'<a href="#{p}screenshots">Screenshots <span>{sum(1 for x in result["screenshots"].get("shots", []) if x.get("file"))}</span></a>')
        parts.append(card(f"{p}screenshots", "Screenshots", note, body, open_=True))
    if "diff" in result:
        note, body = _diff(result["diff"])
        nav.append(f'<a href="#{p}diff">Changes</a>')
        parts.append(card(f"{p}diff", "Changes since last scan", note, body, open_=True))
    group = ""
    for grp, key, title, renderer, scoped in SECTIONS:
        if key not in result:
            continue
        note, body = renderer(result[key], f"{p}{key}-tbl") if scoped else renderer(result[key])
        if grp != group:
            nav.append(f'<div class="group">{e(grp)}</div>')
            group = grp
        nav.append(f'<a href="#{p}{key}">{e(title)}</a>')
        has_robots = key == "http" and any((o.get("robots") or {}).get("raw") for o in (result[key].get("extras") or {}).get("origins", []))
        parts.append(card(f"{p}{key}", title, note, body, open_=has_robots))
    return "".join(nav), "".join(parts), hosts


def _json_script(element_id: str, data: Any) -> str:
    # "</" would close the script element early: "\/" is a valid JSON escape for "/".
    payload = json.dumps(data, ensure_ascii=False).replace("</", "<\\/")
    return f'<script type="application/json" id="{element_id}">{payload}</script>'


def render(results: list[dict[str, Any]]) -> str:
    _IMAGE_IDS.clear()
    _IMAGE_DATA.clear()
    title = results[0]["target"] if len(results) == 1 else f"{len(results)} targets"
    generated = datetime.now(timezone.utc).strftime("%Y-%m-%d %H:%M UTC")
    navs, bodies, hosts = [], [], {}
    for index, result in enumerate(results):
        nav, body, host_data = _target(result, index)
        navs.append(nav)
        bodies.append(body)
        hosts[str(index)] = host_data
    aside = (f'<aside class="nav" aria-label="Sections"><div class="brand">DNSpector<small>v{e(__version__)} · {e(generated)}</small></div>'
             f'{"".join(navs)}</aside>')
    topbar = ('<div class="topbar"><label class="search"><span class="sr-only" hidden>Search the report</span>'
              '<input id="global-search" type="search" placeholder="Search hosts, findings, records…" aria-label="Search the whole report">'
              '<kbd>Ctrl K</kbd></label><span class="spacer"></span>'
              '<button type="button" id="expand" data-open="0">Expand all</button><button type="button" id="theme">Theme</button></div>')
    drawer = ('<div class="overlay" id="overlay"></div><aside class="drawer" id="drawer" aria-label="Host details"><header><h2></h2>'
              '<span class="spacer" style="flex:1"></span><button type="button" class="close" aria-label="Close">Close</button></header>'
              '<div class="body"></div></aside><div id="lightbox" role="dialog" aria-label="Screenshot"><img alt=""></div>')
    return (f'<!doctype html><html lang="en"><head><meta charset="utf-8"><meta name="viewport" content="width=device-width,initial-scale=1">'
            f'<title>DNSpector · {e(title)}</title><style>{CSS}</style></head><body><div class="app">{aside}<main>{topbar}'
            f'<div class="content">{"<hr>".join(bodies)}</div></main></div>{drawer}'
            f'{_json_script("hosts-data", hosts)}{_json_script("shots-data", _IMAGE_DATA)}<script>{JS}</script></body></html>')
