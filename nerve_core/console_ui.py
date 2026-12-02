"""Zero-dependency loopback-only HTML Web Control Panel for Nerve v0.3.0."""

CONSOLE_HTML = """<!doctype html>
<html lang="zh-CN">
<head>
<meta charset="utf-8" />
<meta name="viewport" content="width=device-width,initial-scale=1" />
<title>Nerve · Local Control Console</title>
<style>
  :root { --bg:#0d1117; --card:#161b22; --border:#30363d; --text:#e6edf3; --muted:#8b949e; --accent:#58a6ff; --ok:#3fb950; --warn:#d29922; --err:#f85149; }
  * { box-sizing:border-box; }
  body { margin:0; padding:20px; font-family:ui-sans-serif,system-ui,-apple-system,sans-serif; background:var(--bg); color:var(--text); }
  header { display:flex; flex-wrap:wrap; align-items:center; justify-content:space-between; gap:12px; border-bottom:1px solid var(--border); padding-bottom:14px; margin-bottom:18px; }
  h1 { margin:0; font-size:20px; letter-spacing:0.4px; }
  .pill { display:inline-block; padding:3px 9px; border-radius:999px; font-size:12px; font-weight:600; border:1px solid var(--border); background:#21262d; }
  .pill.ok { color:var(--ok); border-color:#238636; }
  .pill.warn { color:var(--warn); border-color:#9e6a03; }
  .pill.err { color:var(--err); border-color:#da3633; }
  .grid { display:grid; grid-template-columns:repeat(auto-fit,minmax(380px,1fr)); gap:16px; }
  .card { background:var(--card); border:1px solid var(--border); border-radius:10px; padding:14px 16px; }
  .card h2 { margin:0 0 12px; font-size:14px; text-transform:uppercase; letter-spacing:0.6px; color:var(--muted); display:flex; justify-content:space-between; align-items:center; }
  button { background:#21262d; color:var(--text); border:1px solid var(--border); border-radius:6px; padding:5px 10px; cursor:pointer; font-size:12px; }
  button:hover { border-color:var(--accent); }
  button.danger { border-color:#da3633; color:var(--err); }
  button.primary { border-color:#238636; color:var(--ok); }
  table { width:100%; border-collapse:collapse; font-size:12px; }
  th, td { text-align:left; padding:6px 6px; border-bottom:1px solid #21262d; vertical-align:top; }
  th { color:var(--muted); font-weight:500; }
  pre, textarea { width:100%; background:#0b0f14; color:var(--text); border:1px solid var(--border); border-radius:6px; padding:10px; font-size:12px; font-family:ui-monospace,SFMono-Regular,monospace; }
  pre { overflow:auto; max-height:220px; margin:8px 0 0; white-space:pre-wrap; word-break:break-word; }
  textarea { min-height:110px; resize:vertical; margin-top:6px; }
  .row-actions { display:flex; gap:6px; flex-wrap:wrap; }
  .muted { color:var(--muted); font-size:12px; }
</style>
</head>
<body>
<header>
  <div>
    <h1>Nerve <span class="pill ok" id="ver">v0.3.0</span> <span class="pill ok">MCP 2025-11-25</span> <span class="pill" id="uptime">...</span></h1>
    <div class="muted" style="margin-top:4px;">Loopback-only local console · blocked (403) on any tunnel or reverse proxy</div>
  </div>
  <div class="row-actions">
    <button id="shellToggle" onclick="toggleShell()">shell_run: ...</button>
    <button class="danger" onclick="abortAll()">Abort All Running</button>
    <button onclick="refresh()">Refresh</button>
  </div>
</header>

<div class="grid">
  <section class="card">
    <h2>Workspaces <span class="muted" id="wsCount"></span></h2>
    <table><thead><tr><th>Alias</th><th>Mode</th><th>Path</th><th>Actions</th></tr></thead><tbody id="wsBody"></tbody></table>
    <div id="memBox" style="display:none;margin-top:10px;">
      <div style="display:flex;justify-content:space-between;align-items:center;">
        <span class="muted" id="memTitle"></span>
        <button class="primary" onclick="saveMemory()">Save Memory</button>
      </div>
      <textarea id="memEditor"></textarea>
    </div>
  </section>

  <section class="card">
    <h2>Background Jobs <span class="muted" id="jobCount"></span></h2>
    <table><thead><tr><th>Job</th><th>WS</th><th>Status</th><th>Elapsed</th><th>Action</th></tr></thead><tbody id="jobBody"></tbody></table>
    <pre id="jobLog" style="display:none;"></pre>
  </section>

  <section class="card">
    <h2>Checkpoints (.nerve/snapshots)</h2>
    <table><thead><tr><th>Workspace</th><th>Snapshot</th><th>Summary</th><th>Action</th></tr></thead><tbody id="snapBody"></tbody></table>
  </section>

  <section class="card">
    <h2>Live MCP Telemetry</h2>
    <table><thead><tr><th>Time</th><th>Method / Tool</th><th>Status</th><th>Latency</th></tr></thead><tbody id="telBody"></tbody></table>
  </section>
</div>

<script>
let currentShell = false;
let editingMemWs = null;
async function api(path, opts) {
  const options = Object.assign({}, opts || {});
  options.headers = Object.assign({'X-Nerve-Console': '1'}, options.headers || {});
  const res = await fetch(path, options);
  if (!res.ok) throw new Error('HTTP ' + res.status);
  return res.json();
}
function esc(s) {
  return String(s ?? '').replace(/[&<>"']/g, c => ({'&':'&amp;','<':'&lt;','>':'&gt;','"':'&quot;',"'":'&#39;'}[c]));
}
async function refresh() {
  try {
    const st = await api('/api/state');
    currentShell = !!st.shell_run;
    document.getElementById('ver').textContent = 'v' + st.version;
    document.getElementById('uptime').textContent = 'up ' + st.uptime_seconds + 's';
    const stBtn = document.getElementById('shellToggle');
    stBtn.textContent = 'shell_run: ' + (currentShell ? 'ON (' + st.tools.length + ' tools)' : 'OFF (safe ' + st.tools.length + ' tools)');
    stBtn.className = currentShell ? 'danger' : 'primary';

    document.getElementById('wsCount').textContent = st.workspaces.length + ' registered';
    document.getElementById('wsBody').innerHTML = st.workspaces.map(w => `
      <tr>
        <td><b>${esc(w.name)}</b>${w.default ? ' <span class="pill">default</span>' : ''}</td>
        <td><span class="pill ${w.mode === 'rw' ? 'warn' : 'ok'}">${esc(w.mode)}</span></td>
        <td class="muted">${esc(w.root)}</td>
        <td class="row-actions">
          <button onclick="toggleWsMode('${esc(w.name)}','${w.mode === 'rw' ? 'ro' : 'rw'}')">${w.mode === 'rw' ? 'Set RO' : 'Set RW'}</button>
          <button onclick="viewMemory('${esc(w.name)}')">Memory</button>
        </td>
      </tr>`).join('');

    document.getElementById('jobCount').textContent = st.jobs.length + ' total';
    document.getElementById('jobBody').innerHTML = st.jobs.length ? st.jobs.map(j => `
      <tr>
        <td><b>${esc(j.job_id)}</b><div class="muted">${esc(j.label)}</div></td>
        <td>${esc(j.workspace)}</td>
        <td><span class="pill ${j.status === 'running' ? 'warn' : (j.exit_code === 0 ? 'ok' : 'err')}">${esc(j.status)}${j.exit_code !== null ? ' ('+j.exit_code+')' : ''}</span></td>
        <td>${j.elapsed_s}s</td>
        <td class="row-actions">
          <button onclick="tailJob('${esc(j.job_id)}')">Log</button>
          ${j.status === 'running' ? `<button class="danger" onclick="stopJob('${esc(j.job_id)}')">Kill</button>` : ''}
        </td>
      </tr>`).join('') : '<tr><td colspan="5" class="muted">No background jobs yet</td></tr>';

    const snaps = [];
    for (const [ws, list] of Object.entries(st.snapshots || {})) {
      for (const s of list.slice().reverse()) snaps.push({ws, ...s});
    }
    document.getElementById('snapBody').innerHTML = snaps.length ? snaps.slice(0, 12).map(s => `
      <tr>
        <td>${esc(s.ws)}</td>
        <td><code>${esc(s.snapshot_id)}</code></td>
        <td>${esc(s.summary)} <div class="muted">${esc((s.files||[]).join(', '))}</div></td>
        <td><button class="danger" onclick="restoreSnap('${esc(s.ws)}','${esc(s.snapshot_id)}')">Restore</button></td>
      </tr>`).join('') : '<tr><td colspan="4" class="muted">No checkpoints in .nerve/snapshots/</td></tr>';

    document.getElementById('telBody').innerHTML = st.telemetry.length ? st.telemetry.slice().reverse().slice(0, 20).map(e => `
      <tr>
        <td class="muted">${esc((e.ts||'').slice(11,19))}</td>
        <td><b>${esc(e.tool || e.method || e.event || '-')}</b>${e.args ? `<div class="muted">${esc(JSON.stringify(e.args))}</div>` : ''}</td>
        <td><span class="pill ${(e.status < 300 && !e.is_error) ? 'ok' : 'err'}">${esc(e.is_error ? 'ERR' : (e.status || ''))}</span>${e.resp_bytes ? ` <span class="muted">${(e.resp_bytes/1024).toFixed(1)}K</span>` : ''}</td>
        <td>${e.elapsed_ms !== undefined ? e.elapsed_ms + 'ms' : '-'}</td>
      </tr>`).join('') : '<tr><td colspan="4" class="muted">Waiting for Gemini Web requests...</td></tr>';
  } catch (err) {
    console.error(err);
  }
}
async function toggleShell() {
  if (!currentShell && !confirm('Enable shell_run? Remember to click Sync schema in Gemini Dev Mode.')) return;
  await api('/api/toggle-shell', {method:'POST', headers:{'Content-Type':'application/json'}, body: JSON.stringify({enable: !currentShell})});
  refresh();
}
async function toggleWsMode(ws, mode) {
  await api('/api/ws-mode', {method:'POST', headers:{'Content-Type':'application/json'}, body: JSON.stringify({workspace: ws, mode})});
  refresh();
}
async function abortAll() {
  if (!confirm('Kill all running sync commands and background jobs?')) return;
  const r = await api('/abort', {method:'POST'});
  alert('Aborted sync=' + r.aborted_sync + ', jobs=' + r.aborted_jobs);
  refresh();
}
async function stopJob(id) {
  await api('/api/job-stop', {method:'POST', headers:{'Content-Type':'application/json'}, body: JSON.stringify({job_id: id})});
  refresh();
}
async function tailJob(id) {
  const r = await api('/api/job-log?job_id=' + encodeURIComponent(id));
  const el = document.getElementById('jobLog');
  el.style.display = 'block';
  el.textContent = '[' + id + ' · ' + r.status + ']\\n' + (r.output || '(empty)');
}
async function viewMemory(ws) {
  editingMemWs = ws;
  const r = await api('/api/memory?workspace=' + encodeURIComponent(ws));
  document.getElementById('memBox').style.display = 'block';
  document.getElementById('memTitle').textContent = ws + '/.nerve/memory.md';
  document.getElementById('memEditor').value = r.memory || '';
}
async function saveMemory() {
  if (!editingMemWs) return;
  const content = document.getElementById('memEditor').value;
  await api('/api/memory', {method:'POST', headers:{'Content-Type':'application/json'}, body: JSON.stringify({workspace: editingMemWs, content})});
  alert('Saved ' + editingMemWs + '/.nerve/memory.md');
  refresh();
}
async function restoreSnap(ws, snapId) {
  if (!confirm('Restore ' + ws + ' to snapshot ' + snapId + '?')) return;
  await api('/api/snapshot-restore', {method:'POST', headers:{'Content-Type':'application/json'}, body: JSON.stringify({workspace: ws, snapshot_id: snapId})});
  refresh();
}
refresh();
setInterval(refresh, 3000);
</script>
</body>
</html>
"""
