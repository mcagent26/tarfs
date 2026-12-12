//! Embedded Single-Page Web Control Center (`DASHBOARD_HTML`).

pub const DASHBOARD_HTML: &str = r#"<!DOCTYPE html>
<html lang="en">
<head>
  <meta charset="UTF-8" />
  <meta name="viewport" content="width=device-width, initial-scale=1.0" />
  <title>TarFS — Encrypted Incremental Tar UnionFS</title>
  <style>
    :root {
      --bg: #0f172a;
      --card: #1e293b;
      --card-border: #334155;
      --text: #f8fafc;
      --muted: #94a3b8;
      --accent: #38bdf8;
      --accent-hover: #0284c7;
      --warn: #f59e0b;
      --danger: #ef4444;
      --ok: #22c55e;
      --code-bg: #020617;
    }
    * { box-sizing: border-box; }
    body {
      font-family: -apple-system, BlinkMacSystemFont, "Segoe UI", Roboto, Helvetica, Arial, sans-serif;
      background: var(--bg);
      color: var(--text);
      margin: 0;
      padding: 24px;
    }
    h1, h2, h3, h4 { margin-top: 0; color: #fff; }
    .header { margin-bottom: 24px; border-bottom: 1px solid var(--card-border); padding-bottom: 16px; }
    .subtitle { color: var(--muted); font-size: 14px; margin-top: 4px; }
    .grid { display: grid; grid-template-columns: repeat(auto-fit, minmax(360px, 1fr)); gap: 20px; }
    .card {
      background: var(--card);
      border-radius: 12px;
      padding: 20px;
      border: 1px solid var(--card-border);
      box-shadow: 0 4px 6px -1px rgba(0, 0, 0, 0.1), 0 2px 4px -2px rgba(0, 0, 0, 0.1);
    }
    button {
      background: var(--accent);
      color: #0f172a;
      font-weight: 600;
      border: none;
      padding: 9px 15px;
      border-radius: 6px;
      cursor: pointer;
      margin-right: 6px;
      margin-bottom: 6px;
      transition: background 0.15s ease-in-out;
    }
    button:hover { background: var(--accent-hover); }
    button.warn { background: var(--warn); color: #0f172a; }
    button.danger { background: var(--danger); color: white; }
    input, select {
      background: var(--code-bg);
      color: var(--text);
      border: 1px solid #475569;
      padding: 8px 12px;
      border-radius: 6px;
      width: 100%;
      box-sizing: border-box;
      margin-bottom: 10px;
      font-size: 14px;
    }
    input:focus, select:focus {
      outline: none;
      border-color: var(--accent);
    }
    .badge {
      display: inline-block;
      padding: 3px 8px;
      border-radius: 99px;
      font-size: 11px;
      font-weight: 600;
      text-transform: uppercase;
      letter-spacing: 0.05em;
    }
    .badge.clean { background: rgba(34,197,94,0.15); color: var(--ok); }
    .badge.dirty { background: rgba(245,158,11,0.15); color: var(--warn); }
    .badge.conflict { background: rgba(239,68,68,0.15); color: var(--danger); }
    pre {
      background: var(--code-bg);
      padding: 12px;
      border-radius: 8px;
      overflow-x: auto;
      font-size: 12px;
      border: 1px solid #1e293b;
    }
    code { font-family: ui-monospace, Menlo, Monaco, Consolas, monospace; }
    .conflict-card {
      background: #020617;
      border: 1px solid var(--card-border);
      border-radius: 8px;
      padding: 14px;
      margin-bottom: 12px;
    }
    .conflict-grid {
      display: grid;
      grid-template-columns: 1fr 1fr 1fr;
      gap: 8px;
      margin: 10px 0;
      font-size: 12px;
    }
    .conflict-col {
      background: #0f172a;
      padding: 8px;
      border-radius: 6px;
      border: 1px solid #334155;
    }
    .checkbox-row {
      display: flex;
      align-items: center;
      gap: 8px;
      margin-bottom: 12px;
      font-size: 13px;
      color: var(--muted);
    }
    .checkbox-row input { width: auto; margin: 0; }
  </style>
</head>
<body>
  <div class="header">
    <h1>TarFS Web Control Center</h1>
    <div class="subtitle">Encrypted Incremental Tar UnionFS &bull; Multi-Mount DAG Cloning &bull; 3-Way Merge</div>
  </div>

  <div class="grid">
    <!-- Vault Unlock & AutoFill Panel -->
    <div class="card" id="vault-panel">
      <h2>Vault Authentication &amp; Passwords.app</h2>
      <p style="color:var(--muted); font-size:13px;">Standards-compliant form supporting Apple Passwords.app &amp; browser AutoFill over trusted HTTPS.</p>
      
      <form id="auth-form" onsubmit="handleAuth(event)">
        <label style="font-size:12px; color:var(--muted);">Vault Directory</label>
        <input id="auth-vault-dir" placeholder="/path/to/TarVault" required />
        
        <label style="font-size:12px; color:var(--muted);">Cache Directory</label>
        <input id="auth-cache-dir" placeholder="/path/to/cache" required />
        
        <!-- Standard Passwords.app / Browser AutoFill attributes -->
        <label style="font-size:12px; color:var(--muted);">Vault Identity / Username</label>
        <input id="auth-username" name="username" autocomplete="username" value="tarfs-vault-default" required />
        
        <label style="font-size:12px; color:var(--muted);">Vault Passphrase</label>
        <input id="auth-password" name="password" type="password" autocomplete="current-password" placeholder="Passphrase" />

        <div class="checkbox-row">
          <input type="checkbox" id="auth-enroll-kc" />
          <label for="auth-enroll-kc">Enroll local OS Keychain slot for background auto-unlock</label>
        </div>

        <button type="submit">Unlock Vault</button>
        <button type="button" class="warn" onclick="initNewVault()">Init New Vault</button>
      </form>
    </div>

    <!-- Active Views & Clone Manager -->
    <div class="card">
      <h2>Active Mount Views</h2>
      <div id="views-list">Loading views...</div>
      <hr style="border-color:var(--card-border); margin:16px 0;" />
      <h3>Clone Mount View (Zero-Copy)</h3>
      <input id="clone-src" placeholder="Source View (e.g. main)" value="main" />
      <input id="clone-dst" placeholder="New Cloned View Name (e.g. laptop)" />
      <button onclick="cloneView()">Clone View</button>
    </div>

    <!-- Actions: Snapshot, Backup, Compaction -->
    <div class="card">
      <h2>Lifecycle Operations</h2>
      <label style="font-size:12px; color:var(--muted);">Selected View</label>
      <input id="act-view" placeholder="View Name" value="main" />
      <label style="font-size:12px; color:var(--muted);">Snapshot Message</label>
      <input id="snap-msg" placeholder="Snapshot Commit Message" value="Incremental checkpoint" />
      <button onclick="takeSnapshot()">Take Incremental Tar Snapshot</button>
      <button class="warn" onclick="runBackup()">Verified Cloud Backup</button>
      <button onclick="compactView()">Compact DAG Layers</button>

      <hr style="border-color:var(--card-border); margin:16px 0;" />
      <h3>3-Way DAG Merge</h3>
      <input id="merge-src" placeholder="Source View (e.g. laptop)" />
      <select id="merge-strategy">
        <option value="manual">Conflict Strategy: Manual (leave in .tarfs/merge/)</option>
        <option value="local">Strategy: Keep Local</option>
        <option value="incoming">Strategy: Take Incoming (Cloud)</option>
        <option value="newer">Strategy: Choose Newer (mtime)</option>
        <option value="both">Strategy: Keep Both (.incoming-*)</option>
      </select>
      <button onclick="mergeView()">Run 3-Way Merge</button>
    </div>

    <!-- CoW Dirty Staging Inspector -->
    <div class="card">
      <h2>CoW Dirty Staging Inspector</h2>
      <div id="dirty-box" style="font-size:13px; color:var(--muted);">No uncommitted dirty files.</div>
    </div>

    <!-- Interactive 3-Way Merge Conflict Resolver -->
    <div class="card" style="grid-column: 1 / -1;">
      <h2>Interactive 3-Way Merge Conflict Resolver (<code>.tarfs/merge/</code>)</h2>
      <div id="conflicts-box">No unresolved merge conflicts.</div>
    </div>

    <!-- Layer DAG History Panel -->
    <div class="card" style="grid-column: 1 / -1;">
      <h2>DAG Layer History</h2>
      <div id="layers-box">Loading DAG layer history...</div>
    </div>
  </div>

  <script>
    // API auth: the daemon prints no token; open this page as /#token=<contents of daemon.token>.
    // The token moves from the URL fragment into sessionStorage and is attached to every fetch.
    (function () {
      const frag = new URLSearchParams(location.hash.slice(1)).get('token');
      if (frag) {
        sessionStorage.setItem('tarfsToken', frag);
        history.replaceState(null, '', location.pathname + location.search);
      }
      const tok = sessionStorage.getItem('tarfsToken');
      const origFetch = window.fetch.bind(window);
      window.fetch = (url, opts) => {
        opts = Object.assign({}, opts);
        const h = new Headers(opts.headers || {});
        if (tok) h.set('Authorization', 'Bearer ' + tok);
        opts.headers = h;
        return origFetch(url, opts);
      };
    })();
    function escapeHtml(str) {
      if (!str) return '';
      return String(str)
        .replace(/&/g, '&amp;')
        .replace(/</g, '&lt;')
        .replace(/>/g, '&gt;')
        .replace(/"/g, '&quot;')
        .replace(/'/g, '&#039;');
    }

    async function handleAuth(e) {
      e.preventDefault();
      const vault_dir = document.getElementById('auth-vault-dir').value;
      const cache_dir = document.getElementById('auth-cache-dir').value;
      const passphrase = document.getElementById('auth-password').value;
      const use_keychain = document.getElementById('auth-enroll-kc').checked && !passphrase;
      
      const res = await fetch('/api/v1/vaults/unlock', {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({ vault_dir, cache_dir, passphrase: passphrase || null, use_keychain })
      }).then(r => r.json());

      if (res.ok) {
        alert('Vault unlocked: ' + res.data.vault_id);
        refresh();
      } else {
        alert('Unlock failed: ' + (res.error || 'unknown error'));
      }
    }

    async function initNewVault() {
      const vault_dir = document.getElementById('auth-vault-dir').value;
      const cache_dir = document.getElementById('auth-cache-dir').value;
      const passphrase = document.getElementById('auth-password').value;
      const enroll_apple_passwords = document.getElementById('auth-enroll-kc').checked;

      if (!passphrase) {
        alert('Please supply a strong passphrase to initialize vault');
        return;
      }

      const res = await fetch('/api/v1/vaults/init', {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({ vault_dir, cache_dir, passphrase, enroll_apple_passwords })
      }).then(r => r.json());

      if (res.ok) {
        alert('Vault initialized: ' + res.data.vault_id);
        document.getElementById('auth-username').value = 'tarfs-vault-' + res.data.vault_id;
        refresh();
      } else {
        alert('Init failed: ' + (res.error || 'unknown error'));
      }
    }

    async function refresh() {
      const res = await fetch('/api/v1/status').then(r => r.json()).catch(() => ({}));
      const vdiv = document.getElementById('views-list');
      if (!res.data || !res.data.unlocked) {
        vdiv.innerHTML = '<p style="color:var(--muted);">No vault currently unlocked in tarfsd.</p>';
        return;
      }
      
      document.getElementById('auth-username').value = 'tarfs-vault-' + res.data.vault_id;
      let html = `<p><b>Active Vault:</b> <code>${escapeHtml(res.data.vault_id)}</code></p>`;
      for (const v of res.data.views) {
        html += `<div style="padding:10px; background:#020617; border-radius:8px; margin-bottom:8px; border:1px solid #334155;">
          <b>${escapeHtml(v.view_name)}</b> &bull; Head: <code>${escapeHtml(v.head_layer_id || 'empty')}</code><br/>
          <span class="badge ${v.dirty_count > 0 ? 'dirty' : 'clean'}">Dirty: ${v.dirty_count}</span>
          <span class="badge ${v.conflict_count > 0 ? 'conflict' : 'clean'}">Conflicts: ${v.conflict_count}</span>
          ${v.mount_point ? `<br/><small style="color:var(--muted)">Mounted: <code>${escapeHtml(v.mount_point)}</code></small>` : ''}
        </div>`;
      }
      vdiv.innerHTML = html;

      const view = document.getElementById('act-view').value || 'main';
      
      // Load Dirty entries
      const dres = await fetch(`/api/v1/views/${encodeURIComponent(view)}/dirty`).then(r => r.json()).catch(() => ({}));
      const dbox = document.getElementById('dirty-box');
      if (dres.data && Object.keys(dres.data).length > 0) {
        let dhtml = '<div><b>Pending CoW Changes:</b></div><ul style="margin:6px 0; padding-left:20px;">';
        for (const [path, entry] of Object.entries(dres.data)) {
          dhtml += `<li><code>${escapeHtml(path)}</code> &mdash; <span class="badge dirty">${escapeHtml(entry.kind || 'modified')}</span></li>`;
        }
        dhtml += '</ul>';
        dbox.innerHTML = dhtml;
      } else {
        dbox.innerHTML = '<span style="color:var(--ok);">&check; Clean working state. Zero dirty files.</span>';
      }

      // Load Conflicts
      const cres = await fetch(`/api/v1/views/${encodeURIComponent(view)}/conflicts`).then(r => r.json()).catch(() => ({}));
      const cbox = document.getElementById('conflicts-box');
      if (cres.data && cres.data.length > 0) {
        cbox.innerHTML = cres.data.map(c => `
          <div class="conflict-card">
            <b>File:</b> <code>${escapeHtml(c.path)}</code> &bull; <span class="badge conflict">${escapeHtml(c.kind)}</span>
            <div class="conflict-grid">
              <div class="conflict-col"><b>Base:</b> <code>.tarfs/merge/base/${escapeHtml(c.path)}</code></div>
              <div class="conflict-col"><b>Local:</b> <code>.tarfs/merge/local/${escapeHtml(c.path)}</code></div>
              <div class="conflict-col"><b>Incoming:</b> <code>.tarfs/merge/incoming/${escapeHtml(c.path)}</code></div>
            </div>
            <button onclick="resolveConflict('${escapeHtml(c.path)}', 'local')">Keep Local</button>
            <button onclick="resolveConflict('${escapeHtml(c.path)}', 'incoming')">Take Incoming</button>
            <button class="warn" onclick="resolveConflict('${escapeHtml(c.path)}', 'both')">Keep Both</button>
          </div>
        `).join('');
      } else {
        cbox.innerHTML = '<p style="color:var(--ok);">&check; No active conflicts in <code>.tarfs/merge/</code>.</p>';
      }

      // Load Layer DAG History
      const lres = await fetch(`/api/v1/views/${encodeURIComponent(view)}/layers`).then(r => r.json()).catch(() => ({}));
      const lbox = document.getElementById('layers-box');
      if (lres.data && lres.data.length > 0) {
        let lhtml = '<div style="display:flex; flex-direction:column; gap:6px;">';
        for (const l of lres.data) {
          lhtml += `<div style="padding:8px 12px; background:#020617; border-radius:6px; border:1px solid #334155; font-size:12px;">
            <b>Layer:</b> <code>${escapeHtml(l.layer_id)}</code> &bull; Parent: <code>${escapeHtml(l.parent_layer_id || 'root')}</code> &bull; Created: ${new Date(l.created_at * 1000).toLocaleString()}<br/>
            <span style="color:var(--muted);">${escapeHtml(l.message)}</span>
          </div>`;
        }
        lhtml += '</div>';
        lbox.innerHTML = lhtml;
      } else {
        lbox.innerHTML = '<p style="color:var(--muted);">No layers recorded for view.</p>';
      }
    }

    async function cloneView() {
      const source_view = document.getElementById('clone-src').value;
      const new_view = document.getElementById('clone-dst').value;
      await fetch('/api/v1/views/clone', {
        method:'POST',
        headers:{'Content-Type':'application/json'},
        body: JSON.stringify({source_view, new_view})
      });
      refresh();
    }

    async function takeSnapshot() {
      const view = document.getElementById('act-view').value;
      const message = document.getElementById('snap-msg').value;
      await fetch(`/api/v1/views/${encodeURIComponent(view)}/snapshot`, {
        method:'POST',
        headers:{'Content-Type':'application/json'},
        body: JSON.stringify({message})
      });
      refresh();
    }

    async function runBackup() {
      const view = document.getElementById('act-view').value;
      await fetch(`/api/v1/views/${encodeURIComponent(view)}/backup`, {
        method:'POST',
        headers:{'Content-Type':'application/json'},
        body: JSON.stringify({})
      });
      refresh();
    }

    async function compactView() {
      const view = document.getElementById('act-view').value;
      await fetch(`/api/v1/views/${encodeURIComponent(view)}/compact`, { method:'POST' });
      refresh();
    }

    async function mergeView() {
      const view = document.getElementById('act-view').value;
      const source_view = document.getElementById('merge-src').value;
      const conflict_strategy = document.getElementById('merge-strategy').value;
      await fetch(`/api/v1/views/${encodeURIComponent(view)}/merge`, {
        method:'POST',
        headers:{'Content-Type':'application/json'},
        body: JSON.stringify({source_view, conflict_strategy})
      });
      refresh();
    }

    async function resolveConflict(path, strategy) {
      const view = document.getElementById('act-view').value;
      await fetch(`/api/v1/views/${encodeURIComponent(view)}/resolve`, {
        method:'POST',
        headers:{'Content-Type':'application/json'},
        body: JSON.stringify({path, strategy})
      });
      refresh();
    }

    refresh();
  </script>
</body>
</html>
"#;
