package control

// uiHTML is the embedded, zero-dependency, dark-mode multi-session interactive
// prompt window and security control console served at GET /.
const uiHTML = `<!DOCTYPE html>
<html lang="en">
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<title>Lock-AI Control Console</title>
<style>
  :root {
    --bg: #0a0e17;
    --bg-elev: #111827;
    --bg-card: #151e2e;
    --bg-input: #0d1320;
    --border: #243047;
    --border-bright: #334666;
    --text: #e2e8f0;
    --text-dim: #94a3b8;
    --text-muted: #64748b;
    --accent: #38bdf8;
    --accent-dim: rgba(56, 189, 248, 0.14);
    --green: #10b981;
    --green-dim: rgba(16, 185, 129, 0.16);
    --amber: #f59e0b;
    --amber-dim: rgba(245, 158, 11, 0.16);
    --red: #f43f5e;
    --red-dim: rgba(244, 63, 94, 0.16);
    --purple: #a78bfa;
    --purple-dim: rgba(167, 139, 250, 0.16);
    --mono: ui-monospace, SFMono-Regular, Menlo, Monaco, Consolas, "Liberation Mono", monospace;
    --sans: -apple-system, BlinkMacSystemFont, "Segoe UI", Roboto, Inter, Helvetica, Arial, sans-serif;
  }
  * { box-sizing: border-box; }
  html, body {
    margin: 0; padding: 0; height: 100%;
    background: var(--bg); color: var(--text);
    font-family: var(--sans); font-size: 13px; line-height: 1.45;
  }
  button, input, select, textarea {
    font-family: inherit; font-size: 13px; color: var(--text);
  }
  button {
    cursor: pointer; border: 1px solid var(--border); background: var(--bg-card);
    padding: 6px 11px; border-radius: 6px; transition: background 0.15s, border-color 0.15s;
  }
  button:hover { background: #1c273b; border-color: var(--border-bright); }
  button.primary { background: #0284c7; border-color: #0ea5e9; color: #fff; font-weight: 500; }
  button.primary:hover { background: #0369a1; }
  button.green { background: rgba(16,185,129,0.18); border-color: rgba(16,185,129,0.45); color: #6ee7b7; }
  button.green:hover { background: rgba(16,185,129,0.28); }
  button.danger { background: rgba(244,63,94,0.15); border-color: rgba(244,63,94,0.4); color: #fda4af; }
  button.danger:hover { background: rgba(244,63,94,0.28); }
  button.amber { background: rgba(245,158,11,0.15); border-color: rgba(245,158,11,0.4); color: #fcd34d; }
  button.amber:hover { background: rgba(245,158,11,0.25); }
  button.sm { padding: 3px 8px; font-size: 12px; }
  input, select, textarea {
    background: var(--bg-input); border: 1px solid var(--border);
    border-radius: 6px; padding: 6px 9px; outline: none;
  }
  input:focus, select:focus, textarea:focus { border-color: var(--accent); }
  textarea { font-family: var(--mono); font-size: 12px; resize: vertical; }

  .app { display: flex; flex-direction: column; height: 100vh; }

  /* Header */
  header {
    display: flex; align-items: center; justify-content: space-between; gap: 12px; flex-wrap: wrap;
    padding: 10px 16px; background: var(--bg-elev); border-bottom: 1px solid var(--border);
  }
  .brand { display: flex; align-items: center; gap: 10px; font-weight: 700; font-size: 15px; letter-spacing: 0.2px; }
  .brand-logo {
    width: 26px; height: 26px; border-radius: 7px;
    background: linear-gradient(135deg, #0ea5e9, #10b981);
    display: grid; place-items: center; color: #04121b; font-weight: 900; font-size: 13px;
  }
  .sandbox-bar { display: flex; align-items: center; gap: 8px; flex-wrap: wrap; }
  .sandbox-bar select { min-width: 210px; font-weight: 500; }
  .health-pills { display: flex; align-items: center; gap: 6px; flex-wrap: wrap; }

  .pill {
    display: inline-flex; align-items: center; gap: 5px;
    padding: 2px 8px; border-radius: 999px; font-size: 11px; font-weight: 500;
    border: 1px solid var(--border); background: var(--bg-card); color: var(--text-dim);
  }
  .pill.ok { border-color: rgba(16,185,129,0.4); background: var(--green-dim); color: #6ee7b7; }
  .pill.warn { border-color: rgba(245,158,11,0.4); background: var(--amber-dim); color: #fcd34d; }
  .pill.err { border-color: rgba(244,63,94,0.4); background: var(--red-dim); color: #fda4af; }
  .pill.info { border-color: rgba(56,189,248,0.4); background: var(--accent-dim); color: #7dd3fc; }
  .pill.purple { border-color: rgba(167,139,250,0.4); background: var(--purple-dim); color: #c4b5fd; }
  .dot { width: 7px; height: 7px; border-radius: 50%; background: currentColor; display: inline-block; }

  /* Tabs */
  nav.tabs {
    display: flex; align-items: center; gap: 4px; padding: 0 16px;
    background: var(--bg-elev); border-bottom: 1px solid var(--border); overflow-x: auto;
  }
  nav.tabs button {
    border: none; border-bottom: 2px solid transparent; border-radius: 0;
    background: transparent; padding: 9px 14px; color: var(--text-dim); font-weight: 500;
    display: inline-flex; align-items: center; gap: 6px;
  }
  nav.tabs button:hover { color: var(--text); background: rgba(255,255,255,0.03); }
  nav.tabs button.active { color: var(--accent); border-bottom-color: var(--accent); }
  .badge {
    background: var(--amber); color: #0a0e17; font-weight: 700;
    font-size: 10px; padding: 1px 6px; border-radius: 999px; line-height: 1.4;
  }
  .badge.alert {
    background: linear-gradient(135deg, #f59e0b, #f43f5e); color: #fff;
    box-shadow: 0 0 0 2px rgba(244, 63, 94, 0.28);
    animation: pulseBadge 1.8s ease-in-out infinite;
  }
  .badge.info {
    background: var(--accent-dim); color: #7dd3fc;
    border: 1px solid rgba(56, 189, 248, 0.35);
  }
  @keyframes pulseBadge {
    0%, 100% { box-shadow: 0 0 0 2px rgba(244, 63, 94, 0.28); }
    50% { box-shadow: 0 0 0 5px rgba(244, 63, 94, 0.08); }
  }

  /* Session Role Badges */
  .role-badge {
    text-transform: uppercase; letter-spacing: 0.35px;
    font-size: 10px; font-weight: 700; padding: 2px 7px;
  }
  .role-planner { border-color: rgba(56,189,248,0.5); background: rgba(56,189,248,0.18); color: #7dd3fc; }
  .role-coder { border-color: rgba(16,185,129,0.5); background: rgba(16,185,129,0.18); color: #6ee7b7; }
  .role-reviewer { border-color: rgba(245,158,11,0.5); background: rgba(245,158,11,0.18); color: #fcd34d; }
  .role-researcher { border-color: rgba(167,139,250,0.5); background: rgba(167,139,250,0.18); color: #c4b5fd; }
  .role-ops { border-color: rgba(244,63,94,0.5); background: rgba(244,63,94,0.18); color: #fda4af; }
  .role-default { border-color: rgba(148,163,184,0.4); background: rgba(148,163,184,0.15); color: #cbd5e1; }

  .meta-link { cursor: pointer; }
  .meta-link:hover { filter: brightness(1.15); }

  /* Workspace Diff & Snapshots Inspector */
  .diff-layout { display: grid; grid-template-columns: minmax(0, 1.55fr) minmax(300px, 1fr); gap: 14px; align-items: start; }
  @media (max-width: 960px) { .diff-layout { grid-template-columns: 1fr; } }
  .diff-summary { display: flex; align-items: center; gap: 6px; flex-wrap: wrap; }
  .diff-note {
    font-size: 12px; color: var(--text-dim); margin: 0 0 10px 0;
    padding: 8px 10px; border-radius: 7px; background: var(--bg-input); border: 1px solid var(--border);
  }
  .ckpt-list {
    display: flex; flex-direction: column; gap: 6px; margin-top: 10px;
    max-height: 240px; overflow-y: auto;
  }
  .ckpt-item {
    display: flex; align-items: center; justify-content: space-between; gap: 8px;
    padding: 7px 10px; border-radius: 7px; background: var(--bg-input); border: 1px solid var(--border);
  }
  .reset-box {
    margin-top: 12px; padding: 11px; border-radius: 8px;
    background: rgba(244, 63, 94, 0.08); border: 1px solid rgba(244, 63, 94, 0.3);
  }
  .reset-box p { margin: 0 0 9px 0; font-size: 12px; color: var(--text-dim); }

  /* Internal Bus Broadcast Bar */
  .bus-broadcast {
    padding: 10px; border-radius: 8px; margin-bottom: 10px;
    background: var(--bg-input); border: 1px solid var(--border);
  }
  .bus-broadcast-label {
    font-size: 11px; font-weight: 600; color: var(--text-dim);
    text-transform: uppercase; letter-spacing: 0.4px; margin-bottom: 6px;
    display: flex; align-items: center; justify-content: space-between; gap: 8px; flex-wrap: wrap;
  }
  .bus-chips { display: flex; align-items: center; gap: 5px; flex-wrap: wrap; }
  .bus-chip {
    cursor: pointer; padding: 1px 7px; border-radius: 999px; font-size: 11px;
    border: 1px solid var(--border); background: var(--bg-card); color: var(--text-dim);
  }
  .bus-chip:hover { border-color: var(--accent); color: var(--accent); }

  /* Main content */
  main { flex: 1; overflow: auto; padding: 16px; }
  .tab-panel { display: none; height: 100%; }
  .tab-panel.active { display: block; }

  .toolbar {
    display: flex; align-items: center; justify-content: space-between; gap: 10px;
    flex-wrap: wrap; margin-bottom: 12px;
  }
  .toolbar-group { display: flex; align-items: center; gap: 8px; flex-wrap: wrap; }

  /* Multi-Session Prompt Grid */
  .session-grid {
    display: grid;
    grid-template-columns: repeat(auto-fit, minmax(430px, 1fr));
    gap: 14px;
  }
  .session-card {
    display: flex; flex-direction: column;
    background: var(--bg-card); border: 1px solid var(--border); border-radius: 10px;
    overflow: hidden; min-height: 410px; max-height: 620px;
    box-shadow: 0 4px 18px rgba(0,0,0,0.28);
  }
  .session-head {
    display: flex; align-items: center; justify-content: space-between; gap: 8px;
    padding: 8px 12px; background: #182235; border-bottom: 1px solid var(--border);
  }
  .session-title { display: flex; align-items: center; gap: 8px; font-weight: 600; min-width: 0; }
  .session-cmd { color: var(--text-muted); font-family: var(--mono); font-size: 11px; overflow: hidden; text-overflow: ellipsis; white-space: nowrap; max-width: 180px; }
  .session-term {
    flex: 1; overflow-y: auto; padding: 10px 12px;
    background: #070a10; color: #dbeafe;
    font-family: var(--mono); font-size: 12px; line-height: 1.42;
    white-space: pre-wrap; word-break: break-word;
  }
  .session-prompt {
    display: flex; align-items: center; gap: 6px; padding: 8px;
    background: #101725; border-top: 1px solid var(--border);
  }
  .session-prompt textarea {
    flex: 1; min-height: 34px; max-height: 100px; height: 34px;
    padding: 7px 10px; line-height: 1.3; resize: none;
  }

  /* Panels & Tables */
  .grid-2 { display: grid; grid-template-columns: repeat(auto-fit, minmax(380px, 1fr)); gap: 14px; }
  .card {
    background: var(--bg-card); border: 1px solid var(--border);
    border-radius: 10px; padding: 14px; margin-bottom: 14px;
  }
  .card h3 { margin: 0 0 10px 0; font-size: 14px; display: flex; align-items: center; justify-content: space-between; }
  .form-row { display: flex; gap: 8px; flex-wrap: wrap; margin-bottom: 8px; align-items: center; }
  .form-row label { display: flex; flex-direction: column; gap: 3px; font-size: 11px; color: var(--text-dim); flex: 1; min-width: 130px; }
  .form-row label.inline { flex-direction: row; align-items: center; gap: 6px; flex: 0 0 auto; font-size: 12px; color: var(--text); }

  table { width: 100%; border-collapse: collapse; font-size: 12px; }
  th, td { text-align: left; padding: 7px 8px; border-bottom: 1px solid var(--border); vertical-align: top; }
  th { color: var(--text-muted); font-weight: 600; font-size: 11px; text-transform: uppercase; letter-spacing: 0.4px; }
  code, pre { font-family: var(--mono); }
  .mono { font-family: var(--mono); font-size: 12px; }
  .empty {
    padding: 36px 20px; text-align: center; color: var(--text-muted);
    border: 1px dashed var(--border); border-radius: 10px;
  }

  /* Modal */
  .modal-backdrop {
    position: fixed; inset: 0; background: rgba(3, 7, 15, 0.72);
    display: none; align-items: center; justify-content: center; z-index: 50; padding: 16px;
  }
  .modal-backdrop.open { display: flex; }
  .modal {
    background: var(--bg-elev); border: 1px solid var(--border-bright); border-radius: 12px;
    width: 100%; max-width: 560px; max-height: 90vh; overflow-y: auto; padding: 18px;
    box-shadow: 0 20px 50px rgba(0,0,0,0.6);
  }
  .modal h2 { margin: 0 0 12px 0; font-size: 16px; }
  .modal-actions { display: flex; justify-content: flex-end; gap: 8px; margin-top: 14px; }

  /* Toast */
  #toast {
    position: fixed; bottom: 16px; right: 16px; z-index: 80;
    background: #1e293b; border: 1px solid var(--border-bright); color: var(--text);
    padding: 9px 14px; border-radius: 8px; display: none; max-width: 420px;
    box-shadow: 0 8px 24px rgba(0,0,0,0.45);
  }
  #toast.err { border-color: var(--red); background: #2b121c; color: #fecdd3; }
  #toast.ok { border-color: var(--green); background: #0f2922; color: #a7f3d0; }

  .audit-list { max-height: 68vh; overflow-y: auto; }
  .bus-msg {
    padding: 8px 10px; border-bottom: 1px solid var(--border);
    display: flex; flex-direction: column; gap: 3px;
  }
  .bus-meta { display: flex; gap: 8px; align-items: center; font-size: 11px; color: var(--text-muted); }
  .proof-box {
    margin-top: 10px; padding: 10px; border-radius: 8px;
    border: 1px solid var(--border); background: var(--bg-input); font-size: 12px;
  }

  /* Auth Unlock Banner & Pill */
  .auth-pill { cursor: pointer; user-select: none; }
  .auth-pill:hover { filter: brightness(1.15); }
  .auth-banner {
    display: none; align-items: center; justify-content: space-between; gap: 10px; flex-wrap: wrap;
    padding: 9px 16px; background: rgba(244, 63, 94, 0.12); border-bottom: 1px solid rgba(244, 63, 94, 0.35);
  }
  .auth-banner.open { display: flex; }
  .auth-banner-msg { display: flex; align-items: center; gap: 8px; color: #fecdd3; font-weight: 500; }
  .auth-banner-form { display: flex; align-items: center; gap: 8px; flex-wrap: wrap; }
  .auth-banner-form input { width: 260px; font-family: var(--mono); font-size: 12px; }
  .auth-err { color: #fda4af; font-size: 12px; margin-top: 6px; min-height: 16px; }
</style>
</head>
<body>
<div class="app">
  <header>
    <div class="brand">
      <div class="brand-logo">L</div>
      <div>Lock-AI Control Console</div>
    </div>

    <div class="sandbox-bar">
      <select id="sandboxSelect" title="Active Sandbox"></select>
      <button class="primary" id="btnNewSandbox">+ New Sandbox</button>
      <button id="btnCheckpoint" title="Create Workspace Checkpoint">Checkpoint</button>
      <button id="btnRestore" title="Restore Checkpoint">Restore</button>
      <button class="amber" id="btnReset" title="Reset Workspace to Clean Seed">Reset</button>
      <button class="danger" id="btnDestroy" title="Destroy Sandbox">Destroy</button>
    </div>

    <div class="health-pills">
      <button type="button" class="pill auth-pill" id="authStatusPill" title="API Token Authentication Status"><span class="dot"></span>Auth: checking</button>
      <div class="health-pills" id="healthPills">
        <span class="pill">connecting...</span>
      </div>
    </div>
  </header>

  <div class="auth-banner" id="authBanner">
    <div class="auth-banner-msg">
      <span class="pill err"><span class="dot"></span>Auth Locked</span>
      <span>Control plane requires <code>LOCKAI_API_TOKEN</code>. Enter token once for this browser session.</span>
    </div>
    <div class="auth-banner-form">
      <input type="password" id="authBannerInput" placeholder="Paste LOCKAI_API_TOKEN..." autocomplete="off">
      <button class="primary sm" id="btnAuthBannerUnlock">Unlock</button>
    </div>
  </div>

  <nav class="tabs" id="tabNav">
    <button class="active" data-tab="sessions">Sessions &amp; Prompt Windows</button>
    <button data-tab="diff">Workspace Diff &amp; Snapshots <span class="badge info" id="diffBadge" style="display:none">0</span></button>
    <button data-tab="policy">Policy &amp; Live Grants</button>
    <button data-tab="requests">Agent Requests <span class="badge" id="reqBadge" style="display:none">0</span></button>
    <button data-tab="bus">Agent Bus &amp; Outputs</button>
    <button data-tab="audit">Live Audit Log</button>
    <button data-tab="plugins">External Plugins</button>
  </nav>

  <main>
    <!-- TAB 1: Multi-Session Interactive Prompt Windows -->
    <section class="tab-panel active" id="tab-sessions">
      <div class="toolbar">
        <div class="toolbar-group" id="sandboxMeta">
          <span class="pill">No sandbox selected</span>
        </div>
        <div class="toolbar-group">
          <input id="spawnName" placeholder="Session name (e.g. coder)" style="width:155px">
          <input id="spawnRole" placeholder="Role (coder/reviewer/planner)" style="width:175px">
          <input id="spawnCmd" value="/bin/sh" placeholder="Command (e.g. /bin/sh)" style="width:200px">
          <button class="primary" id="btnSpawnSession">+ Spawn Session</button>
        </div>
      </div>
      <div id="sessionGrid" class="session-grid"></div>
    </section>

    <!-- TAB 2: Workspace Diff & Snapshots Inspector -->
    <section class="tab-panel" id="tab-diff">
      <div class="toolbar">
        <div class="toolbar-group">
          <h3 style="margin:0">Ephemeral Workspace Diff &amp; Snapshots</h3>
          <div class="diff-summary" id="diffSummary">
            <span class="pill">No changes loaded</span>
          </div>
        </div>
        <div class="toolbar-group">
          <input id="diffFilter" placeholder="Filter by path or status..." style="width:210px">
          <button class="primary sm" id="btnDiffRefresh">Refresh Diff</button>
        </div>
      </div>

      <div class="diff-layout">
        <div class="card">
          <h3>
            Workspace Changes vs Clean Seed
            <span class="mono" id="diffSeedPath" style="font-weight:400;font-size:11px;color:var(--text-muted)"></span>
          </h3>
          <p class="diff-note">
            Inspect every ephemeral file addition, modification, and deletion inside <code>/workspace</code> before approving <code>git push</code> or <code>export.artifact</code>.
          </p>
          <table>
            <thead><tr><th style="width:120px">Change</th><th>File Path</th><th style="width:140px;text-align:right">Size</th></tr></thead>
            <tbody id="diffBody">
              <tr><td colspan="3" style="color:var(--text-muted)">Select a sandbox to inspect workspace diff.</td></tr>
            </tbody>
          </table>
        </div>

        <div class="card">
          <h3>
            Snapshots &amp; Checkpoints
            <span class="pill info" id="ckptCountPill">0 saved</span>
          </h3>
          <div class="form-row">
            <button class="primary" id="btnDiffCheckpoint" style="flex:1">+ Quick Checkpoint</button>
          </div>

          <div class="form-row" style="margin-top:10px">
            <label>Restore Saved Checkpoint
              <select id="diffRestoreSelect">
                <option value="">(no checkpoints yet)</option>
              </select>
            </label>
            <button class="amber" id="btnDiffRestore" style="margin-top:14px">Restore</button>
          </div>

          <div id="diffCheckpointsList" class="ckpt-list">
            <div style="color:var(--text-muted);font-size:12px">No checkpoints saved for this sandbox yet.</div>
          </div>

          <div class="reset-box">
            <strong style="color:#fda4af;display:block;margin-bottom:4px">Reset Ephemeral Workspace</strong>
            <p>Discards all unexported edits in <code>/workspace</code> and reverts to the clean seed baseline. Host seed files are never modified; exported artifacts and emitted outputs are preserved.</p>
            <button class="danger" id="btnDiffReset" style="width:100%">Reset Ephemeral Workspace</button>
          </div>
        </div>
      </div>
    </section>

    <!-- TAB 2: Live Security Policy & On-the-Fly Grants -->
    <section class="tab-panel" id="tab-policy">
      <div class="grid-2">
        <div class="card">
          <h3>Active Policy Summary <span class="pill info" id="polVersionPill">v1</span></h3>
          <div id="policySummaryView" class="mono"></div>
        </div>

        <div class="card">
          <h3>Quick On-the-Fly Live Grant</h3>
          <div class="form-row">
            <label>Kind
              <select id="grantKind">
                <option value="domain">domain (egress allowlist)</option>
                <option value="capability">capability (tool/builtin)</option>
                <option value="git_push">git_push (branch push)</option>
              </select>
            </label>
            <label>Target
              <input id="grantTarget" placeholder="e.g. api.github.com or web.fetch">
            </label>
          </div>
          <div class="form-row">
            <label>Methods (optional, comma-sep)
              <input id="grantMethods" placeholder="GET,POST">
            </label>
            <label>TTL Seconds (0 = sandbox lifetime)
              <input id="grantTTL" type="number" value="600" min="0">
            </label>
            <label>Session ID (blank = whole sandbox)
              <input id="grantSession" placeholder="optional">
            </label>
          </div>
          <div class="form-row">
            <label>Reason
              <input id="grantReason" placeholder="Temporary access for task">
            </label>
            <button class="green" id="btnAddGrant" style="margin-top:14px">+ Grant Live</button>
          </div>
        </div>
      </div>

      <div class="card">
        <h3>Active Temporary Grants</h3>
        <table>
          <thead><tr><th>ID</th><th>Kind</th><th>Target</th><th>Scope</th><th>Expires</th><th>Reason</th><th></th></tr></thead>
          <tbody id="grantsBody"></tbody>
        </table>
      </div>

      <div class="card">
        <h3>
          Full Policy Editor (Live Hot-Reload + Static Prover)
          <div class="toolbar-group">
            <label class="inline" style="font-size:12px;color:var(--text-dim)">
              <input type="checkbox" id="polForceCritical"> Force critical findings
            </label>
            <button class="primary sm" id="btnApplyPolicy">Verify &amp; Apply Policy</button>
          </div>
        </h3>
        <textarea id="policyEditor" rows="16" style="width:100%"></textarea>
        <div id="proofReportBox" class="proof-box" style="display:none"></div>
      </div>
    </section>

    <!-- TAB 3: Agent Requests Queue -->
    <section class="tab-panel" id="tab-requests">
      <div class="toolbar">
        <div class="toolbar-group">
          <h3 style="margin:0">In-Sandbox Agent Requests (Permissions / Features / Tools)</h3>
        </div>
        <div class="toolbar-group">
          <select id="reqFilter">
            <option value="">All Statuses</option>
            <option value="pending">Pending Only</option>
            <option value="approved">Approved</option>
            <option value="denied">Denied</option>
            <option value="fulfilled">Fulfilled</option>
          </select>
          <button id="btnRefreshRequests">Refresh</button>
        </div>
      </div>
      <div class="card">
        <table>
          <thead><tr><th>ID</th><th>Kind</th><th>Agent</th><th>Title / Justification</th><th>Target &amp; Scope</th><th>Status</th><th>Actions</th></tr></thead>
          <tbody id="requestsBody"></tbody>
        </table>
      </div>
    </section>

    <!-- TAB 4: Internal Agent Bus & Emitted Outputs -->
    <section class="tab-panel" id="tab-bus">
      <div class="grid-2">
        <div class="card">
          <h3>
            Internal Sandbox Agent Bus
            <button class="sm" id="btnBusRefresh">Refresh</button>
          </h3>
          <div class="bus-broadcast">
            <div class="bus-broadcast-label">
              <span>Operator Broadcast (all sessions in sandbox)</span>
              <div class="bus-chips" id="busChannels">
                <button type="button" class="bus-chip" data-chan="general">#general</button>
              </div>
            </div>
            <div class="form-row" style="margin-bottom:0">
              <input id="busChannel" value="general" placeholder="channel (e.g. general)" style="width:125px" title="Bus channel">
              <select id="busKind" style="width:115px" title="Message kind">
                <option value="instruction">instruction</option>
                <option value="chat">chat</option>
                <option value="alert">alert</option>
              </select>
              <input id="busBody" placeholder="Broadcast instructions to all collaborating agent sessions (Enter to send)..." style="flex:1;min-width:180px">
              <button class="primary sm" id="btnBusPost">Send</button>
            </div>
          </div>
          <div id="busMessages" style="max-height:460px;overflow-y:auto;border:1px solid var(--border);border-radius:6px;background:var(--bg-input)"></div>
        </div>

        <div class="card">
          <h3>Emitted Outputs (<code>emit.response</code>)</h3>
          <div id="outputsList" style="max-height:500px;overflow-y:auto"></div>
        </div>
      </div>
    </section>

    <!-- TAB 5: Live Audit Log -->
    <section class="tab-panel" id="tab-audit">
      <div class="toolbar">
        <div class="toolbar-group">
          <h3 style="margin:0">Real-Time Security Audit Log</h3>
          <span class="pill ok" id="auditStreamPill"><span class="dot"></span> SSE Live</span>
        </div>
        <div class="toolbar-group">
          <button class="sm" id="btnClearAuditView">Clear View</button>
        </div>
      </div>
      <div class="card audit-list">
        <table>
          <thead><tr><th>Time</th><th>Sandbox</th><th>Actor</th><th>Action</th><th>Target</th><th>Decision</th><th>Reason</th></tr></thead>
          <tbody id="auditBody"></tbody>
        </table>
      </div>
    </section>

    <!-- TAB 6: External Plugins -->
    <section class="tab-panel" id="tab-plugins">
      <div class="card">
        <h3>Register External-Repo Plugin (HTTP / Unix / Exec)</h3>
        <div class="form-row">
          <label>Plugin ID <input id="plugID" placeholder="e.g. linear-bridge"></label>
          <label>Name <input id="plugName" placeholder="Linear / External Tool"></label>
          <label>Kind
            <select id="plugKind">
              <option value="http">http (webhook/REST)</option>
              <option value="unix">unix (local socket)</option>
              <option value="exec">exec (CLI script/binary)</option>
            </select>
          </label>
          <label>Endpoint / Binary <input id="plugEndpoint" placeholder="http://127.0.0.1:9001"></label>
        </div>
        <div class="form-row">
          <label>Handles Requests (comma-sep: permission,feature,tool)
            <input id="plugHandles" placeholder="feature,tool">
          </label>
          <label>Tool Names (comma-sep, optional)
            <input id="plugTools" placeholder="plugin.ticket_create,plugin.sql_query">
          </label>
          <button class="primary" id="btnRegisterPlugin" style="margin-top:14px">+ Register Plugin</button>
        </div>
      </div>

      <div class="card">
        <h3>Registered Plugins</h3>
        <table>
          <thead><tr><th>ID</th><th>Kind</th><th>Endpoint</th><th>Handles Requests</th><th>Tools</th><th>Status</th><th></th></tr></thead>
          <tbody id="pluginsBody"></tbody>
        </table>
      </div>
    </section>
  </main>
</div>

<!-- API Token Unlock Modal -->
<div class="modal-backdrop" id="authModal">
  <div class="modal" style="max-width:440px">
    <h2>API Token Authentication</h2>
    <p style="margin:0 0 12px 0;color:var(--text-dim)">
      Enter the daemon's <code>LOCKAI_API_TOKEN</code>. It is stored only in <code>sessionStorage</code> for API requests and exchanged via <code>POST /api/auth/session</code> for an <code>HttpOnly; SameSite=Strict</code> SSE stream cookie.
    </p>
    <div class="form-row">
      <label style="width:100%">API Token
        <input type="password" id="authModalInput" placeholder="LOCKAI_API_TOKEN" autocomplete="off">
      </label>
    </div>
    <div id="authModalErr" class="auth-err"></div>
    <div class="modal-actions">
      <button class="danger" id="btnAuthLock" style="margin-right:auto;display:none">Lock / Clear Token</button>
      <button id="btnAuthCancel">Close</button>
      <button class="primary" id="btnAuthUnlock">Unlock</button>
    </div>
  </div>
</div>

<!-- New Sandbox Modal -->
<div class="modal-backdrop" id="newSandboxModal">
  <div class="modal">
    <h2>Create New Isolated Sandbox</h2>
    <div class="form-row">
      <label>Sandbox Name
        <input id="newSbName" placeholder="e.g. feature-auth">
      </label>
      <label>Driver
        <select id="newSbDriver">
          <option value="auto">auto (best available)</option>
          <option value="bwrap">bwrap (Bubblewrap namespaces)</option>
          <option value="firecracker">firecracker (MicroVM)</option>
          <option value="qemu">qemu (KVM MicroVM)</option>
        </select>
      </label>
    </div>
    <div class="form-row">
      <label>Seed Workspace Directory (optional host path copied safely)
        <input id="newSbSeed" placeholder="/path/to/repo (leave blank for empty workspace)">
      </label>
    </div>
    <div class="form-row">
      <label class="inline"><input type="checkbox" id="newSbLandlock"> Enable Linux Landlock LSM</label>
      <label class="inline"><input type="checkbox" id="newSbInitialShell" checked> Spawn initial /bin/sh session</label>
    </div>
    <div class="form-row">
      <label style="width:100%">Optional Policy (JSON or YAML; blank = strict default least-privilege)
        <textarea id="newSbPolicy" rows="6" placeholder="Leave blank for default zero-trust policy"></textarea>
      </label>
    </div>
    <div class="modal-actions">
      <button id="btnCancelNewSb">Cancel</button>
      <button class="primary" id="btnConfirmNewSb">Create Sandbox</button>
    </div>
  </div>
</div>

<div id="toast"></div>

<script>
(function() {
  var AUTH_STORAGE_KEY = 'lockai_api_token';

  var state = {
    sandboxes: [],
    currentSandbox: null,
    currentSandboxObj: null,
    sessions: [],
    diffChanges: [],
    streams: {},      // sessionKey -> EventSource
    termBuffers: {},  // sessionKey -> string
    auditSource: null,
    auditRows: [],
    apiToken: sessionStorage.getItem(AUTH_STORAGE_KEY) || '',
    authRequired: false,
    authUnlocked: false,
    authModalAutoOpened: false
  };

  function $(id) { return document.getElementById(id); }

  function toast(msg, kind) {
    var el = $('toast');
    el.textContent = msg;
    el.className = kind || '';
    el.style.display = 'block';
    clearTimeout(el._t);
    el._t = setTimeout(function() { el.style.display = 'none'; }, 3600);
  }

  function escHtml(s) {
    return String(s == null ? '' : s)
      .replace(/&/g, '&amp;').replace(/</g, '&lt;')
      .replace(/>/g, '&gt;').replace(/"/g, '&quot;');
  }

  function stripAnsi(str) {
    return str
      .replace(/\x1b\[[0-9;?]*[ -/]*[@-~]/g, '')
      .replace(/\x1b\][^\x07\x1b]*(\x07|\x1b\\)/g, '')
      .replace(/\r\n/g, '\n')
      .replace(/\r/g, '');
  }

  function decodeB64Utf8(b64) {
    if (!b64) return '';
    try {
      var bin = atob(b64);
      var bytes = new Uint8Array(bin.length);
      for (var i = 0; i < bin.length; i++) bytes[i] = bin.charCodeAt(i);
      return new TextDecoder('utf-8', { fatal: false }).decode(bytes);
    } catch (e) {
      return '';
    }
  }

  function updateAuthIndicator() {
    var pill = $('authStatusPill');
    var banner = $('authBanner');
    var lockBtn = $('btnAuthLock');
    if (state.authRequired && !state.authUnlocked) {
      pill.className = 'pill err auth-pill';
      pill.innerHTML = '<span class="dot"></span>Auth Locked';
      banner.classList.add('open');
      lockBtn.style.display = 'none';
    } else if (state.authUnlocked && state.apiToken) {
      pill.className = 'pill ok auth-pill';
      pill.innerHTML = '<span class="dot"></span>Auth Unlocked';
      banner.classList.remove('open');
      lockBtn.style.display = 'inline-block';
    } else {
      pill.className = 'pill info auth-pill';
      pill.innerHTML = '<span class="dot"></span>Auth Unlocked';
      banner.classList.remove('open');
      lockBtn.style.display = state.apiToken ? 'inline-block' : 'none';
    }
  }

  function handleUnauthorized() {
    state.authRequired = true;
    state.authUnlocked = false;
    closeAllSessionStreams();
    if (state.auditSource) {
      try { state.auditSource.close(); } catch (e) {}
      state.auditSource = null;
    }
    updateAuthIndicator();
    if (!state.authModalAutoOpened) {
      state.authModalAutoOpened = true;
      $('authModalErr').textContent = '';
      $('authModal').classList.add('open');
      setTimeout(function() { $('authModalInput').focus(); }, 30);
    }
  }

  async function exchangeAuthSession(tok) {
    var headers = { 'X-LockAI-CSRF': '1' };
    if (tok) headers['Authorization'] = 'Bearer ' + tok;
    var res = await fetch('/api/auth/session', {
      method: 'POST',
      headers: headers,
      credentials: 'same-origin'
    });
    var txt = await res.text();
    var data = {};
    if (txt) {
      try { data = JSON.parse(txt); } catch (e) { data = { error: txt }; }
    }
    if (!res.ok) {
      var err = new Error(data.error || ('HTTP ' + res.status));
      err.status = res.status;
      throw err;
    }
    return data;
  }

  async function unlockWithToken(rawTok) {
    var tok = String(rawTok || '').trim();
    if (!tok) {
      $('authModalErr').textContent = 'Enter a non-empty API token.';
      toast('Enter a non-empty API token', 'err');
      return false;
    }
    $('authModalErr').textContent = '';
    try {
      var res = await exchangeAuthSession(tok);
      state.apiToken = tok;
      sessionStorage.setItem(AUTH_STORAGE_KEY, tok);
      state.authRequired = !!res.auth_required;
      state.authUnlocked = true;
      state.authModalAutoOpened = false;
      $('authBannerInput').value = '';
      $('authModalInput').value = '';
      $('authModal').classList.remove('open');
      updateAuthIndicator();
      toast('API token accepted; streams unlocked', 'ok');
      await bootstrapAuthenticatedData();
      return true;
    } catch (e) {
      $('authModalErr').textContent = e.status === 401 ? 'Invalid API token.' : ('Unlock failed: ' + e.message);
      toast(e.status === 401 ? 'Invalid API token' : ('Unlock failed: ' + e.message), 'err');
      return false;
    }
  }

  async function lockAuthSession() {
    try {
      var headers = { 'X-LockAI-CSRF': '1' };
      if (state.apiToken) headers['Authorization'] = 'Bearer ' + state.apiToken;
      await fetch('/api/auth/session', { method: 'DELETE', headers: headers, credentials: 'same-origin' });
    } catch (e) {}
    state.apiToken = '';
    sessionStorage.removeItem(AUTH_STORAGE_KEY);
    state.authUnlocked = false;
    closeAllSessionStreams();
    if (state.auditSource) {
      try { state.auditSource.close(); } catch (e) {}
      state.auditSource = null;
    }
    $('authModal').classList.remove('open');
    updateAuthIndicator();
    toast('API token cleared', 'ok');
    await loadHealth();
  }

  $('authStatusPill').addEventListener('click', function() {
    $('authModalErr').textContent = '';
    $('authModal').classList.add('open');
    setTimeout(function() { $('authModalInput').focus(); }, 30);
  });
  $('btnAuthCancel').addEventListener('click', function() {
    $('authModal').classList.remove('open');
  });
  $('btnAuthUnlock').addEventListener('click', function() {
    unlockWithToken($('authModalInput').value);
  });
  $('authModalInput').addEventListener('keydown', function(e) {
    if (e.key === 'Enter') { e.preventDefault(); unlockWithToken(this.value); }
  });
  $('btnAuthBannerUnlock').addEventListener('click', function() {
    unlockWithToken($('authBannerInput').value);
  });
  $('authBannerInput').addEventListener('keydown', function(e) {
    if (e.key === 'Enter') { e.preventDefault(); unlockWithToken(this.value); }
  });
  $('btnAuthLock').addEventListener('click', lockAuthSession);

  async function apiFetch(method, path, body) {
    var opts = { method: method, headers: {}, credentials: 'same-origin' };
    if (method && method.toUpperCase() !== 'GET' && method.toUpperCase() !== 'HEAD') {
      opts.headers['X-LockAI-CSRF'] = '1';
    }
    if (state.apiToken) {
      opts.headers['Authorization'] = 'Bearer ' + state.apiToken;
    }
    if (body !== undefined) {
      opts.headers['Content-Type'] = 'application/json';
      opts.body = JSON.stringify(body);
    }
    var res = await fetch(path, opts);
    var txt = await res.text();
    var data = {};
    if (txt) {
      try { data = JSON.parse(txt); } catch (e) { data = { error: txt }; }
    }
    if (!res.ok) {
      if (res.status === 401) {
        handleUnauthorized();
      }
      var err = new Error(data.error || ('HTTP ' + res.status));
      err.status = res.status;
      err.data = data;
      throw err;
    }
    return data;
  }
  var api = apiFetch;

  function formatBytes(n) {
    var v = Number(n || 0);
    if (!isFinite(v) || v < 0) return '-';
    if (v < 1024) return v + ' B';
    if (v < 1024 * 1024) return (v / 1024).toFixed(1) + ' KiB (' + v.toLocaleString() + ' B)';
    return (v / (1024 * 1024)).toFixed(2) + ' MiB (' + v.toLocaleString() + ' B)';
  }

  function roleBadgeHTML(role) {
    var raw = String(role || '').trim();
    var label = raw || 'agent';
    var key = raw.toLowerCase();
    var cls = 'role-default';
    if (key === 'planner' || key === 'architect' || key === 'lead') {
      cls = 'role-planner';
    } else if (key === 'coder' || key === 'developer' || key === 'dev' || key === 'builder' || key === 'engineer') {
      cls = 'role-coder';
    } else if (key === 'reviewer' || key === 'auditor' || key === 'qa' || key === 'tester') {
      cls = 'role-reviewer';
    } else if (key === 'researcher' || key === 'analyst' || key === 'docs') {
      cls = 'role-researcher';
    } else if (key === 'ops' || key === 'security' || key === 'admin' || key === 'sre') {
      cls = 'role-ops';
    } else if (raw) {
      cls = 'role-researcher';
    }
    return '<span class="pill role-badge ' + cls + '" title="Session role: ' + escHtml(label) + '">' + escHtml(label) + '</span>';
  }

  // --- Tabs ---
  function activateTab(tab) {
    var targetBtn = document.querySelector('nav.tabs button[data-tab="' + tab + '"]');
    if (!targetBtn) return;
    document.querySelectorAll('nav.tabs button').forEach(function(b) {
      b.classList.toggle('active', b === targetBtn);
    });
    document.querySelectorAll('.tab-panel').forEach(function(p) {
      p.classList.toggle('active', p.id === 'tab-' + tab);
    });
    if (tab === 'diff') {
      renderCheckpointsPanel(state.currentSandboxObj);
      loadDiff();
    }
    if (tab === 'policy') loadPolicy();
    if (tab === 'requests') loadRequests();
    if (tab === 'bus') loadBusAndOutputs();
    if (tab === 'plugins') loadPlugins();
  }

  $('tabNav').addEventListener('click', function(e) {
    var btn = e.target.closest('button[data-tab]');
    if (!btn) return;
    activateTab(btn.getAttribute('data-tab'));
  });

  $('sandboxMeta').addEventListener('click', function(e) {
    var btn = e.target.closest('[data-jump-tab]');
    if (!btn) return;
    activateTab(btn.getAttribute('data-jump-tab'));
  });

  // --- Health ---
  async function loadHealth() {
    try {
      var h = await api('GET', '/api/health');
      state.authUnlocked = true;
      updateAuthIndicator();
      var html = '';
      var drvNames = Object.keys(h.drivers || {}).sort();
      drvNames.forEach(function(k) {
        var d = h.drivers[k];
        html += '<span class="pill ' + (d.available ? 'ok' : '') + '" title="' + escHtml(d.detail) + '">' +
          '<span class="dot"></span>' + escHtml(k) + '</span>';
      });
      if (h.landlock) {
        html += '<span class="pill ' + (h.landlock.available ? 'info' : '') + '">Landlock ' +
          (h.landlock.available ? ('v' + h.landlock.abi) : 'off') + '</span>';
      }
      if (h.shim) {
        html += '<span class="pill purple" title="' + escHtml(h.shim) + '">shim</span>';
      }
      $('healthPills').innerHTML = html;
      return true;
    } catch (e) {
      if (e.status === 401) {
        $('healthPills').innerHTML = '<span class="pill warn">auth required</span>';
      } else {
        $('healthPills').innerHTML = '<span class="pill err">daemon offline</span>';
      }
      return false;
    }
  }

  // --- Sandboxes ---
  async function loadSandboxes(selectID) {
    try {
      var res = await apiFetch('GET', '/api/sandboxes');
      state.sandboxes = res.sandboxes || [];
      var sel = $('sandboxSelect');
      var prev = selectID || state.currentSandbox;
      if (state.sandboxes.length === 0) {
        sel.innerHTML = '<option value="">(no sandboxes)</option>';
        state.currentSandbox = null;
        state.currentSandboxObj = null;
        state.diffChanges = [];
        renderSandboxMeta(null);
        updateRequestBadge(0);
        updateDiffBadge(0);
        renderDiff();
        renderCheckpointsPanel(null);
        closeAllSessionStreams();
        $('sessionGrid').innerHTML = '<div class="empty">No active sandboxes. Click <strong>+ New Sandbox</strong> to launch an isolated workspace.</div>';
        return;
      }
      sel.innerHTML = state.sandboxes.map(function(sb) {
        return '<option value="' + escHtml(sb.id) + '">' + escHtml(sb.name) + ' (' + escHtml(sb.driver) + ' · ' + escHtml(sb.id) + ')</option>';
      }).join('');
      var exists = state.sandboxes.some(function(s) { return s.id === prev; });
      state.currentSandbox = exists ? prev : state.sandboxes[0].id;
      sel.value = state.currentSandbox;
      await selectSandbox(state.currentSandbox);
    } catch (e) {
      toast('Failed to load sandboxes: ' + e.message, 'err');
    }
  }

  async function selectSandbox(id) {
    if (!id) return;
    if (state.currentSandbox !== id) {
      closeAllSessionStreams();
      state.currentSandbox = id;
    }
    try {
      var sb = await apiFetch('GET', '/api/sandboxes/' + encodeURIComponent(id));
      state.currentSandboxObj = sb;
      renderSandboxMeta(sb);
      updateRequestBadge(sb.pending_requests || 0);
      renderCheckpointsPanel(sb);
      syncSessionCards(id, sb.sessions || []);
      loadDiff();
      loadPolicy();
      loadRequests();
      loadBusAndOutputs();
    } catch (e) {
      toast('Load sandbox failed: ' + e.message, 'err');
    }
  }

  function renderSandboxMeta(sb) {
    if (!sb) {
      $('sandboxMeta').innerHTML = '<span class="pill">No sandbox selected</span>';
      return;
    }
    var ckpts = (sb.checkpoints || []).length;
    var pending = sb.pending_requests || 0;
    $('sandboxMeta').innerHTML =
      '<span class="pill ok"><span class="dot"></span>' + escHtml(sb.status) + '</span>' +
      '<span class="pill info">driver: ' + escHtml(sb.driver) + '</span>' +
      '<span class="pill">boot: ' + escHtml(sb.boot_duration_ms) + 'ms</span>' +
      '<button type="button" class="pill meta-link" data-jump-tab="diff" title="Inspect Workspace Diff & Snapshots">checkpoints: ' + ckpts + '</button>' +
      '<span class="pill">policy v' + escHtml(sb.policy_version) + '</span>' +
      (pending > 0 ? '<button type="button" class="pill err meta-link" data-jump-tab="requests" title="Review pending agent requests"><span class="dot"></span>pending requests: ' + pending + '</button>' : '');
  }

  function updateRequestBadge(n) {
    var b = $('reqBadge');
    var count = Number(n || 0);
    if (count > 0) {
      b.textContent = String(count);
      b.className = 'badge alert';
      b.style.display = 'inline-block';
      b.title = count + ' pending agent request(s) awaiting decision';
    } else {
      b.textContent = '0';
      b.className = 'badge';
      b.style.display = 'none';
      b.title = '';
    }
  }

  function updateDiffBadge(n) {
    var b = $('diffBadge');
    var count = Number(n || 0);
    if (count > 0) {
      b.textContent = String(count);
      b.style.display = 'inline-block';
    } else {
      b.textContent = '0';
      b.style.display = 'none';
    }
  }

  // --- Workspace Diff & Snapshots ---
  async function loadDiff() {
    if (!state.currentSandbox) {
      state.diffChanges = [];
      updateDiffBadge(0);
      renderDiff();
      return;
    }
    try {
      var res = await apiFetch('GET', '/api/sandboxes/' + encodeURIComponent(state.currentSandbox) + '/diff');
      state.diffChanges = res.changes || [];
      updateDiffBadge(state.diffChanges.length);
      renderDiff();
    } catch (e) {
      if (e.status !== 401) {
        $('diffBody').innerHTML = '<tr><td colspan="3" style="color:var(--red)">Failed to load diff: ' + escHtml(e.message) + '</td></tr>';
      }
    }
  }

  function renderDiff() {
    var sb = state.currentSandboxObj;
    $('diffSeedPath').textContent = (sb && sb.seed_dir) ? ('seed: ' + sb.seed_dir) : '';
    if (!state.currentSandbox) {
      $('diffSummary').innerHTML = '<span class="pill">No sandbox selected</span>';
      $('diffBody').innerHTML = '<tr><td colspan="3" style="color:var(--text-muted)">Select a sandbox to inspect workspace diff.</td></tr>';
      return;
    }
    var changes = state.diffChanges || [];
    var added = 0, modified = 0, deleted = 0;
    changes.forEach(function(c) {
      if (c.status === 'added') added++;
      else if (c.status === 'modified') modified++;
      else if (c.status === 'deleted') deleted++;
    });

    if (changes.length === 0) {
      $('diffSummary').innerHTML = '<span class="pill ok"><span class="dot"></span>Clean workspace (0 changes)</span>';
    } else {
      $('diffSummary').innerHTML =
        '<span class="pill ok">+ ' + added + ' added</span>' +
        '<span class="pill warn">~ ' + modified + ' modified</span>' +
        '<span class="pill err">- ' + deleted + ' deleted</span>';
    }

    var filter = ($('diffFilter').value || '').trim().toLowerCase();
    var filtered = changes.filter(function(c) {
      if (!filter) return true;
      return String(c.path || '').toLowerCase().indexOf(filter) !== -1 ||
        String(c.status || '').toLowerCase().indexOf(filter) !== -1;
    });

    if (changes.length === 0) {
      $('diffBody').innerHTML = '<tr><td colspan="3" style="color:var(--text-muted)">Workspace is clean — no modifications relative to the seed baseline.</td></tr>';
      return;
    }
    if (filtered.length === 0) {
      $('diffBody').innerHTML = '<tr><td colspan="3" style="color:var(--text-muted)">No workspace changes match filter "' + escHtml(filter) + '".</td></tr>';
      return;
    }

    $('diffBody').innerHTML = filtered.map(function(c) {
      var st = String(c.status || '').toLowerCase();
      var badge = '<span class="pill">' + escHtml(st) + '</span>';
      if (st === 'added') badge = '<span class="pill ok">+ added</span>';
      else if (st === 'modified') badge = '<span class="pill warn">~ modified</span>';
      else if (st === 'deleted') badge = '<span class="pill err">- deleted</span>';
      var sizeText = st === 'deleted' ? '-' : formatBytes(c.size || 0);
      return '<tr>' +
        '<td>' + badge + '</td>' +
        '<td class="mono">' + escHtml(c.path || '') + '</td>' +
        '<td class="mono" style="text-align:right;color:var(--text-dim)">' + escHtml(sizeText) + '</td>' +
      '</tr>';
    }).join('');
  }

  function renderCheckpointsPanel(sb) {
    var ckpts = (sb && sb.checkpoints) ? sb.checkpoints : [];
    $('ckptCountPill').textContent = ckpts.length + ' saved';
    var sel = $('diffRestoreSelect');
    var listEl = $('diffCheckpointsList');

    if (ckpts.length === 0) {
      sel.innerHTML = '<option value="">(no checkpoints yet)</option>';
      listEl.innerHTML = '<div style="color:var(--text-muted);font-size:12px">No checkpoints saved for this sandbox yet.</div>';
      return;
    }

    var prevVal = sel.value;
    sel.innerHTML = ckpts.slice().reverse().map(function(name) {
      return '<option value="' + escHtml(name) + '">' + escHtml(name) + '</option>';
    }).join('');
    if (prevVal && ckpts.indexOf(prevVal) !== -1) {
      sel.value = prevVal;
    }

    listEl.innerHTML = ckpts.slice().reverse().map(function(name) {
      return '<div class="ckpt-item">' +
        '<span class="mono">' + escHtml(name) + '</span>' +
        '<button class="amber sm" data-restore-ckpt="' + escHtml(name) + '">Restore</button>' +
      '</div>';
    }).join('');
  }

  $('btnDiffRefresh').addEventListener('click', loadDiff);
  $('diffFilter').addEventListener('input', renderDiff);

  async function promptAndCreateCheckpoint() {
    if (!state.currentSandbox) {
      toast('Select a sandbox first', 'err');
      return;
    }
    var name = prompt('Checkpoint name (leave blank for timestamp):', '');
    if (name === null) return;
    try {
      var r = await apiFetch('POST', '/api/sandboxes/' + encodeURIComponent(state.currentSandbox) + '/checkpoint', { name: name.trim() });
      toast('Checkpoint created: ' + r.checkpoint, 'ok');
      await selectSandbox(state.currentSandbox);
    } catch (e) { toast('Checkpoint failed: ' + e.message, 'err'); }
  }

  async function restoreCheckpointByName(rawName) {
    if (!state.currentSandbox) {
      toast('Select a sandbox first', 'err');
      return;
    }
    var name = String(rawName || '').trim();
    if (!name) {
      toast('Select or enter a checkpoint name to restore', 'err');
      return;
    }
    if (!confirm('Restore workspace to checkpoint "' + name + '"? Current unsaved workspace edits will be overwritten.')) return;
    try {
      await apiFetch('POST', '/api/sandboxes/' + encodeURIComponent(state.currentSandbox) + '/restore', { name: name });
      toast('Restored checkpoint: ' + name, 'ok');
      await selectSandbox(state.currentSandbox);
    } catch (e) { toast('Restore failed: ' + e.message, 'err'); }
  }

  async function confirmAndResetSandbox() {
    if (!state.currentSandbox) {
      toast('Select a sandbox first', 'err');
      return;
    }
    if (!confirm('Reset ephemeral workspace back to clean seed? Unexported edits will be discarded and active sessions will be stopped.')) return;
    try {
      await apiFetch('POST', '/api/sandboxes/' + encodeURIComponent(state.currentSandbox) + '/reset');
      toast('Sandbox workspace reset to clean seed', 'ok');
      closeAllSessionStreams();
      await selectSandbox(state.currentSandbox);
    } catch (e) { toast('Reset failed: ' + e.message, 'err'); }
  }

  $('btnDiffCheckpoint').addEventListener('click', promptAndCreateCheckpoint);
  $('btnDiffRestore').addEventListener('click', function() {
    restoreCheckpointByName($('diffRestoreSelect').value);
  });
  $('diffCheckpointsList').addEventListener('click', function(e) {
    var btn = e.target.closest('button[data-restore-ckpt]');
    if (!btn) return;
    restoreCheckpointByName(btn.getAttribute('data-restore-ckpt'));
  });
  $('btnDiffReset').addEventListener('click', confirmAndResetSandbox);

  $('sandboxSelect').addEventListener('change', function() {
    closeAllSessionStreams();
    state.currentSandbox = this.value;
    selectSandbox(this.value);
  });

  // --- New Sandbox Modal ---
  $('btnNewSandbox').addEventListener('click', function() {
    $('newSandboxModal').classList.add('open');
  });
  $('btnCancelNewSb').addEventListener('click', function() {
    $('newSandboxModal').classList.remove('open');
  });
  $('btnConfirmNewSb').addEventListener('click', async function() {
    var req = {
      name: $('newSbName').value.trim(),
      driver: $('newSbDriver').value,
      seed_dir: $('newSbSeed').value.trim(),
      use_landlock: $('newSbLandlock').checked,
      use_seccomp: true
    };
    var polRaw = $('newSbPolicy').value.trim();
    if (polRaw) req.policy_raw = polRaw;
    if ($('newSbInitialShell').checked) {
      req.sessions = [{ name: 'shell-1', role: 'coder', cmd: ['/bin/sh'], cols: 100, rows: 30 }];
    }
    try {
      var created = await apiFetch('POST', '/api/sandboxes', req);
      $('newSandboxModal').classList.remove('open');
      $('newSbName').value = '';
      $('newSbPolicy').value = '';
      toast('Sandbox ' + created.id + ' created (' + created.boot_duration_ms + 'ms)', 'ok');
      closeAllSessionStreams();
      await loadSandboxes(created.id);
      loadHealth();
    } catch (e) {
      toast('Create failed: ' + e.message, 'err');
    }
  });

  // --- Sandbox Actions ---
  $('btnCheckpoint').addEventListener('click', promptAndCreateCheckpoint);

  $('btnRestore').addEventListener('click', async function() {
    if (!state.currentSandbox) return;
    var ckpts = (state.currentSandboxObj && state.currentSandboxObj.checkpoints) || [];
    var hint = ckpts.length ? ('\nAvailable: ' + ckpts.join(', ')) : '';
    var def = ckpts.length ? ckpts[ckpts.length - 1] : '';
    var name = prompt('Checkpoint name to restore:' + hint, def);
    if (!name) return;
    await restoreCheckpointByName(name);
  });

  $('btnReset').addEventListener('click', confirmAndResetSandbox);

  $('btnDestroy').addEventListener('click', async function() {
    if (!state.currentSandbox) return;
    if (!confirm('Destroy sandbox ' + state.currentSandbox + ' and delete its ephemeral workspace?')) return;
    try {
      await apiFetch('DELETE', '/api/sandboxes/' + encodeURIComponent(state.currentSandbox));
      toast('Sandbox destroyed', 'ok');
      closeAllSessionStreams();
      state.currentSandbox = null;
      state.currentSandboxObj = null;
      await loadSandboxes();
      loadHealth();
    } catch (e) { toast('Destroy failed: ' + e.message, 'err'); }
  });

  // --- Multi-Session Prompt Windows ---
  function sessionKey(sbID, sessID) { return sbID + '::' + sessID; }

  function closeAllSessionStreams() {
    Object.keys(state.streams).forEach(function(k) {
      try { state.streams[k].close(); } catch (e) {}
    });
    state.streams = {};
    state.termBuffers = {};
  }

  function syncSessionCards(sbID, sessions) {
    state.sessions = sessions;
    var grid = $('sessionGrid');
    if (sessions.length === 0) {
      grid.innerHTML = '<div class="empty">No sessions in this sandbox yet. Spawn one or more concurrent agent sessions above to collaborate in the same shared <code>/workspace</code>.</div>';
      return;
    }

    var activeKeys = {};
    sessions.forEach(function(s) { activeKeys[sessionKey(sbID, s.id)] = true; });

    // Remove stale cards
    Array.from(grid.querySelectorAll('.session-card')).forEach(function(card) {
      var k = card.getAttribute('data-key');
      if (!activeKeys[k]) {
        if (state.streams[k]) {
          try { state.streams[k].close(); } catch (e) {}
          delete state.streams[k];
        }
        card.remove();
      }
    });
    var emptyEl = grid.querySelector('.empty');
    if (emptyEl) emptyEl.remove();

    sessions.forEach(function(s) {
      var k = sessionKey(sbID, s.id);
      var card = grid.querySelector('.session-card[data-key="' + k + '"]');
      if (!card) {
        card = createSessionCard(sbID, s, k);
        grid.appendChild(card);
        openSessionStream(sbID, s.id, k, card);
      } else {
        updateSessionStatusPill(card, s.status, s.exit_code);
      }
    });
  }

  function createSessionCard(sbID, s, k) {
    var card = document.createElement('div');
    card.className = 'session-card';
    card.setAttribute('data-key', k);
    var cmdStr = (s.command || []).join(' ');
    card.innerHTML =
      '<div class="session-head">' +
        '<div class="session-title">' +
          '<span class="pill status-pill"></span>' +
          '<span>' + escHtml(s.name) + '</span>' +
          roleBadgeHTML(s.role) +
          '<span class="session-cmd" title="' + escHtml(cmdStr) + '">' + escHtml(cmdStr) + '</span>' +
        '</div>' +
        '<div class="toolbar-group">' +
          '<button class="sm btn-ctrlc" title="Send Ctrl+C">Ctrl+C</button>' +
          '<button class="sm btn-clear" title="Clear terminal view">Clear</button>' +
          '<button class="sm danger btn-stop" title="Stop session">Stop</button>' +
        '</div>' +
      '</div>' +
      '<div class="session-term"></div>' +
      '<div class="session-prompt">' +
        '<textarea class="prompt-input" placeholder="Send prompt or shell command to ' + escHtml(s.name) + ' (Enter to send)..."></textarea>' +
        '<button class="primary sm btn-send">Send</button>' +
      '</div>';

    updateSessionStatusPill(card, s.status, s.exit_code);

    var input = card.querySelector('.prompt-input');
    var sendFn = async function() {
      var val = input.value;
      if (!val) return;
      input.value = '';
      try {
        await api('POST', '/api/sandboxes/' + encodeURIComponent(sbID) + '/sessions/' + encodeURIComponent(s.id) + '/input', { input: val + '\n' });
      } catch (e) { toast('Send input failed: ' + e.message, 'err'); }
    };

    card.querySelector('.btn-send').addEventListener('click', sendFn);
    input.addEventListener('keydown', function(e) {
      if (e.key === 'Enter' && !e.shiftKey) {
        e.preventDefault();
        sendFn();
      }
    });
    card.querySelector('.btn-ctrlc').addEventListener('click', async function() {
      try {
        await api('POST', '/api/sandboxes/' + encodeURIComponent(sbID) + '/sessions/' + encodeURIComponent(s.id) + '/input', { input: '\x03' });
      } catch (e) { toast('Interrupt failed: ' + e.message, 'err'); }
    });
    card.querySelector('.btn-clear').addEventListener('click', function() {
      state.termBuffers[k] = '';
      card.querySelector('.session-term').textContent = '';
    });
    card.querySelector('.btn-stop').addEventListener('click', async function() {
      try {
        await api('DELETE', '/api/sandboxes/' + encodeURIComponent(sbID) + '/sessions/' + encodeURIComponent(s.id));
        toast('Session ' + s.name + ' stopped', 'ok');
        selectSandbox(sbID);
      } catch (e) { toast('Stop failed: ' + e.message, 'err'); }
    });
    return card;
  }

  function updateSessionStatusPill(card, status, exitCode) {
    var pill = card.querySelector('.status-pill');
    if (!pill) return;
    if (status === 'running') {
      pill.className = 'pill ok status-pill';
      pill.innerHTML = '<span class="dot"></span>running';
    } else {
      pill.className = 'pill status-pill';
      pill.innerHTML = '<span class="dot"></span>exited (' + (exitCode != null ? exitCode : 0) + ')';
    }
  }

  function appendTerm(card, k, text, replace) {
    var term = card.querySelector('.session-term');
    var atBottom = (term.scrollHeight - term.scrollTop - term.clientHeight) < 40;
    var clean = stripAnsi(text);
    if (replace) {
      state.termBuffers[k] = clean;
    } else {
      state.termBuffers[k] = (state.termBuffers[k] || '') + clean;
      if (state.termBuffers[k].length > 200000) {
        state.termBuffers[k] = state.termBuffers[k].slice(-180000);
      }
    }
    term.textContent = state.termBuffers[k];
    if (atBottom || replace) {
      term.scrollTop = term.scrollHeight;
    }
  }

  function openSessionStream(sbID, sessID, k, card) {
    if (state.streams[k]) {
      try { state.streams[k].close(); } catch (e) {}
    }
    var url = '/api/sandboxes/' + encodeURIComponent(sbID) + '/sessions/' + encodeURIComponent(sessID) + '/stream';
    var es = new EventSource(url);
    state.streams[k] = es;

    es.addEventListener('scrollback', function(e) {
      try {
        var d = JSON.parse(e.data);
        appendTerm(card, k, decodeB64Utf8(d.data_base64), true);
      } catch (err) {}
    });
    es.addEventListener('output', function(e) {
      try {
        var d = JSON.parse(e.data);
        appendTerm(card, k, decodeB64Utf8(d.data_base64), false);
      } catch (err) {}
    });
    es.addEventListener('status', function(e) {
      try {
        var d = JSON.parse(e.data);
        updateSessionStatusPill(card, d.status, d.exit_code);
      } catch (err) {}
      es.close();
      delete state.streams[k];
    });
  }

  $('btnSpawnSession').addEventListener('click', async function() {
    if (!state.currentSandbox) {
      toast('Create or select a sandbox first', 'err');
      return;
    }
    var cmdRaw = $('spawnCmd').value.trim();
    var cmd = cmdRaw ? cmdRaw.split(/\s+/) : ['/bin/sh'];
    var req = {
      name: $('spawnName').value.trim(),
      role: $('spawnRole').value.trim(),
      cmd: cmd,
      cols: 100,
      rows: 30
    };
    try {
      var info = await api('POST', '/api/sandboxes/' + encodeURIComponent(state.currentSandbox) + '/sessions', req);
      $('spawnName').value = '';
      toast('Spawned session ' + info.name, 'ok');
      await selectSandbox(state.currentSandbox);
    } catch (e) {
      toast('Spawn failed: ' + e.message, 'err');
    }
  });

  // --- Policy & Grants ---
  async function loadPolicy() {
    if (!state.currentSandbox) return;
    try {
      var pv = await api('GET', '/api/sandboxes/' + encodeURIComponent(state.currentSandbox) + '/policy');
      $('polVersionPill').textContent = 'v' + pv.version;
      $('policyEditor').value = JSON.stringify(pv.policy, null, 2);

      var s = pv.summary || {};
      $('policySummaryView').innerHTML =
        '<div><strong>Name:</strong> ' + escHtml(s.name || '') + ' | <strong>Default:</strong> ' + escHtml(s.default_action || 'deny') +
        ' | <strong>Direct Internet:</strong> ' + (s.direct_internet ? 'YES' : 'NO (airgapped)') + '</div>' +
        '<div style="margin-top:6px"><strong>Allowed Domains:</strong> ' + ((s.allowed_domains || []).length ? escHtml(s.allowed_domains.join(', ')) : '<span style="color:var(--text-muted)">none</span>') + '</div>' +
        '<div style="margin-top:4px"><strong>Allowed Capabilities:</strong> ' + escHtml((s.allowed_capabilities || []).join(', ') || 'none') + '</div>' +
        '<div style="margin-top:4px"><strong>Require Approval:</strong> ' + escHtml((s.require_approval || []).join(', ') || 'none') + '</div>';

      var grants = pv.grants || [];
      if (grants.length === 0) {
        $('grantsBody').innerHTML = '<tr><td colspan="7" style="color:var(--text-muted)">No active live grants.</td></tr>';
      } else {
        $('grantsBody').innerHTML = grants.map(function(g) {
          var exp = g.expires_at ? new Date(g.expires_at).toLocaleTimeString() : 'never';
          var scope = g.scope + (g.session_id ? (' (' + g.session_id + ')') : '');
          return '<tr>' +
            '<td class="mono">' + escHtml(g.id) + '</td>' +
            '<td><span class="pill info">' + escHtml(g.kind) + '</span></td>' +
            '<td class="mono">' + escHtml(g.target) + '</td>' +
            '<td>' + escHtml(scope) + '</td>' +
            '<td>' + escHtml(exp) + '</td>' +
            '<td>' + escHtml(g.reason || '') + '</td>' +
            '<td><button class="danger sm" data-revoke="' + escHtml(g.id) + '">Revoke</button></td>' +
          '</tr>';
        }).join('');
      }
    } catch (e) {}
  }

  $('grantsBody').addEventListener('click', async function(e) {
    var btn = e.target.closest('button[data-revoke]');
    if (!btn || !state.currentSandbox) return;
    var gid = btn.getAttribute('data-revoke');
    try {
      await api('DELETE', '/api/sandboxes/' + encodeURIComponent(state.currentSandbox) + '/policy/grant/' + encodeURIComponent(gid));
      toast('Revoked grant ' + gid, 'ok');
      loadPolicy();
    } catch (err) { toast('Revoke failed: ' + err.message, 'err'); }
  });

  $('btnAddGrant').addEventListener('click', async function() {
    if (!state.currentSandbox) return;
    var target = $('grantTarget').value.trim();
    if (!target) { toast('Enter a grant target', 'err'); return; }
    var methodsRaw = $('grantMethods').value.trim();
    var methods = methodsRaw ? methodsRaw.split(',').map(function(m) { return m.trim().toUpperCase(); }).filter(Boolean) : [];
    var req = {
      kind: $('grantKind').value,
      target: target,
      methods: methods,
      ttl_seconds: parseInt($('grantTTL').value, 10) || 0,
      session_id: $('grantSession').value.trim(),
      reason: $('grantReason').value.trim()
    };
    try {
      var g = await api('POST', '/api/sandboxes/' + encodeURIComponent(state.currentSandbox) + '/policy/grant', req);
      $('grantTarget').value = '';
      toast('Live grant activated: ' + g.id, 'ok');
      loadPolicy();
    } catch (e) { toast('Grant failed: ' + e.message, 'err'); }
  });

  $('btnApplyPolicy').addEventListener('click', async function() {
    if (!state.currentSandbox) return;
    var box = $('proofReportBox');
    try {
      var res = await api('PUT', '/api/sandboxes/' + encodeURIComponent(state.currentSandbox) + '/policy', {
        policy_raw: $('policyEditor').value,
        actor: 'web-ui',
        force_critical: $('polForceCritical').checked
      });
      renderProofReport(box, res.report, false);
      toast('Policy updated to v' + res.version, 'ok');
      loadPolicy();
      selectSandbox(state.currentSandbox);
    } catch (e) {
      if (e.data && e.data.report) {
        renderProofReport(box, e.data.report, true);
      }
      toast('Policy update rejected: ' + e.message, 'err');
    }
  });

  function renderProofReport(box, report, blocked) {
    box.style.display = 'block';
    var cls = blocked ? 'err' : (report.safe ? 'ok' : 'warn');
    var findings = (report.findings || []).map(function(f) {
      return '<li><span class="pill ' + (f.severity === 'critical' || f.severity === 'high' ? 'err' : 'warn') + '">' +
        escHtml(f.severity) + '</span> <code>' + escHtml(f.code) + '</code> (' + escHtml(f.field) + '): ' + escHtml(f.message) + '</li>';
    }).join('');
    box.innerHTML = '<div><span class="pill ' + cls + '">' + (blocked ? 'BLOCKED BY PROVER' : 'APPLIED') + '</span> ' +
      escHtml(report.summary || '') + '</div>' + (findings ? '<ul style="margin:6px 0 0 18px;padding:0">' + findings + '</ul>' : '');
  }

  // --- Agent Requests ---
  async function loadRequests() {
    if (!state.currentSandbox) return;
    try {
      var filter = $('reqFilter').value;
      var q = filter ? ('?status=' + encodeURIComponent(filter)) : '';
      var res = await api('GET', '/api/sandboxes/' + encodeURIComponent(state.currentSandbox) + '/requests' + q);
      var reqs = res.requests || [];
      var pendingCount = reqs.filter(function(r) { return r.status === 'pending'; }).length;
      if (!filter) updateRequestBadge(pendingCount);
      if (reqs.length === 0) {
        $('requestsBody').innerHTML = '<tr><td colspan="7" style="color:var(--text-muted)">No requests submitted by agents in this sandbox.</td></tr>';
        return;
      }
      $('requestsBody').innerHTML = reqs.map(function(r) {
        var stCls = r.status === 'approved' || r.status === 'fulfilled' ? 'ok' : (r.status === 'denied' ? 'err' : 'warn');
        var actions = '';
        if (r.status === 'pending') {
          actions =
            '<button class="green sm" data-req-act="approve" data-req-id="' + escHtml(r.id) + '">Approve</button> ' +
            '<button class="danger sm" data-req-act="deny" data-req-id="' + escHtml(r.id) + '">Deny</button> ' +
            (r.kind !== 'permission' ? '<button class="sm" data-req-act="fulfill" data-req-id="' + escHtml(r.id) + '">Fulfill</button>' : '');
        } else {
          actions = '<span style="color:var(--text-muted)">' + escHtml(r.handler || '') + '</span>';
        }
        return '<tr>' +
          '<td class="mono">' + escHtml(r.id) + '</td>' +
          '<td><span class="pill purple">' + escHtml(r.kind) + '</span></td>' +
          '<td>' + escHtml(r.agent_name || r.session_id) + '</td>' +
          '<td><strong>' + escHtml(r.title) + '</strong><div style="color:var(--text-dim)">' + escHtml(r.justification || '') + '</div></td>' +
          '<td class="mono">' + escHtml(r.target || '-') + '<div style="color:var(--text-muted)">' + escHtml(r.scope || '') + (r.ttl_seconds ? (' · ' + r.ttl_seconds + 's') : '') + '</div></td>' +
          '<td><span class="pill ' + stCls + '">' + escHtml(r.status) + '</span></td>' +
          '<td>' + actions + '</td>' +
        '</tr>';
      }).join('');
    } catch (e) {}
  }

  $('reqFilter').addEventListener('change', loadRequests);
  $('btnRefreshRequests').addEventListener('click', loadRequests);
  $('requestsBody').addEventListener('click', async function(e) {
    var btn = e.target.closest('button[data-req-act]');
    if (!btn || !state.currentSandbox) return;
    var act = btn.getAttribute('data-req-act');
    var rid = btn.getAttribute('data-req-id');
    try {
      await apiFetch('POST', '/api/sandboxes/' + encodeURIComponent(state.currentSandbox) + '/requests/' + encodeURIComponent(rid) + '/' + act, {
        actor: 'web-ui',
        note: act + 'd via control console'
      });
      toast('Request ' + rid + ' ' + act + 'd', 'ok');
      loadRequests();
      loadPolicy();
      apiFetch('GET', '/api/sandboxes/' + encodeURIComponent(state.currentSandbox)).then(function(sb) {
        state.currentSandboxObj = sb;
        renderSandboxMeta(sb);
        updateRequestBadge(sb.pending_requests || 0);
      }).catch(function() {});
    } catch (err) { toast('Action failed: ' + err.message, 'err'); }
  });

  // --- Agent Bus & Outputs ---
  function renderBusChannels(channels) {
    var set = ['general'];
    (channels || []).forEach(function(ch) {
      if (ch && set.indexOf(ch) === -1) set.push(ch);
    });
    $('busChannels').innerHTML = set.map(function(ch) {
      return '<button type="button" class="bus-chip" data-chan="' + escHtml(ch) + '">#' + escHtml(ch) + '</button>';
    }).join('');
  }

  $('busChannels').addEventListener('click', function(e) {
    var btn = e.target.closest('button[data-chan]');
    if (!btn) return;
    $('busChannel').value = btn.getAttribute('data-chan');
    $('busBody').focus();
  });

  async function loadBusAndOutputs() {
    if (!state.currentSandbox) return;
    try {
      var b = await apiFetch('GET', '/api/sandboxes/' + encodeURIComponent(state.currentSandbox) + '/bus?limit=100');
      renderBusChannels(b.channels || []);
      var msgs = b.messages || [];
      if (msgs.length === 0) {
        $('busMessages').innerHTML = '<div style="padding:14px;color:var(--text-muted)">No internal agent bus traffic yet. Broadcast an instruction above or publish via <code>lockctl bus pub</code>.</div>';
      } else {
        $('busMessages').innerHTML = msgs.map(function(m) {
          var fromHtml = m.from === 'operator'
            ? '<span class="pill warn">operator</span>'
            : '<strong>' + escHtml(m.from) + '</strong>';
          var kindCls = m.kind === 'alert' ? 'err' : (m.kind === 'instruction' ? 'purple' : '');
          var kindHtml = kindCls
            ? '<span class="pill ' + kindCls + '">' + escHtml(m.kind) + '</span>'
            : '<span>' + escHtml(m.kind) + '</span>';
          return '<div class="bus-msg">' +
            '<div class="bus-meta"><span class="pill info">#' + escHtml(m.channel) + '</span>' + fromHtml + kindHtml + '<span>' + new Date(m.timestamp).toLocaleTimeString() + '</span></div>' +
            '<div>' + escHtml(m.body) + '</div>' +
          '</div>';
        }).join('');
      }
      var o = await apiFetch('GET', '/api/sandboxes/' + encodeURIComponent(state.currentSandbox) + '/outputs');
      var outs = o.outputs || [];
      if (outs.length === 0) {
        $('outputsList').innerHTML = '<div style="color:var(--text-muted)">No emitted outputs recorded yet.</div>';
      } else {
        $('outputsList').innerHTML = outs.map(function(item) {
          return '<div class="bus-msg">' +
            '<div class="bus-meta"><span class="pill ok">' + escHtml(item.kind) + '</span><strong>' + escHtml(item.title || item.id) + '</strong><span>' + escHtml(item.agent_name || item.session_id) + '</span></div>' +
            '<pre style="margin:4px 0 0 0;overflow-x:auto;font-size:11px">' + escHtml(JSON.stringify(item.data, null, 2)) + '</pre>' +
          '</div>';
        }).join('');
      }
    } catch (e) {}
  }

  async function postBusBroadcast() {
    if (!state.currentSandbox) {
      toast('Select a sandbox first', 'err');
      return;
    }
    var body = $('busBody').value.trim();
    if (!body) return;
    var channel = $('busChannel').value.trim() || 'general';
    var kind = $('busKind').value || 'instruction';
    try {
      await apiFetch('POST', '/api/sandboxes/' + encodeURIComponent(state.currentSandbox) + '/bus', {
        channel: channel,
        from: 'operator',
        kind: kind,
        body: body
      });
      $('busBody').value = '';
      toast('Broadcast posted to #' + channel, 'ok');
      loadBusAndOutputs();
    } catch (e) { toast('Bus post failed: ' + e.message, 'err'); }
  }

  $('btnBusRefresh').addEventListener('click', loadBusAndOutputs);
  $('btnBusPost').addEventListener('click', postBusBroadcast);
  $('busBody').addEventListener('keydown', function(e) {
    if (e.key === 'Enter') {
      e.preventDefault();
      postBusBroadcast();
    }
  });

  // --- Live Audit Log SSE ---
  function startAuditStream() {
    if (state.auditSource) {
      try { state.auditSource.close(); } catch (e) {}
    }
    var es = new EventSource('/api/audit/stream');
    state.auditSource = es;
    es.addEventListener('init', function(e) {
      try {
        var d = JSON.parse(e.data);
        state.auditRows = (d.events || []).slice(-200);
        renderAudit();
      } catch (err) {}
    });
    es.addEventListener('audit', function(e) {
      try {
        var ev = JSON.parse(e.data);
        state.auditRows.push(ev);
        if (state.auditRows.length > 300) state.auditRows.shift();
        renderAudit();
      } catch (err) {}
    });
    es.onerror = function() {
      $('auditStreamPill').className = 'pill warn';
      $('auditStreamPill').innerHTML = '<span class="dot"></span> Reconnecting...';
    };
    es.onopen = function() {
      $('auditStreamPill').className = 'pill ok';
      $('auditStreamPill').innerHTML = '<span class="dot"></span> SSE Live';
    };
  }

  function renderAudit() {
    var rows = state.auditRows.slice().reverse();
    $('auditBody').innerHTML = rows.map(function(ev) {
      var cls = ev.decision === 'allow' ? 'ok' : (ev.decision === 'deny' ? 'err' : (ev.decision === 'policy_update' ? 'info' : 'warn'));
      return '<tr>' +
        '<td class="mono">' + new Date(ev.timestamp).toLocaleTimeString() + '</td>' +
        '<td class="mono">' + escHtml(ev.sandbox_id || '-') + '</td>' +
        '<td>' + escHtml(ev.actor || '-') + '</td>' +
        '<td class="mono">' + escHtml(ev.action) + '</td>' +
        '<td class="mono">' + escHtml(ev.target || '-') + '</td>' +
        '<td><span class="pill ' + cls + '">' + escHtml(ev.decision) + '</span></td>' +
        '<td>' + escHtml(ev.reason || '') + '</td>' +
      '</tr>';
    }).join('');
  }

  $('btnClearAuditView').addEventListener('click', function() {
    state.auditRows = [];
    renderAudit();
  });

  // --- External Plugins ---
  async function loadPlugins() {
    try {
      var res = await api('GET', '/api/plugins');
      var list = res.plugins || [];
      if (list.length === 0) {
        $('pluginsBody').innerHTML = '<tr><td colspan="7" style="color:var(--text-muted)">No external plugins registered.</td></tr>';
        return;
      }
      $('pluginsBody').innerHTML = list.map(function(p) {
        var tools = (p.tools || []).map(function(t) { return t.name; }).join(', ');
        var handles = (p.handles_requests || []).join(', ');
        return '<tr>' +
          '<td class="mono"><strong>' + escHtml(p.id) + '</strong><div>' + escHtml(p.name) + '</div></td>' +
          '<td><span class="pill info">' + escHtml(p.kind) + '</span></td>' +
          '<td class="mono">' + escHtml(p.endpoint) + '</td>' +
          '<td>' + escHtml(handles || '-') + '</td>' +
          '<td class="mono">' + escHtml(tools || '-') + '</td>' +
          '<td><span class="pill ' + (p.enabled ? 'ok' : '') + '">' + (p.enabled ? 'enabled' : 'disabled') + '</span></td>' +
          '<td><button class="danger sm" data-unreg="' + escHtml(p.id) + '">Remove</button></td>' +
        '</tr>';
      }).join('');
    } catch (e) {}
  }

  $('btnRegisterPlugin').addEventListener('click', async function() {
    var id = $('plugID').value.trim();
    var endpoint = $('plugEndpoint').value.trim();
    if (!id || !endpoint) { toast('Plugin ID and endpoint are required', 'err'); return; }
    var handles = $('plugHandles').value.split(',').map(function(s) { return s.trim(); }).filter(Boolean);
    var tools = $('plugTools').value.split(',').map(function(s) { return s.trim(); }).filter(Boolean).map(function(n) {
      return { name: n, description: 'External plugin tool ' + n };
    });
    try {
      await api('POST', '/api/plugins', {
        id: id,
        name: $('plugName').value.trim() || id,
        kind: $('plugKind').value,
        endpoint: endpoint,
        handles_requests: handles,
        tools: tools,
        enabled: true
      });
      $('plugID').value = '';
      $('plugName').value = '';
      $('plugEndpoint').value = '';
      $('plugTools').value = '';
      toast('Registered plugin ' + id, 'ok');
      loadPlugins();
      loadHealth();
    } catch (e) { toast('Register plugin failed: ' + e.message, 'err'); }
  });

  $('pluginsBody').addEventListener('click', async function(e) {
    var btn = e.target.closest('button[data-unreg]');
    if (!btn) return;
    var pid = btn.getAttribute('data-unreg');
    try {
      await api('DELETE', '/api/plugins/' + encodeURIComponent(pid));
      toast('Removed plugin ' + pid, 'ok');
      loadPlugins();
      loadHealth();
    } catch (err) { toast('Remove failed: ' + err.message, 'err'); }
  });

  // --- Bootstrap & Periodic Refresh ---
  async function bootstrapAuthenticatedData() {
    await loadHealth();
    if (state.authRequired && !state.authUnlocked) return;
    await loadSandboxes();
    await loadPlugins();
    startAuditStream();
  }

  async function initApp() {
    if (state.apiToken) {
      try {
        var authRes = await exchangeAuthSession(state.apiToken);
        state.authRequired = !!authRes.auth_required;
        state.authUnlocked = true;
      } catch (e) {
        if (e.status === 401) {
          state.apiToken = '';
          sessionStorage.removeItem(AUTH_STORAGE_KEY);
        }
      }
    }
    var ok = await loadHealth();
    if (ok) {
      await loadSandboxes();
      await loadPlugins();
      startAuditStream();
    }
  }

  initApp();
  setInterval(function() {
    if (state.authRequired && !state.authUnlocked) return;
    loadHealth();
    if (state.currentSandbox) {
      apiFetch('GET', '/api/sandboxes/' + encodeURIComponent(state.currentSandbox)).then(function(sb) {
        state.currentSandboxObj = sb;
        renderSandboxMeta(sb);
        updateRequestBadge(sb.pending_requests || 0);
        renderCheckpointsPanel(sb);
        syncSessionCards(state.currentSandbox, sb.sessions || []);
      }).catch(function() {});
      var diffPanel = $('tab-diff');
      if (diffPanel && diffPanel.classList.contains('active')) {
        loadDiff();
      }
    }
  }, 5000);
})();
</script>
</body>
</html>
`
