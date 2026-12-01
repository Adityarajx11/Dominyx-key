'use strict';
// ─────────────────────────────────────────────────────────────
//  DOMINYX Key Server — by OBSIDIAN
//  Node.js + Express + better-sqlite3
//  Features: device limit, bulk gen, HWID ban, analytics, CSV
// ─────────────────────────────────────────────────────────────

const express  = require('express');
const Database = require('better-sqlite3');
const crypto   = require('crypto');

const PORT         = process.env.PORT         || 3000;
const ADMIN_SECRET = process.env.ADMIN_SECRET || 'changeme_obsidian';
const DB_PATH      = process.env.DB_PATH      || './dominyx.db';

const app = express();
app.use(express.json());
app.use(express.urlencoded({ extended: true }));

// ── database ──────────────────────────────────────────────────
const db = new Database(DB_PATH);
db.pragma('journal_mode = WAL');
db.exec(`
  CREATE TABLE IF NOT EXISTS keys (
    key          TEXT PRIMARY KEY,
    username     TEXT NOT NULL,
    seller       TEXT NOT NULL DEFAULT 'OBSIDIAN',
    days         INTEGER NOT NULL DEFAULT 30,
    device_limit INTEGER NOT NULL DEFAULT 1,
    note         TEXT DEFAULT '',
    created_at   INTEGER NOT NULL,
    expires_at   INTEGER NOT NULL,
    active       INTEGER NOT NULL DEFAULT 1
  );
  CREATE TABLE IF NOT EXISTS key_devices (
    id        INTEGER PRIMARY KEY AUTOINCREMENT,
    key       TEXT NOT NULL,
    hwid      TEXT NOT NULL,
    model     TEXT DEFAULT '',
    bound_at  INTEGER NOT NULL,
    UNIQUE(key, hwid)
  );
  CREATE TABLE IF NOT EXISTS banned_hwid (
    hwid      TEXT PRIMARY KEY,
    reason    TEXT DEFAULT '',
    banned_at INTEGER NOT NULL
  );
  CREATE TABLE IF NOT EXISTS logs (
    id      INTEGER PRIMARY KEY AUTOINCREMENT,
    ts      INTEGER NOT NULL,
    key     TEXT,
    hwid    TEXT,
    model   TEXT,
    ip      TEXT,
    result  TEXT
  );
`);

// ── helpers ───────────────────────────────────────────────────
const now = () => Math.floor(Date.now() / 1000);

function genKey() {
  const C = 'ABCDEFGHJKLMNPQRSTUVWXYZ23456789';
  const seg = () => Array.from({length:4}, () => C[crypto.randomInt(C.length)]).join('');
  return `DNX-${seg()}-${seg()}-${seg()}`;
}

function log(key, hwid, model, ip, result) {
  db.prepare('INSERT INTO logs (ts,key,hwid,model,ip,result) VALUES (?,?,?,?,?,?)')
    .run(now(), key||'', hwid||'', model||'', ip||'', result||'');
}

function getStats() {
  const total   = db.prepare('SELECT COUNT(*) as c FROM keys').get().c;
  const active  = db.prepare('SELECT COUNT(*) as c FROM keys WHERE active=1 AND expires_at>?').get(now()).c;
  const expired = db.prepare('SELECT COUNT(*) as c FROM keys WHERE active=1 AND expires_at<=?').get(now()).c;
  const revoked = db.prepare('SELECT COUNT(*) as c FROM keys WHERE active=0').get().c;
  const devices = db.prepare('SELECT COUNT(*) as c FROM key_devices').get().c;
  const banned  = db.prepare('SELECT COUNT(*) as c FROM banned_hwid').get().c;
  const logs_today = db.prepare('SELECT COUNT(*) as c FROM logs WHERE ts>?').get(now()-86400).c;
  return { total, active, expired, revoked, devices, banned, logs_today };
}

// ── auth ─────────────────────────────────────────────────────
const authAdmin = (req, res, next) => {
  const s = req.query.secret || req.body?.secret;
  if (s !== ADMIN_SECRET) return res.status(403).json({ error: 'forbidden' });
  next();
};

// ─────────────────────────────────────────────────────────────
//  PUBLIC: /validate
// ─────────────────────────────────────────────────────────────
app.get('/validate', (req, res) => {
  const { key, hwid, model } = req.query;
  const ip = req.headers['x-forwarded-for'] || req.socket.remoteAddress;

  if (!key || !hwid) {
    log(key, hwid, model, ip, 'missing_params');
    return res.json({ status: 'invalid', reason: 'missing_params' });
  }

  // HWID ban check
  const ban = db.prepare('SELECT reason FROM banned_hwid WHERE hwid=?').get(hwid);
  if (ban) {
    log(key, hwid, model, ip, 'hwid_banned');
    return res.json({ status: 'invalid', reason: 'hwid_banned' });
  }

  const row = db.prepare('SELECT * FROM keys WHERE key=?').get(key);
  if (!row) {
    log(key, hwid, model, ip, 'not_found');
    return res.json({ status: 'invalid', reason: 'key_not_found' });
  }
  if (!row.active) {
    log(key, hwid, model, ip, 'revoked');
    return res.json({ status: 'invalid', reason: 'key_revoked' });
  }
  if (now() > row.expires_at) {
    log(key, hwid, model, ip, 'expired');
    return res.json({ status: 'expired' });
  }

  // Device binding
  const existingDevice = db.prepare('SELECT * FROM key_devices WHERE key=? AND hwid=?').get(key, hwid);
  if (!existingDevice) {
    const deviceCount = db.prepare('SELECT COUNT(*) as c FROM key_devices WHERE key=?').get(key).c;
    if (deviceCount >= row.device_limit) {
      log(key, hwid, model, ip, 'device_limit_reached');
      return res.json({ status: 'invalid', reason: 'device_limit_reached', limit: row.device_limit });
    }
    db.prepare('INSERT OR IGNORE INTO key_devices (key,hwid,model,bound_at) VALUES (?,?,?,?)')
      .run(key, hwid, model||'', now());
  }

  const days_left = Math.max(0, Math.ceil((row.expires_at - now()) / 86400));
  log(key, hwid, model, ip, 'ok');
  return res.json({
    status:       'ok',
    username:     row.username,
    seller:       row.seller,
    expiry:       new Date(row.expires_at * 1000).toISOString().split('T')[0],
    days:         days_left,
    device_limit: row.device_limit
  });
});

// ─────────────────────────────────────────────────────────────
//  ADMIN API
// ─────────────────────────────────────────────────────────────

// Generate single key
app.get('/admin/gen', authAdmin, (req, res) => {
  const days         = Math.min(Math.max(parseInt(req.query.days)||30, 1), 3650);
  const username     = (req.query.username||'User').slice(0,32);
  const seller       = (req.query.seller||'OBSIDIAN').slice(0,32);
  const device_limit = Math.min(Math.max(parseInt(req.query.device_limit)||1, 1), 10);
  const note         = (req.query.note||'').slice(0,128);
  const key = genKey();
  const created = now();
  const expires = created + days*86400;
  db.prepare('INSERT INTO keys (key,username,seller,days,device_limit,note,created_at,expires_at) VALUES (?,?,?,?,?,?,?,?)')
    .run(key, username, seller, days, device_limit, note, created, expires);
  return res.json({ key, username, seller, days, device_limit, note,
    expires: new Date(expires*1000).toISOString().split('T')[0] });
});

// Bulk generate
app.get('/admin/bulk_gen', authAdmin, (req, res) => {
  const count        = Math.min(Math.max(parseInt(req.query.count)||5, 1), 100);
  const days         = Math.min(Math.max(parseInt(req.query.days)||30, 1), 3650);
  const seller       = (req.query.seller||'OBSIDIAN').slice(0,32);
  const device_limit = Math.min(Math.max(parseInt(req.query.device_limit)||1, 1), 10);
  const note         = (req.query.note||'').slice(0,128);
  const created = now();
  const expires = created + days*86400;
  const keys = [];
  const insert = db.prepare('INSERT INTO keys (key,username,seller,days,device_limit,note,created_at,expires_at) VALUES (?,?,?,?,?,?,?,?)');
  const bulkInsert = db.transaction(() => {
    for (let i = 0; i < count; i++) {
      const key = genKey();
      insert.run(key, `User${i+1}`, seller, days, device_limit, note, created, expires);
      keys.push(key);
    }
  });
  bulkInsert();
  return res.json({ generated: count, keys, seller, days, device_limit,
    expires: new Date(expires*1000).toISOString().split('T')[0] });
});

// List all keys
app.get('/admin/list', authAdmin, (req, res) => {
  const search = req.query.search || '';
  let rows;
  if (search) {
    rows = db.prepare(`SELECT k.*, 
      (SELECT COUNT(*) FROM key_devices d WHERE d.key=k.key) as device_count
      FROM keys k WHERE k.key LIKE ? OR k.username LIKE ? OR k.seller LIKE ?
      ORDER BY k.expires_at DESC`)
      .all(`%${search}%`, `%${search}%`, `%${search}%`);
  } else {
    rows = db.prepare(`SELECT k.*, 
      (SELECT COUNT(*) FROM key_devices d WHERE d.key=k.key) as device_count
      FROM keys k ORDER BY k.created_at DESC`)
      .all();
  }
  return res.json(rows.map(r => ({
    ...r,
    status:   !r.active ? 'revoked' : now() > r.expires_at ? 'expired' : 'active',
    days_left: Math.max(0, Math.ceil((r.expires_at - now()) / 86400)),
    expires:  new Date(r.expires_at*1000).toISOString().split('T')[0]
  })));
});

// Get devices for a key
app.get('/admin/devices', authAdmin, (req, res) => {
  const { key } = req.query;
  if (!key) return res.json({ error: 'missing key' });
  const devices = db.prepare('SELECT * FROM key_devices WHERE key=? ORDER BY bound_at DESC').all(key);
  return res.json(devices.map(d => ({
    ...d,
    bound_date: new Date(d.bound_at*1000).toISOString().split('T')[0]
  })));
});

// Remove specific device from key
app.get('/admin/remove_device', authAdmin, (req, res) => {
  const { key, hwid } = req.query;
  if (!key || !hwid) return res.json({ error: 'missing params' });
  db.prepare('DELETE FROM key_devices WHERE key=? AND hwid=?').run(key, hwid);
  return res.json({ status: 'device_removed', key, hwid });
});

// Reset all devices for a key
app.get('/admin/reset_hwid', authAdmin, (req, res) => {
  const { key } = req.query;
  if (!key) return res.json({ error: 'missing key' });
  db.prepare('DELETE FROM key_devices WHERE key=?').run(key);
  return res.json({ status: 'hwid_reset', key });
});

// Revoke key
app.get('/admin/revoke', authAdmin, (req, res) => {
  const { key } = req.query;
  if (!key) return res.json({ error: 'missing key' });
  db.prepare('UPDATE keys SET active=0 WHERE key=?').run(key);
  return res.json({ status: 'revoked', key });
});

// Unrevoke key
app.get('/admin/unrevoke', authAdmin, (req, res) => {
  const { key } = req.query;
  if (!key) return res.json({ error: 'missing key' });
  db.prepare('UPDATE keys SET active=1 WHERE key=?').run(key);
  return res.json({ status: 'activated', key });
});

// Update device limit
app.get('/admin/set_limit', authAdmin, (req, res) => {
  const { key, limit } = req.query;
  if (!key || !limit) return res.json({ error: 'missing params' });
  const lim = Math.min(Math.max(parseInt(limit)||1, 1), 10);
  db.prepare('UPDATE keys SET device_limit=? WHERE key=?').run(lim, key);
  return res.json({ status: 'limit_updated', key, device_limit: lim });
});

// Ban HWID
app.get('/admin/ban_hwid', authAdmin, (req, res) => {
  const { hwid, reason } = req.query;
  if (!hwid) return res.json({ error: 'missing hwid' });
  db.prepare('INSERT OR REPLACE INTO banned_hwid (hwid,reason,banned_at) VALUES (?,?,?)')
    .run(hwid, reason||'', now());
  return res.json({ status: 'hwid_banned', hwid });
});

// Unban HWID
app.get('/admin/unban_hwid', authAdmin, (req, res) => {
  const { hwid } = req.query;
  if (!hwid) return res.json({ error: 'missing hwid' });
  db.prepare('DELETE FROM banned_hwid WHERE hwid=?').run(hwid);
  return res.json({ status: 'hwid_unbanned', hwid });
});

// List banned HWIDs
app.get('/admin/banned_list', authAdmin, (req, res) => {
  const rows = db.prepare('SELECT * FROM banned_hwid ORDER BY banned_at DESC').all();
  return res.json(rows.map(r => ({
    ...r,
    banned_date: new Date(r.banned_at*1000).toISOString().split('T')[0]
  })));
});

// Logs
app.get('/admin/logs', authAdmin, (req, res) => {
  const rows = db.prepare('SELECT * FROM logs ORDER BY ts DESC LIMIT 300').all();
  return res.json(rows.map(r => ({ ...r, time: new Date(r.ts*1000).toISOString().replace('T',' ').replace('Z','') })));
});

// Stats
app.get('/admin/stats', authAdmin, (req, res) => res.json(getStats()));

// CSV export
app.get('/admin/export_csv', authAdmin, (req, res) => {
  const rows = db.prepare(`SELECT k.key, k.username, k.seller, k.days, k.device_limit,
    k.note, k.active, k.expires_at,
    (SELECT COUNT(*) FROM key_devices d WHERE d.key=k.key) as devices_bound
    FROM keys k ORDER BY k.created_at DESC`).all();
  let csv = 'Key,Username,Seller,Days,Device Limit,Devices Bound,Status,Expires,Note\n';
  for (const r of rows) {
    const status = !r.active ? 'revoked' : now() > r.expires_at ? 'expired' : 'active';
    const expires = new Date(r.expires_at*1000).toISOString().split('T')[0];
    csv += `${r.key},${r.username},${r.seller},${r.days},${r.device_limit},${r.devices_bound},${status},${expires},"${r.note}"\n`;
  }
  res.setHeader('Content-Type', 'text/csv');
  res.setHeader('Content-Disposition', 'attachment; filename="dominyx_keys.csv"');
  return res.send(csv);
});

// ─────────────────────────────────────────────────────────────
//  ADMIN DASHBOARD
// ─────────────────────────────────────────────────────────────
app.get('/admin', authAdmin, (req, res) => {
  const S = req.query.secret;
  res.setHeader('Content-Type', 'text/html');
  res.send(`<!DOCTYPE html>
<html lang="en">
<head>
<meta charset="UTF-8">
<meta name="viewport" content="width=device-width,initial-scale=1">
<title>DOMINYX — Key Panel</title>
<style>
*{box-sizing:border-box;margin:0;padding:0}
:root{
  --bg:#07090e;--surface:#0d1117;--surface2:#161b22;--border:#1a2332;
  --green:#39ff8a;--green-d:#0e2a1a;--green-b:#1a4a2a;
  --yellow:#ffc040;--red:#ff6a6a;--blue:#6ab0ff;--purple:#b06aff;
  --text:#c9d1d9;--dim:#666;--dim2:#444;
}
body{background:var(--bg);color:var(--text);font-family:'Courier New',monospace;font-size:12px;min-height:100vh}
header{background:var(--surface);border-bottom:1px solid var(--border);padding:14px 22px;display:flex;align-items:center;justify-content:space-between}
header h1{color:var(--green);font-size:1.3rem;letter-spacing:.2em}
header span{color:var(--dim);font-size:.7rem}
.wrap{max-width:1300px;margin:0 auto;padding:18px 14px}
.stats{display:grid;grid-template-columns:repeat(auto-fit,minmax(140px,1fr));gap:10px;margin-bottom:18px}
.stat{background:var(--surface);border:1px solid var(--border);border-radius:6px;padding:14px;text-align:center}
.stat-val{font-size:1.6rem;font-weight:bold;color:var(--green);letter-spacing:.05em}
.stat-val.red{color:var(--red)}.stat-val.yel{color:var(--yellow)}.stat-val.blue{color:var(--blue)}.stat-val.purple{color:var(--purple)}
.stat-label{color:var(--dim);font-size:.65rem;text-transform:uppercase;letter-spacing:.08em;margin-top:4px}
.tabs{display:flex;gap:0;margin-bottom:16px;border-bottom:1px solid var(--border);overflow-x:auto}
.tab{padding:9px 18px;cursor:pointer;color:var(--dim);font-size:.75rem;letter-spacing:.08em;border-bottom:2px solid transparent;margin-bottom:-1px;white-space:nowrap;transition:color .15s}
.tab.on{color:var(--green);border-bottom-color:var(--green)}
.tab:hover:not(.on){color:var(--text)}
.pane{display:none}.pane.on{display:block}
.card{background:var(--surface);border:1px solid var(--border);border-radius:6px;padding:16px;margin-bottom:14px}
.card h2{color:var(--green);font-size:.72rem;letter-spacing:.12em;text-transform:uppercase;margin-bottom:12px;border-bottom:1px solid var(--border);padding-bottom:7px}
.row{display:flex;gap:8px;flex-wrap:wrap;align-items:flex-end}
.fg{display:flex;flex-direction:column;gap:3px;flex:1;min-width:90px}
label{color:var(--dim);font-size:.62rem;letter-spacing:.06em;text-transform:uppercase}
input,select{background:var(--surface2);border:1px solid #21262d;color:var(--text);padding:7px 9px;border-radius:4px;font-family:inherit;font-size:.8rem;width:100%;transition:border .15s}
input:focus,select:focus{outline:none;border-color:var(--green)}
.btn{padding:7px 14px;border-radius:4px;cursor:pointer;font-family:inherit;font-size:.75rem;border:1px solid;white-space:nowrap;transition:background .15s}
.btn.g{background:var(--green-d);color:var(--green);border-color:var(--green-b)}.btn.g:hover{background:var(--green-b)}
.btn.r{background:#2a0e0e;color:var(--red);border-color:#4a1a1a}.btn.r:hover{background:#4a1a1a}
.btn.y{background:#2a2200;color:var(--yellow);border-color:#4a3a00}.btn.y:hover{background:#4a3a00}
.btn.b{background:#0e1a2a;color:var(--blue);border-color:#1a3a5a}.btn.b:hover{background:#1a3a5a}
.btn.p{background:#1a0e2a;color:var(--purple);border-color:#3a1a5a}.btn.p:hover{background:#3a1a5a}
.out{background:#050709;border:1px solid var(--border);border-radius:4px;padding:10px;margin-top:10px;font-size:.72rem;color:var(--green);display:none;white-space:pre-wrap;word-break:break-all;max-height:180px;overflow:auto}
.search-bar{display:flex;gap:8px;margin-bottom:12px}
.search-bar input{flex:1}
table{width:100%;border-collapse:collapse;font-size:.7rem}
th{color:var(--dim);text-align:left;padding:5px 7px;border-bottom:1px solid var(--border);font-weight:400;text-transform:uppercase;letter-spacing:.05em;white-space:nowrap}
td{padding:6px 7px;border-bottom:1px solid var(--surface2);vertical-align:middle}
tr:hover td{background:var(--surface2)}
.badge{padding:2px 6px;border-radius:3px;font-size:.62rem;text-transform:uppercase}
.b-active{background:var(--green-d);color:var(--green)}
.b-expired{background:#2a1e00;color:var(--yellow)}
.b-revoked{background:#2a0e0e;color:var(--red)}
.key-t{color:var(--green);font-size:.68rem;cursor:pointer}
.key-t:hover{text-decoration:underline}
.dim-t{color:var(--dim2);font-style:italic}
.acts{display:flex;gap:3px;flex-wrap:nowrap}
.modal{display:none;position:fixed;inset:0;background:#000a;z-index:100;align-items:center;justify-content:center}
.modal.show{display:flex}
.modal-box{background:var(--surface);border:1px solid var(--border);border-radius:8px;padding:22px;width:90%;max-width:520px;max-height:80vh;overflow-y:auto}
.modal-box h3{color:var(--green);font-size:.85rem;margin-bottom:14px;letter-spacing:.1em}
.modal-close{float:right;cursor:pointer;color:var(--dim);font-size:1rem}
.modal-close:hover{color:var(--red)}
.bulk-keys{background:var(--surface2);border:1px solid var(--border);border-radius:4px;padding:10px;font-size:.7rem;color:var(--green);max-height:200px;overflow:auto;white-space:pre-wrap;word-break:break-all;margin-top:10px}
.copy-btn{margin-top:6px}
.bar{height:4px;background:var(--surface2);border-radius:2px;overflow:hidden;margin-top:4px}
.bar-fill{height:100%;background:var(--green);border-radius:2px;transition:width .3s}
.log-ok{color:var(--green)}.log-err{color:var(--red)}.log-warn{color:var(--yellow)}
</style>
</head>
<body>
<header>
  <h1>DOMINYX</h1>
  <div style="text-align:right">
    <div style="color:var(--green);font-size:.75rem">Key Management Dashboard</div>
    <span>by OBSIDIAN</span>
  </div>
</header>
<div class="wrap">

<div class="stats" id="stats_grid">
  <div class="stat"><div class="stat-val" id="s_total">—</div><div class="stat-label">Total Keys</div></div>
  <div class="stat"><div class="stat-val" id="s_active">—</div><div class="stat-label">Active</div></div>
  <div class="stat"><div class="stat-val yel" id="s_expired">—</div><div class="stat-label">Expired</div></div>
  <div class="stat"><div class="stat-val red" id="s_revoked">—</div><div class="stat-label">Revoked</div></div>
  <div class="stat"><div class="stat-val blue" id="s_devices">—</div><div class="stat-label">Devices Bound</div></div>
  <div class="stat"><div class="stat-val purple" id="s_banned">—</div><div class="stat-label">Banned HWIDs</div></div>
  <div class="stat"><div class="stat-val" id="s_today">—</div><div class="stat-label">Logins Today</div></div>
</div>

<div class="tabs">
  <div class="tab on" onclick="tab('keys')">🔑 Keys</div>
  <div class="tab" onclick="tab('gen')">➕ Generate</div>
  <div class="tab" onclick="tab('bulk')">📦 Bulk Gen</div>
  <div class="tab" onclick="tab('manage')">⚙️ Manage</div>
  <div class="tab" onclick="tab('ban')">🚫 HWID Ban</div>
  <div class="tab" onclick="tab('logs')">📋 Logs</div>
</div>

<!-- KEYS TAB -->
<div id="pane_keys" class="pane on">
  <div class="card">
    <h2>All Keys</h2>
    <div class="search-bar">
      <input id="search_input" placeholder="Search key, username, seller..." oninput="filterKeys()">
      <button class="btn g" onclick="loadKeys()">↻ Refresh</button>
      <button class="btn b" onclick="exportCSV()">↓ CSV</button>
    </div>
    <div style="overflow-x:auto">
    <table>
      <thead><tr>
        <th>Key</th><th>User</th><th>Seller</th><th>Status</th>
        <th>Devices</th><th>Days</th><th>Expires</th><th>Note</th><th>Actions</th>
      </tr></thead>
      <tbody id="ktb"><tr><td colspan="9" style="color:var(--dim2);text-align:center;padding:20px">Click Refresh</td></tr></tbody>
    </table>
    </div>
  </div>
</div>

<!-- GENERATE TAB -->
<div id="pane_gen" class="pane">
  <div class="card">
    <h2>Generate Single Key</h2>
    <div class="row">
      <div class="fg"><label>Username</label><input id="g_u" value="User" placeholder="Username"></div>
      <div class="fg"><label>Seller</label><input id="g_s" value="OBSIDIAN"></div>
      <div class="fg" style="max-width:80px"><label>Days</label><input id="g_d" type="number" value="30" min="1" max="3650"></div>
      <div class="fg" style="max-width:100px"><label>Device Limit</label><input id="g_l" type="number" value="1" min="1" max="10"></div>
      <div class="fg"><label>Note (optional)</label><input id="g_n" placeholder="e.g. VIP customer"></div>
      <button class="btn g" onclick="genKey()">Generate</button>
    </div>
    <div class="out" id="gen_out"></div>
  </div>
</div>

<!-- BULK TAB -->
<div id="pane_bulk" class="pane">
  <div class="card">
    <h2>Bulk Generate Keys</h2>
    <div class="row">
      <div class="fg" style="max-width:90px"><label>Count</label><input id="b_c" type="number" value="10" min="1" max="100"></div>
      <div class="fg"><label>Seller</label><input id="b_s" value="OBSIDIAN"></div>
      <div class="fg" style="max-width:80px"><label>Days</label><input id="b_d" type="number" value="30" min="1" max="3650"></div>
      <div class="fg" style="max-width:100px"><label>Device Limit</label><input id="b_l" type="number" value="1" min="1" max="10"></div>
      <div class="fg"><label>Note</label><input id="b_n" placeholder="Batch note"></div>
      <button class="btn g" onclick="bulkGen()">Generate All</button>
    </div>
    <div id="bulk_result" style="display:none">
      <div class="bulk-keys" id="bulk_keys_txt"></div>
      <button class="btn b copy-btn" onclick="copyBulk()">Copy All Keys</button>
    </div>
  </div>
</div>

<!-- MANAGE TAB -->
<div id="pane_manage" class="pane">
  <div class="card">
    <h2>Key Management</h2>
    <div class="row">
      <div class="fg"><label>Key</label><input id="m_key" placeholder="DNX-XXXX-XXXX-XXXX"></div>
      <button class="btn r" onclick="doRevoke()">Revoke</button>
      <button class="btn g" onclick="doUnrevoke()">Activate</button>
      <button class="btn y" onclick="doReset()">Reset Devices</button>
    </div>
    <div class="row" style="margin-top:10px">
      <div class="fg" style="max-width:150px"><label>New Device Limit</label><input id="m_limit" type="number" value="1" min="1" max="10"></div>
      <button class="btn b" onclick="setLimit()">Set Limit</button>
    </div>
    <div class="out" id="manage_out"></div>
  </div>
  <div class="card" id="devices_card" style="display:none">
    <h2 id="devices_title">Devices</h2>
    <div style="overflow-x:auto">
    <table>
      <thead><tr><th>HWID</th><th>Model</th><th>Bound Date</th><th>Actions</th></tr></thead>
      <tbody id="devices_tb"></tbody>
    </table>
    </div>
  </div>
</div>

<!-- BAN TAB -->
<div id="pane_ban" class="pane">
  <div class="card">
    <h2>Ban HWID</h2>
    <div class="row">
      <div class="fg"><label>HWID</label><input id="ban_hwid" placeholder="DNX-XXXX-XXXX-XXXX"></div>
      <div class="fg"><label>Reason</label><input id="ban_reason" placeholder="Chargeback / abuse / etc"></div>
      <button class="btn r" onclick="banHWID()">Ban</button>
      <button class="btn g" onclick="unbanHWID()">Unban</button>
    </div>
    <div class="out" id="ban_out"></div>
  </div>
  <div class="card">
    <h2>Banned HWIDs</h2>
    <button class="btn r" style="margin-bottom:10px" onclick="loadBanned()">↻ Refresh</button>
    <div style="overflow-x:auto">
    <table>
      <thead><tr><th>HWID</th><th>Reason</th><th>Banned Date</th><th>Actions</th></tr></thead>
      <tbody id="ban_tb"><tr><td colspan="4" style="color:var(--dim2);text-align:center;padding:16px">Click Refresh</td></tr></tbody>
    </table>
    </div>
  </div>
</div>

<!-- LOGS TAB -->
<div id="pane_logs" class="pane">
  <div class="card">
    <h2>Validation Logs (Last 300)</h2>
    <button class="btn g" style="margin-bottom:10px" onclick="loadLogs()">↻ Refresh</button>
    <div style="overflow-x:auto">
    <table>
      <thead><tr><th>Time</th><th>Key</th><th>HWID</th><th>Model</th><th>IP</th><th>Result</th></tr></thead>
      <tbody id="ltb"><tr><td colspan="6" style="color:var(--dim2);text-align:center;padding:16px">Click Refresh</td></tr></tbody>
    </table>
    </div>
  </div>
</div>

</div>

<!-- Device modal -->
<div class="modal" id="dev_modal">
  <div class="modal-box">
    <span class="modal-close" onclick="closeModal()">✕</span>
    <h3 id="dev_modal_title">Devices</h3>
    <div style="overflow-x:auto;margin-top:10px">
    <table>
      <thead><tr><th>HWID</th><th>Model</th><th>Bound</th><th>Act</th></tr></thead>
      <tbody id="dev_modal_tb"></tbody>
    </table>
    </div>
  </div>
</div>

<script>
const S='${S}';
const q=async(u,m='GET',b)=>{
  try{
    const r=await fetch(u,m==='POST'?{method:'POST',headers:{'Content-Type':'application/json'},body:JSON.stringify(b)}:{});
    return await r.json();
  }catch(e){return{error:String(e)};}
};

function tab(name){
  const names=['keys','gen','bulk','manage','ban','logs'];
  document.querySelectorAll('.tab').forEach((t,i)=>{
    t.classList.toggle('on',names[i]===name);
    document.getElementById('pane_'+names[i]).classList.toggle('on',names[i]===name);
  });
}

async function loadStats(){
  const s=await q('/admin/stats?secret='+S);
  if(s.error)return;
  document.getElementById('s_total').textContent=s.total;
  document.getElementById('s_active').textContent=s.active;
  document.getElementById('s_expired').textContent=s.expired;
  document.getElementById('s_revoked').textContent=s.revoked;
  document.getElementById('s_devices').textContent=s.devices;
  document.getElementById('s_banned').textContent=s.banned;
  document.getElementById('s_today').textContent=s.logs_today;
}

let allKeys=[];
async function loadKeys(){
  const rows=await q('/admin/list?secret='+S);
  if(!Array.isArray(rows)){return;}
  allKeys=rows;
  renderKeys(rows);
  loadStats();
}

function filterKeys(){
  const v=document.getElementById('search_input').value.toLowerCase();
  renderKeys(v?allKeys.filter(r=>
    r.key.toLowerCase().includes(v)||
    r.username.toLowerCase().includes(v)||
    r.seller.toLowerCase().includes(v)
  ):allKeys);
}

function renderKeys(rows){
  const tb=document.getElementById('ktb');
  if(!rows.length){tb.innerHTML='<tr><td colspan="9" style="color:var(--dim2);text-align:center;padding:20px">No keys</td></tr>';return;}
  tb.innerHTML=rows.map(r=>{
    const devBar=\`<div style="font-size:.65rem;color:var(--dim)">\${r.device_count}/\${r.device_limit}</div>
    <div class="bar"><div class="bar-fill" style="width:\${Math.min(100,r.device_count/r.device_limit*100)}%"></div></div>\`;
    return \`<tr>
      <td><span class="key-t" onclick="showDevices('\${r.key}')">\${r.key}</span></td>
      <td>\${r.username}</td>
      <td>\${r.seller}</td>
      <td><span class="badge b-\${r.status}">\${r.status}</span></td>
      <td>\${devBar}</td>
      <td>\${r.days_left}d</td>
      <td>\${r.expires}</td>
      <td class="\${r.note?'':'dim-t'}">\${r.note||'—'}</td>
      <td class="acts">
        <button class="btn r" title="Revoke" onclick="qRevoke('\${r.key}')">✕</button>
        <button class="btn y" title="Reset Devices" onclick="qReset('\${r.key}')">↺</button>
        <button class="btn b" title="View Devices" onclick="showDevices('\${r.key}')">📱</button>
      </td>
    </tr>\`;
  }).join('');
}

async function genKey(){
  const u=document.getElementById('g_u').value;
  const s=document.getElementById('g_s').value;
  const d=document.getElementById('g_d').value;
  const l=document.getElementById('g_l').value;
  const n=document.getElementById('g_n').value;
  const data=await q(\`/admin/gen?secret=\${S}&username=\${encodeURIComponent(u)}&seller=\${encodeURIComponent(s)}&days=\${d}&device_limit=\${l}&note=\${encodeURIComponent(n)}\`);
  const box=document.getElementById('gen_out');
  box.style.display='block';
  box.textContent=JSON.stringify(data,null,2);
  loadKeys();
}

async function bulkGen(){
  const c=document.getElementById('b_c').value;
  const s=document.getElementById('b_s').value;
  const d=document.getElementById('b_d').value;
  const l=document.getElementById('b_l').value;
  const n=document.getElementById('b_n').value;
  const data=await q(\`/admin/bulk_gen?secret=\${S}&count=\${c}&seller=\${encodeURIComponent(s)}&days=\${d}&device_limit=\${l}&note=\${encodeURIComponent(n)}\`);
  if(data.keys){
    document.getElementById('bulk_result').style.display='block';
    document.getElementById('bulk_keys_txt').textContent=data.keys.join('\\n');
    loadKeys();
  }
}

function copyBulk(){
  const txt=document.getElementById('bulk_keys_txt').textContent;
  navigator.clipboard.writeText(txt).then(()=>{
    const btn=document.querySelector('.copy-btn');
    btn.textContent='✓ Copied!';
    setTimeout(()=>btn.textContent='Copy All Keys',2000);
  });
}

function showOut(id,data){
  const b=document.getElementById(id);
  b.style.display='block';
  b.textContent=JSON.stringify(data,null,2);
}

async function doRevoke(){const k=document.getElementById('m_key').value.trim();if(!k)return;showOut('manage_out',await q(\`/admin/revoke?secret=\${S}&key=\${encodeURIComponent(k)}\`));loadKeys();}
async function doUnrevoke(){const k=document.getElementById('m_key').value.trim();if(!k)return;showOut('manage_out',await q(\`/admin/unrevoke?secret=\${S}&key=\${encodeURIComponent(k)}\`));loadKeys();}
async function doReset(){const k=document.getElementById('m_key').value.trim();if(!k)return;showOut('manage_out',await q(\`/admin/reset_hwid?secret=\${S}&key=\${encodeURIComponent(k)}\`));loadKeys();}
async function setLimit(){
  const k=document.getElementById('m_key').value.trim();
  const l=document.getElementById('m_limit').value;
  if(!k)return;
  showOut('manage_out',await q(\`/admin/set_limit?secret=\${S}&key=\${encodeURIComponent(k)}&limit=\${l}\`));
  loadKeys();
}

function qRevoke(k){document.getElementById('m_key').value=k;tab('manage');doRevoke();}
function qReset(k){document.getElementById('m_key').value=k;tab('manage');doReset();}

async function showDevices(key){
  const devices=await q(\`/admin/devices?secret=\${S}&key=\${encodeURIComponent(key)}\`);
  document.getElementById('dev_modal_title').textContent='Devices — '+key;
  const tb=document.getElementById('dev_modal_tb');
  if(!Array.isArray(devices)||!devices.length){
    tb.innerHTML='<tr><td colspan="4" style="color:var(--dim2);text-align:center;padding:14px">No devices bound</td></tr>';
  } else {
    tb.innerHTML=devices.map(d=>\`<tr>
      <td style="color:var(--blue);font-size:.68rem">\${d.hwid}</td>
      <td>\${d.model||'—'}</td>
      <td>\${d.bound_date}</td>
      <td><button class="btn r" onclick="removeDevice('\${key}','\${d.hwid}')">✕</button></td>
    </tr>\`).join('');
  }
  document.getElementById('dev_modal').classList.add('show');
}

async function removeDevice(key,hwid){
  await q(\`/admin/remove_device?secret=\${S}&key=\${encodeURIComponent(key)}&hwid=\${encodeURIComponent(hwid)}\`);
  showDevices(key);loadKeys();
}

function closeModal(){document.getElementById('dev_modal').classList.remove('show');}
document.getElementById('dev_modal').addEventListener('click',function(e){if(e.target===this)closeModal();});

async function banHWID(){
  const h=document.getElementById('ban_hwid').value.trim();
  const r=document.getElementById('ban_reason').value.trim();
  if(!h)return;
  showOut('ban_out',await q(\`/admin/ban_hwid?secret=\${S}&hwid=\${encodeURIComponent(h)}&reason=\${encodeURIComponent(r)}\`));
  loadBanned();loadStats();
}
async function unbanHWID(){
  const h=document.getElementById('ban_hwid').value.trim();
  if(!h)return;
  showOut('ban_out',await q(\`/admin/unban_hwid?secret=\${S}&hwid=\${encodeURIComponent(h)}\`));
  loadBanned();loadStats();
}
async function loadBanned(){
  const rows=await q('/admin/banned_list?secret='+S);
  const tb=document.getElementById('ban_tb');
  if(!Array.isArray(rows)||!rows.length){tb.innerHTML='<tr><td colspan="4" style="color:var(--dim2);text-align:center;padding:16px">No banned HWIDs</td></tr>';return;}
  tb.innerHTML=rows.map(r=>\`<tr>
    <td style="color:var(--red);font-size:.68rem">\${r.hwid}</td>
    <td>\${r.reason||'—'}</td>
    <td>\${r.banned_date}</td>
    <td><button class="btn g" onclick="quickUnban('\${r.hwid}')">Unban</button></td>
  </tr>\`).join('');
}
function quickUnban(h){document.getElementById('ban_hwid').value=h;unbanHWID();}

async function loadLogs(){
  const rows=await q('/admin/logs?secret='+S);
  const tb=document.getElementById('ltb');
  if(!Array.isArray(rows)||!rows.length){tb.innerHTML='<tr><td colspan="6" style="color:var(--dim2);text-align:center;padding:16px">No logs</td></tr>';return;}
  const cls={'ok':'log-ok','expired':'log-warn','hwid_banned':'log-err','hwid_mismatch':'log-err','device_limit_reached':'log-err','not_found':'log-err','revoked':'log-err'};
  tb.innerHTML=rows.map(r=>\`<tr>
    <td style="color:var(--dim)">\${r.time}</td>
    <td class="key-t">\${r.key}</td>
    <td style="color:var(--blue);font-size:.65rem">\${r.hwid||'—'}</td>
    <td>\${r.model||'—'}</td>
    <td style="color:var(--dim)">\${r.ip||'—'}</td>
    <td class="\${cls[r.result]||''}">\${r.result}</td>
  </tr>\`).join('');
}

function exportCSV(){window.open('/admin/export_csv?secret='+S);}

// initial load
loadStats();
loadKeys();
</script>
</body>
</html>`);
});

app.use((_req,res)=>res.status(404).json({error:'not_found'}));

app.listen(PORT,'0.0.0.0',()=>{
  console.log(`\n[DOMINYX] Key server on :${PORT}`);
  console.log(`[DOMINYX] Dashboard → http://localhost:${PORT}/admin?secret=${ADMIN_SECRET}\n`);
});
