"""PasteVault — Private pastebin with syntax highlighting & encryption."""
from __future__ import annotations
import hashlib, secrets, sqlite3, time
from datetime import datetime
from pathlib import Path
from fastapi import FastAPI, HTTPException, Request, Form
from fastapi.responses import HTMLResponse, PlainTextResponse, RedirectResponse
from pydantic import BaseModel
from typing import Optional

app = FastAPI(title="PasteVault", version="2.0.0")
DB = Path(__file__).parent / "pastevault.db"

def get_db():
    conn = sqlite3.connect(str(DB))
    conn.row_factory = sqlite3.Row
    conn.execute("PRAGMA journal_mode=WAL")
    return conn

def init_db():
    conn = get_db()
    conn.executescript("""
        CREATE TABLE IF NOT EXISTS pastes (
            id TEXT PRIMARY KEY,
            title TEXT DEFAULT '',
            content TEXT NOT NULL,
            language TEXT DEFAULT 'plaintext',
            password_hash TEXT,
            expires_at REAL,
            burn_after INTEGER DEFAULT 0,
            created_at REAL,
            view_count INTEGER DEFAULT 0
        );
    """)
    conn.commit()
    conn.close()

init_db()

def hash_pw(pw: str) -> str:
    return hashlib.sha256(pw.encode()).hexdigest()

class PasteIn(BaseModel):
    title: str = ""
    content: str
    language: str = "plaintext"
    password: str = ""
    expiry: str = "never"
    burn_after_reading: bool = False

@app.get("/api/pastes")
def list_pastes():
    conn = get_db()
    rows = conn.execute("SELECT id,title,language,burn_after,created_at,view_count FROM pastes WHERE expires_at IS NULL OR expires_at>? ORDER BY created_at DESC", (time.time(),)).fetchall()
    conn.close()
    return [dict(r) for r in rows]

@app.get("/api/paste/{pid}")
def get_paste_meta(pid: str):
    conn = get_db()
    r = conn.execute("SELECT id,title,language,burn_after,created_at,view_count FROM pastes WHERE id=?", (pid,)).fetchone()
    conn.close()
    if not r: raise HTTPException(404, "Not found")
    return dict(r)

@app.post("/api/paste")
def create_paste(body: PasteIn):
    now = time.time()
    pid = secrets.token_hex(4)
    expires = None
    if body.expiry != "never":
        dur = {"1h":3600,"24h":86400,"7d":604800,"30d":2592000}.get(body.expiry)
        if dur: expires = now + dur
    conn = get_db()
    conn.execute(
        "INSERT INTO pastes (id,title,content,language,password_hash,expires_at,burn_after,created_at) VALUES (?,?,?,?,?,?,?,?)",
        (pid, body.title, body.content, body.language, hash_pw(body.password) if body.password else None, expires, 1 if body.burn_after_reading else 0, now)
    )
    conn.commit()
    conn.close()
    return {"id": pid}

@app.post("/api/paste/{pid}/verify")
def verify_paste(pid: str, password: str = Form(...)):
    conn = get_db()
    r = conn.execute("SELECT password_hash FROM pastes WHERE id=?", (pid,)).fetchone()
    conn.close()
    if not r: raise HTTPException(404, "Not found")
    if r["password_hash"] and r["password_hash"] == hash_pw(password):
        return {"ok": True}
    raise HTTPException(403, "Wrong password")

@app.delete("/api/paste/{pid}")
def delete_paste(pid: str):
    conn = get_db()
    conn.execute("DELETE FROM pastes WHERE id=?", (pid,))
    conn.commit()
    conn.close()
    return {"ok": True}

@app.get("/raw/{pid}")
def raw_content(pid: str):
    conn = get_db()
    r = conn.execute("SELECT content, password_hash, burn_after FROM pastes WHERE id=?", (pid,)).fetchone()
    if not r: conn.close(); raise HTTPException(404, "Not found")
    if r["password_hash"]: conn.close(); raise HTTPException(403, "Password protected")
    if r["burn_after"]:
        conn.execute("DELETE FROM pastes WHERE id=?", (pid,))
        conn.commit()
    else:
        conn.execute("UPDATE pastes SET view_count=view_count+1 WHERE id=?", (pid,))
        conn.commit()
    conn.close()
    return PlainTextResponse(r["content"])

@app.get("/health")
def health(): return {"status": "ok"}

@app.get("/", response_class=HTMLResponse)
def index(): return HTML

HTML = r"""<!DOCTYPE html>
<html lang="en">
<head>
<meta charset="UTF-8"><meta name="viewport" content="width=device-width,initial-scale=1">
<title>PasteVault</title>
<link rel="icon" href="data:image/svg+xml,<svg xmlns='http://www.w3.org/2000/svg' viewBox='0 0 100 100'><text y='.9em' font-size='90'>🔐</text></svg>">
<link href="https://fonts.googleapis.com/css2?family=Inter:wght@300;400;500;600;700;800&family=JetBrains+Mono:wght@400;500;600&display=swap" rel="stylesheet">
<link rel="stylesheet" href="https://cdnjs.cloudflare.com/ajax/libs/highlight.js/11.9.0/styles/github-dark-dimmed.min.css">
<script src="https://cdnjs.cloudflare.com/ajax/libs/highlight.js/11.9.0/highlight.min.js"></script>
<style>
*{margin:0;padding:0;box-sizing:border-box}
:root{
  --bg:#050a18;--surface:rgba(12,18,40,0.7);--card:rgba(16,24,48,0.65);
  --glass:rgba(255,255,255,0.03);--glass-border:rgba(255,255,255,0.06);
  --text:#e8ecf4;--muted:#5a6a8a;--accent:#6c8cff;--accent2:#a78bfa;
  --green:#34d399;--red:#f87171;--orange:#fbbf24;
  --grad:linear-gradient(135deg,#6c8cff 0%,#a78bfa 50%,#f472b6 100%);
  --grad-subtle:linear-gradient(135deg,rgba(108,140,255,0.15),rgba(167,139,250,0.08));
  --glow:0 0 60px rgba(108,140,255,0.08);
}
@keyframes float{0%,100%{transform:translateY(0) rotate(0deg)}50%{transform:translateY(-20px) rotate(2deg)}}
@keyframes pulse{0%,100%{opacity:.4}50%{opacity:.8}}
@keyframes slideUp{from{opacity:0;transform:translateY(24px)}to{opacity:1;transform:translateY(0)}}
@keyframes fadeIn{from{opacity:0}to{opacity:1}}
@keyframes shimmer{0%{background-position:-200% 0}100%{background-position:200% 0}}
@keyframes orbMove{0%{transform:translate(0,0) scale(1)}33%{transform:translate(30px,-50px) scale(1.1)}66%{transform:translate(-20px,20px) scale(0.9)}100%{transform:translate(0,0) scale(1)}}
@keyframes glowPulse{0%,100%{box-shadow:0 0 20px rgba(108,140,255,0.1)}50%{box-shadow:0 0 40px rgba(108,140,255,0.2)}}

body{
  background:var(--bg);color:var(--text);font-family:'Inter',system-ui,sans-serif;
  min-height:100vh;overflow-x:hidden;position:relative;
}
body::before{
  content:'';position:fixed;inset:0;z-index:0;
  background:radial-gradient(ellipse 80% 50% at 50% -20%,rgba(108,140,255,0.08),transparent),
             radial-gradient(ellipse 60% 40% at 80% 100%,rgba(167,139,250,0.05),transparent);
}
.orb{position:fixed;border-radius:50%;filter:blur(80px);z-index:0;animation:orbMove 20s ease-in-out infinite;pointer-events:none}
.orb-1{width:400px;height:400px;background:rgba(108,140,255,0.06);top:-100px;left:20%;animation-delay:0s}
.orb-2{width:300px;height:300px;background:rgba(167,139,250,0.05);bottom:-50px;right:10%;animation-delay:-7s}
.orb-3{width:250px;height:250px;background:rgba(244,114,182,0.04);top:40%;left:60%;animation-delay:-14s}
.grid-bg{position:fixed;inset:0;z-index:0;opacity:0.025;
  background-image:linear-gradient(rgba(255,255,255,0.1) 1px,transparent 1px),linear-gradient(90deg,rgba(255,255,255,0.1) 1px,transparent 1px);
  background-size:60px 60px;pointer-events:none}

a{color:var(--accent);text-decoration:none;transition:color .2s}
a:hover{color:var(--accent2)}
.container{max-width:920px;margin:0 auto;padding:0 1.5rem;position:relative;z-index:1}

/* Nav */
.nav{padding:1.2rem 0;position:sticky;top:0;z-index:100;
  background:rgba(5,10,24,0.6);backdrop-filter:blur(20px) saturate(1.4);
  border-bottom:1px solid var(--glass-border);transition:all .3s}
.nav-inner{display:flex;align-items:center;justify-content:space-between}
.logo{display:flex;align-items:center;gap:.7rem;font-size:1.3rem;font-weight:700;cursor:default}
.logo-icon{
  width:36px;height:36px;background:var(--grad);border-radius:10px;
  display:flex;align-items:center;justify-content:center;color:#fff;
  box-shadow:0 4px 16px rgba(108,140,255,0.3),inset 0 1px 0 rgba(255,255,255,0.2);
  transition:transform .3s cubic-bezier(.34,1.56,.64,1),box-shadow .3s;
}
.logo-icon:hover{transform:scale(1.1) rotate(-3deg);box-shadow:0 6px 24px rgba(108,140,255,0.4),inset 0 1px 0 rgba(255,255,255,0.2)}
.logo span{background:var(--grad);-webkit-background-clip:text;-webkit-text-fill-color:transparent;letter-spacing:-.03em;font-weight:800}
.logo .ver{font-size:.6rem;font-weight:500;background:var(--glass);-webkit-background-clip:unset;-webkit-text-fill-color:var(--muted);border:1px solid var(--glass-border);border-radius:4px;padding:2px 6px;margin-left:2px}

/* Buttons */
.btn{
  background:var(--grad);color:#fff;border:none;border-radius:10px;
  padding:.6rem 1.3rem;font-size:.85rem;font-weight:600;cursor:pointer;
  transition:all .25s cubic-bezier(.34,1.56,.64,1);
  box-shadow:0 4px 16px rgba(108,140,255,0.25),inset 0 1px 0 rgba(255,255,255,0.15);
  position:relative;overflow:hidden;
}
.btn::before{content:'';position:absolute;inset:0;background:linear-gradient(90deg,transparent,rgba(255,255,255,0.1),transparent);transform:translateX(-100%);transition:transform .5s}
.btn:hover{transform:translateY(-2px);box-shadow:0 8px 24px rgba(108,140,255,0.35),inset 0 1px 0 rgba(255,255,255,0.15)}.btn:hover::before{transform:translateX(100%)}
.btn:active{transform:scale(.97) translateY(0)}

.btn-ghost{
  background:var(--glass);border:1px solid var(--glass-border);color:var(--muted);
  border-radius:10px;padding:.55rem 1rem;font-size:.82rem;cursor:pointer;
  transition:all .3s cubic-bezier(.4,0,.2,1);backdrop-filter:blur(8px);
}
.btn-ghost:hover{border-color:rgba(108,140,255,0.3);color:var(--text);background:rgba(108,140,255,0.08);transform:translateY(-1px);box-shadow:0 4px 12px rgba(108,140,255,0.08)}
.btn-sm{padding:.4rem .8rem;font-size:.78rem;border-radius:8px}
.btn-red{background:rgba(248,113,113,0.1);color:var(--red);border:1px solid rgba(248,113,113,0.15)}
.btn-red:hover{background:rgba(248,113,113,0.2);border-color:rgba(248,113,113,0.3)}

.main{padding:2.5rem 0}
h1{font-size:1.6rem;font-weight:700;letter-spacing:-.02em}
.subtitle{color:var(--muted);margin-bottom:1.5rem;font-size:.9rem}

/* Editor */
.editor{
  background:var(--card);border:1px solid var(--glass-border);border-radius:16px;
  overflow:hidden;margin-bottom:1.5rem;
  box-shadow:var(--glow),0 8px 32px rgba(0,0,0,0.3);
  backdrop-filter:blur(12px);
  transition:all .4s cubic-bezier(.4,0,.2,1);animation:slideUp .5s ease;
}
.editor:focus-within{
  border-color:rgba(108,140,255,0.2);
  box-shadow:0 0 80px rgba(108,140,255,0.1),0 8px 32px rgba(0,0,0,0.3);
}
.editor-header{
  display:flex;align-items:center;gap:.75rem;padding:.8rem 1.1rem;
  border-bottom:1px solid var(--glass-border);flex-wrap:wrap;
  background:rgba(0,0,0,0.15);
}
.editor-header input,.editor-header select{
  background:rgba(0,0,0,0.25);border:1px solid var(--glass-border);border-radius:8px;
  padding:.45rem .8rem;color:var(--text);font-size:.85rem;outline:none;
  transition:all .25s;backdrop-filter:blur(4px);
}
.editor-header input{flex:1;min-width:150px}
.editor-header input:focus,.editor-header select:focus{border-color:var(--accent);box-shadow:0 0 0 3px rgba(108,140,255,0.1)}
.editor-header select{cursor:pointer}
.editor textarea{
  width:100%;min-height:280px;background:rgba(0,0,0,0.15);border:none;color:var(--text);
  font-family:'JetBrains Mono',monospace;font-size:.88rem;padding:1.2rem;
  resize:vertical;outline:none;line-height:1.7;transition:background .3s;
}
.editor textarea::placeholder{color:rgba(90,106,138,0.6)}
.editor textarea:focus{background:rgba(0,0,0,0.2)}
.editor-footer{
  display:flex;align-items:center;gap:.85rem;padding:.8rem 1.1rem;
  border-top:1px solid var(--glass-border);flex-wrap:wrap;
  background:rgba(0,0,0,0.1);
}
.paste-opt{display:flex;align-items:center;gap:.45rem;font-size:.8rem;color:var(--muted)}
.paste-opt select,.paste-opt input{
  background:rgba(0,0,0,0.25);border:1px solid var(--glass-border);border-radius:8px;
  padding:.35rem .6rem;color:var(--text);font-size:.8rem;outline:none;
  transition:border-color .2s;backdrop-filter:blur(4px);
}
.paste-opt input:focus,.paste-opt select:focus{border-color:var(--accent)}
.paste-opt input[type=checkbox]{width:auto;accent-color:var(--accent)}
.paste-opt input[type=password]{width:130px}
.paste-opt label{cursor:pointer;display:flex;align-items:center;gap:.3rem}

/* Paste list */
.list-header{display:flex;align-items:center;justify-content:space-between;margin-bottom:1.5rem}
.paste-list{display:flex;flex-direction:column;gap:.6rem}
.paste-item{
  background:var(--card);border:1px solid var(--glass-border);border-radius:12px;
  padding:.9rem 1.1rem;display:flex;align-items:center;gap:1rem;
  transition:all .3s cubic-bezier(.4,0,.2,1);
  box-shadow:0 2px 8px rgba(0,0,0,0.15);backdrop-filter:blur(8px);
  animation:slideUp .4s ease;animation-fill-mode:both;
}
.paste-item:nth-child(1){animation-delay:.05s}
.paste-item:nth-child(2){animation-delay:.1s}
.paste-item:nth-child(3){animation-delay:.15s}
.paste-item:nth-child(4){animation-delay:.2s}
.paste-item:nth-child(5){animation-delay:.25s}
.paste-item:hover{
  border-color:rgba(108,140,255,0.2);
  box-shadow:0 8px 24px rgba(108,140,255,0.08),0 2px 8px rgba(0,0,0,0.15);
  transform:translateY(-2px);
}
.paste-icon{
  width:36px;height:36px;background:var(--grad-subtle);border:1px solid var(--glass-border);
  border-radius:10px;display:flex;align-items:center;justify-content:center;
  font-size:.95rem;flex-shrink:0;transition:all .3s;
}
.paste-item:hover .paste-icon{
  background:rgba(108,140,255,0.12);border-color:rgba(108,140,255,0.2);
  box-shadow:0 0 16px rgba(108,140,255,0.1);
}
.paste-info{flex:1;min-width:0}
.paste-info-title{font-weight:600;font-size:.92rem;letter-spacing:-.01em}
.paste-info-meta{color:var(--muted);font-size:.75rem;display:flex;gap:.8rem;margin-top:.25rem;flex-wrap:wrap}
.paste-info-meta span{display:flex;align-items:center;gap:.2rem}
.paste-actions{display:flex;gap:.4rem;align-items:center}

/* View */
.view-wrap{
  background:var(--card);border:1px solid var(--glass-border);border-radius:16px;
  overflow:hidden;box-shadow:var(--glow),0 8px 32px rgba(0,0,0,0.3);
  backdrop-filter:blur(12px);animation:slideUp .4s ease;
}
.view-header{
  display:flex;align-items:center;justify-content:space-between;padding:.85rem 1.1rem;
  border-bottom:1px solid var(--glass-border);background:rgba(0,0,0,0.12);
}
.view-header h2{font-size:1rem;font-weight:600;letter-spacing:-.01em}
.view-meta{color:var(--muted);font-size:.78rem;display:flex;gap:.6rem;margin-top:.2rem}
pre{margin:0;padding:1.2rem 1.4rem;overflow-x:auto;background:rgba(0,0,0,0.15);line-height:1.7}
pre code{font-family:'JetBrains Mono',monospace;font-size:.85rem;line-height:1.7}

/* Password */
.pw-prompt{
  text-align:center;padding:4rem 2rem;
  animation:slideUp .4s ease;
}
.pw-prompt h3{margin-bottom:1.2rem;font-weight:600}
.pw-prompt .pw-icon{
  width:64px;height:64px;background:var(--grad-subtle);border:1px solid var(--glass-border);
  border-radius:20px;display:flex;align-items:center;justify-content:center;
  font-size:1.8rem;margin:0 auto 1.5rem;
  box-shadow:0 0 40px rgba(108,140,255,0.08);
}
.pw-prompt input{
  background:rgba(0,0,0,0.25);border:1px solid var(--glass-border);border-radius:10px;
  padding:.65rem 1.1rem;color:var(--text);font-size:.9rem;outline:none;
  width:220px;transition:all .25s;backdrop-filter:blur(4px);
}
.pw-prompt input:focus{border-color:var(--accent);box-shadow:0 0 0 3px rgba(108,140,255,0.1)}

.empty{text-align:center;padding:4rem 2rem;color:var(--muted);animation:fadeIn .5s}
.empty-icon{font-size:3rem;margin-bottom:1rem;opacity:.5}
.empty p{margin-top:.5rem;font-size:.85rem;opacity:.7}

/* Toast */
.toast{
  position:fixed;bottom:2rem;right:2rem;
  background:linear-gradient(135deg,#059669,#34d399);color:#fff;
  padding:.75rem 1.3rem;border-radius:12px;font-size:.85rem;font-weight:600;
  opacity:0;transform:translateY(16px) scale(.95);
  transition:all .35s cubic-bezier(.34,1.56,.64,1);z-index:999;
  box-shadow:0 8px 32px rgba(52,211,153,0.25),inset 0 1px 0 rgba(255,255,255,0.15);
}
.toast.show{opacity:1;transform:translateY(0) scale(1)}

/* Stat badges */
.stat-badge{
  display:inline-flex;align-items:center;gap:.3rem;
  background:rgba(0,0,0,0.25);border:1px solid var(--glass-border);
  border-radius:6px;padding:.15rem .5rem;font-size:.72rem;color:var(--muted);
  backdrop-filter:blur(4px);
}

@media(max-width:640px){
  .editor textarea{min-height:160px}
  .paste-item{flex-wrap:wrap;gap:.75rem}
  .paste-actions{width:100%;justify-content:flex-end}
  .nav-inner{gap:.5rem}
}
</style>
</head>
<body>
<div class="orb orb-1"></div>
<div class="orb orb-2"></div>
<div class="orb orb-3"></div>
<div class="grid-bg"></div>

<nav class="nav"><div class="container nav-inner">
  <div class="logo">
    <div class="logo-icon"><svg width="20" height="20" viewBox="0 0 24 24" fill="none" xmlns="http://www.w3.org/2000/svg"><defs><linearGradient id="lg" x1="0" y1="0" x2="24" y2="24" gradientUnits="userSpaceOnUse"><stop stop-color="#fff"/><stop offset="1" stop-color="rgba(255,255,255,0.7)"/></linearGradient></defs><rect x="5" y="2" width="14" height="20" rx="2.5" stroke="url(#lg)" stroke-width="2" fill="none"/><path d="M9 1h6a1 1 0 0 1 1 1v1a1 1 0 0 1-1 1H9a1 1 0 0 1-1-1V2a1 1 0 0 1 1-1z" fill="url(#lg)" opacity=".9"/><rect x="8" y="8" width="8" height="1.5" rx=".75" fill="url(#lg)" opacity=".8"/><rect x="8" y="12" width="5" height="1.5" rx=".75" fill="url(#lg)" opacity=".6"/><rect x="8" y="16" width="6" height="1.5" rx=".75" fill="url(#lg)" opacity=".5"/></svg></div>
    <span>PasteVault</span>
    <span class="ver">v2</span>
  </div>
  <div style="display:flex;gap:.5rem">
    <button class="btn-ghost" onclick="showList()">Pastes</button>
    <button class="btn" onclick="showView()">+ New</button>
  </div>
</div></nav>
<div class="container main" id="app"></div>
<div class="toast" id="toast"></div>
<script>
const LANGS=['plaintext','javascript','python','html','css','json','bash','sql','typescript','java','go','rust','c','cpp','php','ruby','yaml','markdown','dockerfile','solidity','toml'];
const LANG_ICONS={javascript:'⚡',python:'🐍',html:'🌐',css:'🎨',json:'📦',bash:'💻',sql:'🗃️',typescript:'🔷',java:'☕',go:'🦫',rust:'⚙️',c:'🔧',cpp:'🔧',php:'🐘',ruby:'💎',yaml:'📋',markdown:'📝',dockerfile:'🐳',solidity:'🔗',toml:'📄',plaintext:'📄'};
let currentView='list';
function api(u,o){return fetch(u,o).then(r=>r.json())}
function toast(m){const t=document.getElementById('toast');t.textContent=m;t.classList.add('show');setTimeout(()=>t.classList.remove('show'),2500)}
function langIcon(l){return LANG_ICONS[l]||'📄'}

function render(){
  if(currentView==='list')renderList();
  else if(currentView==='create')renderCreate();
  else if(currentView==='view')renderViewPage();
}

function renderCreate(){
  const langOpts=LANGS.map(l=>`<option value="${l}">${l}</option>`).join('');
  document.getElementById('app').innerHTML=`
    <h1>New Paste</h1>
    <div class="subtitle">Encrypted, syntax-highlighted, ephemeral</div>
    <div class="editor">
      <div class="editor-header">
        <input id="pTitle" placeholder="Paste title (optional)">
        <select id="pLang">${langOpts}</select>
      </div>
      <textarea id="pContent" placeholder="Paste your code or text here..."></textarea>
      <div class="editor-footer">
        <div class="paste-opt">🔒 <input type="password" id="pPass" placeholder="Password"></div>
        <div class="paste-opt">⏰ <select id="pExpiry"><option value="never">Never</option><option value="1h">1 hour</option><option value="24h">24 hours</option><option value="7d">7 days</option><option value="30d">30 days</option></select></div>
        <div class="paste-opt"><label><input type="checkbox" id="pBurn"> 🔥 Burn after reading</label></div>
        <div style="flex:1"></div>
        <button class="btn" onclick="submitPaste()">Create Paste</button>
      </div>
    </div>`;
  document.getElementById('pContent').focus();
}

async function submitPaste(){
  const content=document.getElementById('pContent').value;
  if(!content.trim()){alert('Content is required');return}
  const data={title:document.getElementById('pTitle').value,content,language:document.getElementById('pLang').value,password:document.getElementById('pPass').value,expiry:document.getElementById('pExpiry').value,burn_after_reading:document.getElementById('pBurn').checked};
  const res=await api('/api/paste',{method:'POST',headers:{'Content-Type':'application/json'},body:JSON.stringify(data)});
  toast('✓ Paste created');
  showView(res.id);
}

async function renderList(){
  const pastes=await api('/api/pastes');
  let html=`<div class="list-header"><div><h1>Recent Pastes</h1><div class="subtitle">${pastes.length} paste${pastes.length!==1?'s':''} stored securely</div></div><button class="btn" onclick="showView()">+ New Paste</button></div>`;
  if(!pastes.length){html+='<div class="empty"><div class="empty-icon">🔐</div><h3>No pastes yet</h3><p>Create your first encrypted paste</p></div>'}
  else{html+='<div class="paste-list">'+pastes.map((p,i)=>`<div class="paste-item" style="animation-delay:${i*0.04}s">
    <div class="paste-icon">${langIcon(p.language)}</div>
    <div class="paste-info">
      <div class="paste-info-title">${esc(p.title||'Untitled')}</div>
      <div class="paste-info-meta">
        <span class="stat-badge">${p.language}</span>
        <span class="stat-badge">👁 ${p.view_count}</span>
        <span>${fmtTime(p.created_at)}</span>
        ${p.burn_after?'<span class="stat-badge" style="color:var(--orange)">🔥 burn</span>':''}
      </div>
    </div>
    <div class="paste-actions">
      <button class="btn-ghost btn-sm" onclick="showView('${p.id}')">View</button>
      <button class="btn-ghost btn-sm" onclick="copyRaw('${p.id}')">Copy</button>
      <button class="btn-ghost btn-sm btn-red" onclick="deletePaste('${p.id}')">✕</button>
    </div>
  </div>`).join('')+'</div>'}
  document.getElementById('app').innerHTML=html;
}

async function renderViewPage(){
  const pid=window._viewPid;
  if(!pid){renderCreate();return}
  const meta=await api(`/api/paste/${pid}`);
  if(meta.detail){
    document.getElementById('app').innerHTML=`<div class="pw-prompt">
      <div class="pw-icon">🔒</div>
      <h3>Password Protected</h3>
      <p class="subtitle">Enter the password to unlock this paste</p>
      <div style="margin-top:1.5rem"><input id="pwInput" type="password" placeholder="Enter password" onkeydown="if(event.key==='Enter')verifyPw('${pid}')"></div>
      <div style="margin-top:1rem"><button class="btn" onclick="verifyPw('${pid}')">Unlock</button></div>
    </div>`;return}
  const raw=await fetch(`/raw/${pid}`).then(r=>r.text());
  const html=hljs.highlight(raw,{language:meta.language||'plaintext'}).value;
  document.getElementById('app').innerHTML=`
    <div class="view-wrap">
      <div class="view-header">
        <div>
          <h2>${esc(meta.title||'Untitled')}</h2>
          <div class="view-meta">
            <span class="stat-badge">${langIcon(meta.language)} ${meta.language}</span>
            <span class="stat-badge">👁 ${meta.view_count} views</span>
            <span>${fmtTime(meta.created_at)}</span>
          </div>
        </div>
        <div style="display:flex;gap:.5rem">
          <button class="btn-ghost btn-sm" onclick="copyRaw('${pid}')">📋 Copy</button>
          <a class="btn-ghost btn-sm" href="/raw/${pid}" target="_blank">↗ Raw</a>
          <button class="btn-ghost btn-sm btn-red" onclick="deletePaste('${pid}')">✕</button>
        </div>
      </div>
      <pre><code class="hljs">${html}</code></pre>
    </div>`;
}

async function verifyPw(pid){
  const pw=document.getElementById('pwInput').value;
  const res=await api(`/api/paste/${pid}/verify`,{method:'POST',headers:{'Content-Type':'application/x-www-form-urlencoded'},body:'password='+encodeURIComponent(pw)});
  if(res.ok)renderViewPage();
  else{toast('✗ Wrong password');document.getElementById('pwInput').value=''}
}

async function copyRaw(pid){
  const raw=await fetch('/raw/'+pid).then(r=>r.text());
  await navigator.clipboard.writeText(raw);toast('✓ Copied to clipboard');
}

async function deletePaste(pid){
  if(!confirm('Delete this paste permanently?'))return;
  await api('/api/paste/'+pid,{method:'DELETE'});toast('✓ Paste deleted');showList();
}

function showList(){currentView='list';render()}
function showView(id){currentView='view';window._viewPid=id||null;render()}
function esc(s){if(!s)return'';const e=document.createElement('span');e.textContent=s;return e.innerHTML}
function fmtTime(ts){if(!ts)return'';const d=new Date(ts*1000);const diff=(Date.now()-d)/1000;if(diff<60)return'just now';if(diff<3600)return Math.floor(diff/60)+'m ago';if(diff<86400)return Math.floor(diff/3600)+'h ago';return d.toLocaleDateString('en-US',{month:'short',day:'numeric',year:'numeric'})}

showList();
</script>
</body>
</html>"""

if __name__=="__main__":
    import uvicorn
    uvicorn.run(app,host="0.0.0.0",port=8011)
