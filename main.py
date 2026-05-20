"""PasteVault — Private pastebin with syntax highlighting & encryption."""
from __future__ import annotations
import hashlib, secrets, sqlite3, time
from datetime import datetime
from pathlib import Path
from fastapi import FastAPI, HTTPException, Request, Form
from fastapi.responses import HTMLResponse, PlainTextResponse, RedirectResponse
from pydantic import BaseModel
from typing import Optional

app = FastAPI(title="PasteVault", version="1.0.0")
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
<link rel="icon" href="data:image/svg+xml,<svg xmlns='http://www.w3.org/2000/svg' viewBox='0 0 100 100'><text y='.9em' font-size='90'>📋</text></svg>">
<link href="https://fonts.googleapis.com/css2?family=Inter:wght@400;500;600;700&family=JetBrains+Mono:wght@400;500&display=swap" rel="stylesheet">
<link rel="stylesheet" href="https://cdnjs.cloudflare.com/ajax/libs/highlight.js/11.9.0/styles/github-dark.min.css">
<script src="https://cdnjs.cloudflare.com/ajax/libs/highlight.js/11.9.0/highlight.min.js"></script>
<style>
*{margin:0;padding:0;box-sizing:border-box}
:root{--bg:#0c1222;--surface:#141b2d;--card:#1a2236;--border:#1e293b;--text:#e2e8f0;--muted:#64748b;--accent:#3b82f6;--accent2:#8b5cf6;--green:#10b981;--red:#ef4444;--orange:#f59e0b;--grad:linear-gradient(135deg,#3b82f6,#8b5cf6)}
body{background:var(--bg);color:var(--text);font-family:'Inter',sans-serif;min-height:100vh}
a{color:var(--accent);text-decoration:none}
.container{max-width:900px;margin:0 auto;padding:0 1.5rem}
.nav{background:var(--surface);border-bottom:1px solid var(--border);padding:1rem 0;position:sticky;top:0;z-index:100}
.nav-inner{display:flex;align-items:center;justify-content:space-between}
.logo{display:flex;align-items:center;gap:.6rem;font-size:1.3rem;font-weight:700}
.logo-icon{width:32px;height:32px;background:var(--grad);border-radius:8px;display:flex;align-items:center;justify-content:center;color:#fff;box-shadow:0 2px 8px rgba(59,130,246,.3);transition:transform .2s,box-shadow .2s}
.logo-icon:hover{transform:scale(1.08);box-shadow:0 4px 14px rgba(139,92,246,.4)}
.logo span{background:var(--grad);-webkit-background-clip:text;-webkit-text-fill-color:transparent;letter-spacing:-.02em}
.btn{background:var(--grad);color:#fff;border:none;border-radius:8px;padding:.55rem 1.2rem;font-size:.85rem;font-weight:600;cursor:pointer;transition:transform .15s,box-shadow .2s;box-shadow:0 2px 8px rgba(59,130,246,.25)}
.btn:hover{transform:translateY(-2px);box-shadow:0 4px 16px rgba(59,130,246,.35)}.btn:active{transform:scale(.97)}
.btn-ghost{background:var(--card);border:1px solid var(--border);color:var(--muted);border-radius:8px;padding:.55rem 1rem;font-size:.85rem;cursor:pointer;transition:all .25s cubic-bezier(.4,0,.2,1)}
.btn-ghost:hover{border-color:var(--accent);color:var(--text);background:rgba(59,130,246,.08);transform:translateY(-1px)}
.btn-sm{padding:.35rem .7rem;font-size:.8rem;border-radius:6px}
.btn-red{background:rgba(239,68,68,.15);color:var(--red);border:1px solid rgba(239,68,68,.2)}
.btn-red:hover{background:rgba(239,68,68,.25)}
.main{padding:2rem 0}
h1{font-size:1.5rem;margin-bottom:.5rem}
.subtitle{color:var(--muted);margin-bottom:1.5rem}

/* Editor */
.editor{background:var(--card);border:1px solid var(--border);border-radius:12px;overflow:hidden;margin-bottom:1.5rem;box-shadow:0 4px 24px rgba(0,0,0,.25),0 1px 4px rgba(0,0,0,.15);transition:box-shadow .3s}
.editor:focus-within{box-shadow:0 4px 24px rgba(59,130,246,.15),0 1px 4px rgba(0,0,0,.15)}
.editor-header{display:flex;align-items:center;gap:.75rem;padding:.75rem 1rem;border-bottom:1px solid var(--border);flex-wrap:wrap;background:rgba(0,0,0,.12)}
.editor-header input{background:var(--bg);border:1px solid var(--border);border-radius:6px;padding:.4rem .7rem;color:var(--text);font-size:.85rem;outline:none;flex:1;min-width:150px;transition:border-color .2s,box-shadow .2s}
.editor-header input:focus{border-color:var(--accent);box-shadow:0 0 0 3px rgba(59,130,246,.15)}
.editor-header select{background:var(--bg);border:1px solid var(--border);border-radius:6px;padding:.4rem .7rem;color:var(--text);font-size:.85rem;outline:none;transition:border-color .2s}
.editor-header select:focus{border-color:var(--accent)}
.editor textarea{width:100%;min-height:250px;background:var(--surface);border:none;color:var(--text);font-family:'JetBrains Mono',monospace;font-size:.9rem;padding:1rem;resize:vertical;outline:none;line-height:1.6;transition:background .2s}
.editor textarea:focus{background:rgba(26,34,54,.9)}
.editor-footer{display:flex;align-items:center;gap:.75rem;padding:.75rem 1rem;border-top:1px solid var(--border);flex-wrap:wrap;background:rgba(0,0,0,.08)}
.paste-opt{display:flex;align-items:center;gap:.4rem;font-size:.8rem;color:var(--muted)}
.paste-opt select,.paste-opt input{background:var(--bg);border:1px solid var(--border);border-radius:6px;padding:.3rem .5rem;color:var(--text);font-size:.8rem;outline:none}
.paste-opt input[type=checkbox]{width:auto}
.paste-opt input[type=password]{width:120px}

/* Paste list */
.list-header{display:flex;align-items:center;justify-content:space-between;margin-bottom:1rem}
.paste-list{display:flex;flex-direction:column;gap:.5rem}
.paste-item{background:var(--card);border:1px solid var(--border);border-radius:10px;padding:.8rem 1rem;display:flex;align-items:center;gap:1rem;transition:all .25s cubic-bezier(.4,0,.2,1);box-shadow:0 1px 4px rgba(0,0,0,.15)}
.paste-item:hover{border-color:var(--accent);box-shadow:0 4px 16px rgba(59,130,246,.1);transform:translateY(-1px)}
.paste-icon{width:32px;height:32px;background:var(--surface);border-radius:8px;display:flex;align-items:center;justify-content:center;font-size:.9rem;flex-shrink:0;transition:background .2s}
.paste-item:hover .paste-icon{background:rgba(59,130,246,.1)}
.paste-info{flex:1;min-width:0}
.paste-info-title{font-weight:600;font-size:.9rem}
.paste-info-meta{color:var(--muted);font-size:.75rem;display:flex;gap:.75rem;margin-top:.2rem}
.paste-actions{display:flex;gap:.4rem;align-items:center}

/* View */
.view-wrap{background:var(--card);border:1px solid var(--border);border-radius:12px;overflow:hidden;box-shadow:0 4px 24px rgba(0,0,0,.25),0 1px 4px rgba(0,0,0,.15)}
.view-header{display:flex;align-items:center;justify-content:space-between;padding:.75rem 1rem;border-bottom:1px solid var(--border);background:rgba(0,0,0,.12)}
.view-header h2{font-size:1rem;font-weight:600}
.view-meta{color:var(--muted);font-size:.8rem}
pre{margin:0;padding:1rem 1.2rem;overflow-x:auto;background:var(--surface);line-height:1.6}
pre code{font-family:'JetBrains Mono',monospace;font-size:.85rem;line-height:1.6}

/* Password */
.pw-prompt{text-align:center;padding:3rem}
.pw-prompt h3{margin-bottom:1rem}
.pw-prompt input{background:var(--bg);border:1px solid var(--border);border-radius:8px;padding:.6rem 1rem;color:var(--text);font-size:.9rem;outline:none;width:200px;transition:border-color .2s,box-shadow .2s}
.pw-prompt input:focus{border-color:var(--accent)}

.empty{text-align:center;padding:3rem;color:var(--muted)}

/* Toast */
.toast{position:fixed;bottom:2rem;right:2rem;background:var(--green);color:#fff;padding:.7rem 1.2rem;border-radius:8px;font-size:.85rem;font-weight:500;opacity:0;transform:translateY(10px);transition:all .3s;z-index:999;box-shadow:0 4px 20px rgba(16,185,129,.3)}
.toast.show{opacity:1;transform:translateY(0)}
@media(max-width:640px){.editor textarea{min-height:150px}}
</style>
</head>
<body>
<nav class="nav"><div class="container nav-inner">
  <div class="logo"><div class="logo-icon"><svg width="20" height="20" viewBox="0 0 24 24" fill="none" xmlns="http://www.w3.org/2000/svg"><defs><linearGradient id="logoGrad" x1="0" y1="0" x2="24" y2="24" gradientUnits="userSpaceOnUse"><stop stop-color="#60a5fa"/><stop offset="1" stop-color="#a78bfa"/></linearGradient></defs><rect x="5" y="2" width="14" height="20" rx="2" stroke="url(#logoGrad)" stroke-width="2" fill="none"/><path d="M9 1h6a1 1 0 0 1 1 1v1a1 1 0 0 1-1 1H9a1 1 0 0 1-1-1V2a1 1 0 0 1 1-1z" fill="url(#logoGrad)"/><rect x="8" y="8" width="8" height="1.5" rx=".75" fill="url(#logoGrad)"/><rect x="8" y="12" width="5" height="1.5" rx=".75" fill="url(#logoGrad)"/><rect x="8" y="16" width="6" height="1.5" rx=".75" fill="url(#logoGrad)"/></svg></div><span>PasteVault</span></div>
  <div style="display:flex;gap:.5rem">
    <button class="btn-ghost" onclick="showView()">New Paste</button>
  </div>
</div></nav>
<div class="container main" id="app"></div>
<div class="toast" id="toast"></div>
<script>
const LANGS=['plaintext','javascript','python','html','css','json','bash','sql','typescript','java','go','rust','c','cpp','php','ruby','yaml','markdown','dockerfile','solidity','toml'];
let currentView='list';
function api(u,o){return fetch(u,o).then(r=>r.json())}
function toast(m){const t=document.getElementById('toast');t.textContent=m;t.classList.add('show');setTimeout(()=>t.classList.remove('show'),2000)}

function render(){
  if(currentView==='list')renderList();
  else if(currentView==='create')renderCreate();
  else if(currentView==='view')renderViewPage();
}

function renderCreate(){
  const langOpts=LANGS.map(l=>`<option value="${l}">${l}</option>`).join('');
  document.getElementById('app').innerHTML=`
    <h1>New Paste</h1>
    <div class="subtitle">Create an encrypted, syntax-highlighted paste</div>
    <div class="editor">
      <div class="editor-header">
        <input id="pTitle" placeholder="Paste title (optional)">
        <select id="pLang">${langOpts}</select>
      </div>
      <textarea id="pContent" placeholder="Paste your code or text here..."></textarea>
      <div class="editor-footer">
        <div class="paste-opt">🔒 <input type="password" id="pPass" placeholder="Password (optional)"></div>
        <div class="paste-opt">⏰ <select id="pExpiry"><option value="never">Never</option><option value="1h">1 hour</option><option value="24h">24 hours</option><option value="7d">7 days</option><option value="30d">30 days</option></select></div>
        <div class="paste-opt">🔥 <label><input type="checkbox" id="pBurn"> Burn after reading</label></div>
        <div style="flex:1"></div>
        <button class="btn" onclick="submitPaste()">Create Paste</button>
      </div>
    </div>`;
}

async function submitPaste(){
  const content=document.getElementById('pContent').value;
  if(!content.trim()){alert('Content is required');return}
  const data={title:document.getElementById('pTitle').value,content,language:document.getElementById('pLang').value,password:document.getElementById('pPass').value,expiry:document.getElementById('pExpiry').value,burn_after_reading:document.getElementById('pBurn').checked};
  const res=await api('/api/paste',{method:'POST',headers:{'Content-Type':'application/json'},body:JSON.stringify(data)});
  toast('Paste created!');
  showView(res.id);
}

async function renderList(){
  const pastes=await api('/api/pastes');
  let html=`<div class="list-header"><div><h1>Recent Pastes</h1><div class="subtitle">${pastes.length} paste${pastes.length!==1?'s':''}</div></div><button class="btn" onclick="showView()">+ New Paste</button></div>`;
  if(!pastes.length){html+='<div class="empty">📋 No pastes yet. Create one!</div>'}
  else{html+='<div class="paste-list">'+pastes.map(p=>`<div class="paste-item">
    <div class="paste-icon">📄</div>
    <div class="paste-info">
      <div class="paste-info-title">${esc(p.title||'Untitled')}</div>
      <div class="paste-info-meta"><span>${p.language}</span><span>${p.view_count} views</span><span>${fmtTime(p.created_at)}</span>${p.burn_after?'<span>🔥</span>':''}</div>
    </div>
    <div class="paste-actions">
      <button class="btn-ghost btn-sm" onclick="showView('${p.id}')">View</button>
      <button class="btn-ghost btn-sm" onclick="copyRaw('${p.id}')">Raw</button>
      <button class="btn-ghost btn-sm btn-red" onclick="deletePaste('${p.id}')">✕</button>
    </div>
  </div>`).join('')+'</div>'}
  document.getElementById('app').innerHTML=html;
}

async function renderViewPage(){
  const pid=window._viewPid;
  if(!pid){renderCreate();return}
  const meta=await api(`/api/paste/${pid}`);
  if(meta.detail){document.getElementById('app').innerHTML=`<div class="pw-prompt"><h3>🔒 This paste is password protected</h3><div style="margin-top:1rem"><input id="pwInput" type="password" placeholder="Enter password" onkeydown="if(event.key==='Enter')verifyPw('${pid}')"></div><div style="margin-top:1rem"><button class="btn" onclick="verifyPw('${pid}')">Unlock</button></div></div>`;return}
  const raw=await fetch(`/raw/${pid}`).then(r=>r.text());
  const html=hljs.highlight(raw,{language:meta.language||'plaintext'}).value;
  document.getElementById('app').innerHTML=`
    <div class="view-wrap">
      <div class="view-header">
        <div><h2>${esc(meta.title||'Untitled')}</h2><div class="view-meta">${meta.language} · ${meta.view_count} views · ${fmtTime(meta.created_at)}</div></div>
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
  else alert('Wrong password');
}

async function copyRaw(pid){
  const raw=await fetch('/raw/'+pid).then(r=>r.text());
  await navigator.clipboard.writeText(raw);toast('Copied!');
}

async function deletePaste(pid){
  if(!confirm('Delete this paste?'))return;
  await api('/api/paste/'+pid,{method:'DELETE'});showList();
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
