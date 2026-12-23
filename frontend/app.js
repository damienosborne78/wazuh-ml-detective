/*
  Standalone Wazuh ML Detective tab — extracted VERBATIM from the mitmlab monolithic
  dashboard (static/index.html). Supplies only the Wazuh-tab renderer (renderWazuh),
  the Active-Response toggle, delete/silence/detail modals, and the card/list/MITRE/tooltip
  logic — no stats/markets/forensics code. All fetches are relative to the same origin
  (/api/wazuh …) because this frontend is served by the same Rust backend.
*/

// ---- shared helpers (byte-copied from the monolithic dashboard) ----
const esc=s=>String(s==null?'':s).replace(/[&<>"']/g,c=>({'&':'&amp;','<':'&lt;','>':'&gt;','"':'&quot;',"'":'&#39;'}[c]));
  function flag(cc){ const c=String(cc||'').trim().toUpperCase(); if(!/^[A-Z]{2}$/.test(c)) return ''; return String.fromCodePoint(0x1F1E6+(c.charCodeAt(0)-65), 0x1F1E6+(c.charCodeAt(1)-65)); }
  function fmtTs(ts){ if(ts==null||ts==='') return '—'; try{ let ms=(typeof ts==='number')?(ts*1000):Date.parse(ts); if(isNaN(ms)) return '—'; const d=new Date(ms); return d.toLocaleDateString(undefined,{month:'short',day:'numeric'})+' '+d.toLocaleTimeString(); }catch(_){ return '—'; } }

// ---- Wazuh tab JS block (copied verbatim from lines 1769-3387) ----
(function initWazuhStandalone(){
  const sV=document.getElementById('svBody');
  // =================== Wazuh tab: ML threat-intel live cards ===================
  // Polls the backend's /api/wazuh (which the wazuh ML sidecar pushes to every
  // ~5s) and renders a live threat-hunting suite. Cards are threat-intel /
  // threat-hunting oriented, tuned from SOC-hunting practice:
  //   • volume & corpus health  • severity/grade ladder hot now
  //   • top talkers (who is emitting)  • newest anomalies (what just changed)
  // Colors follow the assistant grades from the sidecar (GREEN/AMBER/RED).
  const WZ_GRADE_COLOR={'GREEN':'var(--grn)','AMBER':'var(--amb)','RED':'var(--red)','UNKNOWN':'var(--mut)'};
  const WZ_GRADE_ICON={'GREEN':'🟢','AMBER':'🟠','RED':'🔴','UNKNOWN':'⚪'};
  const WZ_GRADE_ORDER={'RED':0,'AMBER':1,'GREEN':2,'UNKNOWN':3};
  let WZ_FILTER=null;    // click a severity count to filter the row list; click again to clear
  // ---- list-view state (an "Open" link on any card flips the whole tab to a full table) ----
  let WZ_VIEW='cards';   // 'cards' | 'list'
  let WZ_LIST_KEY='sev'; // which card's Open launched the list view (defines its related data)
  let WZ_SORT='time', WZ_SORT_DIR=-1;   // sort key + direction
  let WZ_F_GRADE=null, WZ_F_TIER=null, WZ_F_SEARCH='';   // list filters
  let WZ_MC_TAC=null;   // MITRE tactic drill-down: when set, the mc Open view shows that tactic's detail
  // human label per ML alert kind
  const WZ_KIND={'sequence_anomaly':'⚠ Sequence anomaly','novel_event':'🆕 New event type','rate_spike':'⚡ Rate spike','new_destination':'🌐 New destination','unclassified':'Alert'};
  // Plain-English per-tactic / per-signal explanations, shared by the cards AND the full list
  // views (wzListHtml) — module scope so both render paths can read them.
  const MITRE_FRIENDLY={
    'execution':'Attackers RUN something on your machine (a script, python/bash, a command). Execution of suspicious code is how most actual damage starts. High = lots of programs running, which is normal on a busy system — our job is to spot the ones that look out of place.',
    'credential access':'Attackers try to steal or guess passwords/logins. Failed sudo, bad ssh passwords, wrong user/password lines. This is the smell of someone trying to break in. Any count at all here deserves attention.',
    'privilege escalation':'Attackers try to go from a normal user to a more powerful one (e.g. via sudo/su). Gaining higher privileges is the gateway to taking over the box.',
    'persistence':'Attackers plant something that survives restarts so they can come back (cron jobs, scheduled tasks). A small count is normal (real cron jobs run); many = someone is hiding a foothold.',
    'collection':'Attackers gather info/logs/data — reading syslog, ossec, audit trails, or packaging things up. Also normal when your own tools collect logs, so we look for the unusual versions.',
    'discovery':'Attackers look around first (DNS lookups, dig/nslookup, scanning what else is on the network). Everyone resolves DNS, so a spike or a scan-like pattern is the tell.',
    'command and control':'Attackers talk back to their controller over the network (curl/wget/netcat to unusual places). Low counts are normal for a normal box fetching updates; be suspicious of new/odd egress.',
    'defense evasion':'Attackers try to erase evidence or bypass defenses (firewall changes, iptables/ufw edits, chmod/chown on sensitive files, fail2ban). Small = normal admin tweaks; watch for the rare destructive ones.',
  };
  const SIG_FRIENDLY={
    'novel_event':'A NEW kind of event appeared that this host had never produced before (a program ran that is not part of the usual routine). New = the interesting unknown — apps get installed, but attackers also appear as "something never seen before".',
    'rate_spike':'This host suddenly produced a LOT more of an event than usual (a burst). Could be a genuine attack (a flood of failed logins) or a noisy cron/job. The spike, not the event type, is the tell.',
    'sequence_anomaly':'The ORDER of events was unusual — each one looks fine alone, but the sequence is one we have never seen before (e.g. a tool call that never normally follows that action).',
    'new_destination':'This host reached a destination IP it had never contacted before in its baseline (something new on the network). New outbound = worth a look.',
    'incident':'This is the CORRELATION engine bundling a whole attack into ONE incident — several of the raw alarms above (novel_event, rate_spike, …) from the same agent hitting the same MITRE tactic have been merged into a single episode (Cortex Causality-ID style). A high share here is GOOD: it means the same attack is being grouped rather than firing dozens of separate alerts.',
  };
  // ---------- Active Response Protection toggle (top of screen, module scope) ----------
  const arTog=document.getElementById('arToggle');
  const arLed=document.getElementById('arLed');
  const arState=document.getElementById('arState');
  const arModal=document.getElementById('arModal');
  const arPw=document.getElementById('arPw');
  const arPw2=document.getElementById('arPw2');
  const arErr=document.getElementById('arErr');
  const arModalMsg=document.getElementById('arModalMsg');
  const arModalTitle=document.getElementById('arModalTitle');
  let arArmed=false, arBlocks=0, arConfigured=false, arTarget=false;
  async function arFetch(){
    try{
      const r=await fetch('/api/wazuh/activeresponse',{cache:'no-store'});
      const d=await r.json();
      if(d&&typeof d.armed==='boolean'){
        arArmed=d.armed;
        arConfigured=!!d.configured;
        const newBlocks=d.blocks||0;
        arTog.classList.toggle('on',arArmed);
        arTog.classList.toggle('off',!arArmed);
        const needSetup=!arConfigured;
        arState.textContent=needSetup?'SETUP':(arArmed?'ON':'OFF');
        arTog.title=needSetup
          ?'No master password set yet. Click to create one and arm live blocking of RED threats.'
          :(arArmed?('Active Response Protection armed — RED threats are being blocked live ('+newBlocks+' blocked). Click to disarm.'):'Active Response Protection is OFF. Click to arm (requires master password).');
        if(arArmed && newBlocks>arBlocks){
          arLed.style.transform='scale(1.6)'; setTimeout(()=>{ arLed.style.transform=''; },250);
        }
        arBlocks=newBlocks;
      }
    }catch(_){}
  }
  function arShowModal(armed){
    arTarget=armed; arErr.textContent=''; arPw.value=''; arPw2.value='';
    const creating=!arConfigured;
    arPw2.style.display=creating?'block':'none';
    arPw.placeholder=creating?'new master password (strong)':'master password';
    arModalTitle.textContent=creating?'Create Master Password':'Active Response Protection';
    arModalMsg.textContent=creating
      ?'Set a strong master password (min 12 chars, mixed upper/lower, digits and symbols). It is hashed and never stored in plaintext. Toggling Active Response Protection will require it.'
      :(armed
          ?'Arm Wazuh active response to block RED-severity threats live. Enter the master password to confirm.'
          :'Disarm Active Response Protection. Enter the master password to confirm.');
    arModal.querySelector('.ar-confirm').textContent=creating?'Create & Arm':(armed?'Unlock & Arm':'Disarm');
    arModal.hidden=false; arModal.classList.add('open');
    setTimeout(()=>arPw.focus(),60);
  }
  function arClose(){ arModal.hidden=true; arModal.classList.remove('open'); arPw.value=''; arPw2.value=''; }
  async function arSubmit(){
    const pw=arPw.value;
    if(!pw){ arErr.textContent='Enter the master password.'; return; }
    // building the payload: normal toggle OR first-run provision (which needs confirm)
    const provision=!arConfigured;
    const payload={armed:arTarget, password:pw};
    if(provision){
      if(arPw2.value!==pw){ arErr.textContent='Passwords do not match.'; return; }
      if(pw.length<10) { arErr.textContent='Too short — use at least 12 characters (3+ of upper/lower/digit/symbol).'; return; }
      payload.provision=true; payload.confirm=pw;
    }
    const btn=arModal.querySelector('.ar-confirm'); btn.disabled=true; btn.textContent='…';
    try{
      const r=await fetch('/api/wazuh/activeresponse',{
        method:'POST', headers:{'Content-Type':'application/json'},
        body:JSON.stringify(payload),
      });
      const d=await r.json();
      if(r.status===401){ arErr.textContent=d&&d.error?d.error:'Wrong master password — not changed.'; }
      else if(r.status===409){ arErr.textContent='Master password is already set — do not re-provision.'; }
      else if(r.status===400){ arErr.textContent=(d&&d.error)?d.error:'Invalid — not changed.'; }
      else if(d&&typeof d.armed==='boolean'){
        arArmed=d.armed; arConfigured=!!d.configured; arClose(); arFetch();
      } else { arErr.textContent='Unexpected response — not changed.'; }
    }catch(_){ arErr.textContent='Could not reach the backend.'; }
    btn.disabled=false;
  }
  if(arTog){
    arTog.addEventListener('click',()=>{ arFetch().then(()=>arShowModal(!arArmed)); });
    if(arModal){
      arModal.querySelector('#arCancel').addEventListener('click',arClose);
      arModal.querySelector('#arConfirm').addEventListener('click',arSubmit);
      arPw.addEventListener('keydown',e=>{ if(e.key==='Enter'){ if(!arConfigured&&arPw2.style.display==='block') arPw2.focus(); else arSubmit(); } });
      arPw2.addEventListener('keydown',e=>{ if(e.key==='Enter') arSubmit(); });
      arModal.addEventListener('click',e=>{ if(e.target===arModal) arClose(); });
    }
    arFetch();
    setInterval(arFetch,4000);   // keep LED truthful across the 4s re-render cycle
  }
  // ---------- Delete alert (bin) — master-password gated, SERVER-SIDE (persisted) ----------
  // Deletion is enforced by the backend: bin click -> (password gate) -> POST /api/wazuh/delete
  // -> backend stores the key in a persisted ledger and filters it out of /api/wazuh, so the
  // deleted alert is gone for EVERY browser AND every reload, not just hidden on this tab.
  let delUntil=0;               // client-side mirror of the server's 60s window (best-effort UX)
  function wzDelKey(rec){       // must MATCH backend wz_del_key() in src/wazuh.rs
    if(!rec) return '';
    // recent_alerts: prefer non-null 'key', else fall back to ts then detail so each
    // row is uniquely deletable (the dashboard's recent_alerts often carry key:null).
    if(rec.key!==undefined && rec.key!==null && String(rec.key)!=='') return 'alert|'+(rec.tier||'')+'|'+(rec.kind||'')+'|'+rec.key;
    if(rec.kind!==undefined) return 'alert|'+(rec.tier||'')+'|'+(rec.kind||'')+'|'+(rec.key!=null?rec.key:((rec.ts||'')+'|'+(rec.score!=null?rec.score:0.0)+'|'+(rec.detail||'').slice(0,40)));
    if(rec.rule!==undefined) return 'wz|'+(rec.rule||'')+'|'+(rec.agent||''); // stable (rule,agent); ts would re-whack-a-mole
    return 'x|'+(rec.ts||'')+'|'+(rec.detail||'').slice(0,40);
  }
  const delModal=document.getElementById('delModal'), delPw=document.getElementById('delPw'),
        delErr=document.getElementById('delErr'), delCancel=document.getElementById('delCancel'),
        delConfirm=document.getElementById('delConfirm');
  let delPendingKeys=[];
  function delShow(keys){
    delPendingKeys=(keys||[]).filter(Boolean); delErr.textContent=''; delPw.value='';
    // Always reset the confirm button — a previous successful delete left it disabled with '…'
    // and delShow must not open the modal with a dead Delete button.
    if(delConfirm){ delConfirm.disabled=false; delConfirm.textContent='Delete'; }
    // Force-visible: some callers could otherwise match a stale .ar-modal default. We set
    // inline styles so the modal is ALWAYS on top and flexed, independent of CSS class state.
    delModal.setAttribute('hidden','');           // clear in case a re-render re-set it
    delModal.classList.remove('open');            // reset, then re-apply below
    delModal.style.cssText='display:flex !important;position:fixed;inset:0;z-index:3000;align-items:center;justify-content:center;background:rgba(4,8,14,.72);backdrop-filter:blur(4px);';
    delModal.hidden=false;
    void delModal.offsetHeight;                    // reflow so the transition applies
    delModal.classList.add('open');
    delPw.value='';
    setTimeout(()=>delPw.focus(),50);
  }
  function delClose(){
    delModal.classList.remove('open');
    delModal.hidden=true;
    delModal.removeAttribute('hidden');
    delModal.style.cssText='';                      // clear inline force so hidden attr works again
    delPw.value=''; delPendingKeys=[];
  }
  // Send keys to the backend for a real persisted delete. Returns {unless password is needed}.
  async function delSend(keys, password){
    const body={keys};
    if(password) body.password=password;
    const r=await fetch('/api/wazuh/delete',{method:'POST',headers:{'Content-Type':'application/json'},body:JSON.stringify(body)});
    return r;  // caller inspects 401 (needs password) vs 200 (deleted)
  }
  async function delVerifyAndDelete(){
    const pw=delPw.value;
    if(!pw){ delErr.textContent='Enter the master password.'; return; }
    const btn=delConfirm; btn.disabled=true; btn.textContent='…';
    try{
      // verify opens the server's 60s window AND is the auth for the pending delete
      const r=await fetch('/api/wazuh/verify-password',{method:'POST',headers:{'Content-Type':'application/json'},body:JSON.stringify({password:pw})});
      const d=await r.json();
      if(r.status===401){ delErr.textContent=(d&&d.error)?d.error:'Wrong master password.'; btn.disabled=false; btn.textContent='Delete'; return; }
      if(r.status===412){ delErr.textContent='No master password configured yet.'; btn.disabled=false; btn.textContent='Delete'; return; }
      delUntil=Date.now()+60000;                 // mirror the server window for snappier UX
      const keys=delPendingKeys;
      delClose();
      // perform the actual server-side delete (window is now open server-side)
      const dr=await delSend(keys);
      if(!dr.ok) console.warn('delete returned', dr.status);
      // always restore the button for the next prompt (don't leave a dead '…')
      btn.disabled=false; btn.textContent='Delete';
      if(renderWazuh) renderWazuh();             // re-fetch: backend now filters them out
    }catch(_){ delErr.textContent='Could not reach the backend.'; btn.disabled=false; btn.textContent='Delete'; }
  }
  if(delModal){
    delCancel.addEventListener('click',delClose);
    delConfirm.addEventListener('click',delVerifyAndDelete);
    delPw.addEventListener('keydown',e=>{ if(e.key==='Enter') delVerifyAndDelete(); });
    delModal.addEventListener('click',e=>{ if(e.target===delModal) delClose(); });
  }
  // ---------- silence modal (identical mechanics to the delete modal) ----------
  const silModal=document.getElementById('silModal'), silPw=document.getElementById('silPw'),
        silErr=document.getElementById('silErr'), silCancel=document.getElementById('silCancel'),
        silConfirm=document.getElementById('silConfirm');
  let silChoice='';
  function silEsc(v){ return String(v==null?'':v).replace(/[&<>"']/g,c=>({'&':'&amp;','<':'&lt;','>':'&gt;','"':'&quot;',"'":'&#39;'}[c])); }
  // Render the scopes the backend says are possible for THIS alert, narrowest first.
  function silRenderOpts(opts, note){
    const box=document.getElementById('silOpts');
    if(!box) return;
    if(!opts||!opts.length){
      box.innerHTML='<div style="color:var(--red);font-size:12px">No silencing option available for this alert.</div>';
      silChoice=''; return;
    }
    silChoice=opts[0].kind;                       // default = narrowest
    box.innerHTML=opts.map((o,i)=>{
      const id='silOpt'+i;
      return '<label for="'+id+'" style="display:flex;gap:8px;align-items:flex-start;cursor:pointer;padding:8px 10px;border:1px solid var(--border,#22303f);border-radius:8px;background:rgba(255,255,255,.02)">'
        +'<input type="radio" id="'+id+'" name="silScope" value="'+silEsc(o.kind)+'"'+(i===0?' checked':'')+' style="margin-top:3px">'
        +'<span><span style="font-size:12.5px;display:block">'+silEsc(o.label)+'</span>'
        +(o.hint?'<span style="font-size:11px;opacity:.62;display:block;margin-top:2px">'+silEsc(o.hint)+'</span>':'')
        +'</span></label>';
    }).join('') + (note?'<div style="font-size:11px;opacity:.7;margin-top:6px">'+silEsc(note)+'</div>':'');
    box.querySelectorAll('input[name="silScope"]').forEach(r=>{
      r.addEventListener('change',()=>{ if(r.checked) silChoice=r.value; });
    });
  }
  async function silShow(key){
    silErr.textContent=''; silPw.value=''; silChoice='';
    const box=document.getElementById('silOpts');
    if(box) box.innerHTML='<div style="font-size:12px;opacity:.7">Checking what can be silenced…</div>';
    const needPw = !(Date.now() < delUntil);        // shared 60s grace with the bin
    const pwWrap=document.getElementById('silPwWrap'); if(pwWrap) pwWrap.style.display = needPw ? '' : 'none';
    if(silConfirm){ silConfirm.disabled=false; silConfirm.textContent='Silence'; }
    silModal.setAttribute('hidden','');
    silModal.classList.remove('open');
    silModal.style.cssText='display:flex !important;position:fixed;inset:0;z-index:3000;align-items:center;justify-content:center;background:rgba(4,8,14,.72);backdrop-filter:blur(4px);';
    silModal.hidden=false;
    void silModal.offsetHeight;
    silModal.classList.add('open');
    setTimeout(()=>{ if(needPw) silPw.focus(); },50);
    const rec=WZ_SIL_RECS[key];
    if(!rec){ if(box) box.innerHTML='<div style="color:var(--red);font-size:12px">Alert no longer in memory — refresh and retry.</div>'; return; }
    try{
      // native alert -> ask by rule+agent (the backend resolves the exact event signature);
      // ML anomaly  -> kind+agent is already the precise unit
      const body = (rec.rule!==undefined)
        ? {rule:rec.rule, agent:rec.agent, ts:rec.ts, location:rec.location}
        : {is_ml:true, kind:rec.kind, agent:rec.agent_name};
      const r=await fetch('/api/wazuh/silence-options',{method:'POST',headers:{'Content-Type':'application/json'},body:JSON.stringify(body)});
      const d=await r.json();
      if(!r.ok){
        if(box) box.innerHTML='<div style="color:var(--red);font-size:12px">'+silEsc((d&&d.error)||('HTTP '+r.status))+'</div>';
        return;
      }
      silRenderOpts(d.options||[], d.note||'');
    }catch(_){ if(box) box.innerHTML='<div style="color:var(--red);font-size:12px">Could not reach the backend.</div>'; }
  }
  function silClose(){
    silModal.classList.remove('open');
    silModal.hidden=true;
    silModal.removeAttribute('hidden');
    silModal.style.cssText='';
    silPw.value=''; silPendingKey=''; silChoice='';
  }
  async function silVerifyAndSilence(){
    const needPw = !(Date.now() < delUntil);
    const pw=silPw.value;
    if(needPw && !pw){ silErr.textContent='Enter the master password.'; return; }
    if(!silChoice){ silErr.textContent='Pick how much to silence.'; return; }
    const btn=silConfirm; btn.disabled=true; btn.textContent='…';
    try{
      if(needPw){
        // verify opens the same server 60s window used by the bin
        const r=await fetch('/api/wazuh/verify-password',{method:'POST',headers:{'Content-Type':'application/json'},body:JSON.stringify({password:pw})});
        const d=await r.json();
        if(r.status===401){ silErr.textContent=(d&&d.error)?d.error:'Wrong master password.'; btn.disabled=false; btn.textContent='Silence'; return; }
        if(r.status===412){ silErr.textContent='No master password configured yet.'; btn.disabled=false; btn.textContent='Silence'; return; }
        delUntil=Date.now()+60000;        // shared 60s grace across bin + silence
      }
      const key=silPendingKey, kind=silChoice;
      btn.textContent='Applying…';
      // real host-side suppression (writes rule + hot reload on the wazuh host)
      const sr=await silSend(key, kind);
      let sd={}; try{ sd=await sr.json(); }catch(_){}
      btn.disabled=false; btn.textContent='Silence';
      if(!sr.ok){
        silErr.textContent='Failed: '+((sd&&sd.error)||('HTTP '+sr.status));
        return;                        // keep the modal open so the error is visible
      }
      silClose();
      if(renderWazuh) renderWazuh();   // alert stops being generated at source
    }catch(_){ silErr.textContent='Could not reach the backend.'; btn.disabled=false; btn.textContent='Silence'; }
  }
  if(silModal){
    silCancel.addEventListener('click',silClose);
    silConfirm.addEventListener('click',silVerifyAndSilence);
    silPw.addEventListener('keydown',e=>{ if(e.key==='Enter') silVerifyAndSilence(); });
    silModal.addEventListener('click',e=>{ if(e.target===silModal) silClose(); });
  }
  // click a bin -> delete immediately if the server window is open, else prompt for master password
  function wzBinHtml(rec, tip){
    const k=wzDelKey(rec);
    // Inline onclick + data-wzdel: the inline handler calls the GLOBAL wzAskDel (bound below at
    // window level) so a bin click ALWAYS opens the prompt even if a delegated-listener path was
    // never wired / the tab was loaded from a stale partial render. This is the only mechanism we
    // rely on for the initial click.
    return '<span class="wz-del" data-wzdel="'+esc(k)+'" onclick="window.__wzAskDel(this.getAttribute(\'data-wzdel\'))"'
      +' title="'+(tip||'Delete alert (requires master password)')+'"'
      +' style="cursor:pointer;margin-left:8px;color:var(--red);font-size:13px;user-select:none">🗑</span>';
  }
  // ---------- Silence (mute) — creates a REAL level-0 rule on the wazuh host ----------
  // Same master-password gate as the bin, but instead of hiding the row it pushes a genuine
  // Wazuh suppress rule and HOT-RELOADS analysisd on the wazuh host (same PID, no manager
  // restart, agents stay connected). The row then disappears because the alert stops being
  // generated at the source — not because the dashboard filtered it.
  function wzSilenceHtml(rec, tip){
    const k=wzDelKey(rec);
    // stash the record so the click handler can build the suppression spec (rule/agent/kind)
    WZ_SIL_RECS[k]=rec;
    return '<span class="wz-silence" data-wzsilence="'+esc(k)+'" onclick="window.__wzAskSilence(this.getAttribute(\'data-wzsilence\'))"'
      +' title="'+(tip||'Silence this alert on the Wazuh host (requires master password)')+'"'
      +' style="cursor:pointer;margin-left:8px;color:var(--amber,var(--amb));font-size:13px;user-select:none">🔇</span>';
  }
  // key -> alert record, so the silence handler can derive (rule, agent) / (kind, agent)
  const WZ_SIL_RECS={};
  let silPendingKey='';
  async function silSend(key, kind){
    const rec=WZ_SIL_RECS[key]||null;
    if(!rec){ return {ok:false,status:0,json:async()=>({error:'alert record no longer in memory — refresh and retry'})}; }
    const r=await fetch('/api/wazuh/silence',{method:'POST',headers:{'Content-Type':'application/json'},
      body:JSON.stringify({rec, key, scope_kind:kind||'rule_agent'})});
    return r;
  }
  // Global trigger: ALWAYS open the chooser. The scope is the whole point of a silence, so we
  // never apply a blanket rule on a single click — the 60s window only skips the password.
  async function silAsk(key){
    if(!key) return;
    silPendingKey=key;
    await silShow(key);
  }
  window.__wzAskSilence=silAsk;
  sV.addEventListener('click',e=>{
    const sil=e.target.closest('[data-wzsilence]');
    if(sil){ e.preventDefault(); e.stopPropagation(); e.stopImmediatePropagation();
      const k=sil.getAttribute('data-wzsilence');
      if(k){ silAsk(k); }
      return;
    }
  });

  // ================= FULL ALERT DETAIL (click a security alert) =================
  // A security_alerts row carries only a summary (rule/agent/level/location/ts). Clicking it
  // asks the backend to resolve the ORIGINAL Wazuh alert document out of alerts.json on the
  // wazuh host and shows the whole thing: full_log, syscheck before/after hashes, MITRE,
  // compliance refs, decoder, raw JSON.
  const WZ_DET_RECS={};
  // returns just the attribute; the row keeps its own class/style untouched
  function wzDetailAttr(rec){
    const k=wzDelKey(rec);
    WZ_DET_RECS[k]=rec;
    return ' data-wzdetail="'+esc(k)+'" title="Click for the full Wazuh event detail"';
  }
  function wzKV(pairs){
    const rows=pairs.filter(p=>p&&p[1]!==undefined&&p[1]!==null&&String(p[1])!=='').map(p=>
      '<tr><td style="color:var(--mut);padding:2px 10px 2px 0;white-space:nowrap;vertical-align:top">'+esc(String(p[0]))+'</td>'
      +'<td style="color:var(--txt);padding:2px 0;word-break:break-all">'+esc(String(p[1]))+'</td></tr>').join('');
    return rows?'<table style="width:100%;border-collapse:collapse;font:12px var(--mono)">'+rows+'</table>':'';
  }
  function wzSect(title,inner){
    if(!inner) return '';
    return '<div style="margin:12px 0 0">'
      +'<div style="font:10px var(--mono);letter-spacing:.08em;text-transform:uppercase;color:var(--mut);border-bottom:1px solid var(--edge);padding-bottom:3px;margin-bottom:5px">'+esc(title)+'</div>'
      +inner+'</div>';
  }
  function wzPre(txt,size,color){
    return '<pre style="white-space:pre-wrap;word-break:break-all;font:'+(size||'11px')+' var(--mono);color:'+(color||'var(--txt)')
      +';background:var(--panel);border:1px solid var(--edge);border-radius:6px;padding:8px;margin:0">'+esc(txt)+'</pre>';
  }
  function wzDetRender(alert, rec){
    if(!alert || typeof alert!=='object') return '<div style="color:var(--red)">No detail returned.</div>';
    const r=alert.rule||{}, ag=alert.agent||{}, sx=alert.syscheck||{}, dt=alert.data||{},
          dc=alert.decoder||{}, pr=alert.predecoder||{}, mg=alert.manager||{};
    const lvl=+r.level||0;
    const col=lvl>=10?'var(--red)':(lvl>=7?'var(--amb)':'var(--grn)');
    let h='<div style="display:flex;gap:10px;align-items:center;flex-wrap:wrap">'
      +'<span style="font:11px var(--mono);color:'+col+';border:1px solid '+col+';border-radius:9px;padding:1px 8px">L'+lvl+'</span>'
      +'<span style="font:12px var(--mono);color:var(--mut)">rule #'+esc(String(r.id||rec.rule||'?'))+'</span>'
      +'<b style="font-size:14px">'+esc(r.description||rec.desc||'alert')+'</b></div>';
    if(alert.id) h+='<div style="font:10px var(--mono);color:var(--mut);margin-top:3px">wazuh alert id '+esc(alert.id)+'</div>';

    h+=wzSect('Event', wzKV([
      ['Timestamp', alert.timestamp||rec.ts],
      ['Agent', (ag.name||rec.agent||'')+(ag.id?'  ('+ag.id+')':'')],
      ['Agent IP', ag.ip],
      ['Manager', mg.name],
      ['Location', alert.location||rec.location],
      ['Decoder', dc.name],
      ['Fired times', r.firedtimes],
    ]));
    if((r.groups||[]).length){
      h+=wzSect('Rule groups','<div>'+r.groups.map(g=>'<span style="display:inline-block;font:10px var(--mono);color:var(--acc);border:1px solid var(--edge2);border-radius:9px;padding:1px 7px;margin:0 4px 4px 0">'+esc(g)+'</span>').join('')+'</div>');
    }
    if(r.mitre&&(r.mitre.id||r.mitre.tactic)){
      h+=wzSect('MITRE ATT&CK', wzKV([
        ['Technique IDs', (r.mitre.id||[]).join(', ')],
        ['Tactics', (r.mitre.tactic||[]).join(', ')],
        ['Techniques', (r.mitre.technique||[]).join(', ')],
      ]));
    }
    const comp=[['PCI DSS','pci_dss'],['GDPR','gdpr'],['HIPAA','hipaa'],['NIST 800-53','nist_800_53'],['TSC','tsc'],['GPG13','gpg13']]
      .map(p=>(r[p[1]]||[]).length?[p[0],(r[p[1]]||[]).join(', ')]:null).filter(Boolean);
    if(comp.length) h+=wzSect('Compliance', wzKV(comp));

    // File integrity: show before/after side by side — this is the useful part of a FIM alert.
    if(Object.keys(sx).length){
      const order=[['path','File path'],['event','Event'],['mode','Scan mode'],['changed_attributes','Changed attributes'],
        ['size_before','Size before'],['size_after','Size after'],
        ['perm_before','Perm before'],['perm_after','Perm after'],
        ['uid_before','UID before'],['uid_after','UID after'],
        ['gid_before','GID before'],['gid_after','GID after'],
        ['uname_before','Owner before'],['uname_after','Owner after'],
        ['gname_before','Group before'],['gname_after','Group after'],
        ['mtime_before','mtime before'],['mtime_after','mtime after'],
        ['inode_before','Inode before'],['inode_after','Inode after'],
        ['md5_before','MD5 before'],['md5_after','MD5 after'],
        ['sha1_before','SHA1 before'],['sha1_after','SHA1 after'],
        ['sha256_before','SHA256 before'],['sha256_after','SHA256 after']];
      const rows=order.filter(k=>sx[k[0]]!==undefined).map(k=>[k[1], Array.isArray(sx[k[0]])?sx[k[0]].join(', '):sx[k[0]]]);
      Object.keys(sx).forEach(k=>{ if(!order.some(o=>o[0]===k)) rows.push([k, Array.isArray(sx[k])?sx[k].join(', '):sx[k]]); });
      h+=wzSect('File integrity (syscheck)', wzKV(rows));
    }
    if(Object.keys(dt).length){
      h+=wzSect('Event data', wzKV(Object.keys(dt).map(k=>[k, typeof dt[k]==='object'?JSON.stringify(dt[k]):dt[k]])));
    }
    if(pr&&(pr.program_name||pr.hostname||pr.pid)){
      h+=wzSect('Pre-decoder', wzKV([['Program', pr.program_name],['Hostname', pr.hostname],['PID', pr.pid]]));
    }
    if(alert.full_log) h+=wzSect('Raw log', wzPre(alert.full_log));
    h+='<details style="margin-top:12px"><summary style="cursor:pointer;font:11px var(--mono);color:var(--acc)">Full JSON</summary>'
      +wzPre(JSON.stringify(alert,null,2),'10px','var(--mut)')+'</details>';
    return h;
  }
  let wzDetRec=null;
  function wzDetShow(rec, loading){
    const m=document.getElementById('wzDetModal');
    if(!m) return;
    const body=document.getElementById('wzDetBody');
    const ttl=document.getElementById('wzDetTitle');
    if(ttl) ttl.textContent = 'Alert detail · rule #'+((rec&&rec.rule)||'?')
      +((rec&&rec.agent)?(' · '+rec.agent):'');
    if(body) body.innerHTML = loading
      ? '<div style="color:var(--mut);font:12px var(--mono);padding:18px 0">Pulling the full event from the Wazuh server…</div>'
      : '';
    m.removeAttribute('hidden');
    m.classList.remove('open');
    m.style.cssText='display:flex !important;position:fixed;inset:0;z-index:3100;align-items:center;justify-content:center;background:rgba(4,8,14,.72);backdrop-filter:blur(4px);';
    m.hidden=false;
    void m.offsetHeight;
    m.classList.add('open');
  }
  function wzDetClose(){
    const m=document.getElementById('wzDetModal');
    if(!m) return;
    m.classList.remove('open'); m.hidden=true; m.removeAttribute('hidden'); m.style.cssText='';
    wzDetRec=null;
  }
  async function wzDetOpen(key){
    const rec=WZ_DET_RECS[key];
    if(!rec) return;
    wzDetRec=key;
    wzDetShow(rec, true);
    const body=document.getElementById('wzDetBody');
    try{
      const r=await fetch('/api/wazuh/alert-detail',{method:'POST',headers:{'Content-Type':'application/json'},
        body:JSON.stringify({rule:rec.rule||'',agent:rec.agent||'',ts:rec.ts||'',location:rec.location||''})});
      const d=await r.json().catch(()=>({error:'bad response'}));
      if(wzDetRec!==key) return;                 // user closed/moved on while we were fetching
      if(!body) return;
      if(d && d.found && d.alert){
        body.innerHTML=wzDetRender(d.alert, rec)
          +(d.match&&d.match!=='ts+rule+agent'
            ? '<div style="margin-top:10px;font:10px var(--mono);color:var(--amb)">Matched on '+esc(d.match)+' — timestamp did not match exactly, verify this is the same event.</div>'
            : '');
      }else{
        body.innerHTML='<div style="color:var(--amb);font:12px var(--mono)">'
          +esc((d&&d.reason)||(d&&d.error)||'Not found on the Wazuh server.')+'</div>'
          +'<div style="margin-top:12px">'+wzKV([
              ['Rule', rec.rule],['Level', rec.level],['Agent', rec.agent],
              ['Location', rec.location],['When', fmtTs(rec.ts)],['Detail', rec.desc]])+'</div>';
      }
    }catch(_){
      if(wzDetRec!==key||!body) return;
      body.innerHTML='<div style="color:var(--red);font:12px var(--mono)">Could not reach the backend.</div>';
    }
  }
  sV.addEventListener('click',e=>{
    // never hijack the bin / silence icons, and ignore plain text selection drags
    if(e.target.closest('[data-wzdel],[data-wzsilence]')) return;
    const row=e.target.closest('[data-wzdetail]');
    if(!row) return;
    const k=row.getAttribute('data-wzdetail');
    if(k) wzDetOpen(k);
  });
  const wzDetM=document.getElementById('wzDetModal');
  if(wzDetM){
    const c=document.getElementById('wzDetClose');
    if(c) c.addEventListener('click',wzDetClose);
    wzDetM.addEventListener('click',ev=>{ if(ev.target===wzDetM) wzDetClose(); });
    document.addEventListener('keydown',ev=>{ if(ev.key==='Escape'&&wzDetM.style.cssText) wzDetClose(); });
  }
  // Global trigger: delete now if the server's 60s password window is still open, else prompt.
  // Exposed on window so an inline `onclick` can reach it from any rendered row. Both the inline
  // handler and the delegated listener route through here so the grace window is honored uniformly.
  async function delAsk(k){
    if(!k) return;
    if(Date.now() < delUntil){
      // server window open -> delete straight away (no password re-prompt) within the 60s grace
      await delSend([k]);
      if(renderWazuh) renderWazuh();
      return;
    }
    delShow([k]);
  }
  window.__wzAskDel=delAsk;
  sV.addEventListener('click',e=>{
    const bin=e.target.closest('[data-wzdel]');
    if(bin){ e.preventDefault(); e.stopPropagation(); e.stopImmediatePropagation();
      const k=bin.getAttribute('data-wzdel');
      if(k){ delAsk(k); }   // belt-and-suspenders with the inline handler
      return;
    }
  });
  // integer-friendly count formatter (no trailing .00)
  function wzInt(v){ if(v==null||isNaN(v)) return '—'; v=+v; if(Math.floor(v)===v) return v.toLocaleString(); return (+v.toFixed(2)).toLocaleString(); }
  async function renderWazuh(){
    let payload;
    try{
      const r=await fetch('/api/wazuh',{cache:'no-store'});
      payload=await r.json();
    }catch(_){
      sV.innerHTML='<div class="sv-empty"><span class="big">⚠</span>Could not load /api/wazuh (sidecar status).</div>';
      return;
    }
    const data=(payload&&payload.data)||null;
    const found=payload&&payload.found;
    const upMs=payload&&payload.updated_ms||0;
    const ageSec=upMs?Math.max(0,Math.round((Date.now()-upMs)/1000)):null;
    const live = found && ageSec!==null && ageSec<120; // sidecar pushing in last 2min = live
    // grade ladder from recent alerts
    const gLadder={GREEN:0,AMBER:0,RED:0,UNKNOWN:0};
    // Deleted alerts are filtered SERVER-SIDE by /api/wazuh (persisted ledger), so the
    // feed here is already clean — nothing to filter client-side.
    const alerts=(data&&data.recent_alerts)||[];
    alerts.forEach(a=>{ const g=(a.grade+'').toUpperCase(); if(gLadder[g]!==undefined) gLadder[g]++; else gLadder.UNKNOWN++; });
    const topT=(data&&data.top_talkers)||[];
    const events=data&&data.events_seen, corpus=data&&data.corpus_rows, triage=data&&data.triage_calls;

    const liveDot = live
      ? '<span class="wz-live" style="display:inline-flex;align-items:center;gap:6px;color:var(--grn);font-weight:700"><span style="width:9px;height:9px;border-radius:50%;background:var(--grn);box-shadow:0 0 8px var(--grn)"></span>LIVE</span>'
      : '<span class="wz-live" style="display:inline-flex;align-items:center;gap:6px;color:var(--red);font-weight:700"><span style="width:9px;height:9px;border-radius:50%;background:var(--red)"></span>'+ (found?'STALE':'OFFLINE') +'</span>';
    // per-agent connection light (green = really connected to the manager, red = down/stale)
    const asMap=(data&&data.agent_status&&data.agent_status.by_name)||{};
    function agentDot(name){
      const a=asMap[name||''];
      if(!a) return '<span title="unknown agent status" style="display:inline-block;width:10px;height:10px;border-radius:50%;background:var(--mut);margin-right:6px;flex:none"></span>';
      if(a.connected) return '<span title="'+(a.name||'')+' connected ('+a.age_s+'s ago)" style="display:inline-block;width:10px;height:10px;border-radius:50%;background:var(--grn);box-shadow:0 0 6px var(--grn);margin-right:6px;flex:none"></span>';
      return '<span title="'+(a.name||'')+' '+(a.connection_status||'down')+' (last seen '+a.age_s+'s ago)" style="display:inline-block;width:10px;height:10px;border-radius:50%;background:var(--red);margin-right:6px;flex:none"></span>';
    }

    let html='';

    // ---- KPI header strip ----
    html+='<section style="padding:16px 18px 6px">'
      +'<div class="sv-sec" style="font-size:11px;margin:0 0 10px;display:flex;justify-content:space-between;align-items:center">'
      +'<span>Wazuh ML Detective <span style="color:var(--acc)">· live threat-intel</span> '+liveDot+'</span>'
      +'<span style="display:flex;gap:8px;align-items:center">'
      +'<button type="button" id="wzEditBtn" data-wz-edit="1" style="background:var(--edge2);border:1px solid var(--edge2);color:var(--txt);border-radius:7px;padding:5px 13px;cursor:pointer;font-size:12px;font-weight:600">✎ Edit layout</button>'
      +'</span></div>'
      +'<div class="sv-kpis">'
      +kpi('Events seen',wzInt(events===undefined?null:events),'raw telemetry events'+(found?'':' (no push yet)'))
      +kpi('Corpus base',wzInt(corpus===undefined?null:corpus),'unique norm events learned')
      +kpi('Triage calls',wzInt(triage===undefined?null:triage),'LLM assists (sparse)')
      +kpi('Feed age',ageSec===null?'—':fmtDur(ageSec),live?'sidecar pushing':'updated '+fmtTs(upMs))
      +'</div></section>';

    // ---- Widget canvas: beanpool-style masonry grid (see CSS + HomePage port).
    //      Build every card's HTML here into CARDS[id] keyed by a STABLE id (order comes from
    //      WZ_ORDER, saved in localStorage). After insert, wzPack() measures each tile's real
    //      height and packs them into the shortest column (packHome). The packed tiles get
    //      explicit gridColumn/gridRow, so the layout is a pure CSS grid — nothing can overlap
    //      and every card always has a real cell it can move to (no refusals, no stuck-at-top).
    const CARDS={};

    // severity card — rows carry data-tip for full detail
    let sevHtml='<div class="sv-card sv-list" style="display:block"><div class="sv-sec">Severity — hot now <span style="text-transform:none">(recent alerts by grade · hover a row for full detail)</span></div>';
    if(!found||alerts.length===0){
      sevHtml+='<div class="sv-src-note" style="color:var(--mut)">No anomaly alerts yet. The sidecar is baseline-building its corpus — anomalies appear here as the ML tiers fire.</div>';
    }else{
      sevHtml+='<div style="display:flex;gap:10px;flex-wrap:wrap;margin-bottom:10px">'
        +['RED','AMBER','GREEN','UNKNOWN'].map(g=>{
              const active=(WZ_FILTER===g);
              return '<div data-wzfilter="'+g+'" role="button" tabindex="0" title="Click to '+((active)?'clear filter':'show only '+g+' alerts')+'" style="flex:1;min-width:70px;cursor:pointer;border:1px solid '+((active)?WZ_GRADE_COLOR[g]:'var(--edge)')+';'+(active?('background:'+WZ_GRADE_COLOR[g]+'22'):'')+';border-radius:10px;padding:8px 10px;text-align:center">'
            +'<div style="font:16px var(--mono);font-weight:800;color:'+WZ_GRADE_COLOR[g]+'">'+gLadder[g]+'</div>'
            +'<div style="font:9px var(--mono);color:var(--mut);text-transform:uppercase;letter-spacing:.6px">'+g+(active?' ✕':'')+'</div>'
            +'</div>';
            }).join('');
      sevHtml+='</div>'
        +(WZ_FILTER?('<div style="font:11px var(--mono);color:var(--mut);margin:-4px 0 6px">Showing only <b style="color:'+WZ_GRADE_COLOR[WZ_FILTER]+'">'+WZ_FILTER+'</b> alerts — click the count again to clear.</div>'):'')
        +alerts.filter(a=>!WZ_FILTER || (a.grade+'').toUpperCase()===WZ_FILTER)
          .sort((a,b)=>{ const A=WZ_GRADE_ORDER[((a.grade||'').toUpperCase())]!==undefined?WZ_GRADE_ORDER[((a.grade||'').toUpperCase())]:3; const B=WZ_GRADE_ORDER[((b.grade||'').toUpperCase())]!==undefined?WZ_GRADE_ORDER[((b.grade||'').toUpperCase())]:3; return A-B; }).slice(0,10).map(a=>{
          const g=(a.grade+'').toUpperCase() in gLadder?(a.grade+'').toUpperCase():'UNKNOWN';
          const c=WZ_GRADE_COLOR[g];
          const tip=[
            'Grade: '+g,
            'Type: '+(WZ_KIND[a.kind]||a.kind||'alert'),
            'Agent: '+(a.agent_name||'?'),
            'Decoder: '+(a.decoder_name||'—'),
            'Location: '+(a.location_name||'—'),
            'Tier: '+(a.tier||'?'),
            'Score: '+(a.score!=null?Number(a.score).toFixed(3):'—'),
            'When: '+fmtTs(a.ts),
            (a.detail?('Detail: '+a.detail):''),
            (a.triage&&a.triage!=='deepinfra_unavailable'?('Triage: '+a.triage):(a._triage_deferred?'Triage: deferred (LLM unavailable)':'')),
          ].filter(Boolean).join('\n');
          return '<div class="sv-row wz-row" tabindex="0" data-tip="'+esc(tip)+'" style="display:flex;justify-content:space-between;gap:10px;align-items:center;border-top:1px solid var(--edge);padding:6px 0">'
            +'<span style="min-width:0;flex:1;overflow:hidden;text-overflow:ellipsis;white-space:nowrap">'
            +'<span style="color:'+c+'">'+WZ_GRADE_ICON[g]+'</span> '
            +'<b>'+esc(WZ_KIND[a.kind]||esc(String(a.kind||'Alert'))) +'</b>'
            +(a.agent_name?' <span style="color:var(--acc)">'+esc(a.agent_name)+'</span>':'')
            +(a.decoder_name&&a.decoder_name!==(a.agent_name||'')?' <span style="color:var(--mut)">· '+esc(a.decoder_name)+'</span>':'')
            +(a.location_name&&a.location_name!==(a.agent_name||'')?(a.location_name!==(a.decoder_name||'')?' <span style="color:var(--mut)">· '+esc(String(a.location_name).slice(0,30))+'</span>':''):'')
            +'</span>'
            +'<span style="flex:0 0 auto;color:var(--mut);font:10px var(--mono)">'+esc(a.tier||'t?')+' · '+(a.score!=null?Number(a.score).toFixed(2):'—')+' · '+fmtTs(a.ts)+'</span>'
            +wzSilenceHtml(a,'Silence this alert on the Wazuh host (requires master password)')
            +wzBinHtml(a,'Delete this alert (requires master password)')
            +'</div>';
        }).join('');
    }
    sevHtml+='</div>';
    CARDS.sev=sevHtml;

    // "Top talkers" card — shows EVERY known endpoint with a live green/red connection
    // light (like the Wazuh agent grid), merging emission volume for the ones that talk.
    const countByAgent={};
    (topT||[]).forEach(t=>{ const n=t.agent||''; if(n) countByAgent[n]=(countByAgent[n]||0)+(t.count||0); });
    // Start from every agent the manager knows (agent_status), plus any talker not in it.
    const agentNames=new Set(Object.keys(asMap||{}));
    (topT||[]).forEach(t=>{ const n=t.agent; if(n) agentNames.add(n); });
    const rows=[...agentNames].map(name=>({
      name, count: countByAgent[name]||0,
      rec: (asMap||{})[name]||null,
      last: ((topT||[]).find(t=>t.agent===name)||{}).last||null,
      dot: agentDot(name),
    }))
    // drop agents that never connected (old probe/rogue entries) from the display
    .filter(r=>!(r.rec && /never[_ ]?connected/i.test(String(r.rec.connection_status||''))));
    rows.sort((a,b)=> (!!(b.rec&&b.rec.connected) - !!(a.rec&&a.rec.connected))
      || (b.count-a.count)
      || (a.name<b.name?-1:a.name>b.name?1:0));
    // Show EVERY known endpoint (green + red alike), sorted connected-first then by volume.
    let ttHtml='<div class="sv-card sv-list" style="display:block"><div class="sv-sec">Top talkers <span style="text-transform:none">(all endpoints · connection status)</span></div>';
    if(!rows.length){
      ttHtml+='<div class="sv-src-note" style="color:var(--mut)">No agents reported yet.</div>';
    }else{
      const capped=rows.slice(0,14);
      ttHtml+=capped.map((t,i)=>(
        '<div class="sv-row wz-row" tabindex="0" data-tip="'+esc([
          'Agent: '+t.name,
          'Status: '+(t.rec?(t.rec.connected?'connected':(t.rec.connection_status||'down')+' (last seen '+(t.rec.age_s>=0?t.rec.age_s+'s ago':'never')+')'):'unknown'),
          'Emitted: '+wzInt(t.count)+' events',
        ].concat(t.last?['Last seen: '+fmtTs(t.last)]:[]).join('\n'))+'" style="display:grid;grid-template-columns:auto minmax(0,1fr) auto;gap:10px;align-items:center;border-top:1px solid var(--edge);padding:6px 0">'
        +'<span style="color:var(--acc);font:11px var(--mono)">'+(i+1)+'</span>'
        +'<span style="min-width:0;overflow:hidden;text-overflow:ellipsis;white-space:nowrap;display:flex;align-items:center">'
        +t.dot
        +'<b>'+(t.rec&&!t.rec.connected?'<span style="opacity:.55">':'')+esc(t.name||'?')+(t.rec&&!t.rec.connected?'</span> <span style="color:var(--red);font:10px var(--mono)">'+(t.rec.connection_status||'down')+'</span>':'')+'</b>'
        +'</span>'
        +'<span style="color:var(--txt);font:12px var(--mono)">'+(t.count?wzInt(t.count):'<span style="color:var(--mut)">—</span>')+'</span>'
        +'</div>')).join('');
    }
    ttHtml+='</div>';
    CARDS.tt=ttHtml;

    // source health card
    let srcHtml='<div class="sv-card sv-list" style="display:block"><div class="sv-sec">Source <span style="text-transform:none">(wazuh ML sidecar)</span></div>'
      +'<div class="sv-row wz-row" tabindex="0" data-tip="'+esc('Source: wazuh ML sidecar\\nStatus: '+(found?(live?'connected':'stale'):'no push yet')+'\\nLast update: '+fmtTs(upMs))+'"><span class="sv-name" style="color:var(--mut)">Status</span><span>'+((found?(live?'<span style="color:var(--grn)">connected</span>':'<span style="color:var(--amb)">stale</span>'):'<span style="color:var(--red)">no push yet</span>'))+'</span></div>'
      +'<div class="sv-row wz-row" tabindex="0" data-tip="'+esc('Source: wazuh ML sidecar\\nLast update: '+fmtTs(upMs))+'"><span class="sv-name" style="color:var(--mut)">Last update</span><span>'+fmtTs(upMs)+'</span></div>'
      +'<div class="sv-row wz-row" tabindex="0" data-tip="'+esc('Source: wazuh ML sidecar\\nHealth note: '+((data&&data.source)||'—'))+'"><span class="sv-name" style="color:var(--mut)">Health note</span><span>'+(data&&data.source?esc(data.source):'—')+'</span></div>'
      +'<div class="sv-src-note" style="text-transform:none;letter-spacing:0;font:11px var(--mono);color:var(--mut);margin-top:6px">'+esc('Pushed by the wazuh ML sidecar every ~5s. Raw telemetry stays on the wazuh host; only the sanitised summary reaches this dashboard.')+'</div>'
      +'</div>';
    CARDS.src=srcHtml;

    // =================== Signal cards (human-friendly, clickable + hoverable) ===================
    const dests=(data&&data.network_destinations)||[];
    const secAlerts=(data&&data.security_alerts)||[];
    const progs=(data&&data.top_programs)||[];

    // ---- Card: Security & auth signals (live Wazuh alerts) ----
    let secHtml='<div class="sv-card sv-list" style="display:block"><div class="sv-sec">Security signals <span style="text-transform:none">(live Wazuh alerts · hover a row for detail)</span></div>';
    if(!secAlerts.length){
      secHtml+='<div class="sv-src-note" style="color:var(--mut)">No security-relevant Wazuh alerts in the recent window. This card fills live as auth / sudo / ossec / attack alerts fire.</div>';
    }else{
      secHtml+=secAlerts.slice(0,12).map(a=>{
        const lvl=+a.level||0;
        const col=lvl>=10?'var(--red)':(lvl>=7?'var(--amb)':'var(--grn)');
        const tip=[
          'Rule: #'+(a.rule||'?'),
          'Level: '+lvl,
          'Group: '+(a.group||'—'),
          'Agent: '+(a.agent||'?'),
          'Source: '+(a.location||'—'),
          'When: '+fmtTs(a.ts),
          'Detail: '+(a.desc||'—'),
        ].join('\n');
        return '<div class="sv-row wz-row" tabindex="0" data-tip="'+esc(tip)+'"'+wzDetailAttr(a)+' style="display:flex;justify-content:space-between;gap:10px;align-items:center;border-top:1px solid var(--edge);padding:6px 0">'
          +'<span style="min-width:0;flex:1;overflow:hidden;text-overflow:ellipsis;white-space:nowrap">'
          +'<span style="display:inline-block;width:8px;height:8px;border-radius:50%;background:'+col+';margin-right:8px"></span>'
          +'<b>'+esc(a.desc||a.group||'alert')+'</b>'
          +(a.group?' <span class="sv-pill" style="margin-left:4px">'+esc(a.group)+'</span>':'')
          +(a.agent?' <span style="color:var(--acc)">'+esc(a.agent)+'</span>':'')
          +'</span>'
          +'<span style="flex:0 0 auto;color:var(--mut);font:10px var(--mono)">L'+lvl+' · '+fmtTs(a.ts)+'</span>'
          +wzSilenceHtml(a,'Silence this signal on the Wazuh host (requires master password)')
          +wzBinHtml(a,'Delete this security signal (requires master password)')
          +'</div>';
      }).join('');
    }
    secHtml+='</div>';
    CARDS.sec=secHtml;

    // ---- Card: Top programs by agent ----
    let pgHtml='<div class="sv-card sv-list" style="display:block"><div class="sv-sec">Top programs <span style="text-transform:none">(who is emitting · hover for detail)</span></div>';
    if(!progs.length){
      pgHtml+='<div class="sv-src-note" style="color:var(--mut)">No program streams detected yet.</div>';
    }else{
      pgHtml+=progs.slice(0,10).map((p,i)=>{
        const tip=['Program: '+(p.program||'?'),'Agent: '+(p.agent||'?'),'Emitted: '+(p.count||0)+' events'].join('\n');
        return '<div class="sv-row wz-row" tabindex="0" data-tip="'+esc(tip)+'" style="display:grid;grid-template-columns:auto minmax(0,1fr) auto;gap:10px;align-items:center;border-top:1px solid var(--edge);padding:6px 0">'
          +'<span style="color:var(--amb);font:11px var(--mono)">'+(i+1)+'</span>'
          +'<span style="min-width:0;overflow:hidden;text-overflow:ellipsis;white-space:nowrap"><b>'+esc(p.program||'?')+'</b>'
          +(p.agent?' <span style="color:var(--acc)">· '+esc(p.agent)+'</span>':'')+'</span>'
          +'<span style="color:var(--txt);font:12px var(--mono)">'+wzInt(p.count)+'</span>'
          +'</div>';
      }).join('');
    }
    pgHtml+='</div>';
    CARDS.pg=pgHtml;

    // ---- Card: Network destinations (with flags) ----
    let nwHtml='<div class="sv-card sv-list" style="display:block"><div class="sv-sec">Network destinations <span style="text-transform:none">(public IPs seen · country via GeoLite · hover for detail)</span></div>';
    if(!dests.length){
      nwHtml+='<div class="sv-src-note" style="color:var(--mut)">No public destination IPs in the recent window (traffic is mostly local/private, or still baseline-building).</div>';
    }else{
      nwHtml+=dests.slice(0,12).map((d,i)=>{
        const geo=d.geo; const cc=(geo&&geo.cc)||'';
        const flagHtml=cc?('<span>'+flag(cc)+'</span>'):'<span style="color:var(--mut)">⚪</span>';
        const country=(geo&&geo.country)?geo.country:(cc?cc:'unknown');
        const tip=[
          'IP: '+(d.ip||'?'),
          'Country: '+country+(cc?' ('+cc+')':''),
          (geo&&geo.city?('City: '+geo.city):''),
          'Agent (source): '+(d.agent||'?'),
          'Seen: '+(d.count||0)+'x',
          'Last: '+fmtTs(d.last),
          (geo&&geo.lat?('Lat/Lon: '+geo.lat.toFixed(2)+', '+geo.lon.toFixed(2)):''),
        ].filter(Boolean).join('\n');
        return '<div class="sv-row wz-row" tabindex="0" data-tip="'+esc(tip)+'" style="display:grid;grid-template-columns:auto minmax(0,1fr) auto;gap:10px;align-items:center;border-top:1px solid var(--edge);padding:6px 0">'
          +'<span style="font-size:15px;flex:0 0 auto;width:24px;text-align:center">'+flagHtml+'</span>'
          +'<span style="min-width:0;overflow:hidden;text-overflow:ellipsis;white-space:nowrap">'
          +'<b style="font:12px var(--mono)">'+esc(d.ip||'?')+'</b>'
          +(country?(' <span style="color:var(--mut)">· '+esc(country)+'</span>'):'')
          +(d.agent?' <span style="color:var(--acc)">· '+esc(d.agent)+'</span>':'')
          +'</span>'
          +'<span style="color:var(--txt);font:12px var(--mono)">'+wzInt(d.count)+'</span>'
          +'</div>';
      }).join('');
    }
    nwHtml+='<div class="sv-src-note" style="text-transform:none;letter-spacing:0;font:11px var(--mono);color:var(--mut);margin-top:6px">'+esc('Destinations are the public IPs your agents contacted (parsed from Wazuh event text); country is resolved offline via GeoLite. IPs without a flag have no GeoLite entry — that is honest missing data, not a bug.')+'</div>';
    nwHtml+='</div>';
    CARDS.nw=nwHtml;

    // ---- Card: Threat / high-severity alerts (malware + active-response pipeline) ----
    const mw=secAlerts.filter(a=>+a.level>=7).slice(0,10);
    let mwHtml='<div class="sv-card sv-list" style="display:block"><div class="sv-sec">Threat alerts <span style="text-transform:none">(level ≥ 7 · hover for detail)</span></div>';
    if(!mw.length){
      mwHtml+='<div class="sv-src-note" style="color:var(--mut)">No high-severity alerts in the window. Wired to Wazuh high-severity + active-response rule groups — fills as real detections fire (malware, auth attacks, CVE).</div>';
    }else{
      mwHtml+=mw.map(a=>{
        const lvl=+a.level||0;
        const col=lvl>=10?'var(--red)':'var(--amb)';
        const icon=lvl>=10?'🔴':'🟠';
        const tip=['Rule: #'+(a.rule||'?'),'Level: '+lvl,'Agent: '+(a.agent||'?'),'Source: '+(a.location||'—'),'When: '+fmtTs(a.ts),'Detail: '+(a.desc||'—')].join('\n');
        return '<div class="sv-row wz-row" tabindex="0" data-tip="'+esc(tip)+'" style="display:flex;justify-content:space-between;gap:10px;align-items:center;border-top:1px solid var(--edge);padding:6px 0">'
          +'<span style="min-width:0;flex:1;overflow:hidden;text-overflow:ellipsis;white-space:nowrap"><span style="color:'+col+'">'+icon+'</span> <b>'+esc(a.desc||a.group||'alert')+'</b>'
          +(a.agent?' <span style="color:var(--acc)">· '+esc(a.agent)+'</span>':'')+'</span>'
          +'<span style="flex:0 0 auto;color:var(--mut);font:10px var(--mono)">L'+lvl+'</span>'
          +wzSilenceHtml(a,'Silence this threat alert on the Wazuh host (requires master password)')
          +wzBinHtml(a,'Delete this security signal (requires master password)')
          +'</div>';
      }).join('');
    }
    mwHtml+='</div>';
    CARDS.mw=mwHtml;

    // ---- Card: MITRE ATT&CK coverage map (P1 blind-spot radar) ----
    // (MITRE_FRIENDLY is module-scope, shared with the full list view / wzListHtml.)
    const mcvg=(data&&data.mitre_coverage)||null;
    const mcTac=(mcvg&&mcvg.tactics)||[];
    const mcCovered=(mcvg&&mcvg.total)?(mcvg.total-((mcTac.find(m=>((m.tactic||'').trim()==='(untagged)'||m.tactic===''))||{}).count||0)):0;
    const mcCoverPct=(mcvg&&mcvg.total)?Math.round((mcCovered/mcvg.total)*100):0;
    let mcHtml='<div class="sv-card sv-list" style="display:block"><div class="sv-sec"><span class="wz-row" tabindex="0" data-tip="'+esc('What is this card?\\nThis is your BLIND-SPOT radar. Each box = one '+"MITRE ATT&CK"+' tactic, and the number = how many events we could confidently label as that kind of attack. Hover any box for a plain-English explanation.\\n\\nWhy it matters: a tactic with few or no events is NOT proof it is safe — it is usually proof we cannot SEE it from raw journald. It is a place where an attack could happen without us noticing. The untagged bucket is free-text we could not confidently map to any tactic — honest missing data, not a lie.\\n\\nThe green % at the top is how much of all events we can confidently label — the rest is untagged journald noise your system generates every day.')+'">MITRE coverage <span style="text-transform:none">(what journald can see · hover any box 🛈)</span></span></div>';
    if(!mcTac.length){
      mcHtml+='<div class="sv-src-note" style="color:var(--mut)">No tagged events yet — the cohort needs a first pass over the archive before coverage builds.</div>';
    }else{
      mcHtml+='<div style="display:flex;gap:10px;flex-wrap:wrap;margin-bottom:8px">'
        +'<div class="wz-row" tabindex="0" data-tip="'+esc('Coverage = the % of ALL events we could confidently label with a MITRE tactic. The rest is untagged daily journald noise. Raising this isn\'t the goal by itself — it just shrinks your unknown zone.')+'" style="flex:1;min-width:90px;border:1px solid var(--edge);border-radius:9px;padding:7px 9px;background:rgba(16,22,30,.4)"><div style="font:9px var(--mono);text-transform:uppercase;color:var(--mut)">Labelled</div><div style="font:15px var(--mono);font-weight:800;color:'+(mcCoverPct<50?'var(--amb)':'var(--grn)')+'">'+mcCoverPct+'%</div></div>'
        +'<div class="wz-row" tabindex="0" data-tip="'+esc('Total events in the lake this coverage is built from. Pure volume — bigger just means more log lines looked at.')+'" style="flex:1;min-width:90px;border:1px solid var(--edge);border-radius:9px;padding:7px 9px;background:rgba(16,22,30,.4)"><div style="font:9px var(--mono);text-transform:uppercase;color:var(--mut)">Events</div><div style="font:15px var(--mono);font-weight:800;color:var(--txt)">'+wzInt(mcvg.total)+'</div></div>'
        +'</div>'
        +'<div style="display:flex;flex-wrap:wrap;gap:8px;margin-bottom:6px">'
        +mcTac.slice(0,12).map(t=>{
          const tac=(t.tactic||'').trim();
          const isUntagged=(tac==='(untagged)'||tac===''||tac==='null');
          const col=isUntagged?'var(--mut)':'var(--acc)';
          const pct=(mcvg.total&&mcvg.total>0)?Math.round((t.count/mcvg.total)*100):0;
          const friendly=MITRE_FRIENDLY[tac.toLowerCase()]||(isUntagged?'Events we could NOT confidently pin to a specific attack tactic — mostly everyday system activity (systemd, kernel, dbus, network manager). Some real attack log-lines can hide here because the text is ambiguous. This is the honest measurement of what we cannot see.':'We do not have a plain-English note for this tactic yet; the count tells you how often it shows up.');
          const tip=['#'+tac.toUpperCase()+' — '+pct+'% of all events',
            '',
            'What it means: '+friendly,
            '',
            'Seen '+wzInt(t.count)+' times. Low number ≠ safe; it often means we cannot observe it from journald.'].join('\n');
          return '<div class="wz-row wz-mctac" tabindex="0" data-wz-mctac="'+esc(tac)+'" data-tip="'+esc(tip+'\n\nClick to open this tactic\'s detail (top hosts, event sources, locations, techniques)')+'" style="flex:1 1 150px;min-width:150px;border:1px solid var(--edge);border-radius:9px;padding:7px 9px;background:rgba(16,22,30,.4);cursor:pointer">'
            +'<div style="font:10px var(--mono);text-transform:uppercase;letter-spacing:.5px;color:'+col+';white-space:nowrap;overflow:hidden;text-overflow:ellipsis">'+'#'+esc(tac)+' 🛈</div>'
            +'<div style="font:13px var(--mono);font-weight:800;color:var(--txt);margin-top:2px">'+wzInt(t.count)+'</div>'
            +'<div style="height:4px;background:var(--edge);border-radius:2px;margin-top:5px"><div style="height:4px;border-radius:2px;background:'+col+';width:'+Math.max(2,pct)+'%"></div></div>'
            +'</div>';
      }).join('');
      mcHtml+='</div>'
        +'<div class="sv-src-note" style="text-transform:none;letter-spacing:0;font:10px var(--mono);color:var(--mut);margin-top:4px">'+esc('Hover any box for a plain-English explanation. '+wzInt(mcCovered)+' of '+wzInt(mcvg.total)+' events labelled ('+mcCoverPct+'%). A tactic with few = a place journald cannot see into — decide whether to hunt there or accept the gap.')+'</div>';
    }
    mcHtml+='</div>';
    CARDS.mc=mcHtml;

    // ---- Card: Detection health / noise proxy —— which detector cries wolf ----
    // (SIG_FRIENDLY is module-scope, shared with the full list view / wzListHtml.)
    const sh=(data&&data.signal_health)||null;
    const shSigs=(sh&&sh.signals)||[];
    let dhHtml='<div class="sv-card sv-list" style="display:block"><div class="sv-sec"><span class="wz-row" tabindex="0" data-tip="'+esc('What is this card?\\nEvery detector in the sidecar produces alerts. This card shows WHICH one is shouting, and how much of the recent noise each one causes.\\n\\nThe number is count of alerts in the recent window. The '+"NOISE SHARE"+'% is what fraction of recent alerts came from the SINGLE loudest detector. If one detector is responsible for most of the noise, chances are it is the one crying wolf — and it is the one to tune. Hover a signal row for a plain-English '+"'what is this'"+' explanation.')+'">Detection health <span style="text-transform:none">(which detector is shouting · hover a row 🛈)</span></span></div>';
    if(!sh||sh.recent_total===0){
      dhHtml+='<div class="sv-src-note" style="color:var(--mut)">No alerts in the window yet — the detector is still in its learning period. Volume split appears here as anomalies fire.</div>';
    }else{
      dhHtml+='<div style="display:flex;gap:10px;flex-wrap:wrap;margin-bottom:8px">'
        +'<div class="wz-row" tabindex="0" data-tip="'+esc('How many anomaly alerts the sidecar produced in the recent window. A steady trickle is normal; a sudden wall is either a real attack or a broken/noisy detector — the noise share tells you which.')+'" style="flex:1;min-width:90px;border:1px solid var(--edge);border-radius:9px;padding:7px 9px;cursor:help"><div style="font:9px var(--mono);text-transform:uppercase;color:var(--mut)">Alerts (window)</div><div style="font:15px var(--mono);font-weight:800;color:'+((sh.noise_share>0.6)?'var(--red)':'var(--txt)')+'">'+wzInt(sh.recent_total)+' 🛈</div></div>'
        +'<div class="wz-row" tabindex="0" data-tip="'+esc('Noise share = how much of recent alerts came from the SINGLE loudest detector. High (red) means one detector is dominating — that is the one to tune or it will bury the real signals. Low = the alarms are spread out, which is healthier.')+'" style="flex:1;min-width:90px;border:1px solid var(--edge);border-radius:9px;padding:7px 9px;cursor:help"><div style="font:9px var(--mono);text-transform:uppercase;color:var(--mut)">Noise share</div><div style="font:15px var(--mono);font-weight:800;color:'+((sh.noise_share>0.6)?'var(--red)':'var(--amb)')+'">'+Math.round((sh.noise_share||0)*100)+'% 🛈</div><div style="font:9px var(--mono);color:var(--mut)">top signal</div></div>'
        +'</div>'
        +shSigs.slice(0,8).map(s=>{
          const pct=(sh.recent_total&&sh.recent_total>0)?Math.round((s.count/sh.recent_total)*100):0;
          const col=pct>60?'var(--red)':(pct>30?'var(--amb)':'var(--grn)');
          // signal string is "tier:kind" (e.g. t1:novel_event)
          const kind=(s.signal||'').split(':').pop()||'';
          const friendly=SIG_FRIENDLY[kind]||('This detector produced '+pct+'% of recent alerts. We have no plain-English note for it yet, but the count shows how often it fires.');
          // top host(s) for this signal (sidecar now sends per-signal hosts) — so you don't
          // have to dig through the alert list to find WHO is shouting.
          const hs=(s.hosts&&s.hosts.length)?s.hosts:null;
          const hostTxt=hs?hs.map(h=>h.agent+(hs.length>1&&h.share<1?(' '+Math.round(h.share*100)+'%'):'')).join(' · '):'?';
          const tip=[(s.signal||'').toUpperCase()+' — '+pct+'% of recent alerts',
            '',
            'What it means: '+friendly,
            '',
            'Fired '+wzInt(s.count)+' times in the recent window.'+(pct>60?' Because it dominates the volume, it is the most likely to be noisy and the first one to tune.':'')+(hs?(' Top host: '+hostTxt):'')].join('\n');
          return '<div style="border-top:1px solid var(--edge);padding:5px 0">'
            +'<div class="wz-row" tabindex="0" data-tip="'+esc(tip)+'" style="display:flex;justify-content:space-between;gap:8px;align-items:center;cursor:help">'
            +'<span style="font:11px var(--mono);color:'+col+';width:10px;flex:0 0 auto">'+((pct>60)?'⚠':'•')+'</span>'
            +'<span style="min-width:0;flex:1;overflow:hidden;text-overflow:ellipsis;white-space:nowrap;font:12px var(--mono)">'+esc(s.signal)+' <span style="color:var(--mut);font-size:10px">🛈</span></span>'
            +'<span style="color:var(--txt);font:12px var(--mono)">'+wzInt(s.count)+'</span>'
            +'</div>'
            +(hs?'<div style="margin:2px 0 0 18px;font:10px var(--mono);color:var(--acc)">host '+esc(hostTxt)+'</div>':'')
            +'</div>';
      }).join('')
        +'<div class="sv-src-note" style="text-transform:none;letter-spacing:0;font:10px var(--mono);color:var(--mut);margin-top:4px">'+esc('Hover any row for a plain-English explanation. '+(sh.noise_share>0.6?'High noise share: one detector dominates — tell me and I will tune it.':'Split looks balanced. Approved-verdict false-positive rates arrive once the P4 feedback loop accrues data.'))+'</div>';
    }
    dhHtml+='</div>';
    CARDS.dh=dhHtml;

    if(WZ_VIEW==='list'){
      // full-width related view for whichever card launched "Open" (data + key tell it what to show)
      html+=wzListHtml(data, WZ_LIST_KEY, found, live, upMs);
    }else{
      // CARDS now has the 9 cards under stable ids. Render them in SAVED order (WZ_ORDER, keys only
      // for cards that exist). Tiles carry data-wzcard=id so wzPack / the drag know which slot they are.
      const order=(wzOrder||CARDS_ORDER).filter(id=>CARDS[id]);
      html+='<div class="wz-canvas">'
        + order.map(id=>'<div class="wz-tile" data-wzcard="'+id+'">'
                  +'<a class="wz-open" href="#" data-wzopen="'+id+'" title="Open a full related view for this card">Open</a>'
            +CARDS[id]
            +'<span class="wz-resize" data-wzresize="'+id+'" title="drag to resize — width snaps 1x/2x/3x of a column, height is free"></span>'
          +'</div>').join('')
        +'</div>'
        // a single fixed ghost band that follows the pointer while arranging (drawn only on lift)
        +'<div class="wz-ghost" id="wzGhost" hidden><b></b><span></span></div>';
    }

    sV.innerHTML=html;
    wzPack();
    // keep arrange mode's canvas + Edit/Done label consistent across 4s re-renders (the
    // button text and arranging class were just wiped by the innerHTML swap above).
    if(wzArranging){
      const c=sV.querySelector('.wz-canvas'); if(c) c.classList.add('arranging');
      const b=sV.querySelector('#wzEditBtn');
      if(b){ b.textContent='✔ Done'; b.style.outline='1px solid var(--acc)'; }
    }
  }
  // ---- beanpool-port: masonry grid + arrange drag/reorder (all vanilla, bound ONCE). ----
  // A "standard single card" = ONE of the KPI strip columns (e.g. the "Events" card), so the
  // cards visibly line up with the header row: column width tracks the measured KPI card width.
  const HOME_COLUMN_MAX=576, HOME_COLUMN_GAP=10;   // max + gap (gap matches the KPI strip's own gap
  // so card columns tile edge-to-edge with the 4-up header row and use the full width)
  const HOME_PACK_ROW_HEIGHT=4, HOME_PACK_ROW_GAP=16;
  // measure the live width of one KPI card (the strip spans the full inner width and splits
  // evenly, so each card — "Events", "Corpus base", … — is 1 standard column).
  function wzKpiWidth(){
    const k=sV.querySelector('.sv-kpis > *');
    if(k){ const w=k.getBoundingClientRect().width; if(Number.isFinite(w)&&w>=120&&w<=1600) return w; }
    return HOME_COLUMN_MAX;
  }
  function wzColumnsFor(width){
    if(!Number.isFinite(width)) return 1;
    // MOBILE / narrow screens → single full-width column so every card is wide and easy to read
    // (mirrors the markets tab's `@media(max-width:560px){…:1fr}`). Text + cards snap to screen
    // width instead of squeezing into a few thin KPI-sized columns.
    if(width < 620) return 1;
    // minimum column width: never pack so many thin columns that text overflows. This mirrors the
    // markets/smart grids' `minmax(min(280px,100%),1fr)` — a card must stay readable, so we drop
    // columns rather than shrink them below ~280px.
    const colW=Math.max(wzKpiWidth(), 280);
    // no hard cap at 3 — match the KPI strip (4 cards) so the full width stays usable; a wide
    // screen lets 4+ columns fit instead of stranding cards in a 3-column strip with dead space
    // on the right (under "Feed age").
    const fit=Math.floor((width+HOME_COLUMN_GAP)/(colW+HOME_COLUMN_GAP));
    return Math.max(1, Math.min(4, fit));
  }
  // the saved card order, default the original card sequence; persisted across renders/reloads.
  const CARDS_ORDER=['sev','tt','src','mc','dh','sec','pg','nw','mw'];
  let wzOrder=null;
  try{ wzOrder=JSON.parse(localStorage.getItem('ml-wzorder')||'null'); }catch(_){ wzOrder=null; }
  // A stale saved order (from before cards were added) must not hide the new cards: keep any
  // saved order only if it already covers the full current set; otherwise merge the new ids in
  // after the saved ones so the user's layout persists while new cards still appear.
  if(!Array.isArray(wzOrder) || wzOrder.length!==CARDS_ORDER.length || !CARDS_ORDER.every(id=>wzOrder.includes(id))){
    if(Array.isArray(wzOrder) && wzOrder.length){
      const missing=CARDS_ORDER.filter(id=>!wzOrder.includes(id));
      wzOrder=wzOrder.concat(missing.filter(id=>id!=='sev'&&id!=='tt'&&id!=='src'&&id!=='sec'&&id!=='pg'&&id!=='nw'&&id!=='mw'));
      if(wzOrder.length!==CARDS_ORDER.length || !CARDS_ORDER.every(id=>wzOrder.includes(id))) wzOrder=CARDS_ORDER.slice();
    } else {
      wzOrder=CARDS_ORDER.slice();
    }
  }
  function wzSaveOrder(){ try{ localStorage.setItem('ml-wzorder', JSON.stringify(wzOrder)); }catch(_){} }
  // measured natural heights per card id (px), refilled by wzPack after every render
  let wzH={};
  // per-card user resize state: {cols: 1..3 (width snaps to 1x/2x/3x of a standard column),
  //                               h: px (free height, or absent = natural content height)}.
  // Persisted so drag+resize layout survives reloads (alongside ml-wzorder).
  let wzSize={};
  try{ wzSize=JSON.parse(localStorage.getItem('ml-wzsize')||'{}')||{}; }catch(_){ wzSize={}; }
  function wzSaveSize(){ try{ localStorage.setItem('ml-wzsize', JSON.stringify(wzSize)); }catch(_){} }
  function wzItem(cardId){
    const s=wzSize[cardId]||{};
    // effective height = the larger of the card's natural content height and the user's
    // forced resize height (a card can never be shrunk below its own content).
    const h=Math.max(wzH[cardId]||0, Number(s.h)||0);
    const cols=Math.max(1,Math.min(3, Number(s.cols)||1));
    return {id:cardId, height:h, cols, movable:true};
  }
  function wzItems(){ return wzOrder.map(wzItem); }
  /** packHome: shortest-column masonry placement, colSpan-aware. A card spanning multiple
   *  columns sits on the lowest available window of `cols` consecutive columns (beanpool's
   *  home-place.ts extended for spans). */
  function packHome(cards, cols){
    const columnCount=Math.max(1,Math.floor(cols));
    const bottoms=new Array(columnCount).fill(1);
    const result=[];
    for(const card of cards){
      const h=Math.max(0, card.height||0);
      const span=Math.ceil((h+HOME_PACK_ROW_GAP)/HOME_PACK_ROW_HEIGHT);
      const cs=Math.max(1, Math.min(columnCount, card.cols||1));
      // find the window of `cs` consecutive columns whose highest bottom is the smallest
      let win=0, winTop=Infinity;
      for(let s=0; s<=columnCount-cs; s++){
        let top=0; for(let c=s;c<s+cs;c++){ if(bottoms[c]>top) top=bottoms[c]; }
        if(top<winTop){ winTop=top; win=s; }
      }
      const col=win+1; const rowStart=winTop;
      result.push({id:card.id, col, rowStart, rowSpan:span, cols:cs});
      for(let c=win;c<win+cs;c++) bottoms[c]=rowStart+span;
    }
    return result;
  }
  /** placedBoxes: px boxes per id from the packing (mirrors core). point is from grid corner. */
  function placedBoxes(items, cols, colWidth, gap){
    const boxes=new Map();
    if(!(cols>1)){ let y=0; for(const it of items){ const height=Math.max(0,it.height||0); boxes.set(it.id,{x:0,y,width:colWidth,height}); y+=height+gap; } return boxes; }
    const heights=new Map(items.map(it=>[it.id,Math.max(0,it.height||0)]));
    for(const p of packHome(items, Math.floor(cols))){
      boxes.set(p.id,{ x:(p.col-1)*(colWidth+gap), y:(p.rowStart-1)*HOME_PACK_ROW_HEIGHT, width:colWidth*p.cols+gap*(p.cols-1), height:heights.get(p.id)||0 });
    }
    return boxes;
  }
  function _dist(p,b){ const dx=p.x<b.x?b.x-p.x:p.x>b.x+b.width?p.x-(b.x+b.width):0; const dy=p.y<b.y?b.y-p.y:p.y>b.y+b.height?p.y-(b.y+b.height):0; return Math.hypot(dx,dy); }
  /** reorderIds: items with `id` brought to place `to` among ids in `movable` (mirrors core).
   *  Items may be objects `{id}` (beanpool) OR plain strings (our wzOrder array); both handled. */
  const _idOf=o=>(o&&typeof o==='object'&&'id'in o)?o.id:o;
  function reorderIds(items, movable, id, to){
    const slots=[]; items.forEach((c,i)=>{ if(movable.includes(_idOf(c))) slots.push(i); });
    const order=slots.map(i=>items[i]); const from=order.findIndex(c=>_idOf(c)===id);
    const out=[...items]; if(from<0) return out;
    order.splice(to,0,...order.splice(from,1));
    slots.forEach((slot,k)=>{ out[slot]=order[k]; });
    return out;
  }
  /** placeLifted: where the held card lands with the pointer at `point` (mirrors @beanpool/core). */
  function placeLifted(items, liftedId, point, cols, colWidth, gap, current){
    const movable=items.filter(it=>it.movable).map(it=>it.id);
    if(!movable.includes(liftedId)) return current;
    let best=current, bestD=Infinity;
    for(let to=0; to<movable.length; to++){
      const box=placedBoxes(reorderIds(items, movable, liftedId, to), cols, colWidth, gap).get(liftedId);
      if(!box) continue;
      const d=_dist(point,box);
      const nearer=d<bestD-1e-6;
      const tie=!nearer && Math.abs(d-bestD)<=1e-6;
      if(nearer || (tie && (Math.abs(to-current)<Math.abs(best-current) || (Math.abs(to-current)===Math.abs(best-current)&&to<best)))){ best=to; bestD=d; }
    }
    return best;
  }
  /** measure each tile's natural height, then pack + place (gridColumn/gridRow). Called after every render. */
  function wzPack(){
    const canvas=sV.querySelector('.wz-canvas');
    if(!canvas) return;
    const tiles=[...canvas.querySelectorAll('.wz-tile[data-wzcard]')];
    if(!tiles.length){ canvas.style.display=''; return; }
    // (1) natural measure pass: clear explicit row placement (keep column spans so a 2x/3x
    //     wide card measures at its real width), read each tile's content height.
    const cols=wzColumnsFor(canvas.clientWidth);
    canvas.style.display='grid';
    const kW=Math.max(wzKpiWidth(), 280);
    // columns are at least `kW` wide (readable) but stretch to fill available width — this both
    // matches the KPI card width on wide desktops and snaps cards to screen width on smaller ones.
    canvas.style.gridTemplateColumns=(cols>1)?`repeat(${cols}, minmax(${kW}px, 1fr))`:'100%';
    canvas.style.columnGap=cols>1?HOME_COLUMN_GAP+'px':'0';
    // left-align the column block so a 1x card in the first column lines up flush with the
    // full-width KPI strip above it even on wide (zoomed-out) screens — never centered mid-screen.
    canvas.style.justifyContent='start';
    canvas.style.alignItems='start';
    tiles.forEach(t=>{
      const id=t.getAttribute('data-wzcard'); const cs=(wzSize[id]&&wzSize[id].cols)||1;
      t.style.gridRow=''; t.style.gridColumn=(cols>1&&cs>1)?`auto / span ${Math.min(cs,cols)}`:'';
      t.style.height='';   // measure natural content height (flex .sv-card shrinks to fit)
      t.removeAttribute('data-placed');
    });
    let hgt={}; tiles.forEach(t=>{ hgt[t.getAttribute('data-wzcard')]=t.offsetHeight||0; });
    wzH=hgt;
    // (2) pack in WZORDER order (the source of truth; DOM nodes are NOT reordered on drag —
    //     only their grid positions change — so packing by DOM order would revert a drag).
    //     Uses wzItems(), NOT CARDS (which is out of scope here) — the old `filter(id=>CARDS[id])`
    //     threw a ReferenceError on every pack, silently falling back to plain auto-flow →
    //     that is what produced the stranded-card gaps. wzOrder only ever contains valid ids.
    const items=wzItems();
    if(cols>1){
      canvas.style.gridAutoRows=HOME_PACK_ROW_HEIGHT+'px';
      const packed=packHome(items, cols);
      const map=new Map(packed.map(p=>[p.id,p]));
      tiles.forEach(t=>{ const p=map.get(t.getAttribute('data-wzcard')); if(p){
        t.style.gridColumn=p.cols>1?(p.col+' / span '+p.cols):String(p.col);
        t.style.gridRow=p.rowStart+' / span '+p.rowSpan;
        // only a user-resized-taller card gets a forced height (its flex .sv-card body then
        // stretches to fill the full cell). Normal cards keep their natural flush height.
        const id=t.getAttribute('data-wzcard');
        const h2=wzSize[id]&&wzSize[id].h;
        if(h2) t.style.height=Math.max(h2, wzH[id]||0)+'px';
        t.setAttribute('data-placed','1'); } });
    }else{
      canvas.style.gridAutoRows='';
      tiles.forEach(t=>{ t.style.gridColumn=''; });
      // one column: natural flow, rows stacked (still no overlap)
    }
  }
  // ---- arrange mode (beanpool useArrangeDrag port): ghost follows pointer, list reorders live. ----
  let wzArranging=false;
  const wzGhost=()=>document.getElementById('wzGhost');
  // The drag gesture state
  let wzGest=null;
  function wzCardEl(id){ return sV.querySelector('.wz-tile[data-wzcard="'+id+'"]'); }
  // compute the layout geometry shared by drag + resize from a live canvas element
  function wzGrid(grid){
    const cols=wzColumnsFor(grid.clientWidth);
    const n=cols>1?cols:1;
    // column width: what a single card actually renders at — floor at kpi/280 for readability, but
    // stretch to fill available space (1fr) so snap geometry matches the pixels on screen.
    const minW=Math.max(wzKpiWidth(), 280);
    const colWidth=(cols>1)?(grid.clientWidth-(cols-1)*HOME_COLUMN_GAP)/cols:Math.min(minW, grid.clientWidth);
    // canvas is left-aligned (justifyContent:start) so column 1 begins at the content-box
    // left; drag snap maps pointer coords relative to that edge.
    const left=(()=>{ let pl=0; try{ pl=parseFloat(getComputedStyle(grid).paddingLeft)||0; }catch(_){} return pl; })();
    return {cols, n, colWidth, left};
  }
  // ---- bottom-corner resize: width snaps to 1x/2x/3x of a standard column, height is free ----
  let wzResize=null;   // active resize gesture {id, sx, sy, start cols/height, minH}
  function wzStartResize(e, tile, id){
    const grid=tile.closest('.wz-canvas'); if(!grid) return;
    const g=wzGrid(grid);
    const s=wzSize[id]||{};
    // number of columns the card spans at the START of this gesture. This baseline is FROZEN for
    // the whole gesture — the snap mid-way must always be computed from the original width, or a
    // "current width" that keeps growing would skip right past 2x straight to 3x.
    const startCols=Math.max(1, Math.min(g.cols, (s.cols)||1));
    // current displayed height at gesture start (force floor = natural content height; a card can
    // never be shrunk below its own content).
    const minH=Math.max(0, wzH[id]||0);
    const startH=Math.max(minH, (s.h)||0);
    wzResize={id, g, sx:e.clientX, sy:e.clientY, startCols, startW:
      g.colWidth*startCols+(startCols-1)*HOME_COLUMN_GAP, startH, minH};
    try{ tile.setPointerCapture(e.pointerId); }catch(_){/* synthetic/foreign pointer: ignore */}
    e.preventDefault();
  }
  function wzResizeMove(ev){
    const rz=wzResize; if(!rz) return;
    const g=rz.g;
    const dx=ev.clientX-rz.sx, dy=ev.clientY-rz.sy;
    // WIDTH: snapped to the column count whose full width is closest to (start width + dx).
    // widthOf(c) = c*colWidth + (c-1)*gap = (colWidth+gap)*c - gap → so
    // c ≈ (width+gap)/(colWidth+gap). Rounding there yields the nearest 1x/2x/3x boundary.
    const targetW=rz.startW+dx;
    const approx=(targetW+HOME_COLUMN_GAP)/(g.colWidth+HOME_COLUMN_GAP);
    let newCols=Math.max(1, Math.min(g.cols, Math.round(approx)));
    // HEIGHT: free px, but never smaller than the card's natural content height
    const newH=Math.max(rz.minH, rz.startH+dy);
    const changedCols=newCols!==(wzSize[rz.id]&&wzSize[rz.id].cols)||0;
    const changedH=Math.abs(newH-((wzSize[rz.id]&&wzSize[rz.id].h)||0))>1;
    if(!changedCols&&!changedH) return;
    wzSize[rz.id]=Object.assign({}, wzSize[rz.id]||{}, {cols:newCols, h:Math.round(newH)});
    wzSaveSize(); wzPack();   // live repack so the reflow is visible while dragging
  }
  function wzResizeUp(){
    wzSaveSize(); wzResize=null; wzPack();
    window.removeEventListener('pointermove',wzResizeMove);
    window.removeEventListener('pointerup',wzResizeUp);
  }
  // Edit/Done toggle (delegated, survives re-render)
  sV.addEventListener('click',e=>{
    const btn=e.target.closest('#wzEditBtn');
    if(!btn) return;
    wzArranging=!wzArranging;
    const canvas=sV.querySelector('.wz-canvas');
    if(canvas) canvas.classList.toggle('arranging',wzArranging);
    btn.textContent=wzArranging?'✔ Done':'✎ Edit layout';
    btn.style.outline=wzArranging?'1px solid var(--acc)':'';
  });
  // drag start: only in arrange mode, on a tile (the whole card is the handle, like beanpool)
  sV.addEventListener('pointerdown',e=>{
    if(!wzArranging) return;
    const tile=e.target.closest('.wz-tile[data-wzcard]');
    if(!tile) return;
    const id=tile.getAttribute('data-wzcard'); if(!wzOrder.includes(id)) return;
    if(e.target.closest?.('button, a')) return;
    // bottom-right corner handle → resize (width snaps 1x/2x/3x, height free); elsewhere drag
    if(e.target.closest?.('.wz-resize')){ wzStartResize(e, tile, id); return; }
    try{ tile.setPointerCapture(e.pointerId); }catch(_){/* synthetic/foreign pointer: ignore */}
    wzGest={id, ex:e.clientX, ey:e.clientY, was:wzOrder.indexOf(id), to:wzOrder.indexOf(id), moved:false};
    tile.setAttribute('data-lifted','true');
    const ghost=wzGhost();
    if(ghost){ ghost.querySelector('b').textContent='MOVE'; ghost.querySelector('span').textContent=id; ghost.hidden=false;
      ghost.style.transform=`translate(${e.clientX+8}px, ${e.clientY+8}px)`; }
    const mv=ev=>{
      if(!wzGest||wzGest.id!==id) return;
      wzGest.ex=ev.clientX; wzGest.ey=ev.clientY;
      const g2=wzGhost(); if(g2) g2.style.transform=`translate(${ev.clientX+8}px, ${ev.clientY+8}px)`;
      // place pointer relative to the grid and ask placeLifted for the snap target
      const grid=sV.querySelector('.wz-canvas'); if(!grid) return;
      const g=wzGrid(grid);
      const box=grid.getBoundingClientRect();
      const items=wzItems();
      const to=placeLifted(items, id, {x:(ev.clientX-box.left)-g.left, y:(ev.clientY-box.top)}, g.n, g.colWidth, g.cols>1?HOME_COLUMN_GAP:0, wzGest.to);
      if(to!==wzGest.to){
        wzGest.to=to; wzGest.moved=true;
        wzOrder=reorderIds(wzOrder, wzOrder.slice(), id, to);
        const tiles=[...sV.querySelectorAll('.wz-tile[data-wzcard]')];
        // repack from the NEW order so the carried card's real cell placement is mirrored
        const items2=wzItems();
        if(g.cols>1){ const packed=packHome(items2, g.cols); const map=new Map(packed.map(p=>[p.id,p]));
          tiles.forEach(t=>{ const p=map.get(t.getAttribute('data-wzcard')); if(p){
            t.style.gridColumn=p.cols>1?(p.col+' / span '+p.cols):String(p.col); t.style.gridRow=p.rowStart+' / span '+p.rowSpan; } });
        }
      }
    };
    const up=()=>{
      tile.removeAttribute('data-lifted');
      const gh=wzGhost(); if(gh) gh.hidden=true;
      const moved=!!wzGest&&wzGest.moved; if(moved) wzSaveOrder();
      wzGest=null;
      window.removeEventListener('pointermove',mv); window.removeEventListener('pointerup',up);
      wzPack();
    };
    window.addEventListener('pointermove',mv);
    window.addEventListener('pointerup',up,{once:true});
    e.preventDefault();
  });
  // global resize listeners (active only while a resize gesture is running)
  window.addEventListener('pointermove',e=>{ if(wzResize) wzResizeMove(e); });
  window.addEventListener('pointerup',()=>{ if(wzResize) wzResizeUp(); });
  // Re-pack the wazuh card canvas when the WINDOW is resized (desktop -> mobile, rotation, zoom).
  // wzPack() computes the column count from the CURRENT canvas width, so without this a canvas
  // laid out at 5 columns on a wide window keeps a fixed minmax(280px,1fr) grid when the viewport
  // shrinks — an ~296px overflow past the right edge. Debounced so a drag doesn't spam it.
  let wzResizeT=null;
  window.addEventListener('resize',()=>{
    clearTimeout(wzResizeT);
    wzResizeT=setTimeout(()=>{ if(sV && sV.querySelector('.wz-canvas')) wzPack(); },120);
  });
  // Event-delegated full-detail hover tooltip for ANY .wz-row on the Wazuh tab.
  // Bound ONCE (outside renderWazuh) so a 4s re-render never stacks listeners;
  // delegation means it works across full innerHTML swaps.
  // Click a severity count (data-wzfilter) to filter the alert rows; click again to clear.
  // Delegated + bound ONCE so the 4s re-render never stacks listeners; WZ_FILTER state
  // survives across re-renders because renderWazuh reads the module-level variable.
  (function bindWzFilter(){
    if(bindWzFilter.done) return; bindWzFilter.done=true;
    sV.addEventListener('click',e=>{
      const pill=e.target.closest('[data-wzfilter]');
      if(!pill) return;
      const g=pill.getAttribute('data-wzfilter');
      WZ_FILTER=(WZ_FILTER===g)?null:g;   // toggle: same grade clears, different grade switches
      if(renderWazuh) renderWazuh();
    });
    sV.addEventListener('keydown',e=>{
      if(e.key!=='Enter'&&e.key!==' ') return;
      const pill=e.target.closest('[data-wzfilter]');
      if(!pill) return;
      e.preventDefault();
      const g=pill.getAttribute('data-wzfilter');
      WZ_FILTER=(WZ_FILTER===g)?null:g;
      if(renderWazuh) renderWazuh();
    });
  })();
  (function bindWzTip(){
    if(bindWzTip.done) return; bindWzTip.done=true;
    const wzTip=document.getElementById('wzTip');
    if(!wzTip) return;
    sV.addEventListener('mouseover',e=>{
      const row=e.target.closest('.wz-row');
      if(!row || !wzTip) { wzTip.hidden=true; return; }
      const tip=row.getAttribute('data-tip');
      if(!tip){ wzTip.hidden=true; return; }
      wzTip.innerHTML=tip.split('\n').map(l=>{
        const i=l.indexOf(': ');
        if(i>0) return '<b>'+esc(l.slice(0,i))+'</b><span class="tk">'+esc(l.slice(i+1))+'</span>';
        return esc(l);
      }).join('<br>');
      wzTip.hidden=false;
      const r=row.getBoundingClientRect();
      const tw=wzTip.offsetWidth||320, th=wzTip.offsetHeight||140;
      let x=r.left, y=r.bottom+8;
      if(x+tw>window.innerWidth-8) x=Math.max(8,window.innerWidth-tw-8);
      if(y+th>window.innerHeight-8) y=Math.max(8,r.top-th-8);
      wzTip.style.left=x+'px'; wzTip.style.top=y+'px';
    });
    sV.addEventListener('mouseout',e=>{
      if(e.target.closest('.wz-row')) wzTip.hidden=true;
    });
  })();
  // ---- list-view (the "Open" full alert table): renderer + delegated controls ----
  function wzSortVal(a,key){
    if(key==='time'){ const t=new Date(a.ts).getTime(); return isNaN(t)?0:t; }
    if(key==='count') return (+(a.count||a.emitted||0))||0;
    if(key==='score') return Number(a.score)||0;
    if(key==='grade') return WZ_GRADE_ORDER[((a.grade||'').toUpperCase())]!==undefined?WZ_GRADE_ORDER[((a.grade||'').toUpperCase())]:3;
    if(key==='kind') return (WZ_KIND[a.kind]||a.kind||'alert');
    if(key==='agent') return (a.agent_name||a.agent||'').toLowerCase();
    if(key==='tier') return (a.tier||'');
    if(key==='loc') return (a.location_name||a.loc_name||a.location||'').toLowerCase();
    if(key==='name') return (a.name||'').toLowerCase();
    if(key==='cat') return (a.cat||'').toLowerCase();
    return 0;
  }
function wzBar(title,n,found){
    return '<div class="wz-bar">'
      +'<div style="display:flex;gap:8px;align-items:center;flex-wrap:wrap">'
      +'<a href="#" class="wz-back" data-wzopen-back="1" style="font:700 11px var(--mono);color:var(--acc);text-decoration:none;border:1px solid var(--edge2);border-radius:6px;padding:3px 9px">← Cards</a>'
      +'<b style="font:11px var(--mono);color:var(--mut);text-transform:uppercase;letter-spacing:.6px">'+title+' <span style="color:var(--txt)">'+n+'</span></b>'
      +'</div>'
      +'<div class="wz-bar-right"><div class="sv-gen" style="font:10px var(--mono)">'+(found?'<span style="color:var(--grn)">● live</span>':'<span style="color:var(--red)">● no push</span>')+'</div></div>'
      +'</div>';
  }
  function wzTableHead(cols){  // cols=[{k,label}] ; k '' = not sortable
    return '<table class="wz-table"><thead><tr>'+cols.map(c=>{
      if(!c.k) return '<th style="cursor:default">'+esc(c.label)+'</th>';
      return '<th data-wzsort="'+esc(c.k)+'">'+esc(c.label)+' '+(WZ_SORT===c.k?(WZ_SORT_DIR<0?'▼':'▲'):'⇅')+'</th>';
    }).join('')+'</tr></thead><tbody>';
  }
  function wzRows(rows){ return rows.length? rows.join('') : '<tr><td colspan="12" style="text-align:center;color:var(--mut);padding:26px;font:13px var(--mono)">(none)</td></tr>'; }
  function wzCmp(a,b){ const av=wzSortVal(a,WZ_SORT), bv=wzSortVal(b,WZ_SORT); return (av<bv?-1:av>bv?1:0)*WZ_SORT_DIR; }
  function wzListHtml(data, key, found, live, upMs){
    key=key||'sev';
    const ageSec=(upMs?Math.max(0,Math.round((Date.now()-upMs)/1000)):null);
    const alerts=(data&&data.recent_alerts)||[];
    const topT=(data&&data.top_talkers)||[];
    const secA=(data&&data.security_alerts)||[];
    const progs=(data&&data.top_programs)||[];
    const dests=(data&&data.network_destinations)||[];
    const mcvg=(data&&data.mitre_coverage)||null;
    const sh=(data&&data.signal_health)||null;
    let shh='<div class="wz-listwrap">';

    // ---------- KEY: sev — full anomaly-alert table (sortable + filterable + emojis) ----------
    if(key==='sev'){
      const tiers=[...new Set(alerts.map(a=>a.tier||'?'))].sort();
      shh+=wzBar('Alert list',alerts.length,found)
        +'<select data-wzf-grade class="wz-f" style="background:var(--panel);color:var(--txt);border:1px solid var(--edge2);border-radius:6px;padding:3px 6px;font:11px var(--mono);margin-right:8px" title="Filter by severity">'
        +'<option value="">All grades</option>'+['RED','AMBER','GREEN','UNKNOWN'].map(g=>'<option value="'+g+'"'+(WZ_F_GRADE===g?' selected':'')+'>'+g+' ('+alerts.filter(a=>(a.grade||'').toUpperCase()===g).length+')</option>').join('')+'</select>'
        +'<select data-wzf-tier class="wz-f" style="background:var(--panel);color:var(--txt);border:1px solid var(--edge2);border-radius:6px;padding:3px 6px;font:11px var(--mono);margin-right:8px" title="Filter by detector tier">'
        +'<option value="">All tiers</option>'+tiers.map(t=>'<option value="'+esc(t)+'"'+(WZ_F_TIER===t?' selected':'')+'>'+esc(t)+'</option>').join('')+'</select>'
        +'<input id="wzSearch" value="'+esc(WZ_F_SEARCH)+'" placeholder="search detail / agent / type…" style="background:var(--panel);color:var(--txt);border:1px solid var(--edge2);border-radius:6px;padding:3px 8px;font:12px var(--mono);min-width:170px;width:auto">';
      shh+=wzTableHead([{k:'grade',label:'Grade'},{k:'time',label:'Time'},{k:'kind',label:'Type'},{k:'agent',label:'Agent'},{k:'loc',label:'Program/loc'},{k:'tier',label:'Tier'},{k:'score',label:'Score'},{k:'',label:'Detail'}]);
      let rows=alerts.filter(a=>{
        if(WZ_F_GRADE && (a.grade||'').toUpperCase()!==WZ_F_GRADE) return false;
        if(WZ_F_TIER && (a.tier||'')!==WZ_F_TIER) return false;
        if(WZ_F_SEARCH){ const h=((a.detail||'')+' '+(a.agent_name||'')+' '+(a.kind||'')+' '+((WZ_KIND[a.kind])||'')).toLowerCase(); if(!h.includes(WZ_F_SEARCH.toLowerCase())) return false; }
        return true;
      });
      rows.sort((a,b)=>{ const av=wzSortVal(a,WZ_SORT), bv=wzSortVal(b,WZ_SORT); if(av<bv) return WZ_SORT_DIR; if(av>bv) return -WZ_SORT_DIR; return 0; });
      if(!rows.length){
        shh+='<tr><td colspan="12" style="text-align:center;color:var(--mut);padding:26px;font:13px var(--mono)">'+(found?'No alerts match the current filters.'+'<br><a href="#" class="wz-clear-f" style="color:var(--acc)">Clear filters</a>':'No alerts yet — the sidecar is building its baseline.')+'</td></tr>';
      }else{
        shh+=rows.map(a=>{
          const g=(a.grade+'').toUpperCase() in WZ_GRADE_COLOR?(a.grade+'').toUpperCase():'UNKNOWN';
          const c=WZ_GRADE_COLOR[g];
          const isAnom=((a.kind||'')==='sequence_anomaly'||(a.kind||'')==='novel_event'||(a.kind||'')==='rate_spike'||(a.kind||'')==='new_destination');
          const emo=isAnom?'🚨 ':'';
          const tip=['Grade: '+g,'Type: '+(WZ_KIND[a.kind]||a.kind||'alert'),'Agent: '+(a.agent_name||'?'),'Decoder: '+(a.decoder_name||'—'),'Location: '+(a.location_name||'—'),'Tier: '+(a.tier||'?'),'Score: '+(a.score!=null?Number(a.score).toFixed(3):'—'),'When: '+fmtTs(a.ts),(a.detail?('Detail: '+a.detail):''),(a.triage&&a.triage!=='deepinfra_unavailable'?('Triage: '+a.triage):'')].filter(Boolean).join('\n');
          return '<tr class="wz-row" data-tip="'+esc(tip)+'">'
            +'<td style="white-space:nowrap"><span style="color:'+c+';font-weight:800">'+WZ_GRADE_ICON[g]+' '+esc(g)+'</span></td>'
            +'<td style="white-space:nowrap;color:var(--mut)">'+fmtTs(a.ts)+'</td>'
            +'<td>'+emo+'<b style="color:'+(isAnom?'var(--red)':'var(--txt)')+'">'+esc(WZ_KIND[a.kind]||String(a.kind||'Alert'))+'</b>'+(isAnom?' <span style="font:9px var(--mono);color:var(--red)">ANOMALY</span>':'')+'</td>'
            +'<td style="color:var(--acc)">'+esc(a.agent_name||'?')+'</td>'
            +'<td style="color:var(--mut)">'+esc(a.decoder_name||'—')+(a.location_name&&a.location_name!==(a.decoder_name||'')?' · '+esc(String(a.location_name).slice(0,24)):'')+'</td>'
            +'<td>'+esc(a.tier||'?')+'</td>'
            +'<td style="color:'+c+'">'+(a.score!=null?Number(a.score).toFixed(3):'—')+'</td>'
            +'<td class="wz-detail">'+esc(a.detail||'—')+(a.triage&&a.triage!=='deepinfra_unavailable'?'<br><span style="color:var(--amb)">🧠 '+esc(String(a.triage).slice(0,140))+'</span>':'')+'</td>'
            +'<td style="text-align:right;white-space:nowrap">'+wzSilenceHtml(a, 'Silence this alert on the Wazuh host (requires master password)')+wzBinHtml(a, 'Delete this alert (requires master password)')+'</td>'
            +'</tr>';
        }).join('');
      }
      shh+='</tbody></table>';
    }

    // ---------- KEY: tt — Top talkers, ALL of them ----------
    else if(key==='tt'){
      shh+=wzBar('Top talkers (all)',topT.length,found)
        +wzTableHead([{k:'',label:'#'},{k:'count',label:'Events'},{k:'agent',label:'Agent'},{k:'',label:'Decoder'},{k:'',label:'Location'},{k:'',label:'Last seen'}]);
      const rows=topT.slice().sort(wzCmp).map((t,i)=>{
        const tip=['Agent: '+(t.agent||'?'),'Decoder: '+(t.decoder||'—'),'Location: '+(t.location||'—'),'Emitted: '+wzInt(t.count)+' events','Last seen: '+fmtTs(t.last)].join('\n');
        return '<tr class="wz-row" data-tip="'+esc(tip)+'">'
          +'<td style="color:var(--acc);font:11px var(--mono)">'+(i+1)+'</td>'
          +'<td style="font:12px var(--mono)">'+wzInt(t.count)+'</td>'
          +'<td style="color:var(--acc)"><b>'+esc(t.agent||'?')+'</b></td>'
          +'<td>'+(t.decoder?esc(t.decoder):'—')+'</td>'
          +'<td style="color:var(--mut)">'+(t.location?esc(String(t.location).slice(0,40)):'—')+'</td>'
          +'<td style="color:var(--mut)">'+fmtTs(t.last)+'</td>'
          +'</tr>';
      });
      shh+=wzRows(rows)+'</tbody></table>'
        +'<div class="sv-src-note" style="text-transform:none;letter-spacing:0;font:10px var(--mono);color:var(--mut);margin-top:4px">Every source agent/decoder in the cohort, ranked by events emitted — who is making the most noise.</div>';
    }

    // ---------- KEY: sec — Security & auth signals, all ----------
    else if(key==='sec'){
      shh+=wzBar('Security signals (live Wazuh)',secA.length,found)
        +wzTableHead([{k:'',label:'Lvl'},{k:'',label:'Rule'},{k:'',label:'Group'},{k:'',label:'Alert'},{k:'agent',label:'Agent'},{k:'',label:'Source'},{k:'time',label:'When'}]);
      const rows=secA.slice().sort((x,y)=>{ const xl=+x.level||0, yl=+y.level||0; if(yl!==xl) return yl-xl; return (String(y.ts||'')).localeCompare(String(x.ts||'')); }).map(a=>{
        const lvl=+a.level||0;
        const col=lvl>=10?'var(--red)':(lvl>=7?'var(--amb)':'var(--grn)');
        const tip=['Rule: #'+(a.rule||'?'),'Level: '+lvl,'Group: '+(a.group||'—'),'Agent: '+(a.agent||'?'),'Source: '+(a.location||'—'),'When: '+fmtTs(a.ts),'Detail: '+(a.desc||'—')].join('\n');
        return '<tr class="wz-row" data-tip="'+esc(tip)+'"'+wzDetailAttr(a)+'>'
          +'<td style="white-space:nowrap"><span style="display:inline-block;width:8px;height:8px;border-radius:50%;background:'+col+';margin-right:6px"></span>L'+lvl+'</td>'
          +'<td style="color:var(--mut)">'+(a.rule?('#'+esc(a.rule)):'—')+'</td>'
          +'<td>'+(a.group?'<span style="font:10px var(--mono);color:var(--acc);border:1px solid var(--edge2);border-radius:9px;padding:1px 7px">'+esc(a.group)+'</span>':'—')+'</td>'
          +'<td><b>'+esc(a.desc||a.group||'alert')+'</b></td>'
          +'<td style="color:var(--acc)">'+esc(a.agent||'?')+'</td>'
          +'<td style="color:var(--mut)">'+esc(a.location||'—')+'</td>'
          +'<td style="color:var(--mut);white-space:nowrap">'+fmtTs(a.ts)+'</td>'
          +'<td style="text-align:right;white-space:nowrap">'+wzSilenceHtml(a,'Silence this signal on the Wazuh host (requires master password)')+wzBinHtml(a,'Delete this security signal (requires master password)')+'</td>'
          +'</tr>';
      });
      shh+=wzRows(rows)+'</tbody></table>';
    }

    // ---------- KEY: pg — Top programs, all ----------
    else if(key==='pg'){
      shh+=wzBar('Top programs (all)',progs.length,found)
        +wzTableHead([{k:'',label:'#'},{k:'count',label:'Emitted'},{k:'',label:'Program'},{k:'agent',label:'Agent'}]);
      const rows=progs.slice().sort(wzCmp).map((p,i)=>{
        const tip=['Program: '+(p.program||'?'),'Agent: '+(p.agent||'?'),'Emitted: '+(p.count||0)+' events'].join('\n');
        return '<tr class="wz-row" data-tip="'+esc(tip)+'">'
          +'<td style="color:var(--amb);font:11px var(--mono)">'+(i+1)+'</td>'
          +'<td style="font:12px var(--mono)">'+wzInt(p.count)+'</td>'
          +'<td><b>'+esc(p.program||'?')+'</b></td>'
          +'<td style="color:var(--acc)">'+esc(p.agent||'—')+'</td>'
          +'</tr>';
      });
      shh+=wzRows(rows)+'</tbody></table>';
    }

    // ---------- KEY: nw — Network destinations, all ----------
    else if(key==='nw'){
      shh+=wzBar('Network destinations (all)',dests.length,found)
        +wzTableHead([{k:'',label:''},{k:'',label:'IP'},{k:'',label:'Country'},{k:'',label:'City'},{k:'agent',label:'Agent src'},{k:'count',label:'Seen'},{k:'',label:'Last'}]);
      const rows=dests.slice().sort(wzCmp).map(d=>{
        const geo=d.geo; const cc=(geo&&geo.cc)||'';
        const flagHtml=cc?('<span>'+flag(cc)+'</span>'):'<span style="color:var(--mut)">⚪</span>';
        const country=(geo&&geo.country)?geo.country:(cc?cc:'unknown');
        const tip=['IP: '+(d.ip||'?'),'Country: '+country+(cc?' ('+cc+')':''),(geo&&geo.city?('City: '+geo.city):''),'Agent src: '+(d.agent||'?'),'Seen: '+(d.count||0)+'x','Last: '+fmtTs(d.last),(geo&&geo.lat?('Lat/Lon: '+geo.lat.toFixed(2)+', '+geo.lon.toFixed(2)):'')].filter(Boolean).join('\n');
        return '<tr class="wz-row" data-tip="'+esc(tip)+'">'
          +'<td style="font-size:15px;text-align:center">'+flagHtml+'</td>'
          +'<td style="font:12px var(--mono);color:var(--acc)">'+esc(d.ip||'?')+'</td>'
          +'<td>'+esc(country)+'</td>'
          +'<td style="color:var(--mut)">'+(geo&&geo.city?esc(geo.city):'—')+'</td>'
          +'<td style="color:var(--mut)">'+esc(d.agent||'—')+'</td>'
          +'<td>'+wzInt(d.count)+'</td>'
          +'<td style="color:var(--mut)">'+fmtTs(d.last)+'</td>'
          +'</tr>';
      });
      shh+=wzRows(rows)+'</tbody></table>'
        +'<div class="sv-src-note" style="text-transform:none;letter-spacing:0;font:10px var(--mono);color:var(--mut);margin-top:4px">Public IPs your agents contacted, resolved offline via GeoLite. No flag = no GeoLite entry (honest missing data).</div>';
    }

    // ---------- KEY: mw — Threat alerts (level ≥ 7), all ----------
    else if(key==='mw'){
      const mw=secA.filter(a=>+a.level>=7);
      shh+=wzBar('Threat alerts (level ≥ 7)',mw.length,found)
        +wzTableHead([{k:'',label:'Lvl'},{k:'',label:'Alert'},{k:'',label:'Group'},{k:'agent',label:'Agent'},{k:'',label:'Source'},{k:'time',label:'When'}]);
      const rows=mw.slice().sort(wzCmp).map(a=>{
        const lvl=+a.level||0;
        const col=lvl>=10?'var(--red)':'var(--amb)';
        const icon=lvl>=10?'🔴':'🟠';
        const tip=['Rule: #'+(a.rule||'?'),'Level: '+lvl,'Agent: '+(a.agent||'?'),'Source: '+(a.location||'—'),'When: '+fmtTs(a.ts),'Detail: '+(a.desc||'—')].join('\n');
        return '<tr class="wz-row" data-tip="'+esc(tip)+'"'+wzDetailAttr(a)+'>'
          +'<td style="white-space:nowrap;color:'+col+'">'+icon+' L'+lvl+'</td>'
          +'<td><b>'+esc(a.desc||a.group||'alert')+'</b></td>'
          +'<td>'+(a.group?'<span style="font:10px var(--mono);color:var(--acc);border:1px solid var(--edge2);border-radius:9px;padding:1px 7px">'+esc(a.group)+'</span>':'—')+'</td>'
          +'<td style="color:var(--acc)">'+esc(a.agent||'?')+'</td>'
          +'<td style="color:var(--mut)">'+esc(a.location||'—')+'</td>'
          +'<td style="color:var(--mut);white-space:nowrap">'+fmtTs(a.ts)+'</td>'
          +'<td style="text-align:right;white-space:nowrap">'+wzSilenceHtml(a,'Silence this signal on the Wazuh host (requires master password)')+wzBinHtml(a,'Delete this security signal (requires master password)')+'</td>'
          +'</tr>';
      });
      shh+=wzRows(rows)+'</tbody></table>';
    }

    // ---------- KEY: mc — MITRE ATT&CK coverage, full tactic breakdown ----------
else if(key==='mc'){
      const mcTac=(mcvg&&mcvg.tactics)||[];
      const mcCovered=(mcvg&&mcvg.total)?(mcvg.total-((mcTac.find(m=>((m.tactic||'').trim()==='(untagged)'||m.tactic===''))||{}).count||0)):0;
      // ----- DRILL-DOWN: a specific tactic is selected -> show its detail datapoints -----
      if(WZ_MC_TAC){
        const tacRow=(mcTac||[]).find(t=>(t.tactic||'')===WZ_MC_TAC)||null;
        const det=tacRow&&tacRow.detail?tacRow.detail:{};
        const dhosts=det.hosts||[], ddec=det.decoders||[], dloc=det.locations||[], dte=det.techniques||[];
        const tacCnt=tacRow?(tacRow.count||0):0;
        // merge all datapoints into one sortable table (cat distinguishes kind)
        let items=[];
        dhosts.forEach(h=>items.push({cat:'host', name:h.name, count:h.count}));
        ddec.forEach(x=>items.push({cat:'event source'+(x.name==='?'?' (unknown)':''), name:x.name, count:x.count}));
        dloc.forEach(x=>items.push({cat:'location', name:x.name, count:x.count}));
        dte.forEach(x=>items.push({cat:'technique'+(x.name==='?'?' (unknown)':''), name:x.name, count:x.count}));
        items=items.sort(wzCmp);
        const free=(tacRow?(tacRow.count||0):0);
        const friendly=MITRE_FRIENDLY[(WZ_MC_TAC||'').toLowerCase()]||(WZ_MC_TAC==='(untagged)'?'Events we could NOT confidently pin to a tactic — mostly everyday system activity (systemd, kernel, dbus, network manager). Honest measurement of what we cannot see.':'No plain-English note yet; the count shows how often it appears.');
        shh+='<div class="wz-bar">'
          +'<div style="display:flex;gap:8px;align-items:center;flex-wrap:wrap">'
          +'<a href="#" class="wz-back wz-back-mc" style="font:700 11px var(--mono);color:var(--acc);text-decoration:none;border:1px solid var(--edge2);border-radius:6px;padding:3px 9px">← All MITRE</a>'
          +'<b style="font:11px var(--mono);color:var(--mut);text-transform:uppercase;letter-spacing:.6px">'+(WZ_MC_TAC==='(untagged)'?'Untagged'.toUpperCase():WZ_MC_TAC.toUpperCase())+' <span style="color:var(--txt)">'+wzInt(tacCnt)+' events</span></b>'
          +'</div>'
          +'<div class="wz-bar-right"><div class="sv-gen" style="font:10px var(--mono)">'+(found?'<span style="color:var(--grn)">● live</span>':'<span style="color:var(--red)">● no push</span>')+'</div></div>'
          +'</div>';
        if(items.length){
          shh+='<div style="border:1px solid var(--edge);border-radius:9px;background:rgba(10,16,24,.4);padding:8px 12px;margin:0 0 10px;font:11px var(--mono);color:var(--mut);line-height:1.5">'
            +'<b style="color:var(--acc)">'+esc(WZ_MC_TAC)+'</b>: '+esc(friendly)+'</div>';
          shh+=wzTableHead([{k:'count',label:'Events'},{k:'cat',label:'Type'},{k:'name',label:'Name'}]);
          shh+=items.map(it=>{
            const tip=['Type: '+it.cat,'Name: '+it.name,'Events: '+wzInt(it.count),(it.cat==='host'?'This host generated '+wzInt(it.count)+' of the '+(WZ_MC_TAC||'')+' events in the lake.':'')].filter(Boolean).join('\n');
            const catCol=it.cat==='host'?'var(--acc)':(it.cat.indexOf('event source')>=0?'var(--grn)':(it.cat.indexOf('location')>=0?'var(--amb)':(it.cat.indexOf('technique')>=0?'var(--blu)':'var(--txt)')));
            return '<tr class="wz-row" data-tip="'+esc(tip)+'">'
              +'<td style="font:12px var(--mono)">'+wzInt(it.count)+'</td>'
              +'<td style="color:'+catCol+';font:10px var(--mono);text-transform:uppercase;letter-spacing:.5px;white-space:nowrap">'+esc(it.cat)+'</td>'
              +'<td><b>'+esc(it.name)+'</b>'+(it.cat==='technique'?' <span style="color:var(--mut)">· '+esc('MITRE technique for '+(WZ_MC_TAC||'')+' activity')+'</span>':'')+'</td>'
              +'</tr>';
          }).join('');
          shh+='</tbody></table>'
            +'<div class="sv-src-note" style="text-transform:none;letter-spacing:0;font:10px var(--mono);color:var(--mut);margin-top:4px">What '+(WZ_MC_TAC||'this tactic')+' actually looks like in the lake: the hosts, event sources (programs), log locations and MITRE techniques behind those '+wzInt(free)+' events. Click a column header to sort.</div>';
        }else{
          shh+='<div style="border:1px solid var(--edge);border-radius:9px;padding:22px;text-align:center;color:var(--mut);font:11px var(--mono)">No per-tactic datapoints available yet for '+(WZ_MC_TAC||'this tactic')+' — the lake is still building detail.</div>';
        }
      }
      // ----- OVERVIEW: no tactic selected -> the coverage breakdown -----
      else{
        shh+=wzBar('MITRE coverage',mcvg?(mcvg.total||0):0,found)
          +wzTableHead([{k:'count',label:'Events'},{k:'',label:'Share'},{k:'name',label:'Tactic'},{k:'',label:'What it means'},{k:'',label:'Top host'}]);
        const rows=(mcTac||[]).slice().sort(wzCmp).slice(0,14).map(t=>{
          const tac=(t.tactic||'').trim();
          const isUntagged=(tac==='(untagged)'||tac===''||tac==='null');
          const col=isUntagged?'var(--mut)':'var(--acc)';
          const pct=(mcvg.total&&mcvg.total>0)?Math.round((t.count/mcvg.total)*100):0;
          const topHost=((t.detail&&t.detail.hosts&&t.detail.hosts[0])||{}).name;
          const friendly=MITRE_FRIENDLY[tac.toLowerCase()]||(isUntagged?'Events we could NOT confidently pin to a tactic — mostly everyday system activity. Honest measurement of what we cannot see.':'No plain-English note yet; count shows how often it appears.');
          const tip=['#'+tac.toUpperCase()+' — '+pct+'% of all events','','What it means: '+friendly,'','Seen '+wzInt(t.count)+' times. Low number ≠ safe; often means we cannot observe it from journald.',topHost?('Top host: '+topHost):'',WZ_MC_TAC===null?'Click the tactic row (see table) to drill into its detail.':''].filter(Boolean).join('\n');
          return '<tr class="wz-row wztac-row" data-wz-mctac="'+esc(tac)+'" data-tip="'+esc(tip)+'" style="cursor:pointer">'
            +'<td style="font:12px var(--mono);color:'+col+'">'+wzInt(t.count)+'</td>'
            +'<td><span style="display:inline-block;width:44px;text-align:right;color:var(--mut);font:10px var(--mono)">'+pct+'%</span><span style="display:inline-block;width:90px;height:5px;background:var(--edge);border-radius:3px;margin-left:8px;vertical-align:middle"><span style="display:block;height:5px;border-radius:3px;background:'+col+';width:'+Math.max(2,pct)+'%"></span></span></td>'
            +'<td style="color:'+col+';font-weight:700">#'+esc(tac)+'</td>'
            +'<td class="wz-detail" style="color:var(--mut);font-size:11px">'+esc(friendly.slice(0,110))+'…</td>'
            +'<td style="color:var(--acc);font:11px var(--mono)">'+(topHost?esc(topHost):'—')+'</td>'
            +'</tr>';
        });
        shh+=wzRows(rows)+'</tbody></table>'
          +'<div class="sv-src-note" style="text-transform:none;letter-spacing:0;font:10px var(--mono);color:var(--mut);margin-top:4px">'+wzInt(mcCovered)+' of '+wzInt(mcvg?mcvg.total:0)+' events labelled. Click any tactic to drill into its hosts / event sources / locations / techniques. A tactic with few = a place journald cannot see into — hunt it or accept the gap.</div>';
      }
    }

    // ---------- KEY: dh — Detection health, full signal breakdown ----------
    else if(key==='dh'){
      const sigs=(sh&&sh.signals)||[];
      shh+=wzBar('Detection health',sh?(sh.recent_total||0):0,found)
        +'<div style="display:flex;gap:10px;flex-wrap:wrap;margin:0 0 10px">'
        +'<div style="flex:1;min-width:120px;border:1px solid var(--edge);border-radius:9px;padding:7px 9px"><div style="font:9px var(--mono);text-transform:uppercase;color:var(--mut)">Alerts (window)</div><div style="font:18px var(--mono);font-weight:800;color:var(--txt)">'+wzInt(sh?sh.recent_total:0)+'</div></div>'
        +'<div style="flex:1;min-width:120px;border:1px solid var(--edge);border-radius:9px;padding:7px 9px"><div style="font:9px var(--mono);text-transform:uppercase;color:var(--mut)">Noise share</div><div style="font:18px var(--mono);font-weight:800;color:'+((sh&&sh.noise_share>0.6)?'var(--red)':'var(--amb)')+'">'+Math.round((sh&&sh.noise_share||0)*100)+'%</div></div>'
        +'</div>'
        +wzTableHead([{k:'count',label:'Alerts'},{k:'',label:'Share'},{k:'',label:'Signal'},{k:'',label:'Host'},{k:'',label:'What it means'}]);
      const rows=(sigs||[]).slice().sort(wzCmp).map(s=>{
        const pct=(sh.recent_total&&sh.recent_total>0)?Math.round((s.count/sh.recent_total)*100):0;
        const col=pct>60?'var(--red)':(pct>30?'var(--amb)':'var(--grn)');
        const kind=(s.signal||'').split(':').pop()||'';
        const friendly=SIG_FRIENDLY[kind]||('This detector produced '+pct+'% of recent alerts. No plain-English note yet.');
        const hs=(s.hosts&&s.hosts.length)?s.hosts:null;
        const hostTxt=hs?hs.map(h=>h.agent+(hs.length>1&&h.share<1?(' '+Math.round(h.share*100)+'%'):'')).join(' · '):'?';
        const tip=[(s.signal||'').toUpperCase()+' — '+pct+'% of recent alerts','','What it means: '+friendly,'','Fired '+wzInt(s.count)+' times in the recent window.'+(pct>60?' Because it dominates, it is the most likely to be noisy and the first to tune.':'')+(hs?(' Top host: '+hostTxt):'')].join('\n');
        return '<tr class="wz-row" data-tip="'+esc(tip)+'">'
          +'<td style="font:12px var(--mono)">'+wzInt(s.count)+'</td>'
          +'<td><span style="font:10px var(--mono);color:'+col+';font-weight:700">'+pct+'%</span></td>'
          +'<td>'+(pct>60?'⚠ ':'• ')+'<b style="color:'+col+'">'+esc(s.signal||'?')+'</b></td>'
          +'<td style="color:var(--acc);font:11px var(--mono)">'+(hs?esc(hostTxt):'—')+'</td>'
          +'<td class="wz-detail" style="color:var(--mut);font-size:11px">'+esc(friendly.slice(0,110))+'…</td>'
          +'</tr>';
      });
      shh+=wzRows(rows)+'</tbody></table>'
        +'<div class="sv-src-note" style="text-transform:none;letter-spacing:0;font:10px var(--mono);color:var(--mut);margin-top:4px">Which detector is shouting. High noise share = one detector dominates the queue — that is the one to tune. Approved-verdict false-positive rates arrive once the P4 feedback loop accrues data.</div>';
    }

    // ---------- KEY: src — Source / health detail ----------
    else if(key==='src'){
      const upMs2=upMs||0;
      const statusTxt=found?(live?'CONNECTED':'STALE'):'NO PUSH';
      const sColor=found?(live?'var(--grn)':'var(--amb)'):'var(--red)';
      shh+=wzBar('Source — wazuh ML sidecar',1,found)
        +'<div style="border:1px solid var(--edge);border-radius:10px;background:rgba(10,16,24,.35);padding:4px 16px;font:12px var(--mono)">'
        +'<div class="wz-row" data-tip="'+esc('Source: wazuh ML sidecar\\nStatus: '+(found?(live?'connected':'stale'):'no push yet'))+'" style="display:flex;justify-content:space-between;padding:7px 0;border-bottom:1px solid var(--edge)"><span style="color:var(--mut)">Status</span><b style="color:'+sColor+'">'+statusTxt+'</b></div>'
        +'<div class="wz-row" data-tip="'+esc('Source: wazuh ML sidecar\\nLast update: '+fmtTs(upMs2))+'" style="display:flex;justify-content:space-between;padding:7px 0;border-bottom:1px solid var(--edge)"><span style="color:var(--mut)">Last update</span><span>'+fmtTs(upMs2)+'</span></div>'
        +'<div class="wz-row" style="display:flex;justify-content:space-between;padding:7px 0;border-bottom:1px solid var(--edge)"><span style="color:var(--mut)">Feed age</span><span>'+fmtDur(ageSec)+'</span></div>'
        +'<div class="wz-row" style="display:flex;justify-content:space-between;padding:7px 0;border-bottom:1px solid var(--edge)"><span style="color:var(--mut)">Events seen</span><span>'+wzInt(data?data.events_seen:null)+'</span></div>'
        +'<div class="wz-row" style="display:flex;justify-content:space-between;padding:7px 0;border-bottom:1px solid var(--edge)"><span style="color:var(--mut)">Corpus base</span><span>'+wzInt(data?data.corpus_rows:null)+'</span></div>'
        +'<div class="wz-row" style="display:flex;justify-content:space-between;padding:7px 0;border-bottom:1px solid var(--edge)"><span style="color:var(--mut)">Triage calls</span><span>'+wzInt(data?data.triage_calls:null)+'</span></div>'
        +'<div class="wz-row" style="display:flex;justify-content:space-between;padding:7px 0"><span style="color:var(--mut)">Health note</span><span>'+(data&&data.source?esc(data.source):'—')+'</span></div>'
        +'</div>'
        +'<div class="sv-src-note" style="text-transform:none;letter-spacing:0;font:10px var(--mono);color:var(--mut);margin-top:6px">Pushed by the wazuh ML sidecar every ~5s. Raw telemetry stays on the wazuh host; only the sanitised summary reaches this dashboard.</div>';
    }

    // ---------- fallback / unknown ----------
    else{
      shh+=wzBar('Card view',0,found)
        +'<table class="wz-table"><tbody><tr><td style="padding:26px;text-align:center;color:var(--mut)">No related view for card "'+esc(key)+'".</td></tr></tbody></table>';
    }

    shh+='</div>';
    return shh;
  }
  // delegated handlers for the list view + the "Open" links
  sV.addEventListener('click',e=>{
    // click a MITRE tactic tile on the coverage card -> drill into that tactic's detail view
    const mctac=e.target.closest('[data-wz-mctac]');
    if(mctac){ e.preventDefault(); WZ_MC_TAC=mctac.getAttribute('data-wz-mctac')||'Execution'; WZ_LIST_KEY='mc'; WZ_VIEW='list'; if(renderWazuh) renderWazuh(); return; }
    const opened=e.target.closest('[data-wzopen]');
    if(opened){ e.preventDefault(); WZ_LIST_KEY=opened.getAttribute('data-wzopen')||'sev'; if(WZ_LIST_KEY!=='mc') WZ_MC_TAC=null; if(opened.getAttribute('data-wzopen')==='mc') WZ_MC_TAC=null; WZ_VIEW='list'; if(renderWazuh) renderWazuh(); return; }
    // back from a tactic detail -> clear the drill-down and show the MITRE overview
    if(e.target.closest('.wz-back-mc')){ e.preventDefault(); WZ_MC_TAC=null; WZ_LIST_KEY='mc'; if(renderWazuh) renderWazuh(); return; }
    if(e.target.closest('.wz-back')){ e.preventDefault(); WZ_VIEW='cards'; if(renderWazuh) renderWazuh(); return; }
    const sort=e.target.closest('th[data-wzsort]');
    if(sort){ const k=sort.getAttribute('data-wzsort'); if(WZ_SORT===k) WZ_SORT_DIR=-WZ_SORT_DIR; else { WZ_SORT=k; WZ_SORT_DIR=-1; } if(renderWazuh) renderWazuh(); return; }
    const fg=e.target.closest('select[data-wzf-grade]'); if(fg){ WZ_F_GRADE=fg.value||null; if(renderWazuh) renderWazuh(); return; }
    const ft=e.target.closest('select[data-wzf-tier]'); if(ft){ WZ_F_TIER=ft.value||null; if(renderWazuh) renderWazuh(); return; }
    if(e.target.closest('.wz-clear-f')){ e.preventDefault(); WZ_F_GRADE=null; WZ_F_TIER=null; WZ_F_SEARCH=''; if(renderWazuh) renderWazuh(); return; }
    if(e.target.matches('#wzSearch')) return; // typing handled on 'input'
  });
  sV.addEventListener('input',e=>{ // fragile sort/filter box on every key (re-render is cheap)
    if(e.target && e.target.id==='wzSearch'){ WZ_F_SEARCH=e.target.value||''; if(renderWazuh) renderWazuh(); }
  });
  
  function fmtDur(secs){
    if(secs==null||isNaN(secs)) return '—';
    secs=Math.round(secs);
    if(secs<60) return secs+'s';
    const m=Math.floor(secs/60); if(m<60) return m+'m '+ (secs%60)+'s';
    const h=Math.floor(m/60); return h+'h '+(m%60)+'m';
  }
  function kpi(label,val,sub){
    return '<div class="sv-cell" style="border:1px solid var(--edge);border-radius:12px;background:var(--panel);padding:10px 12px;min-width:0">'
      +'<div style="font:9px var(--mono);color:var(--mut);text-transform:uppercase;letter-spacing:.6px">'+esc(label)+'</div>'
      +'<div style="font:24px var(--mono);font-weight:800;color:var(--txt);margin-top:2px;white-space:nowrap;overflow:hidden;text-overflow:ellipsis">'+val+'</div>'
      +'<div style="font:10px var(--mono);color:var(--mut);text-transform:none;letter-spacing:0">'+esc(sub)+'</div>'
      +'</div>';
  }

  // ---- bootstrap: fetch /api/wazuh (renderWazuh fetches it) on load, then every 4s ----
  // Mirrors the source where svRefresh() -> renderWazuh() was polled via setInterval(…,4000).
  renderWazuh();
  setInterval(renderWazuh,4000);
})();
