'use strict';
// Only UI convenience; every operation remains server-validated.
const preset = document.getElementById('preset');
const days = document.getElementById('days');
if (preset && days) {
  const sync = () => { days.disabled = preset.value !== 'custom'; };
  preset.addEventListener('change', sync); sync();
}
const result = document.querySelector('#issue-result textarea');
const copy = document.getElementById('copy-keys');
const feedback = document.getElementById('copy-feedback');
if (copy && result && feedback) {
  copy.addEventListener('click', async () => {
    try { await navigator.clipboard.writeText(result.value.trim()); feedback.textContent = '已复制'; }
    catch (_) { result.focus(); result.select(); feedback.textContent = '已选中，请按 Ctrl+C 复制'; }
  });
}
const all = document.getElementById('select-all');
const items = Array.from(document.querySelectorAll('input[name="ids"][form="batch"]'));
const count = document.getElementById('selected-count');
if (all && count) {
 const batch=document.getElementById('batch');
 const clear=document.getElementById('clear-selection');
 const selectBound=document.getElementById('select-bound');
 const bound=items.filter(x=>x.dataset.canUnbind==='yes');
 const buttons=Array.from(batch.querySelectorAll('button[name="action"]'));
 const confirmation=batch.querySelector('[name="confirm_batch"]');
 const sync = (selectionChanged=false) => {
   const n=items.filter(x=>x.checked).length;
   const ineligible=n-bound.filter(x=>x.checked).length;
   count.textContent='已选 '+n+' 项'+(ineligible?'（'+ineligible+' 项未绑定，不可解绑）':'');
   all.checked=items.length>0&&n===items.length;
   all.indeterminate=n>0&&n<items.length;
   all.disabled=items.length===0;
   if(selectionChanged)confirmation.checked=false;
   items.forEach(x=>{const row=x.closest('tr');if(row)row.dataset.selected=x.checked?'yes':'no';});
   buttons.forEach(b=>{b.disabled=n===0||(b.value==='batch-unbind'&&ineligible>0);});
   if(clear){clear.hidden=n===0;clear.disabled=n===0;}
 };
 all.addEventListener('change',()=>{items.forEach(x=>x.checked=all.checked);sync(true);});
 items.forEach(x=>x.addEventListener('change',()=>sync(true)));
 if(selectBound&&bound.length){
   selectBound.hidden=false;
   selectBound.addEventListener('click',()=>{items.forEach(x=>x.checked=x.dataset.canUnbind==='yes');sync(true);});
 }
 if(clear)clear.addEventListener('click',()=>{items.forEach(x=>x.checked=false);sync(true);all.focus();});
 sync();
}
// Read-only trend display; exact figures remain available in the table.
document.querySelectorAll('.trend-bar').forEach(el => { const n=Number(el.dataset.height); if(Number.isFinite(n)&&n>=0&&n<=100) el.style.height=n+'%'; });
const price=document.getElementById('amount'), quantity=document.getElementById('quantity'), total=document.getElementById('amount-total');
if(price&&quantity&&total){const update=()=>{const m=price.value.match(/^(\d+)(?:\.(\d{1,2}))?$/),n=Number(quantity.value); if(!m||!Number.isInteger(n)||n<1||n>100||Number(m[1])>1000000||Number(price.value)>1000000){total.textContent='—';return;}const cents=(Number(m[1])*100+Number((m[2]||'').padEnd(2,'0')))*n;total.textContent='¥'+Math.floor(cents/100)+'.'+String(cents%100).padStart(2,'0');};price.addEventListener('input',update);quantity.addEventListener('input',update);update();}
// Confirmation is additive; existing form constraints and server guards remain.
const dialog=document.getElementById('confirm-dialog');
if(dialog&&typeof dialog.showModal==='function'){
 let pending=null, approved=null;
 document.addEventListener('submit',e=>{const b=e.submitter;if(!b||!['revoke','unbind','batch-revoke','batch-unbind','member-disable','member-reset','member-role'].includes(b.value))return;if(approved===b){approved=null;return;}e.preventDefault();if(dialog.open)return;pending={form:e.target,button:b};document.getElementById('confirm-text').textContent=b.value.includes('revoke')?'吊销后授权不可恢复，请确认所选卡密。':b.value.startsWith('member-')?'此操作将使该成员当前登录会话失效，是否继续？':'解绑不会延长有效期，请确认所选卡密。';dialog.showModal();document.getElementById('confirm-cancel').focus();});
 document.getElementById('confirm-cancel').addEventListener('click',()=>dialog.close());
 dialog.addEventListener('close',()=>{pending=null;});
 document.getElementById('confirm-ok').addEventListener('click',()=>{if(!pending)return;const {form,button}=pending;pending=null;dialog.close();approved=button;try{form.requestSubmit(button);}finally{approved=null;}});
}
// Apply a reference price when changing a preset; the operator may override it.
if(preset && price){const suggest=()=>{if(preset.value!=='custom'){const p=preset.selectedOptions[0]?.dataset.price;price.value=p||'0.00';price.dispatchEvent(new Event('input'));}};preset.addEventListener('change',suggest);if(preset.dataset.retained!=='yes')suggest();}

// Offline request import is only a local convenience: no new endpoint, no
// multipart body, no storage. Keep the ordinary manual form usable without JS.
{
  const form=document.getElementById('offline-preview-form');
  const card=document.getElementById('card');
  const request=document.getElementById('request');
  const file=document.getElementById('offline-file');
  const drop=document.getElementById('offline-drop');
  const status=document.getElementById('offline-file-status');
  const submit=document.getElementById('offline-preview-submit');
  if(form&&card&&request&&file&&drop&&status&&submit){
    const selected=location.hash.match(/^#card=([0-9a-f]{24})$/);
    if(selected)card.value=selected[1]; // Hint only; server checks actual card and order.
    drop.hidden=false;
    let generation=0;
    const importFile=async(files)=>{
      const current=++generation;
      request.value='';
      submit.disabled=true;
      request.readOnly=true;
      status.textContent='正在读取申请文件…';
      try{
        if(files.length!==1)throw new Error('invalid selection');
        const item=files[0];
        if(!/\.czrequest$/i.test(item.name)||item.size<468||item.size>1024)throw new Error('invalid file');
        const text=(await item.text()).trim();
        if(!/^[0-9a-f]{468}$/.test(text))throw new Error('invalid format');
        if(current!==generation)return;
        request.value=text;
        status.textContent='已读取 '+item.name+'，请核对卡密后继续。';
      }catch(_){
        if(current!==generation)return;
        status.textContent='无法读取有效的 .czrequest 文件，请重新选择或粘贴申请码。';
        file.value='';
      }finally{
        if(current===generation){request.readOnly=false;submit.disabled=false;}
      }
    };
    file.addEventListener('change',()=>{void importFile(file.files);});
    drop.addEventListener('dragover',e=>{e.preventDefault();drop.dataset.drag='yes';});
    drop.addEventListener('dragleave',()=>{delete drop.dataset.drag;});
    drop.addEventListener('drop',e=>{e.preventDefault();delete drop.dataset.drag;file.value='';void importFile(e.dataTransfer.files);});
    request.addEventListener('input',()=>{file.value='';status.textContent='已手动编辑申请码，请核对后继续。';});
  }
}

// Mobile navigation is progressively enhanced: without JS, all links stay
// visible. A real button exposes the expanded state to keyboard/AT users.
{
 const toggle=document.getElementById('mobile-nav-toggle');
 const navigation=document.getElementById('admin-navigation');
 if(toggle&&navigation){
   const narrow=window.matchMedia('(max-width:720px)');
   const setExpanded=(expanded)=>{
     navigation.dataset.collapsed=expanded?'no':'yes';
     toggle.setAttribute('aria-expanded',String(expanded));
     toggle.textContent=expanded?'收起后台导航':'展开后台导航';
   };
   const adapt=()=>{toggle.hidden=!narrow.matches;setExpanded(!narrow.matches);};
   toggle.addEventListener('click',()=>setExpanded(toggle.getAttribute('aria-expanded')!=='true'));
   if(narrow.addEventListener)narrow.addEventListener('change',adapt);
   else narrow.addListener(adapt);
   adapt();
 }
}


const saleRef=document.getElementById('sale_ref');
if(saleRef&&typeof TextEncoder==='function'){
  const encoder=new TextEncoder();
  const validate=()=>saleRef.setCustomValidity(encoder.encode(saleRef.value.trim()).length>80?'订单编号最多 80 个 UTF-8 字节，请缩短。':'');
  saleRef.addEventListener('input',validate);
  validate();
}


// Local section navigation, progressively enhanced. Native anchors and all
// panels remain available without JS. Never change the submitted form,
// authorization, query parameters or the server's response. Errors and
// one-time credentials must not be hidden by a tab.
document.querySelectorAll('[data-section-tabs]').forEach(nav=>{
 const links=Array.from(nav.querySelectorAll('a[href^="#"]'));
 const allLink=links.find(a=>a.hash.endsWith('-all'));
 const entries=links.map(a=>({link:a,panel:document.getElementById(a.hash.slice(1))})).filter(x=>x.panel);
 if(!entries.length)return;
 const choose=()=>{
   const hash=location.hash;
   const selected=entries.find(x=>x.link.hash===hash);
   const main=nav.closest('main');
   const error=main&&main.querySelector('.error,[role="alert"],[aria-label="成员登录凭据"]');
   const all=(allLink&&hash===allLink.hash)||(!selected&&Boolean(error));
   const active=all?null:(selected||entries[0]);
   entries.forEach(({link,panel})=>{
     if(active&&panel!==active.panel)panel.dataset.sectionHidden='true';
     else delete panel.dataset.sectionHidden;
     if(active&&link===active.link)link.setAttribute('aria-current','true');
     else link.removeAttribute('aria-current');
   });
   if(allLink){if(all)allLink.setAttribute('aria-current','true');else allLink.removeAttribute('aria-current');}
 };
 // Handle clicks synchronously; hashchange remains necessary for back/forward.
 nav.addEventListener('click',event=>{
   const link=event.target.closest('a[href^="#"]');
   if(!link||!links.includes(link)||event.button!==0||event.metaKey||event.ctrlKey||event.shiftKey||event.altKey)return;
   event.preventDefault();
   if(location.hash!==link.hash)history.pushState(null,'',link.hash);
   choose();
 });
 window.addEventListener('hashchange',choose);
 window.addEventListener('popstate',choose);
 // A server-side diagnostic filter should reopen its panel after submit.
 if(!location.hash&&nav.classList.contains('ops-tabs')&&new URLSearchParams(location.search).has('ops_hours')){
   history.replaceState(null,'','#ops-events');
 }
 choose();
});


// The ring is a read-only projection of the same mutually exclusive server
// statistics shown in the legend. Reject inconsistent or unsafe counts.
document.querySelectorAll('[data-status-ring]').forEach(ring=>{
 const total=Number(ring.dataset.total);
 const counts=['active','unused','unbound','expired','revoked'].map(k=>Number(ring.dataset[k]));
 const note=ring.querySelector('[data-ring-note]');
 if(!Number.isSafeInteger(total)||total<0||counts.some(n=>!Number.isSafeInteger(n)||n<0)||counts.reduce((a,b)=>a+b,0)!==total){
   note.textContent='统计待核对';return;
 }
 if(total===0){note.textContent='暂无卡密';ring.dataset.chartState='empty';return;}
 const colors=['#25866a','#8a9bb0','#407ab0','#d49a3f','#b85651'];
 let cumulative=0;
 const stops=[];
 counts.forEach((n,i)=>{
   if(!n)return;
   const start=cumulative/total*100;
   cumulative+=n;
   stops.push(colors[i]+' '+start+'% '+(cumulative/total*100)+'%');
 });
 ring.style.background='conic-gradient('+stops.join(',')+')';
 ring.dataset.chartState='ready';
});

// A direct history-page URL should display its selected release channel,
// even when the browser has no fragment (e.g. a copied query).
{
 const nav=document.querySelector('[data-section-tabs][aria-label="版本管理分类"]');
 const selected=new URLSearchParams(location.search).get('history');
 if(nav&&!location.hash&&['stable','internal'].includes(selected)){
   history.replaceState(null,'','#release-'+selected);
   window.dispatchEvent(new Event('hashchange'));
 }
}


// Only one row's actions should be expanded at a time. Do not close the
// chosen row on canceling a destructive confirmation: its controls remain
// available and the native summary retains keyboard accessibility.
document.querySelectorAll('.card-action-menu').forEach(menu=>{
 menu.addEventListener('toggle',()=>{
   if(menu.open)document.querySelectorAll('.card-action-menu[open]').forEach(other=>{
     if(other!==menu)other.open=false;
   });
 });
 menu.addEventListener('keydown',event=>{
   if(event.key==='Escape'&&menu.open&&!document.getElementById('confirm-dialog')?.open){
     event.preventDefault();menu.open=false;menu.querySelector('summary')?.focus();
   }
 });
});

// The dedicated reveal page is not a normal list. Never persist its value.
{
 const value=document.getElementById('revealed-card');
 const button=document.getElementById('copy-revealed-card');
 const status=document.getElementById('reveal-copy-status');
 if(value&&button&&status){
   const clear=()=>{value.value='';value.textContent='';button.disabled=true;status.textContent='卡密已隐藏，请返回列表重新查看。';};
   window.addEventListener('pagehide',clear);
   window.addEventListener('pageshow',e=>{if(e.persisted)clear();});
   button.addEventListener('click',async()=>{
     if(!value.value)return;
     try{await navigator.clipboard.writeText(value.value);status.textContent='已复制，请妥善保管。';}
     catch(_){if(value.value){value.focus();value.select();status.textContent='已选中，请按 Ctrl+C 复制。';}}
   });
 }
}


// Isolated owner-only reveal modal. The ordinary list never contains a raw
// key. The same native POST remains available without this enhancement.
// Never persist the value; closing/navigation invalidates in-flight replies.
{
 const dialog=document.getElementById('card-reveal-dialog');
 const value=document.getElementById('card-reveal-value');
 const wrap=document.getElementById('card-reveal-value-wrap');
 const note=document.getElementById('card-reveal-note');
 const copy=document.getElementById('card-reveal-copy');
 const close=document.getElementById('card-reveal-close');
 if(dialog&&value&&wrap&&note&&copy&&close&&typeof dialog.showModal==='function'&&typeof fetch==='function'&&typeof AbortController==='function'){
   let generation=0, pending=null;
   const erase=()=>{
     ++generation;
     if(pending){pending.abort();pending=null;}
     value.value='';value.textContent='';wrap.hidden=true;copy.disabled=true;
     note.textContent='卡密已隐藏。';
   };
   const dismiss=()=>{erase();if(dialog.open)dialog.close();};
   close.addEventListener('click',dismiss);
   dialog.addEventListener('cancel',e=>{e.preventDefault();dismiss();});
   dialog.addEventListener('close',()=>{if(!dialog.open)erase();});
   window.addEventListener('pagehide',dismiss);
   window.addEventListener('pageshow',e=>{if(e.persisted)dismiss();});
   document.addEventListener('submit',async e=>{
     const form=e.target,button=e.submitter;
     if(!form.matches('.card-recovery-form')||!button||button.name!=='confirmed'||button.value!=='yes')return;
     if(form.getAttribute('action')!=='/?view=card-reveal'||form.method.toLowerCase()!=='post')return;
     e.preventDefault();
     if(dialog.open)return;
     erase();
     const current=generation, controller=new AbortController();
     pending=controller;
     note.textContent='正在核验…';
     dialog.showModal();
     close.focus();
     try{
       const body=new URLSearchParams(new FormData(form));
       body.set('confirmed','yes');
       const response=await fetch('/?view=card-reveal',{method:'POST',body,credentials:'same-origin',cache:'no-store',
         redirect:'error',referrerPolicy:'no-referrer',headers:{Accept:'application/json'},signal:controller.signal});
       if(current!==generation||!dialog.open)return;
       if(!response.ok){
         note.textContent=response.status===409?'该卡密没有可恢复的完整记录。':response.status===403||response.status===401?'权限不足或登录已失效，请重新登录。':'无法查看完整卡密，请稍后重试。';
         return;
       }
       if(!(response.headers.get('content-type')||'').startsWith('application/json'))throw new Error('invalid response type');
       const data=await response.json();
       if(current!==generation||!dialog.open)return;
       if(!data||typeof data.card!=='string'||!/^[0-9ABCDEFGHJKMNPQRSTVWXYZ]{5}(-[0-9ABCDEFGHJKMNPQRSTVWXYZ]{5}){4}$/.test(data.card))throw new Error('invalid card response');
       value.value=data.card;wrap.hidden=false;copy.disabled=false;
       note.textContent='已通过核验。';
     }catch(_){if(current===generation&&dialog.open)note.textContent='无法查看完整卡密，请稍后重试。';}
     finally{if(current===generation)pending=null;}
   });
   copy.addEventListener('click',async()=>{
     if(!dialog.open||!value.value||copy.disabled)return;
     const current=generation;
     try{
       await navigator.clipboard.writeText(value.value);
       if(current===generation&&dialog.open)note.textContent='已复制，请妥善保管。';
     }catch(_){
       if(current===generation&&dialog.open&&value.value){value.focus();value.select();note.textContent='已选中，请按 Ctrl+C 复制。';}
     }
   });
 }
}
