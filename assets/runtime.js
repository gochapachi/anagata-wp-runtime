/* Anagata Runtime v4 — Lean ES Module (<4 KB): blog grid & truthful enquiry forms */
const T=20000,$=(r,s)=>r.querySelector(s),$$=(r,s)=>r.querySelectorAll(s);
const ev=(el,n,d)=>el.dispatchEvent(new CustomEvent(n,{bubbles:true,detail:d}));

function initForms(){
for(const f of $$(document,'form[data-anagata-enquiry]')){
if(f.dataset.anagataBound)continue;
f.dataset.anagataBound='1';
f.addEventListener('submit',async e=>{
e.preventDefault();
if(!f.reportValidity())return;
const out=$(f,'[data-anagata-result]'),btn=$(f,'[type="submit"]'),fd=new FormData(f);
if(String(fd.get('website')||'').trim())return;
let u;
try{u=new URL(f.dataset.webhook||f.getAttribute('action')||'',location.href);if(!/^https?:$/.test(u.protocol))throw 0;}
catch{if(out)out.textContent='Enquiry endpoint is not configured.';return;}
const body={};
for(const[k,v]of fd.entries()){if(k!=='website'&&!(v instanceof File))body[k]=k in body?[].concat(body[k],v):v;}
if(btn)btn.disabled=true;
f.setAttribute('aria-busy','true');
if(out)out.textContent=f.dataset.pendingMessage||'Sending your enquiry…';
const ac=new AbortController(),tm=setTimeout(()=>ac.abort(),T);
try{
const r=await fetch(u.href,{method:'POST',headers:{'Content-Type':'application/json',Accept:'application/json'},body:JSON.stringify(body),signal:ac.signal});
if(!r.ok)throw new Error('HTTP '+r.status);
if(out)out.textContent=f.dataset.successMessage||'Your enquiry was sent. Our team will get back to you shortly.';
f.reset();
ev(f,'anagata:enquiry-sent');
}catch(err){
if(out)out.textContent=f.dataset.errorMessage||'Your enquiry could not be sent. Please try again.';
ev(f,'anagata:enquiry-error',{message:String(err?.message||err)});
}finally{clearTimeout(tm);if(btn)btn.disabled=false;f.removeAttribute('aria-busy');}
});
}
}

function initArticles(){
for(const w of $$(document,'[data-anagata-articles][data-endpoint]')){
if(w.dataset.anagataBound)continue;
w.dataset.anagataBound='1';
const list=$(w,'[data-anagata-posts]'),more=$(w,'[data-anagata-more]'),st=$(w,'[data-anagata-status]');
if(!list||!st)continue;
let ep;
try{ep=new URL(w.dataset.endpoint,location.href);if(ep.origin!==location.origin)continue;}catch{continue;}
let ac=null,seq=0,page=Number(w.dataset.page)||1,cat=Number(w.dataset.category)||0;
w.addEventListener('click',async e=>{
const flt=e.target.closest('[data-anagata-filter]'),nxt=e.target.closest('[data-anagata-more]');
if(!flt&&(!nxt||nxt.hidden))return;
e.preventDefault();
ac?.abort();ac=new AbortController();
const cur=++seq,active=ac,tm=setTimeout(()=>active.abort(),T);
const np=flt?1:page+1,nc=flt?Number(flt.dataset.category)||0:cat;
list.setAttribute('aria-busy','true');
st.textContent='Loading articles…';
try{
const u=new URL(ep.href);
u.searchParams.set('page',String(np));
u.searchParams.set('per_page',w.dataset.perPage||'6');
u.searchParams.set('category',String(nc));
const r=await fetch(u.href,{signal:active.signal});
if(!r.ok)throw new Error('HTTP '+r.status);
const d=await r.json();
if(cur!==seq)return;
if(typeof d.html!=='string'||!Array.isArray(d.items))throw new Error('Invalid payload');
const tpl=document.createElement('template');
tpl.innerHTML=d.html;
if(flt)list.replaceChildren();
list.append(tpl.content);
page=np;cat=nc;
for(const a of $$(w,'[data-anagata-filter]'))a.setAttribute('aria-current',String(Number(a.dataset.category)===cat));
if(more){
more.hidden=!d.has_more;
const fb=new URL(location.href);
fb.searchParams.set('anagata_page',String(page+1));
fb.searchParams.set('anagata_category',String(cat));
more.href=fb.href;
}
const n=$$(list,'[data-post-id]').length;
st.textContent=d.total?`${n} of ${d.total} articles shown.`:'No articles found.';
ev(w,'anagata:posts-updated',{items:d.items,page,category:cat});
}catch{if(cur===seq)st.textContent='Articles could not be loaded. Existing articles remain available.';}
finally{clearTimeout(tm);if(cur===seq)list.removeAttribute('aria-busy');}
});
}
}

const boot=()=>{initForms();initArticles();};
document.readyState==='loading'?document.addEventListener('DOMContentLoaded',boot,{once:true}):boot();
