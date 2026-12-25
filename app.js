'use strict';
const $=id=>document.getElementById(id);
const STORE='nyckelskap', ITER=600000, enc=new TextEncoder();
let key=null, salt=null, items=[], idle, msgT, hiddenAt=0;

const b64=u=>{let s='';new Uint8Array(u).forEach(c=>s+=String.fromCharCode(c));return btoa(s)};
const unb64=s=>Uint8Array.from(atob(s),c=>c.charCodeAt(0));
const say=t=>{$('msg').textContent=t;clearTimeout(msgT);msgT=setTimeout(()=>$('msg').textContent='',4000)};
const stored=()=>localStorage.getItem(STORE);

async function derive(pw,s){
  const base=await crypto.subtle.importKey('raw',enc.encode(pw),'PBKDF2',false,['deriveKey']);
  return crypto.subtle.deriveKey({name:'PBKDF2',hash:'SHA-256',salt:s,iterations:ITER},base,{name:'AES-GCM',length:256},false,['encrypt','decrypt']);
}
async function decrypt(text,pw){
  const o=JSON.parse(text), s=unb64(o.salt), k=await derive(pw,s);
  const plain=await crypto.subtle.decrypt({name:'AES-GCM',iv:unb64(o.iv)},k,unb64(o.data));
  return {k,s,list:JSON.parse(new TextDecoder().decode(plain))};
}
async function persist(){
  const k=key, s=salt, iv=crypto.getRandomValues(new Uint8Array(12));
  const data=await crypto.subtle.encrypt({name:'AES-GCM',iv},k,enc.encode(JSON.stringify(items)));
  try{localStorage.setItem(STORE,JSON.stringify({salt:b64(s),iv:b64(iv),data:b64(data)}))}
  catch(e){say('Kunde inte spara! Kontrollera telefonens lagring.')}
}
function rand(n){
  const a=new Uint32Array(1), limit=Math.floor(2**32/n)*n;
  do crypto.getRandomValues(a); while(a[0]>=limit);
  return a[0]%n;
}
function generate(len,sym){
  const sets=['abcdefghijkmnpqrstuvwxyz','ABCDEFGHJKLMNPQRSTUVWXYZ','23456789'];
  if(sym) sets.push('!#%&*+-=?@_');
  const all=sets.join('');
  let p;
  do p=Array.from({length:len},()=>all[rand(all.length)]).join('');
  while(!sets.every(set=>[...p].some(c=>set.includes(c))));
  return p;
}
function el(tag,text,parent){const e=document.createElement(tag);e.textContent=text;parent.append(e);return e}
function button(text,parent,fn,alt){const b=el('button',text,parent);if(alt)b.className='alt';b.onclick=fn;return b}
async function copy(t){try{await navigator.clipboard.writeText(t);say('Kopierat')}catch(e){say('Kunde inte kopiera. Tryck på Visa.')}}
async function change(){await persist();render()}

function render(){
  $('list').textContent='';
  if(!key)return;
  const q=$('q').value.toLowerCase();
  const found=items.filter(i=>i.site.toLowerCase().includes(q)).sort((a,b)=>a.site.localeCompare(b.site,'sv'));
  if(!found.length) el('li',items.length?'Inget ställe matchar sökningen.':'Tomt än så länge. Lägg till ditt första ställe.',$('list'));
  for(const i of found){
    const li=el('li','',$('list'));
    el('h2',i.site,li);el('div',i.user,li);
    el('small','Bytt '+new Date(i.changed).toLocaleDateString('sv-SE'),li);
    const secret=(label,value)=>{
      const c=el('code',label+'••••••••',li);
      button('Kopiera',li,()=>copy(value));
      button('Visa / dölj',li,()=>c.textContent=label+(c.textContent.endsWith('••••••••')?value:'••••••••'),true);
    };
    if(i.user) button('Kopiera användarnamn',li,()=>copy(i.user),true);
    if(i.pending){
      secret('Nuvarande: ',i.pass);secret('Nytt: ',i.pending);
      button('Bytet gick igenom',li,()=>{i.prev=i.pass;i.pass=i.pending;delete i.pending;i.changed=Date.now();change()});
      button('Ångra bytet',li,()=>{if(confirm('Har sidan INTE sparat det nya lösenordet?')){delete i.pending;change()}},true);
    }else{
      secret('',i.pass);
      if(i.prev) secret('Förra: ',i.prev);
      button('Byt lösenord',li,()=>{i.pending=generate(i.len,i.sym);change()},true);
    }
    button('Ta bort',li,()=>{if(confirm('Ta bort '+i.site+'? Det går inte att ångra.')){items=items.filter(x=>x!==i);change()}},true);
  }
}
function gate(){
  const first=!stored();
  $('gateText').textContent=first?'Välj ett huvudlösenord på minst 12 tecken, gärna fyra slumpade ord. Det går inte att återställa.':'Skriv ditt huvudlösenord.';
  $('pw2').hidden=!first;
}
function lock(){
  key=salt=null;items=[];clearTimeout(idle);
  if($('dlg').open)$('dlg').close();
  for(const id of ['pw','pw2','q','site','user'])$(id).value='';
  $('list').textContent='';$('vault').hidden=true;$('gate').hidden=false;gate();
}
function show(){
  $('pw').value=$('pw2').value='';$('gate').hidden=true;$('vault').hidden=false;render();poke();
}
function poke(){clearTimeout(idle);if(key)idle=setTimeout(lock,120000)}

$('open').onclick=async()=>{
  const pw=$('pw').value, saved=stored();
  if(!saved&&(pw.length<12||pw!==$('pw2').value))return say('Minst 12 tecken, och båda fälten lika.');
  $('open').disabled=true;say('Öppnar…');
  try{
    if(saved){const r=await decrypt(saved,pw);key=r.k;salt=r.s;items=r.list}
    else{salt=crypto.getRandomValues(new Uint8Array(16));key=await derive(pw,salt);items=[];await persist();navigator.storage?.persist?.()}
    $('msg').textContent='';show();
  }catch(e){say('Fel lösenord eller skadad data.')}
  $('open').disabled=false;
};
$('add').onclick=()=>{$('site').value=$('user').value='';$('dlg').showModal()};
$('cancel').onclick=()=>$('dlg').close();
$('save').onclick=()=>{
  const site=$('site').value.trim(), len=Math.min(64,Math.max(8,parseInt($('len').value)||20)), sym=$('sym').checked;
  if(!site)return say('Skriv vilket ställe det gäller.');
  items.push({site,user:$('user').value.trim(),len,sym,pass:generate(len,sym),changed:Date.now()});
  $('dlg').close();$('q').value='';change();
};
$('q').oninput=render;
$('lockBtn').onclick=lock;
$('exp').onclick=()=>{
  const a=document.createElement('a');
  a.href=URL.createObjectURL(new Blob([stored()],{type:'application/json'}));
  a.download='nyckelskap-'+new Date().toLocaleDateString('sv-SE')+'.json';a.click();
  setTimeout(()=>URL.revokeObjectURL(a.href),1000);
};
$('imp').onchange=async()=>{
  const file=$('imp').files[0];if(!file)return;
  const pw=$('pw').value;
  if(!pw){$('imp').value='';return say('Skriv först kopians huvudlösenord, välj sedan filen.')}
  try{
    const text=await file.text(), r=await decrypt(text,pw);
    if(!stored()||confirm('Ersätta allt i appen med säkerhetskopian?')){
      localStorage.setItem(STORE,text);key=r.k;salt=r.s;items=r.list;show();
    }
  }catch(e){say('Fel lösenord eller ogiltig fil.')}
  $('imp').value='';
};
['pointerdown','keydown'].forEach(n=>addEventListener(n,poke));
document.addEventListener('visibilitychange',()=>{
  if(document.hidden)hiddenAt=Date.now();else if(key&&Date.now()-hiddenAt>30000)lock();
});
addEventListener('storage',lock);
if('serviceWorker' in navigator)navigator.serviceWorker.register('sw.js');
gate();
let openName=null;
function decorate(){
  for(const li of $('list').children){
    const h=li.querySelector('h2');if(!h)continue;
    li.dataset.l=h.textContent[0].toUpperCase();
    const main=li.querySelector('button:not(.alt)');if(main)main.classList.add('main');
    const pending=[...li.querySelectorAll('button')].some(b=>b.textContent==='Bytet gick igenom');
    li.classList.toggle('open',pending||h.textContent===openName);
  }
}
new MutationObserver(decorate).observe($('list'),{childList:true});
$('list').addEventListener('click',e=>{
  const li=e.target.closest('li');
  if(!li||!li.dataset.l||e.target.closest('button,code'))return;
  const name=li.querySelector('h2').textContent;
  openName=openName===name?null:name;decorate();
});
