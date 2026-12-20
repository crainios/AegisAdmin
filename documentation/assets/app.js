const english=document.documentElement.lang==='en';
const languageLink=document.querySelector('a.language');
if(languageLink){
 const mirrorSection=()=>{languageLink.hash=location.hash};
 mirrorSection();
 window.addEventListener('hashchange',mirrorSection);
}
const el=s=>document.querySelector(s),all=s=>[...document.querySelectorAll(s)];
const dialog=el('dialog'),input=el('input'),menu=el('.menu');
function theme(dark){
 document.documentElement.classList.toggle('dark',dark);
 el('.theme').setAttribute('aria-pressed',String(dark));
 try{localStorage.setItem('aa-doc-theme',dark?'dark':'light')}catch{}
}
try{theme(localStorage.getItem('aa-doc-theme')==='dark')}catch{}
el('.theme').onclick=()=>theme(!document.documentElement.classList.contains('dark'));
function positionMenu(){
 const current=menu.querySelector('[aria-current]');
 if(!current || !menu.clientHeight)return;
 const start=current.offsetTop-menu.clientHeight/3;
 const first=[...menu.children].find(item=>item.offsetTop>=start);
 menu.scrollTop=start<=0?0:Math.max(0,first.offsetTop-8);
}
positionMenu();
window.addEventListener('resize',positionMenu);
function toggle(open){
 menu.classList.toggle('open',open);if(open)positionMenu();
 el('.burger').setAttribute('aria-expanded',String(open));
}
el('.burger').onclick=()=>toggle(!menu.classList.contains('open'));
document.addEventListener('click',e=>{if(!e.target.closest('.burger,.menu'))toggle(false)});
function clean(s){return s.toLowerCase().normalize('NFD').replace(/[\u0300-\u036f]/g,'')}
const docs=sections.map(([url,page,title,body])=>({url,page,title,words:clean(page+' '+title+' '+body),head:clean(title),name:clean(page)}));
function results(){
 const terms=clean(input.value).trim().split(/\s+/);
 const out=el('.results');
 out.replaceChildren();
 const rank=d=>terms.reduce((score,q)=>score+(d.head.includes(q)?5:d.name.includes(q)?3:0),0);
 const matches=docs.filter(d=>terms.every(t=>d.words.includes(t))).sort((a,b)=>rank(b)-rank(a));
 out.scrollTop=0;
 for(const {url,page,title} of matches){
  const a=document.createElement('a'),small=document.createElement('small');
  a.href=url;small.textContent=page;a.append(small,title);out.append(a);
  a.onclick=()=>dialog.close();
 }
 if(!out.children.length)out.textContent=(english?'No results. Try a different keyword.':'Aucun résultat. Essayez un autre mot.');
}
el('.search').onclick=()=>{input.value='';results();dialog.showModal();input.focus()};
input.oninput=results;
input.onkeydown=e=>{if(e.key==='Enter')el('.results a')?.click()};
el('dialog button').onclick=()=>dialog.close();
document.addEventListener('keydown',e=>{
 if(e.key==='/'&&!dialog.open&&!e.ctrlKey&&!e.metaKey){e.preventDefault();el('.search').click()}
 if(e.key==='Escape')toggle(false);
});
all('.box button').forEach(button=>button.onclick=async()=>{
 const code=button.closest('.box').querySelector('code');
 try{await navigator.clipboard.writeText(code.textContent);button.textContent=(english?'Copied!':'Copié !')}
 catch{
 const range=document.createRange();range.selectNodeContents(code);
 getSelection().removeAllRanges();getSelection().addRange(range);
 button.textContent=document.execCommand('copy')?(english?'Copied!':'Copié !'):(english?'Copy manually':'Copie manuelle');
 }
 setTimeout(()=>button.textContent=(english?'Copy':'Copier'),2200);
});
function reveal(){
 const target=document.getElementById(location.hash.slice(1));
 if(target?.tagName==='H2')el('.mobile').open=false;
}
window.addEventListener('hashchange',reveal);
const toc=all('.toc a');
function track(){
 const active=toc.filter(a=>el(a.hash).getBoundingClientRect().top<=125).pop()||toc[0];
 toc.forEach(a=>a.classList.toggle('on',a===active));
}
if(toc.length){
 track();window.addEventListener('scroll',track,{passive:true});
 el('.print').onclick=()=>window.print();
}
let folded=[];
window.onbeforeprint=()=>{folded=all('main details:not(.mobile):not([open])');folded.forEach(d=>d.open=true)};
window.onafterprint=()=>folded.forEach(d=>d.open=false);
all('.mobile a').forEach(a=>a.addEventListener('click',()=>{
 el('.mobile').open=false;
 requestAnimationFrame(()=>el(a.hash).scrollIntoView());
}));
