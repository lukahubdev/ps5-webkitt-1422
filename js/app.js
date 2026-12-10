(()=>{'use strict';
const $=id=>document.getElementById(id),logBox=$('log');let events=0;
function log(msg,kind=''){const d=document.createElement('div');d.className='logline '+kind;d.textContent=`[${new Date().toLocaleTimeString('pt-BR',{hour12:false})}] ${msg}`;logBox.appendChild(d);logBox.scrollTop=logBox.scrollHeight;$('consoleCount').textContent=`${++events} EVENTS`;}
$('clock').textContent=new Date().toLocaleTimeString('pt-BR',{hour12:false});setInterval(()=>$('clock').textContent=new Date().toLocaleTimeString('pt-BR',{hour12:false}),1000);
document.querySelectorAll('.nav').forEach(b=>b.addEventListener('click',()=>{document.querySelectorAll('.nav').forEach(x=>x.classList.toggle('active',x===b));document.querySelectorAll('.panel').forEach(p=>p.classList.toggle('show',p.id===b.dataset.panel));}));
$('openPayloads').onclick=()=>document.querySelector('[data-panel="payloads"]').click();
$('clearLog').onclick=()=>{logBox.textContent='';events=0;$('consoleCount').textContent='0 EVENTS';};
function diagnostics(){
 const tests=[
 ['User Agent',navigator.userAgent],
 ['Platform',navigator.platform||'not exposed'],
 ['Secure Context',String(isSecureContext)],
 ['WebAssembly',String(typeof WebAssembly==='object')],
 ['SharedArrayBuffer',String(typeof SharedArrayBuffer==='function')],
 ['WebGL',String(!!document.createElement('canvas').getContext('webgl'))],
 ['WebGL2',String(!!document.createElement('canvas').getContext('webgl2'))],
 ['Worker',String(typeof Worker==='function')],
 ['Crypto Subtle',String(!!(crypto&&crypto.subtle))]
 ];
 $('diagResults').innerHTML='';tests.forEach(([k,v])=>{const row=document.createElement('div');row.className='result-row';const b=document.createElement('b');b.textContent=k+': ';row.append(b,document.createTextNode(v));$('diagResults').append(row);log(`${k}: ${v}`,'good');});
 $('runtime').textContent='CHECKED';$('browserState').textContent='CAPABILITIES CHECKED';log('Diagnostics completed; no exploit or memory-corruption test was run.','warn');
}
$('runDiag').onclick=diagnostics;$('runQuick').onclick=()=>{document.querySelector('[data-panel="diagnostics"]').click();diagnostics();};
function u16(v,o,l){return v.getUint16(o,l)}function u32(v,o,l){return v.getUint32(o,l)}function hex(n){return '0x'+n.toString(16)}
async function inspectFile(file){
 const buf=await file.arrayBuffer(),bytes=new Uint8Array(buf),view=new DataView(buf),name=file.name.toLowerCase();
 const digest=await crypto.subtle.digest('SHA-256',buf).catch(()=>null);
 const sha=digest?Array.from(new Uint8Array(digest),x=>x.toString(16).padStart(2,'0')).join(''):'unavailable';
 let kind='UNKNOWN',details=[];
 if(bytes.length>=4&&bytes[0]===0x7f&&bytes[1]===0x45&&bytes[2]===0x4c&&bytes[3]===0x46){
  kind='ELF';if(bytes.length<16)details.push('ELF identification truncated');
  else{
   const cls=bytes[4],data=bytes[5],little=data===1;
   details.push(`Class: ${cls===1?'ELF32':cls===2?'ELF64':'unknown'}`,`Endian: ${little?'little':data===2?'big':'unknown'}`);
   if((cls===1||cls===2)&&(data===1||data===2)&&bytes.length>=(cls===1?52:64)){
    const machine=u16(view,18,little),entry=cls===1?u32(view,24,little):Number(view.getBigUint64(24,little));
    const phoff=cls===1?u32(view,28,little):Number(view.getBigUint64(32,little));
    const phentsize=u16(view,cls===1?42:54,little),phnum=u16(view,cls===1?44:56,little);
    details.push(`Machine: ${machine}`,`Entry: ${hex(entry)}`,`Program headers: ${phnum}`,`PH offset: ${hex(phoff)}`);
    const end=phoff+phentsize*phnum;details.push(`Header table bounds: ${phentsize>0&&phoff<=buf.byteLength&&end<=buf.byteLength?'VALID':'INVALID / TRUNCATED'}`);
   }else details.push('Header too short or invalid class/endianness');
  }
 }else if(name.endsWith('.lua')){kind='LUA TEXT';details.push('Text metadata only; content is not evaluated.');}
 else if(name.endsWith('.bin')){kind='BINARY';details.push('Raw binary; format and architecture are not inferred.');}
 else{kind='OTHER';details.push('No recognized ELF magic or supported extension.');}
 const row=document.createElement('div');row.className='result-row';
 const title=document.createElement('b');title.textContent=`${file.name} — ${kind}`;
 const meta=document.createElement('div');meta.textContent=`Size: ${file.size} bytes | SHA-256: ${sha}`;
 const info=document.createElement('div');info.textContent=details.join(' | ');
 row.append(title,meta,info);$('fileResults').append(row);
 log(`Inspected ${file.name}: ${kind}; metadata only.`,'good');
}
async function onFiles(list){$('fileResults').innerHTML='';if(!list.length){$('fileResults').textContent='Nenhum arquivo selecionado.';return;}
 for(const f of Array.from(list)){try{await inspectFile(f)}catch(e){log(`Inspection error: ${f.name}: ${e.message}`,'warn')}}}
$('fileInput').addEventListener('change',e=>onFiles(e.target.files));$('folderInput').addEventListener('change',e=>onFiles(e.target.files));
const evidence=[
 ['Kernel R/W','NOT DEMONSTRATED','O pacote de evidências afirma que kernel read/write em 14.1x–14.2x não foi demonstrado publicamente.'],
 ['Canvas getContext UAF','AUTHOR-CLAIMED','A alegação específica de comportamento/patch em 14.22 é atribuída a autor e não possui evidência de hardware independente no relatório.'],
 ['AIO / Prolapse patch','AUTHOR-CLAIMED','O fechamento em 14.20 por generation-id é descrito como análise estática atribuída ao autor.'],
 ['OOB candidates','UNVERIFIED','O relatório lista candidatos de leitura fora dos limites, sem PoC pública que confirme a leitura.'],
 ['ROP / code execution','NOT DEMONSTRATED','A cadeia não é comprovada como execução reproduzível em 14.22 no material revisado.'],
 ['ELF execution','NOT ESTABLISHED','Os materiais não demonstram uma cadeia funcional de execução de ELF no console 14.22.']
];
evidence.forEach(([name,status,desc])=>{const el=document.createElement('article');el.className='ev';const b=document.createElement('b');b.textContent=name;const s=document.createElement('span');s.textContent=status;const p=document.createElement('p');p.textContent=desc;el.append(b,s,p);$('evidenceList').append(el);});
log('ManLapse loaded. Evidence ledger labels are preserved as reported, not independently validated.','good');
})();