'use strict';
const $ = id => document.getElementById(id);
const all = selector => [...document.querySelectorAll(selector)];
const icons = {
  layers:'M12 3 2 8l10 5 10-5-10-5ZM2 12l10 5 10-5M2 16l10 5 10-5',
  box:'M12 2 2.8 7v10L12 22l9.2-5V7L12 2Zm0 20V12L3 7m9 5 9-5',
  lock:'M6 10h12q2 0 2 2v7q0 2-2 2H6q-2 0-2-2v-7q0-2 2-2Zm1 0V7a5 5 0 0 1 10 0v3m-5 5v2',
  unlock:'M6 10h12q2 0 2 2v7q0 2-2 2H6q-2 0-2-2v-7q0-2 2-2Zm1 0V7a5 5 0 0 1 10 0m-5 8v2',
  key:'M10 13a6.1 6.1 0 1 1 3 2L11 17H9v2H7v2H3v-4l6-6M16 8h.1',
  help:'M22 12a10 10 0 1 1-20 0 10 10 0 1 1 20 0ZM9.5 9a2.6 2.6 0 1 1 4 2.2Q12 12 12 13.6m0 3h.1',
  folder:'M2 7V5q0-1 1.5-1h5l3 3h9Q22 7 22 9v9q0 2-2 2H4q-2 0-2-2Z',
  sliders:'M2 6h4m4 0h12M6 6a2 2 0 1 0 4 0 2 2 0 1 0-4 0ZM2 12h12m4 0h4m-8 0a2 2 0 1 0 4 0 2 2 0 1 0-4 0ZM2 18h7m4 0h9M9 18a2 2 0 1 0 4 0 2 2 0 1 0-4 0Z',
  arrow:'M4 12h16m-6-6 6 6-6 6'
};
all('[data-icon]').forEach(el => {
  el.innerHTML = '<svg aria-hidden="true" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.85" stroke-linecap="round" stroke-linejoin="round"><path d="'+icons[el.dataset.icon]+'"/></svg>';
});
const subtitles = {
  assets:'在构建前保护数据，保留 Android 和 iOS 的原生安装格式。',
  audit:'检查安装包中的敏感文件、凭证和调试信息。',
  seal:'先按当前策略审计，再为指定收件人加密原包。',
  open:'验证并恢复原始安装包，复审通过后写入新文件。',
  keys:'在本机生成 age 密钥，或从已有私钥中读取公钥。'
};
const issues = {
  'denied-path':'策略禁止的路径','model-asset':'模型资产','embedded-credential':'疑似内嵌凭证',
  'debug-artifact':'调试文件','signing-material':'签名材料','private-key':'疑似私钥',
  'unsafe-member':'路径或目录异常','duplicate-member':'文件名冲突','unreadable-member':'无法读取文件',
  'partial-member':'仅扫描了部分内容','scan-budget':'扫描额度耗尽','nested-archive':'嵌套归档未完整检查',
  'unsupported-compression':'不支持的压缩格式'
};
const statusNames = {pass:'审计通过', blocked:'已拦截', error:'检查失败'};
const messages = {
  'Invalid UTF-8 JSON or duplicate fields':'请使用 UTF-8 编码，检查 JSON 语法和重复字段。',
  'Expected a nonempty JSON object':'资源应为非空 JSON 对象。',
  'Expected a 64-digit hexadecimal resource key':'请选择“应用内资源”生成的密钥，不能使用整包交付私钥。',
  'Resource authentication failed':'无法验证资源。请检查资源密钥和文件完整性。',
  'A direct package member contains the source or resource key':'发现原始数据或密钥副本，请检查构建输入并更换已暴露的密钥。',
  'Missing or oversized shield.vsa resource':'未在指定位置找到有效的 shield.vsa，请检查打包配置。',
  'Resource differs from the requested input':'解密结果与选定的原始 JSON 不一致。',
  'age authentication or decryption failed':'解密验证失败。请检查收件人私钥和密文是否完整。',
  'Delivery does not match the expected build or policy':'构建编号或策略与签名清单不符，请核对原始策略文件和编号。',
  'OpenSSH verify failed. Check the signing key and signature.':'验签失败。请核对可信公钥和文件来源。',
  'Expected an APK, AAB or IPA with its platform\'s package layout':'文件内容与安装包格式不符，请检查所选文件及扩展名。',
  'Restored package SHA-256 differs from the expected digest':'原包摘要不匹配，未写入输出文件。',
  'Expected SHA-256 must contain 64 hexadecimal digits':'请输入 64 位十六进制 SHA-256 摘要。',
  'File is not a zip file':'此文件不是有效的安装包或交付归档。',
  'Use a native age post-quantum identity from age-keygen':'请选择由 age 1.4 或更高版本生成的混合私钥。'
};
const advice = {
  'embedded-credential':'检查配置中是否包含真实凭证，移除后重新打包。',
  'model-asset':'如需离线分发，请在策略中核准确切路径和文件摘要。',
  'private-key':'检查并移除私钥文件，然后重新构建。',
  'debug-artifact':'请从发布包中移除调试符号、映射表或源码映射。',
  'signing-material':'请检查安装包中是否误放了签名密钥库。',
  'denied-path':'此路径命中了审计策略中的禁止规则。',
  'duplicate-member':'检查重名文件，以及大小写或 Unicode 编码差异。',
  'unsafe-member':'检查路径分隔符、符号链接或带数据的目录项。',
  'scan-budget':'总读取量已达到上限，请核对策略中的扫描额度。'
};
let selected, current, busy=false;
const historyRows=[];
const files={};
const text=(id,value)=>{$(id).textContent=value};
const show=(id,visible)=>{$(id).hidden=!visible};
const node=(type,content,cls='')=>{
  const el=document.createElement(type);
  el.textContent=content;
  el.className=cls;
  return el;
};
function notice(message='',type=''){
  $('notice').className=type;
  text('notice',message);
  show('notice',!!message);
}
function tab(name){
  if (busy) return;
  notice();
  all('[data-tab]').forEach(button=>{
    const active = button.dataset.tab===name;
    button.classList.toggle('active',active);
    button.setAttribute('aria-pressed',String(active));
    show(button.dataset.tab,active);
    if(active) text('title',button.textContent);
  });
  text('subtitle',subtitles[name]);
  show('policy',name!=='keys' && name!=='assets');
  show('records',name==='audit');
  window.scrollTo(0,0);
}
function historyList(){
  const root=$('history');
  root.replaceChildren();
  show('clear',historyRows.length>0);
  if (!historyRows.length) root.append(node('p','尚无记录'));
  historyRows.forEach(record=>{
    const button=node('button','');
    button.append(node('span',record.artifact),node('span',record.time),node('span',statusNames[record.status],record.status));
    button.onclick=()=>{notice();renderReport(record);window.scrollTo(0,0)};
    root.append(button);
  });
}
function renderReport(data){
  current=data;
  show('empty',false);
  show('result',true);
  text('verdict',statusNames[data.status]);
  $('verdict').className=data.status;
  const facts=$('facts');
  facts.replaceChildren(node('strong',data.artifact),node('p','审计策略 · '+data.policyName));
  if(data.coverage){
    const c=data.coverage;
    facts.append(node('p','完整读取 '+c.fully_read+' / '+c.files+' 个文件　·　'+(c.complete?'覆盖完整':'覆盖不完整')+'　·　'+data.count+' 项发现'),
      node('code','SHA-256  '+data.sha256));
  }
  if(data.error) facts.append(node('p',messages[data.error]||data.error,'error'));
  const list=$('issues');
  list.replaceChildren();
  for(const finding of data.findings){
    const item=node('div','','item');
    const approved=finding.decision==='approved-model';
    item.append(node('strong',approved?'已批准模型':(issues[finding.code]||finding.code),approved?'pass':'blocked'),
      node('span',finding.member),node('p',approved?'已匹配批准路径和 SHA-256。':advice[finding.code]||finding.detail));
    list.append(item);
  }
  if(data.count>data.findings.length) list.append(node('p','仅显示前 100 项，请导出完整报告。'));
  show('again',data.id===selected);
  show('next',data.status==='pass' && data.id===selected);
}
function picked(role,data){
  files[role]=data.name;
  all('[data-file="'+role+'"]').forEach(el=>{el.textContent=data.name});
  if(role==='policy'){
    text('policyName',data.name);
    show('reset',true);
  }
  if(role==='package'){
    current=selected=null;
    show('result',false);
    show('empty',true);
  }
  if(role==='encrypted'){
    const signed=/\.shield$/i.test(data.name);
    show('verifyFields',signed);show('verify',signed);show('plainFields',!signed);
    $('digest').value=''; $('receiveId').value='';
    const match=data.name.toLowerCase().match(/(\.ipa|\.apk|\.aab)\.age$/);
    $('format').value=match?match[1]:'.apk';
  }
}
async function request(action,fields={}){
  if(busy) return;
  busy=true;
  const label={audit:'正在审计安装包…',seal:'正在审计并加密…',create:'正在审计并签名…',open:'正在验证并恢复…',verify:'正在验证签名…'};
  const controls=all('button,input,select,textarea');
  controls.forEach(el=>{el.disabled=true});
  notice(label[action]||'正在处理…','busy');
  let result;
  try{
    result=await window.pywebview.api.request(action,fields);
  }catch{
    notice('本地操作失败，请检查文件权限及桌面组件。','error');
    return;
  }finally{
    controls.forEach(el=>{el.disabled=false});
    busy=false;
  }
  notice();
  if(result.status==='cancel')return;
  if(result.id){
    result.time=new Date().toLocaleTimeString('zh-CN',{hour12:false});
    result.policyName=$('policyName').textContent;
    historyRows.unshift(result);
    if(historyRows.length>10)historyRows.pop();
    selected=action==='audit'?result.id:null;
    tab('audit');
    renderReport(result);
    historyList();
    if(action!=='audit')notice('策略未通过，没有生成输出文件。','error');
    return result;
  }
  if(result.status==='error'){
    notice(messages[result.error]||result.error,'error');
    window.scrollTo(0,0);
    return;
  }
  if(action==='pick')picked(fields.role,result);
  if(result.status==='key-created'){
    picked('assetKey',result);
    notice('已生成资源密钥，请在应用包外妥善保管。');
  }
  if(result.status==='checked'){
    const r=result.report;
    notice('已核验 '+r.format+' 中的 '+r.member+'，解密内容一致。检查了 '+r.direct_members+' 个直接成员。\n安装包 SHA-256　'+r.sha256);
    window.scrollTo(0,0);
  }
  if(result.output){
    const heading={protected:'资源已加密',sealed:'加密完成',created:'签名交付包已生成',saved:'报告已导出',restored:'已恢复并通过复审'};
    notice(heading[result.status]+'　'+result.output);
    window.scrollTo(0,0);
  }
  if(result.status==='verified')notice('签名及密文验证通过　'+result.manifest.format+' · '+result.manifest.build_id+'。尚未解密。');
  if(result.public){
    if(action==='generate')picked('identity',result);
    $('public').value=result.public;
    text('publicName','对应私钥文件　'+files.identity);
    show('publicPanel',true);
  }
  return result;
}
const pick=role=>request('pick',{role});
async function scan(){if(await pick('package'))await request('audit')}
$('scan').onclick=$('newAudit').onclick=scan;
$('again').onclick=()=>request('audit');
$('next').onclick=()=>tab('seal');
$('export').onclick=()=>request('export',{id:current.id});
$('clear').onclick=async()=>{
  if(!await request('clear'))return;
  historyRows.length=0;current=selected=null;historyList();show('result',false);show('empty',true);
  $('facts').replaceChildren();$('issues').replaceChildren();
};
all('[data-tab]').forEach(el=>el.onclick=()=>tab(el.dataset.tab));
async function policyChanged(){
  if(current && !$('result').hidden){
    if(!$('audit').hidden && current.id===selected)await request('audit');
    else{show('result',false);show('empty',true);current=selected=null}
  }
}
all('[data-pick]').forEach(el=>el.onclick=async()=>{
  const role=el.dataset.pick;
  if(await pick(role) && role==='policy')await policyChanged();
});
$('reset').onclick=async()=>{
  if(!await request('reset'))return;
  text('policyName','默认策略');show('reset',false);
  await policyChanged();
};
$('signed').onchange=()=>show('signFields',$('signed').checked);
$('encrypt').onclick=()=>request($('signed').checked?'create':'seal',{recipient:$('recipient').value,build:$('sendId').value});
$('restore').onclick=()=>request('open',{digest:$('digest').value,format:$('format').value,build:$('receiveId').value});
$('verify').onclick=()=>request('verify',{build:$('receiveId').value});
$('generate').onclick=()=>request('generate');
$('assetKey').onclick=()=>request('asset-key');
$('protect').onclick=()=>request('protect');
$('checkAsset').onclick=()=>request('check-asset');
$('derive').onclick=async()=>{if(await pick('identity')){show('publicPanel',false);await request('public')}};
$('copy').onclick=async()=>{
  $('public').select();
  try{
    if(!document.execCommand('copy'))await navigator.clipboard.writeText($('public').value);
    notice('公钥已复制。');
  }catch{notice('已选中公钥，请按 Ctrl+C 复制。')}
};
$('use').onclick=()=>{$('recipient').value=$('public').value;tab('seal')};
all('[data-help]').forEach(el=>el.onclick=()=>$('help').showModal());
$('dismiss').onclick=()=>$('help').close();
window.addEventListener('dragover',event=>event.preventDefault());
window.addEventListener('drop',event=>event.preventDefault());
window.addEventListener('pywebviewready',()=>{document.body.dataset.ready='true'});
