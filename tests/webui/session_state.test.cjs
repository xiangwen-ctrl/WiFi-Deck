const test = require('node:test');
const assert = require('node:assert/strict');
const vm = require('node:vm');
const {readFileSync} = require('node:fs');
const path = require('node:path');
const html = readFileSync(path.join(__dirname, '../../tools/webui/index.html'), 'utf8');
const script = html.match(/<script>([\s\S]*?)<\/script>/)[1];

function page() {
  const elements = new Map();
  function field(id) {
    if (!elements.has(id)) elements.set(id, {
      value:'', textContent:'', type:'text', style:{}, classList:{add(){},remove(){}}, focus(){}
    });
    return elements.get(id);
  }
  const ui = vm.createContext({
    window:{}, document:{getElementById:field}, field, TextEncoder,
    notes:[], now:1000, tick:null,
    setTimeout(){}, setInterval(fn){ui.tick=fn;return 1;}, clearInterval(){ui.tick=null;}
  });
  vm.runInContext(script,ui);
  vm.runInContext("Date.now=()=>now;toast=x=>notes.push(x);renderNetworks=renderLogBox=()=>{}",ui);
  return ui;
}

function populateSecrets(ui) {
  for (const id of ['cfgAdminPass','authPass','cfgApPass']) {
    ui.field(id).value='draft';
    ui.field(id).type='text';
  }
  ui.field('blePairPin').textContent='123 456';
  vm.runInContext("dirtyFields.add('cfgAdminPass');dirtyFields.add('cfgApSsid')",ui);
}

function assertCleared(ui) {
  for (const id of ['cfgAdminPass','authPass','cfgApPass']) {
    assert.equal(ui.field(id).value,'');
    assert.equal(ui.field(id).type,'password');
  }
  assert.equal(ui.field('blePairPin').textContent,'');
  assert.equal(ui.field('blePairCard').style.display,'none');
  assert.equal(vm.runInContext("dirtyFields.has('cfgAdminPass')",ui),false);
  assert.equal(vm.runInContext("dirtyFields.has('cfgApSsid')",ui),true);
}

const pair = {status:'ok',command:'pair',pair_open:true,pin:'482910',ttl_sec:60};

test('v316_logoutAnd401ClearSensitiveDrafts', async () => {
  const ui=page();
  populateSecrets(ui);
  await ui.doAuthLogout();
  assertCleared(ui);
  populateSecrets(ui);
  ui.fetch=async()=>({status:401,ok:false,json:async()=>({})});
  await ui.fetchAPI('/api/config');
  assertCleared(ui);
});

test('v317_onlyValidPairReceiptDisplaysCodeUntilAbsoluteDeadline', async () => {
  const ui=page();
  for(const patch of [{pair_open:false},{command:'other'},{ttl_sec:0},{pin:482910},{pin:'12'}]){
    ui.fetchAPI=async()=>({ok:true,data:{...pair,...patch}});
    await ui.openWebBlePairWindow();
    assert.equal(ui.field('blePairPin').textContent,'');
    assert.match(ui.notes.at(-1),/未知/);
  }
  populateSecrets(ui);
  ui.fetchAPI=async()=>({ok:true,data:pair});
  await ui.openWebBlePairWindow();
  assert.equal(ui.field('blePairPin').textContent,'482 910');
  ui.now+=61000;
  ui.tick();
  assertCleared(ui);
  assert.equal(ui.tick,null);
});

test('v317_closeFailureAndDelayedOpenCannotClaimSuccess', async () => {
  const ui=page();
  let respond;
  ui.fetchAPI=()=>new Promise(resolve=>{respond=resolve;});
  const opening=ui.openWebBlePairWindow();
  for (const result of [{ok:false,status:0},{ok:true,data:pair},{ok:true,data:{status:'ok'}}]){
    ui.fetchAPI=async()=>result;
    await ui.closeWebBlePairWindow();
    assert.match(ui.notes.at(-1),/未知/);
  }
  respond({ok:true,data:pair});
  await opening;
  assert.equal(ui.field('blePairPin').textContent,'');
  assert.doesNotMatch(ui.notes.join(' '),/已关闭|已确认开启/);
  ui.fetchAPI=async()=>({ok:true,data:{status:'ok',command:'pair off',pair_open:false,ttl_sec:0}});
  await ui.closeWebBlePairWindow();
  assert.equal(ui.notes.at(-1),'配对窗已关闭');
});

test('v318_J2_loginAndSaveShareUtf8ByteLimits', async () => {
  const ui=page(), requests=[];
  for(const [id,value] of Object.entries({cfgBleName:'WiFi-Deck',cfgApSsid:'WiFi-Deck',cfgCycleDelay:2000,cfgScanTime:5000,cfgNumFrames:3,cfgStartChannel:1})){
    ui.field(id).value=String(value);
  }
  ui.fetchAPI=async(url,opts)=>{requests.push(url);return {ok:false,status:400};};
  for(const [password,valid] of [['四个汉字',true],['汉字',false],['汉'.repeat(21),true],['汉'.repeat(21)+'a',false],['abcdefgh',true]]){
    requests.length=0;
    ui.field('authPass').value=ui.field('cfgAdminPass').value=password;
    await ui.submitAuthLogin();
    await ui.saveConfig();
    assert.deepEqual(requests,valid?['/api/auth/login','/api/config']:[]);
  }
});

test('v319_J2_clearPausesPollingAndInvalidatesBothBoundaries',async()=>{
  for (const ok of [true,false]) {
    const ui=page();
    let get,post,calls=0;
    ui.fetchJSON=()=>{calls++;return new Promise(resolve=>{get=resolve;});};
    ui.fetchAPI=()=>new Promise(resolve=>{post=resolve;});
    const early=ui.fetchLogs();
    const clear=ui.clearWebLogs();
    get({logs:['stale'],epoch:1,seq:3,reset:true});
    await early;
    await ui.fetchLogs();
    assert.equal(calls,1);
    post({ok,status:ok?200:500,data:{status:ok?'ok':'error',epoch:2,seq:0}});
    await clear;
    assert.equal(vm.runInContext('cachedLogs.length',ui),0);
    assert.equal(vm.runInContext('logOpGen',ui),2);
    assert.equal(vm.runInContext('lastLogEpoch',ui),ok?2:0);
    ui.fetchJSON=async()=>{calls++;return null;};
    await ui.fetchLogs();
    assert.equal(calls,2);
  }
});

test('v319_oldResetAfterClearCannotRefillLogs',async()=>{
  const ui=page();
  let get;
  ui.fetchJSON=()=>new Promise(resolve=>{get=resolve;});
  const early=ui.fetchLogs();
  ui.fetchAPI=async()=>({ok:true,data:{status:'ok',epoch:2,seq:0}});
  await ui.clearWebLogs();
  get({logs:['old'],epoch:1,seq:3,reset:true});
  await early;
  assert.equal(vm.runInContext('lastLogEpoch',ui),2);
  assert.equal(vm.runInContext('cachedLogs.length',ui),0);
});

test('v320_J2_latestSnapshotWinsAndReconnectInvalidatesOldRequest',async()=>{
  const ui=page(), replies=[];
  ui.fetchAPI=()=>new Promise(resolve=>replies.push(resolve));
  const first=ui.syncScanFromServer(), second=ui.syncScanFromServer();
  replies[1]({ok:true,data:{scan_seq:2,networks:[{bssid:'selected',selected:true}]}});
  await second;
  replies[0]({ok:true,data:{scan_seq:1,networks:[]}});
  await first;
  assert.equal(vm.runInContext('currentScanSeq',ui),2);
  assert.equal(vm.runInContext("selectedBssids.has('selected')",ui),true);
  const late=ui.syncScanFromServer();
  ui.startReconnectCountdown(1);
  vm.runInContext('reconnectingAP=false',ui);
  replies[2]({ok:true,data:{scan_seq:1,networks:[]}});
  await late;
  assert.equal(vm.runInContext('currentScanSeq',ui),2);
});
