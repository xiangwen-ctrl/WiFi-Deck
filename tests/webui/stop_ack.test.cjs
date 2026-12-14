const test = require('node:test');
const assert = require('node:assert/strict');
const vm = require('node:vm');
const {readFileSync} = require('node:fs');
const path = require('node:path');

const html = readFileSync(path.join(__dirname, '../../tools/webui/index.html'), 'utf8');
const script = html.match(/<script>([\s\S]*?)<\/script>/)[1];
const receipt = {status:'ok', command:'stop', active:false, stop_latched:true, stop_epoch:8};

function page() {
  const notes = [], refreshes = [];
  const ui = vm.createContext({
    window:{}, document:{getElementById:()=>null},
    setTimeout:fn=>fn(), notes, refreshes
  });
  vm.runInContext(script, ui);
  vm.runInContext(`
    curAtkState.stopEpoch=7;
    updateTargetDisplays=()=>{};
    toast=message=>notes.push(message);
    fetchAPI=async(url,options)=>{
      if(url==='/api/status'){
        refreshes.push(options);
        return {ok:false};
      }
      return {ok:true,data:reply};
    };
  `, ui);
  return ui;
}

test('v302_J1_conflictingOrIncompleteStopResamplesWithoutConfirmation', async () => {
  const cases = [
    {active:true}, {active:0}, {stop_latched:false}, {stop_latched:1},
    {command:'other'}, {status:'error'}, {stop_epoch:6}, {stop_epoch:7},
    {stop_epoch:8.1}, {stop_epoch:'8'}, {stop_epoch:0x100000000}
  ].map(patch=>({...receipt,...patch}));
  for (const key of Object.keys(receipt)) {
    const partial = {...receipt};
    delete partial[key];
    cases.push(partial);
  }
  for (const reply of [...cases,null]) {
    const ui = page();
    ui.reply = reply;
    assert.equal(await ui.sendCmd('stop'), false);
    assert.match(ui.notes.join(' '), /停止状态未知/);
    assert.doesNotMatch(ui.notes.join(' '), /已确认急停/);
    assert.equal(ui.refreshes.length, 1);
    assert.equal(vm.runInContext('curAtkState.stopEpoch',ui), 7);
    assert.equal(vm.runInContext('curAtkState.stopLatched',ui), false);
  }
});

test('v302_completeStopRequiresNewEpoch', async () => {
  const ui = page();
  ui.reply = receipt;
  assert.equal(await ui.sendCmd('stop'), true);
  assert.match(ui.notes[0], /已确认急停并锁定/);
  assert.equal(vm.runInContext('curAtkState.stopEpoch',ui), 8);
  assert.equal(await ui.sendCmd('stop'), false);
  assert.match(ui.notes.at(-1), /停止状态未知/);
});

test('v302_lateSuccessCannotOverrideNewerUnknown', async () => {
  const ui = page();
  const replies = [];
  ui.fetchAPI = url => {
    if (url === '/api/status') {
      ui.refreshes.push(url);
      return Promise.resolve({ok:false});
    }
    return new Promise(resolve=>replies.push(resolve));
  };
  vm.runInContext('scanInFlight=true', ui);
  const old = ui.sendCmd('stop');
  const current = ui.sendCmd('stop');
  replies[1]({ok:true,data:{...receipt,active:true}});
  assert.equal(await current, false);
  replies[0]({ok:true,data:receipt});
  assert.equal(await old, false);
  assert.equal(ui.refreshes.length, 1);
  assert.equal(ui.notes.length, 1);
  assert.match(ui.notes[0], /停止状态未知/);
});

test('v302_bannerSeparatesObservationFromReceipt', async () => {
  const ui = page();
  const label = {};
  const banner = {classList:{add(){},remove(){}}};
  ui.document.getElementById = id=>id==='stopLatchText'?label:banner;
  ui.updateStopLatchBanner(true,7);
  assert.match(label.textContent,/锁存状态不代表本次急停已确认/);
  ui.reply = receipt;
  await ui.sendCmd('stop');
  assert.match(label.textContent,/已确认急停并锁定/);
  ui.reply = {...receipt,stop_epoch:9,active:true};
  assert.equal(await ui.sendCmd('stop'),false);
  assert.match(label.textContent,/锁存状态不代表本次急停已确认/);
  ui.updateStopLatchBanner(true,9);
  assert.doesNotMatch(label.textContent,/已确认急停并锁定/);
});
