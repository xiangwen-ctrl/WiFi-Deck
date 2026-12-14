/*
 * command.cpp — Unified command parser & dispatcher for Serial CLI, BLE NUS, and WebUI HTTP API
 * Part of WiFi-Deck multi-file refactor.
 */
#include "web.h"
#include "command.h"
#include "config.h"
#include "utils.h"
#include "sniff.h"
#include "wifi_scan.h"
#include "ble.h"
#include "wifi_attack.h"

#include "wifi_conf.h"
#include "wifi_util.h"
#include "WiFi.h"
#include "osdep_service.h"

bool parseSniffTimeCmd(const String &command, unsigned long &durOut, SniffMode &modeOut, String &errMsg) {
  String rest = command.substring(11);
  rest.trim();
  int sp = rest.indexOf(' ');
  String durStr = (sp > 0) ? rest.substring(0, sp) : rest;
  durStr.trim();
  String modeStr = (sp > 0) ? rest.substring(sp + 1) : "all";
  modeStr.trim();
  long dur = 0;
  if (!parseStrictLong(durStr, dur) || dur <= 0) {
    errMsg = "Invalid sniff_time duration: " + durStr;
    return false;
  }
  SniffMode mode = SNIFF_ALL;
  if (modeStr.equalsIgnoreCase("all")) mode = SNIFF_ALL;
  else if (modeStr.equalsIgnoreCase("beacon")) mode = SNIFF_BEACON;
  else if (modeStr.equalsIgnoreCase("probe")) mode = SNIFF_PROBE;
  else if (modeStr.equalsIgnoreCase("deauth")) mode = SNIFF_DEAUTH;
  else if (modeStr.equalsIgnoreCase("eapol")) mode = SNIFF_EAPOL;
  else if (modeStr.equalsIgnoreCase("pwnagotchi")) mode = SNIFF_PWNAGOTCHI;
  else {
    errMsg = "Unknown sniff_time mode: " + modeStr;
    return false;
  }
  durOut = (unsigned long)dur;
  modeOut = mode;
  return true;
}

static bool failCmd(String *errOut, const String &msg, bool pushStatus = false, bool sendBleLog = true) {
  if (errOut) *errOut = msg;
  Serial.println("[ERROR] " + msg);
  if (sendBleLog) {
    bleSendLog("[ERROR] " + msg);
  }
  if (pushStatus) blePushStatus();
  return false;
}

static bool executeMonitorSniffCmd(SniffMode mode, bool timed, unsigned long dur,
                                   ControlChannel source, String *errOut) {
  if (!startMonitorSniff(mode, timed, dur)) {
    return failCmd(errOut, "Failed to start promiscuous monitor mode.", true);
  }
  if (isAnyRfActiveSafe()) {
    rtw_enter_critical(NULL, NULL);
    safetyStopState.markRfStarted(source);
    rtw_exit_critical(NULL, NULL);
  }
  blePushStatus();
  return true;
}

uint32_t triggerGlobalEmergencyStop(ControlChannel /*source*/, bool hasRid, uint32_t rid) {
  uint32_t newEpoch = 0U;
  rtw_enter_critical(NULL, NULL);
  newEpoch = safetyStopState.triggerEmergencyStop(hasRid, rid);
  emergencyStopRequested = true;
  priorityStopPending = true;
  // WD-03: 跨通道原子清队 + 取消所有延迟任务，杜绝急停后旧指令复活
  cmdHead = cmdTail;
  serialCmdHead = serialCmdTail;
  pendingWebScan.cancel();
  pendingApRestart = false;
  rtw_exit_critical(NULL, NULL);
  return newEpoch;
}

void getStopLatchSnapshotSafe(uint32_t &epochOut, bool &latchedOut) {
  rtw_enter_critical(NULL, NULL);
  epochOut = safetyStopState.stopEpoch;
  latchedOut = safetyStopState.stopLatched;
  rtw_exit_critical(NULL, NULL);
}

bool isAnyRfActiveSafe() {
  bool sniffActive = false;
  bool deauthSniffActive = false;
  rtw_enter_critical(NULL, NULL);
  sniffActive = isSniffing || promiscDrainPending;
  deauthSniffActive = deauth_sniff_enabled;
  rtw_exit_critical(NULL, NULL);
  return (apCredentials.retirementPending || attack_enabled ||
          disassoc_enabled ||
          timedAttackEnabled ||
          timedSniffEnabled ||
          beacon_flood_enabled ||
          probe_flood_enabled ||
          signal_jam_enabled ||
          scan_enabled ||
          webScanQueued() ||
          sniffActive ||
          deauthSniffActive);
}

void refreshRfOwnerIfIdle() {
  if (!isAnyRfActiveSafe()) {
    rtw_enter_critical(NULL, NULL);
    safetyStopState.markRfIdle();
    rtw_exit_critical(NULL, NULL);
  }
}

void executeEmergencyStopNow(uint32_t stopEpoch, bool hasRid, uint32_t rid) {
  // Universal emergency stop: kill every RF task, cancel deferred tasks, flush queues & emit stop_ack
  stopAllActiveAttacks();
  clearDeauthSniffState();
  bool sniffActive = false;
  rtw_enter_critical(NULL, NULL);
  sniffActive = (isSniffing || deauth_sniff_enabled);
  cmdHead = cmdTail;
  serialCmdHead = serialCmdTail;
  pendingWebScan.cancel();
  pendingApRestart = false;
  rtw_exit_critical(NULL, NULL);
  // Shut down stale credentials before any mode restoration or stop confirmation.
  retireObsoleteAp();
  if (sniffActive) {
    stopSniffing();  // restores AP or STA based on apEnabled
  }
  cancelBleScanPush();
  if (!promiscDrainPending) restoreDefaultChannelIfNeeded(true);

  uint32_t finalEpoch = stopEpoch;
  bool lockedNow = true;
  rtw_enter_critical(NULL, NULL);
  safetyStopState.completeStopExecution();
  if (!promiscDrainPending) safetyStopState.markRfIdle();
  if (!safetyStopState.priorityStopPending) {
    emergencyStopRequested = false;
  }
  finalEpoch = safetyStopState.stopEpoch;
  lockedNow = safetyStopState.stopLatched;
  rtw_exit_critical(NULL, NULL);

  bool stillActive = isAnyRfActiveSafe();
  blePushStopAck(hasRid ? rid : 0U, finalEpoch, lockedNow, stillActive);
  blePushStatus(true);
  Serial.println(stillActive ? "[STOP] pending" : "[STOP] idle");
}

bool executeCommand(String command, String *errOut, bool fromHttp, ControlChannel source) {
  command.trim();
  if (command.length() == 0) {
    if (errOut) *errOut = "Empty command";
    return false;
  }
  if (source == CTRL_CH_NONE) {
    source = fromHttp ? CTRL_CH_HTTP : CTRL_CH_SERIAL;
  }

  // 1) Emergency stop always takes highest priority across all channels (WD-03 / A-02)
  uint32_t stopRid = 0U;
  bool hasStopRid = false;
  if (parseStopCommandCstr(command.c_str(), stopRid, hasStopRid)) {
    uint32_t stopEpoch = 0U;
    uint32_t ackRid = stopRid;
    bool ackHasRid = hasStopRid;
    rtw_enter_critical(NULL, NULL);
    if (!safetyStopState.consumePendingStop(stopEpoch, ackHasRid, ackRid)) {
      stopEpoch = safetyStopState.triggerEmergencyStop(hasStopRid, stopRid);
      uint32_t dummyEpoch = 0U;
      safetyStopState.consumePendingStop(dummyEpoch, ackHasRid, ackRid);
      cmdHead = cmdTail;
      serialCmdHead = serialCmdTail;
      pendingWebScan.cancel();
      pendingApRestart = false;
    }
    priorityStopPending = false;
    emergencyStopRequested = true;
    rtw_exit_critical(NULL, NULL);
    executeEmergencyStopNow(stopEpoch, ackHasRid, ackRid);
    return true;
  }

  if (promiscDrainPending)
    return failCmd(errOut, "Stopping; retry", true);

  // 2) Explicit unlock clears the emergency-stop latch (1.1-A)
  uint32_t unlockEpoch = 0U;
  bool hasUnlockEpoch = false;
  if (parseUnlockCommandCstr(command.c_str(), unlockEpoch, hasUnlockEpoch)) {
    char unlockErr[112];
    bool unlocked = false;
    uint32_t curEpoch = 0U;
    rtw_enter_critical(NULL, NULL);
    unlocked = safetyStopState.tryUnlock(source, hasUnlockEpoch, unlockEpoch, unlockErr, sizeof(unlockErr));
    curEpoch = safetyStopState.stopEpoch;
    if (unlocked && !safetyStopState.priorityStopPending) {
      emergencyStopRequested = false;
    }
    rtw_exit_critical(NULL, NULL);
    if (!unlocked) {
      return failCmd(errOut, String(unlockErr), true);
    }
    blePushStatus(true);
    Serial.println("[SAFETY] Emergency stop latch unlocked (epoch=" + String(curEpoch) + ").");
    return true;
  }

  size_t tagStart = 0, tagSize = 0;
  uint32_t cfgRid = source == CTRL_CH_BLE ? bleConfigRid(command.c_str(), tagStart, tagSize) : 0;
  if (cfgRid) command.remove(tagStart, tagSize);

  // 3) Reject RF-starting commands while emergency stop is latched (WD-03)
  char latchErr[128];
  bool allowedByLatch = true;
  rtw_enter_critical(NULL, NULL);
  allowedByLatch = safetyStopState.canExecuteCommand(command.c_str(), source, latchErr, sizeof(latchErr));
  rtw_exit_critical(NULL, NULL);
  if (!allowedByLatch) {
    return failCmd(errOut, String(latchErr), true);
  }

  // 4) Block RF TX / sniffing / SoftAP activation while in Safe Recovery / Unprovisioned Mode (WD-09)
  if (!isDeviceProvisioned()) {
    if (isRfStartCommandWhileLatchedCstr(command.c_str()) || command.equalsIgnoreCase("ap on")) {
      return failCmd(errOut,
                     "Device is in safe recovery / unprovisioned mode. Set a custom password first: set ap_pass <8..63 chars>",
                     true);
    }
  }

  if (command.equalsIgnoreCase("pair")) {
    uint32_t pin = openBlePairingWindow(BLE_PAIR_WINDOW_DEFAULT_MS);
    if (source == CTRL_CH_BLE) {
      blePushPairCode(pin, BLE_PAIR_WINDOW_DEFAULT_MS / 1000UL, true);
      bleSendLog("[BLE-SEC] 60s pairing window opened; passkey pushed over encrypted BLE.");
    }
    return true;
  }
  else if (command.equalsIgnoreCase("pair off") || command.equalsIgnoreCase("pair cancel")) {
    closeBlePairingWindow();
    Serial.println("[BLE-SEC] Pairing window closed manually; passkey rotated.");
    if (source == CTRL_CH_BLE) {
      blePushPairCode(0UL, 0UL, false);
      bleSendLog("[BLE-SEC] Pairing window closed.");
    }
    return true;
  }
  else if (command.equalsIgnoreCase("unpair") || command.equalsIgnoreCase("ble_clear_bonds")) {
    clearAllBleBonds();
    return true;
  }
  else if (command.equalsIgnoreCase("pause deauth")) {
    attack_enabled = false;
    timedAttackEnabled = false;
    deauthSlice.reset();
    restoreDefaultChannelIfNeeded(false);
    if (USE_LED) digitalWrite(LED_B, LOW);
    refreshRfOwnerIfIdle();
    blePushStatus();
    Serial.println("[INFO] Deauth attack paused.");
    return true;
  }
  else if (command.equalsIgnoreCase("ap off")) {
    // 决策 B：禁止通过 WebUI/HTTP 执行永久关闭热点的 ap off，仅允许 BLE/Serial
    if (fromHttp) {
      if (errOut) *errOut = "'ap off' is disabled over WebUI/HTTP; use BLE or Serial instead.";
      Serial.println("[WARN] Rejected HTTP 'ap off' per Decision B.");
      return false;
    }
    stopAllActiveAttacks();
    haltPromiscSniff();
    if (promiscDrainPending) return failCmd(errOut, "Stopping; retry", true);
    apCredentials.resumeAfterUnlock = false;
    apEnabled = false;
    bool staOk = enterStaMode("ap off");
    if (!staOk) {
      apEnabled = startSoftAP();
      blePushInfo();
      blePushStatus();
      return failCmd(errOut, "Failed to switch radio to STA mode for 'ap off'.");
    }
    delay(5);
    blePushInfo();
    blePushStatus();
    Serial.println("[INFO] AP + WebUI disabled. BLE-only stealth mode (STA active).");
    return true;
  }
  else if (command.equalsIgnoreCase("ap on")) {
    bool sniffingNow = false;
    rtw_enter_critical(NULL, NULL);
    sniffingNow = (isSniffing || deauth_sniff_enabled);
    rtw_exit_critical(NULL, NULL);
    if (!sniffingNow && apEnabled && !apCredentials.needsApply() && isSoftApHealthy()) {
      // Idempotent path: avoid tearing down live SoftAP associations & BT PTA coex when already healthy
      if (!webServerRunning() && !startWebServer(3)) {
        if (errOut) *errOut = "WebServer port 80 bind failed";
        return false;
      }
      blePushInfo();
      blePushStatus();
      Serial.println("[INFO] AP + WebUI already active.");
      return true;
    }
    stopAllActiveAttacks();
    haltPromiscSniff();
    if (promiscDrainPending) return failCmd(errOut, "Stopping; retry", true);
    bool ok = startSoftAP();
    blePushInfo();
    blePushStatus();
    if (ok) {
      Serial.println("[INFO] AP + WebUI re-enabled.");
      return true;
    }
    if (errOut) *errOut = "Failed to start SoftAP / WebServer";
    Serial.println("[ERROR] AP + WebUI recovery failed.");
    return false;
  }
  else if (command.equalsIgnoreCase("start deauther") || startsWithIgnoreCase(command, "start deauther ")) {
    String spec = (command.length() > 14) ? command.substring(15) : "";
    spec.trim();
    if (spec.length() > 0) {
      String errMsg;
      if (applyTargetSpec(spec, source, false, false, true, errMsg, source == CTRL_CH_SERIAL) != TARGET_RESOLVE_OK) {
        return failCmd(errOut, errMsg, true);
      }
    } else if (source != CTRL_CH_SERIAL) {
      return failCmd(errOut, "Remote 'start deauther' requires '@<scan_seq> <BSSID,...|all>' or '@<scan_seq>'.", true);
    } else if (!hasSelectedTargetsSafe()) {
      // 决策 A：禁止无目标时默认全攻
      return failCmd(errOut, "No targets selected. Select targets or use 'start deauther all'.", true);
    } else {
      printTargetApsToSerial("DEAUTH");
    }
    stopConflictingModesBeforeAttack();
    if (!priorityStopPending) {
      emergencyStopRequested = false;
    }
    deauthSlice.reset();
    attack_enabled = true;
    rtw_enter_critical(NULL, NULL);
    safetyStopState.markRfStarted(source);
    rtw_exit_critical(NULL, NULL);
    blePushStatus();
    Serial.println("[INFO] Deauthentication Attack started.");
    return true;
  }
  else if ((command.equalsIgnoreCase("scan") || command.equalsIgnoreCase("results")) && !scanMutex) {
    return failCmd(errOut, "Scan table unavailable.", true);
  }
  else if (command.equalsIgnoreCase("scan")) {
    ScanMetaSnapshot preMeta;
    getScanMetaSnapshotSafe(preMeta);
    if (!preMeta.available) return failCmd(errOut, "Scan table unavailable.", true);
    if (!priorityStopPending) {
      emergencyStopRequested = false;
    }
    stopConflictingModesBeforeAttack();
    cancelBleScanPush();
    scan_enabled = true;
    rtw_enter_critical(NULL, NULL);
    safetyStopState.markRfStarted(source);
    rtw_exit_critical(NULL, NULL);
    Serial.println("[INFO] Starting scan...");
    blePushScanBegin(preMeta.scanSeq, false);
    ScanOutcome outcome = scanNetworks(false, false);
    scan_enabled = false;
    refreshRfOwnerIfIdle();
    if (scanOutcomeShouldCommitResults(outcome)) {
      printScanResults();
      if (outcome == SCAN_OUTCOME_PARTIAL) {
        ScanMetaSnapshot postMeta;
        getScanMetaSnapshotSafe(postMeta);
        char warnMsg[112];
        snprintf(warnMsg, sizeof(warnMsg),
                 "[WARN] Partial scan completed (%u/%u batches); some channels may be missing.",
                 (unsigned)postMeta.doneBatches, (unsigned)postMeta.totalBatches);
        Serial.println(warnMsg);
      } else {
        Serial.println("[INFO] Scan completed.");
      }
      return true;
    } else {
      cancelBleScanPush();
      const char *reason = (outcome == SCAN_OUTCOME_CANCELLED)
                             ? "Wi-Fi scan cancelled; previous scan results preserved."
                             : ((outcome == SCAN_OUTCOME_TIMEOUT)
                                  ? "Wi-Fi scan timed out; previous scan results preserved."
                                  : "Wi-Fi scan failed; previous scan results preserved.");
      Serial.print("[WARN] ");
      Serial.println(reason);
      if (errOut) *errOut = reason;
      return false;
    }
  }
  else if (command.equalsIgnoreCase("results")) {
    if (getScanCountSafe() > 0) {
      printScanResults();
    }
    else {
      Serial.println("[INFO] No scan results available. Try 'scan' first.");
    }
    // 即使结果为空也向 BLE 推送 sync_begin/sync_end(n=0,seq=...)，让重连后的 App 同步热点列表与扫描代次
    blePushScanResults(true, true);
    return true;
  }
  else if (startsWithIgnoreCase(command, "attack_time ")) {
    String rest = command.substring(12);
    rest.trim();
    int sp = rest.indexOf(' ');
    String valStr = (sp > 0) ? rest.substring(0, sp) : rest;
    valStr.trim();
    String spec = (sp > 0) ? rest.substring(sp + 1) : "";
    spec.trim();
    long durationMs = 0;
    if (!parseStrictLong(valStr, durationMs) || durationMs <= 0) {
      return failCmd(errOut, "Invalid attack_time duration: " + valStr, true);
    }
    if (spec.length() > 0) {
      String errMsg;
      if (applyTargetSpec(spec, source, false, false, true, errMsg, source == CTRL_CH_SERIAL) != TARGET_RESOLVE_OK) {
        return failCmd(errOut, errMsg, true);
      }
    } else if (source != CTRL_CH_SERIAL) {
      return failCmd(errOut, "Remote 'attack_time' requires '@<scan_seq> <BSSID,...|all>' or '@<scan_seq>'.", true);
    } else if (!hasSelectedTargetsSafe()) {
      // 决策 A：无目标时拒绝定时全攻
      return failCmd(errOut, "No targets selected. Select targets or use 'attack_time <ms> all'.", true);
    } else {
      printTargetApsToSerial("TIMED DEAUTH");
    }
    stopConflictingModesBeforeAttack();
    if (!priorityStopPending) {
      emergencyStopRequested = false;
    }
    deauthSlice.reset();
    startTimedAttack((unsigned long)durationMs);
    rtw_enter_critical(NULL, NULL);
    safetyStopState.markRfStarted(source);
    rtw_exit_critical(NULL, NULL);
    blePushStatus();
    Serial.println("[INFO] Timed attack started for " + String(durationMs) + " ms.");
    return true;
  }
  else if (command.equalsIgnoreCase("disassoc") || startsWithIgnoreCase(command, "disassoc ")) {
    String spec = (command.length() > 8) ? command.substring(9) : "";
    spec.trim();
    if (spec.length() > 0) {
      String errMsg;
      if (applyTargetSpec(spec, source, false, false, true, errMsg, source == CTRL_CH_SERIAL) != TARGET_RESOLVE_OK) {
        return failCmd(errOut, errMsg, true);
      }
      stopConflictingModesBeforeAttack();
      if (!priorityStopPending) {
        emergencyStopRequested = false;
      }
      disassocSlice.reset();
      disassoc_enabled = true;
      rtw_enter_critical(NULL, NULL);
      safetyStopState.markRfStarted(source);
      rtw_exit_critical(NULL, NULL);
      blePushStatus();
      Serial.println("[INFO] Continuous Disassociation Attack started.");
      return true;
    } else if (disassoc_enabled) {
      disassoc_enabled = false;
      disassocSlice.reset();
      restoreDefaultChannelIfNeeded(false);
      if (USE_LED) digitalWrite(LED_B, LOW);
      refreshRfOwnerIfIdle();
      blePushStatus();
      Serial.println("[INFO] Disassociation Attack stopped.");
      return true;
    } else {
      if (source != CTRL_CH_SERIAL) {
        return failCmd(errOut, "Remote 'disassoc' requires '@<scan_seq> <BSSID,...|all>' or '@<scan_seq>'.", true);
      }
      if (!hasSelectedTargetsSafe()) {
        // 决策 A：未选目标禁止无参 disassoc 回退全攻
        return failCmd(errOut, "No targets selected. Select targets or use 'disassoc all'.", true);
      }
      printTargetApsToSerial("DISASSOC");
      stopConflictingModesBeforeAttack();
      if (!priorityStopPending) {
        emergencyStopRequested = false;
      }
      disassocSlice.reset();
      disassoc_enabled = true;
      rtw_enter_critical(NULL, NULL);
      safetyStopState.markRfStarted(source);
      rtw_exit_critical(NULL, NULL);
      blePushStatus();
      Serial.println("[INFO] Continuous Disassociation Attack started.");
      return true;
    }
  }
  else if (command.equalsIgnoreCase("random_attack")) {
    std::vector<WiFiScanResult> snap = snapshotScanResults();
    if (!snap.empty()) {
      stopConflictingModesBeforeAttack();
      if (!priorityStopPending) {
        emergencyStopRequested = false;
      }
      size_t idx = (size_t)random(0, snap.size());
      uint8_t randChannel = (uint8_t)snap[idx].channel;
      int prevCh = getCurrentChannelSafe();
      if (wifi_set_channel(randChannel) != RTW_SUCCESS) {
        Serial.print("[WARN] wifi_set_channel(");
        Serial.print(randChannel);
        Serial.println(") failed");
        bleSendLog("[WARN] Switch channel CH " + String(randChannel) + " failed");
        if (errOut) *errOut = "Failed to switch channel CH " + String(randChannel);
        blePushStatus();
        return false;
      } else {
        rtw_enter_critical(NULL, NULL);
        safetyStopState.markRfStarted(source);
        rtw_exit_critical(NULL, NULL);
        setCurrentChannelSafe(randChannel);
        refreshBleCoexOnBandSwitch(prevCh, randChannel);
        for (unsigned long j = 0; j < num_send_frames; j++) {
          if (shouldAbortCycle()) break;
          if (randChannel >= 36 && j > 0 && (j % 32UL == 0UL) && isBleConnectedSafe()) {
            serviceBleBreathingWindow(65UL, true);
            if (shouldAbortCycle()) break;
            if (wifi_set_channel(randChannel) == RTW_SUCCESS) {
              setCurrentChannelSafe(randChannel);
              refreshBleCoexOnBandSwitch(WIFI_CHANNEL, randChannel);
            }
          }
          uint16_t reason = deauth_reasons[j % num_deauth_reasons];
          wifi_tx_deauth_frame(snap[idx].bssid, dst_mac, reason);
          wifi_tx_disassoc_frame(snap[idx].bssid, dst_mac, disassoc_reasons[j % num_disassoc_reasons]);
          delay(1);
        }
        restoreDefaultChannelIfNeeded(false);
        refreshRfOwnerIfIdle();
        char msg[96];
        snprintf(msg, sizeof(msg), "[RANDOM ATTACK] => %s (CH %u)", snap[idx].ssid, (unsigned)randChannel);
        Serial.println(msg);
        bleSendLog(msg);
        blePushStatus();
        return true;
      }
    } else {
      return failCmd(errOut, "No scan results. Run 'scan' first.", true);
    }
  }
  //==========================
  // Flood / Jam / Sniff-clone attacks (merged from upstream v1.0.3)
  //==========================
  else if (command.equalsIgnoreCase("beacon_flood") || command.equalsIgnoreCase("beacon flood")) {
    if (beacon_flood_enabled) {
      beacon_flood_enabled = false;
      refreshRfOwnerIfIdle();
      Serial.println("[INFO] Beacon flood stopped.");
    } else {
      stopConflictingModesBeforeAttack();
      if (!priorityStopPending) {
        emergencyStopRequested = false;
      }
      beacon_flood_enabled = true;
      beacon_flood_count = 0;
      rtw_enter_critical(NULL, NULL);
      safetyStopState.markRfStarted(source);
      rtw_exit_critical(NULL, NULL);
      Serial.println("[INFO] Beacon flood started.");
    }
    blePushStatus();
    return true;
  }
  else if (command.equalsIgnoreCase("probe_flood") || command.equalsIgnoreCase("probe flood")) {
    if (probe_flood_enabled) {
      probe_flood_enabled = false;
      refreshRfOwnerIfIdle();
      Serial.println("[INFO] Probe flood stopped.");
    } else {
      stopConflictingModesBeforeAttack();
      if (!priorityStopPending) {
        emergencyStopRequested = false;
      }
      probe_flood_enabled = true;
      probe_flood_count = 0;
      rtw_enter_critical(NULL, NULL);
      safetyStopState.markRfStarted(source);
      rtw_exit_critical(NULL, NULL);
      Serial.println("[INFO] Probe flood started.");
    }
    blePushStatus();
    return true;
  }
  else if (command.equalsIgnoreCase("signal_jam") || command.equalsIgnoreCase("signal jam")) {
    if (signal_jam_enabled) {
      signal_jam_enabled = false;
      restoreDefaultChannelIfNeeded(true);
      if (USE_LED) digitalWrite(LED_B, LOW);
      refreshRfOwnerIfIdle();
      Serial.println("[INFO] Signal jam stopped.");
    } else {
      stopConflictingModesBeforeAttack();
      if (!priorityStopPending) {
        emergencyStopRequested = false;
      }
      signal_jam_enabled = true;
      signal_jam_count = 0;
      signal_jam_ch_index = 0;
      rtw_enter_critical(NULL, NULL);
      safetyStopState.markRfStarted(source);
      rtw_exit_critical(NULL, NULL);
      Serial.println("[INFO] Signal jam started - rapid channel cycling + deauth.");
    }
    blePushStatus();
    return true;
  }
  else if (command.equalsIgnoreCase("deauth_sniff") || command.equalsIgnoreCase("deauth sniff")) {
    bool alreadyDeauthSniff = false;
    bool alreadySniffing = false;
    rtw_enter_critical(NULL, NULL);
    alreadyDeauthSniff = deauth_sniff_enabled;
    alreadySniffing = isSniffing;
    rtw_exit_critical(NULL, NULL);

    if (alreadyDeauthSniff) {
      stopSniffing();  // clears deauth_sniff_enabled, restores hopping, restores AP or STA
      refreshRfOwnerIfIdle();
      Serial.println("[INFO] Deauth sniff stopped.");
      blePushStatus();
      return true;
    } else {
      stopAllActiveAttacks();
      if (!priorityStopPending) {
        emergencyStopRequested = false;
      }
      timedSniffEnabled = false;
      if (alreadySniffing) {
        haltPromiscSniff();
        if (promiscDrainPending) return failCmd(errOut, "Stopping; retry", true);
      }
      resetPromiscLogThrottle();
      // Close listening socket cleanly and reuse active STA if already in BLE-only STA mode
      if (!enterStaMode("deauth_sniff")) {
        Serial.println("[ERROR] enterStaMode failed for deauth_sniff.");
        if (apEnabled) {
          startSoftAP();
        }
        blePushStatus();
        if (errOut) *errOut = "wifi_on(RTW_MODE_STA) failed";
        return false;
      }
      resetHopState();
      deauth_sniff_prev_hop = isHopping;
      isHopping = true;
      int chSnap = getCurrentChannelSafe();
      if (!setChannel(chSnap)) {
        Serial.println("[WARN] deauth_sniff failed to set initial channel " + String(chSnap) + "; hopChannel will retry.");
      }

      // 先置好全部状态位再注册回调，避免首波回调漏检或状态撕裂
      rtw_enter_critical(NULL, NULL);
      currentMode = SNIFF_DEAUTH;
      promiscPauseForBleCoex = false;
      isSniffing = true;
      deauth_sniff_enabled = true;
      has_sniffed_deauth = false;
      sniffed_deauth_ch = currentChannel;
      rtw_exit_critical(NULL, NULL);

      if (wifi_set_promisc(RTW_PROMISC_ENABLE_2, promisc_callback, 1) != RTW_SUCCESS) {
        rtw_enter_critical(NULL, NULL);
        isSniffing = false;
        promiscPauseForBleCoex = false;
        deauth_sniff_enabled = false;
        currentMode = SNIFF_STOP;
        isHopping = deauth_sniff_prev_hop;
        deauth_sniff_prev_hop = false;
        rtw_exit_critical(NULL, NULL);
        Serial.println("[ERROR] wifi_set_promisc failed for deauth_sniff.");
        restoreRadioAfterSniff();
        blePushStatus();
        if (errOut) *errOut = "wifi_set_promisc failed";
        return false;
      } else {
        rtw_enter_critical(NULL, NULL);
        safetyStopState.markRfStarted(source);
        rtw_exit_critical(NULL, NULL);
        enforceBleCoexPta(true);
        Serial.println("[INFO] Deauth sniff started - auto-hopping 2.4G/5G to clone deauth frames.");
        bleSendLog("[INFO] Deauth 克隆嗅探已启动 (自动双频跳频监听)");
        blePushStatus();
        return true;
      }
    }
  }
  else if (startsWithIgnoreCase(command, "single_ap ") ||
           startsWithIgnoreCase(command, "single ap ") ||
           command.equalsIgnoreCase("single_ap") ||
           command.equalsIgnoreCase("single ap")) {
    if (command.length() <= 10) {
      return failCmd(errOut,
                     (source == CTRL_CH_SERIAL)
                       ? "Missing AP target. Usage: single_ap <index> or single_ap @<scan_seq> <BSSID>"
                       : "Missing AP target. Usage: single_ap @<scan_seq> <BSSID>");
    }
    String targetSpec = command.substring(10);
    targetSpec.trim();
    WiFiScanResult targetAp;
    size_t targetIdx = 0U;
    String errMsg;
    if (resolveSingleApTarget(targetSpec, source, targetAp, targetIdx, errMsg) != TARGET_RESOLVE_OK) {
      return failCmd(errOut, errMsg, true);
    }
    char matchMsg[128];
    snprintf(matchMsg, sizeof(matchMsg), "[SINGLE AP] Target #%lu SSID=\"%s\" BSSID=%s CH=%u",
             (unsigned long)targetIdx,
             targetAp.ssid[0] ? targetAp.ssid : "(hidden)",
             targetAp.bssid_str,
             (unsigned)targetAp.channel);
    Serial.println(matchMsg);

    stopConflictingModesBeforeAttack();
    if (!priorityStopPending) {
      emergencyStopRequested = false;
    }
    int targetCh = (int)targetAp.channel;
    int prevCh = getCurrentChannelSafe();
    if (wifi_set_channel(targetCh) != RTW_SUCCESS) {
      Serial.print("[WARN] wifi_set_channel(");
      Serial.print(targetCh);
      Serial.println(") failed");
      bleSendLog("[WARN] Switch CH " + String(targetCh) + " failed");
      if (errOut) *errOut = "Failed to switch channel";
      blePushStatus();
      return false;
    } else {
      rtw_enter_critical(NULL, NULL);
      safetyStopState.markRfStarted(source);
      rtw_exit_critical(NULL, NULL);
      setCurrentChannelSafe(targetCh);
      refreshBleCoexOnBandSwitch(prevCh, targetCh);
      for (unsigned long j = 0; j < num_send_frames; j++) {
        if (shouldAbortCycle()) break;
        if (targetCh >= 36 && j > 0 && (j % 32UL == 0UL) && isBleConnectedSafe()) {
          serviceBleBreathingWindow(65UL, true);
          if (shouldAbortCycle()) break;
          if (wifi_set_channel(targetCh) == RTW_SUCCESS) {
            setCurrentChannelSafe(targetCh);
            refreshBleCoexOnBandSwitch(WIFI_CHANNEL, targetCh);
          }
        }
        wifi_tx_deauth_frame(targetAp.bssid, dst_mac, deauth_reasons[j % num_deauth_reasons]);
        wifi_tx_disassoc_frame(targetAp.bssid, dst_mac, disassoc_reasons[j % num_disassoc_reasons]);
        delay(1);
      }
      restoreDefaultChannelIfNeeded(false);
      refreshRfOwnerIfIdle();
      char msg[128];
      snprintf(msg, sizeof(msg), "[SINGLE AP] Attacked %s (%s) on CH %u",
               targetAp.ssid[0] ? targetAp.ssid : "(hidden)",
               targetAp.bssid_str,
               (unsigned)targetAp.channel);
      Serial.println(msg);
      bleSendLog(msg);
      blePushStatus();
      return true;
    }
  }
  else if (command.equalsIgnoreCase("tx_stats")) {
    char statsMsg[64];
    snprintf(statsMsg, sizeof(statsMsg), "TX Stats: %lu OK / %lu FAIL",
             (unsigned long)tx_success_count, (unsigned long)tx_fail_count);
    Serial.println(statsMsg);
    bleSendLog(statsMsg);
    blePushStatus();
    return true;
  }
  else if (command.equalsIgnoreCase("reset_txstats")) {
    tx_success_count = 0;
    tx_fail_count = 0;
    seq_num_counter = 1;
    blePushStatus();
    Serial.println("[TX STATS] Reset.");
    return true;
  }
  else if (command.equalsIgnoreCase("start sniff")) {
    return executeMonitorSniffCmd(SNIFF_ALL, false, 0, source, errOut);
  }
  else if (command.equalsIgnoreCase("hop on")) {
    resetHopState();
    isHopping = true;
    blePushStatus();
    return true;
  }
  else if (command.equalsIgnoreCase("hop off")) {
    isHopping = false;
    blePushStatus();
    return true;
  }
  else if (startsWithIgnoreCase(command, "set ch ")) {
    String chStr = command.substring(7);
    chStr.trim();
    long newChannelLong = -1;
    bool validChannel = false;
    if (parseStrictLong(chStr, newChannelLong)) {
      int newChannel = (int)newChannelLong;
      for (int ch : CHANNELS_2GHZ) { if (ch == newChannel) validChannel = true; }
      for (int ch : CHANNELS_5GHZ) { if (ch == newChannel) validChannel = true; }
    }
    if (validChannel) {
      bool sniffingNow = false;
      rtw_enter_critical(NULL, NULL);
      sniffingNow = isSniffing;
      rtw_exit_critical(NULL, NULL);
      if ((softApActive || apEnabled) && !sniffingNow) {
        if (errOut) *errOut = "SoftAP active on CH 1; start sniff or run 'ap off' before locking channel.";
        Serial.println("[WARN] SoftAP active on CH 1; start sniff or run 'ap off' before locking channel.");
        bleSendLog("[WARN] 当前热点开启中，请先开始抓包或关闭热点后再锁频");
        return false;
      } else {
        if (!setChannel((int)newChannelLong)) {
          bleSendLog("[WARN] 切换信道 CH " + String((int)newChannelLong) + " 失败");
          if (errOut) *errOut = "Failed to switch channel";
          blePushStatus();
          return false;
        }
        isHopping = false;
        blePushStatus();
        return true;
      }
    } else {
      return failCmd(errOut, "Invalid channel: " + chStr);
    }
  }
  else if (command.equalsIgnoreCase("sniff beacon")) { return executeMonitorSniffCmd(SNIFF_BEACON, false, 0, source, errOut); }
  else if (command.equalsIgnoreCase("sniff probe")) { return executeMonitorSniffCmd(SNIFF_PROBE, false, 0, source, errOut); }
  else if (command.equalsIgnoreCase("sniff deauth")) { return executeMonitorSniffCmd(SNIFF_DEAUTH, false, 0, source, errOut); }
  else if (command.equalsIgnoreCase("sniff eapol")) { return executeMonitorSniffCmd(SNIFF_EAPOL, false, 0, source, errOut); }
  else if (command.equalsIgnoreCase("sniff pwnagotchi")) { return executeMonitorSniffCmd(SNIFF_PWNAGOTCHI, false, 0, source, errOut); }
  else if (command.equalsIgnoreCase("sniff all")) { return executeMonitorSniffCmd(SNIFF_ALL, false, 0, source, errOut); }
  else if (command.equalsIgnoreCase("stop sniff")) { stopSniffing(); refreshRfOwnerIfIdle(); blePushStatus(); return true; }
  else if (startsWithIgnoreCase(command, "sniff_time ")) {
    unsigned long dur = 0;
    SniffMode mode = SNIFF_ALL;
    String errMsg;
    if (!parseSniffTimeCmd(command, dur, mode, errMsg)) {
      return failCmd(errOut, errMsg);
    }
    if (!executeMonitorSniffCmd(mode, true, dur, source, errOut)) {
      return false;
    }
    Serial.println("[INFO] Timed sniff started for " + String(dur) + " ms.");
    return true;
  }
  else if (command.equalsIgnoreCase("clear_logs")) {
    rtw_enter_critical(NULL, NULL);
    webLogHead = 0;
    webLogCount = 0;
    uint32_t nextEpoch = webLogEpoch + 1U;
    if (nextEpoch == 0U) nextEpoch = 1U;  // avoid 0 sentinel on 32-bit wrap
    webLogEpoch = nextEpoch;
    // Keep webLogTotalSeq monotonic across clears (WD-17) so old polls cannot collide with post-clear seq
    logHead = 0;
    logTail = 0;
    droppedLogCount = 0;
    rtw_exit_critical(NULL, NULL);
    Serial.println("[INFO] Sniff logs cleared.");
    bleSendLog("[INFO] Sniff logs cleared.");
    return true;
  }
  else if (startsWithIgnoreCase(command, "set ")) {
    String setting = command.substring(4);
    setting.trim();
    int space_index = setting.indexOf(' ');
    if (space_index != -1) {
      String key = setting.substring(0, space_index);
      String rawValue = setting.substring(space_index + 1);
      rawValue.trim();

      String errMsg = "";
      if (key.equalsIgnoreCase("cycle_delay") ||
          key.equalsIgnoreCase("scan_time") ||
          key.equalsIgnoreCase("num_frames") ||
          key.equalsIgnoreCase("start_channel") ||
          key.equalsIgnoreCase("scan_cycles") ||
          key.equalsIgnoreCase("led") ||
          key.equalsIgnoreCase("ap_ssid") ||
          key.equalsIgnoreCase("ap_pass") ||
          key.equalsIgnoreCase("admin_pass") ||
          key.equalsIgnoreCase("ble_name")) {
        String keyLower = key;
        keyLower.toLowerCase();
        if (!validateConfigSetting(key, rawValue, errMsg)) {
          blePushInfo();
          blePushConfigAck(keyLower.c_str(), false, errMsg.c_str(), false, cfgRid);
          return failCmd(errOut, errMsg, false, source != CTRL_CH_BLE);
        } else {
          RuntimeConfigSnapshot prev;
          captureRuntimeConfig(prev);
          bool apChanged = false;
          if (!applyConfigSetting(key, rawValue, apChanged)) {
            restoreRuntimeConfig(prev);
            secureZeroMemory(&prev, sizeof(prev));
            blePushInfo();
            blePushConfigAck(keyLower.c_str(), false, "Failed to apply config setting", false, cfgRid);
            return failCmd(errOut, "Failed to apply config setting", false, source != CTRL_CH_BLE);
          }
          FlashSaveResult saveRes = FLASH_SAVE_OK;
          if (!saveConfigToFlash(&saveRes)) {
            restoreRuntimeConfig(prev);
            secureZeroMemory(&prev, sizeof(prev));
            String flashErr = String("Flash persistence failed (") + flashSaveResultToStr(saveRes) + "); runtime changes discarded.";
            blePushInfo();
            blePushConfigAck(keyLower.c_str(), false, flashErr.c_str(), false, cfgRid);
            return failCmd(errOut, flashErr, false, source != CTRL_CH_BLE);
          }
          if (strcmp(prev.ble_name, ble_name) != 0) {
            char nextBle[sizeof(ble_name)];
            boundedStrCopy(nextBle, sizeof(nextBle), ble_name);
            boundedStrCopy(ble_name, sizeof(ble_name), prev.ble_name);
            updateBleName(nextBle);
          }
          if (key.equalsIgnoreCase("admin_pass") || key.equalsIgnoreCase("ap_pass")) {
            invalidateHttpAuthSession();
          }
          if (!prev.provisioned && isDeviceProvisioned()) {
            digitalWrite(LED_R, LOW);
            apEnabled = true;
            apChanged = true;
            closeBlePairingWindow();
            Serial.println("[CFG] Device provisioned & committed to Flash. Exited SAFE RECOVERY MODE.");
          }
          if (apChanged && isDeviceProvisioned() && apEnabled) scheduleApRestart();
          bool apPendingNow = pendingApRestart;
          secureZeroMemory(&prev, sizeof(prev));
          blePushInfo();
          blePushConfigAck(keyLower.c_str(), true, nullptr, apPendingNow, cfgRid);
          return true;
        }
      }
      else if (key.equalsIgnoreCase("target")) {
        TargetResolveStatus st = applyTargetSpec(rawValue, source, true, true, false, errMsg, source == CTRL_CH_SERIAL);
        if (st != TARGET_RESOLVE_OK && st != TARGET_RESOLVE_CLEARED) {
          blePushStatus();
          return failCmd(errOut, errMsg);
        }
        blePushStatus();
        return true;
      }
      else {
        return failCmd(errOut, "Unknown setting key: " + key);
      }
    }
    else if (setting.equalsIgnoreCase("target")) {
      String errMsg;
      applyTargetSpec("", source, true, false, false, errMsg, false);
      blePushStatus();
      return true;
    } else {
      char safeSet[128];
      redactSensitiveCommandCstr(command.c_str(), safeSet, sizeof(safeSet));
      return failCmd(errOut, String("Invalid set syntax: ") + safeSet);
    }
  }
  else if (command.equalsIgnoreCase("reset_config")) {
    RuntimeConfigSnapshot prev;
    captureRuntimeConfig(prev);
    boundedStrCopy(ap_ssid, sizeof(ap_ssid), DEFAULT_WIFI_SSID);
    ap_pass[0] = '\0';
    boundedStrCopy(ble_name, sizeof(ble_name), DEFAULT_BLE_NAME);
    cycle_delay = 2000;
    scan_time = 5000;
    num_send_frames = 3;
    start_channel = 1;
    scan_between_cycles = false;
    USE_LED = true;
    configProvisioned = false;
    configPassVer++;
    if (configPassVer == 0U) configPassVer = 1U;
    clearAdminPasswordRuntime();
    configAdminVer++;
    if (configAdminVer == 0U) configAdminVer = 1U;
    if (!configFirstBondDone) {
      configBootPasskey = generateHardwareRandomPasskey();
      configBootPasskeySet = true;
    } else {
      clearPersistedBootPasskeyRuntime();
    }

    FlashSaveResult saveRes = FLASH_SAVE_OK;
    if (!saveConfigToFlash(&saveRes, source == CTRL_CH_SERIAL || source == CTRL_CH_BLE)) {
      restoreRuntimeConfig(prev);
      secureZeroMemory(&prev, sizeof(prev));
      String resetErr = String("Factory reset failed: Flash ") + flashSaveResultToStr(saveRes) + "; runtime changes discarded.";
      blePushInfo();
      blePushConfigAck("reset_config", false, resetErr.c_str(), false, cfgRid);
      return failCmd(errOut, resetErr, false, source != CTRL_CH_BLE);
    }
    if (!configFirstBondDone && configBootPasskeySet) {
      setBleProvisioningPasskey(configBootPasskey);
    }
    invalidateHttpAuthSession();
    if (strcmp(prev.ble_name, ble_name) != 0) {
      char nextBle[sizeof(ble_name)];
      boundedStrCopy(nextBle, sizeof(nextBle), ble_name);
      boundedStrCopy(ble_name, sizeof(ble_name), prev.ble_name);
      updateBleName(nextBle);
    }
    secureZeroMemory(&prev, sizeof(prev));

    stopAllActiveAttacks();
    haltPromiscSniff();
    pendingApRestart = false;
    apEnabled = false;
    if (fromHttp) {
      apCredentials.scheduleShutdown(millis());
    } else {
      apCredentials.pendingApShutdown = false;
      retireObsoleteAp();
    }
    blePushInfo();
    blePushConfigAck("reset_config", true, nullptr, false, cfgRid);
    blePushStatus(true);
    Serial.println("[CFG] Factory reset committed to Flash -> SAFE UNPROVISIONED MODE (SoftAP & RF disabled).");
    Serial.println("[CFG] Set a custom password to reactivate: set ap_pass <8..63 chars>");
    printBleProvisioningPasskeyBanner();
    return true;
  }
  else if (command.equalsIgnoreCase("info")) {
    const char *slotLabel = (configFlashStore.activeSlot == 0) ? "A" :
                            ((configFlashStore.activeSlot == 1) ? "B" : "NONE");
    char infoMsg[272];
    snprintf(infoMsg, sizeof(infoMsg),
             "[INFO] FW=v%s prov=%d admin=%d slot=%s gen=%lu SSID=%s BLE=%s cycle_delay=%lu scan_time=%lu frames=%lu",
             FIRMWARE_VERSION,
             isDeviceProvisioned() ? 1 : 0,
             isAdminPasswordSet() ? 1 : 0,
             slotLabel,
             (unsigned long)configFlashStore.activeGen,
             ap_ssid, ble_name, cycle_delay, scan_time, num_send_frames);
    Serial.println(infoMsg);
    blePushInfo();
    blePushStatus(true);
    return true;
  }
  else if (command.equalsIgnoreCase("help")) {
    Serial.println("Scan & Info: scan, results, info, help, tx_stats, reset_txstats");
    Serial.println("Attack (BLE/HTTP): start deauther @<seq> <BSSID,...|all>, disassoc @<seq> <BSSID,...|all>, single_ap @<seq> <BSSID>, attack_time <ms> @<seq> <BSSID,...|all>");
    Serial.println("Attack (UART shortcuts): start deauther [<i,j|all>], disassoc [<i,j|all>], single_ap <index>, random_attack, stop [all|deauther], unlock [<epoch>]");
    Serial.println("Flood & Jam: beacon_flood, probe_flood, signal_jam, deauth_sniff");
    Serial.println("Sniffer: start sniff, sniff beacon/probe/deauth/eapol/pwnagotchi/all, sniff_time <ms> [mode], stop sniff, hop on/off, set ch <c>, clear_logs");
    Serial.println("Security & Config: pair [off], unpair, set ap_ssid/ap_pass/admin_pass/ble_name/cycle_delay/scan_time/num_frames/start_channel/scan_cycles/led/target <val>, reset_config, ap on/off");
    Serial.println("Web: connect to WiFi '" + String(ap_ssid) + "' and open 192.168.1.1 in browser");
    bleSendLog("Cmds: scan | results | info | help | pair [off] | unpair | tx_stats | reset_txstats | ap on/off | stop | unlock <epoch>");
    bleSendLog("Atk: start deauther/disassoc @<seq> <BSSID,...|all> | single_ap @<seq> <BSSID> | attack_time <ms> @<seq> <spec> | random_attack");
    bleSendLog("Sniff/Cfg: start sniff | sniff <mode> | sniff_time <ms> [mode] | stop sniff | hop on/off | set ch <c> | clear_logs | set <k> <v> | reset_config");
    return true;
  }
  else {
    char safeCmd[128];
    redactSensitiveCommandCstr(command.c_str(), safeCmd, sizeof(safeCmd));
    return failCmd(errOut, String("Unknown command: ") + safeCmd);
  }
}

void handleCommand(String command, ControlChannel source) {
  executeCommand(command, nullptr, (source == CTRL_CH_HTTP), source);
}
