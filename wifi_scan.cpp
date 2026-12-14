#include "wifi_scan.h"
#include "config.h"
#include "utils.h"
#include "sniff.h"
#include "ble.h"
#include "wifi_attack.h"
#ifdef rand
#undef rand
#endif
#include <algorithm>
#include "wifi_conf.h"
#include "wifi_util.h"
#include "osdep_service.h"

//==========================================================
// Global Vectors & Scan Mutex
//==========================================================
std::vector<WiFiScanResult> scan_results;
std::vector<WiFiScanResult> target_aps;
static std::vector<WiFiScanResult> scan_temp_results;
SemaphoreHandle_t scanMutex = NULL;

//==========================================================
// Scan State
//==========================================================
static uint32_t scanBatchGen = 0;
volatile bool scan_done = false;
volatile bool scan_accepting = false;  // 扫描期间才允许驱动线程写入 scan_temp_results
bool scan_enabled               = false;
DeferredScan pendingWebScan;

bool webScanQueued() {
  rtw_enter_critical(NULL, NULL);
  bool queued = pendingWebScan.queued;
  rtw_exit_critical(NULL, NULL);
  return queued;
}

void publishPendingScanCancellation() {
  rtw_enter_critical(NULL, NULL);
  bool publish = pendingWebScan.takeCancellation();
  rtw_exit_critical(NULL, NULL);
  // Never block on a FreeRTOS mutex in the callback's critical section.
  if (publish && !markPendingScanCancelled()) {
    rtw_enter_critical(NULL, NULL);
    pendingWebScan.cancelled = true;
    rtw_exit_critical(NULL, NULL);
  }
}

uint32_t scan_seq               = 0;
uint32_t target_scan_seq        = 0;
uint32_t last_scan_attempt_seq  = 0;
ScanOutcome last_scan_outcome   = SCAN_OUTCOME_COMPLETED;
uint16_t last_scan_done_batches = 0;
uint16_t last_scan_total_batches = 0;
bool last_scan_failed           = false;
bool target_mode                = false;

// A callback lock failure invalidates the attempt. Report on the main loop only.
static bool scanLockFault = false;
static void flagScanLockFault(uint32_t batch = 0) {
  rtw_enter_critical(NULL, NULL);
  if (!batch || (scan_accepting && scanBatchGen == batch)) {
    scanLockFault = true;
    scan_accepting = false;
  }
  rtw_exit_critical(NULL, NULL);
}

static inline bool isScanDoneSafe() {
  rtw_enter_critical(NULL, NULL);
  bool done = scan_done;
  rtw_exit_critical(NULL, NULL);
  return done;
}

static inline bool isScanAcceptingSafe(uint32_t batch, bool complete = false) {
  rtw_enter_critical(NULL, NULL);
  bool accepting = scan_accepting && batch && batch == scanBatchGen;
  if (accepting && complete) {
    scan_done = true;
    scan_accepting = false;
  }
  rtw_exit_critical(NULL, NULL);
  return accepting;
}

static inline void setScanAcceptingSafe(bool accepting) {
  rtw_enter_critical(NULL, NULL);
  scan_accepting = accepting;
  rtw_exit_critical(NULL, NULL);
}

static inline void setScanFlagsSafe(bool accepting, bool done) {
  rtw_enter_critical(NULL, NULL);
  scan_accepting = accepting;
  if (accepting) {
    ++scanBatchGen;
    if (scanBatchGen == 0U) {
      ++scanBatchGen;
    }
  }
  scan_done = done;
  rtw_exit_critical(NULL, NULL);
}

//==========================================================
// Attack State
//==========================================================
bool attack_enabled             = false;
uint32_t tx_success_count       = 0;
uint32_t tx_fail_count          = 0;

//==========================================================
// WLAN Runtime Mode
//==========================================================
volatile WlanRuntimeMode wlanRuntimeMode = WLAN_MODE_UNINIT;
bool wlanLwipInitialized = false;

//==========================================================
// Sliced TX & BLE Scan Push
//==========================================================
SlicedTxCycle deauthSlice;
SlicedTxCycle disassocSlice;
BleScanPushState bleScanPush;

//==========================================================
// Flood / Jam attacks
//==========================================================
bool beacon_flood_enabled    = false;
unsigned long beacon_flood_delay = 50;   // ms between beacons
unsigned long last_beacon_flood  = 0;
uint16_t beacon_flood_count  = 0;

bool probe_flood_enabled     = false;
unsigned long probe_flood_delay = 30;   // ms between probes
unsigned long last_probe_flood  = 0;
uint16_t probe_flood_count   = 0;

bool signal_jam_enabled     = false;
unsigned long signal_jam_hop_delay = 100; // ms per channel
unsigned long last_signal_jam  = 0;
int signal_jam_ch_index     = 0;
uint16_t signal_jam_count   = 0;

//==========================================================
// Snapshot Helpers
//==========================================================
std::vector<WiFiScanResult> snapshotScanResults() {
  std::vector<WiFiScanResult> copy;
  if (lockScanMutex()) {
    copy = scan_results;
    unlockScanMutex();
  }
  return copy;
}

void snapshotScanResultsWithMeta(std::vector<WiFiScanResult> &out, ScanMetaSnapshot &metaOut) {
  out.clear();
  metaOut = ScanMetaSnapshot();
  if (!lockScanMutex()) {
    metaOut.failed = true;
    metaOut.outcome = SCAN_OUTCOME_FAILED;
    return;
  } else {
    metaOut.available = true;
    out = scan_results;
    metaOut.scanSeq = scan_seq;
    metaOut.attemptSeq = last_scan_attempt_seq;
    metaOut.outcome = last_scan_outcome;
    metaOut.doneBatches = last_scan_done_batches;
    metaOut.totalBatches = last_scan_total_batches;
    metaOut.failed = last_scan_failed;
    metaOut.scanCount = scan_results.size();
    metaOut.targetCount = target_aps.size();
    metaOut.targetMode = target_mode;
    unlockScanMutex();
  }
}

std::vector<WiFiScanResult> snapshotTargetAps() {
  std::vector<WiFiScanResult> copy;
  if (lockScanMutex()) {
    copy = target_aps;
    unlockScanMutex();
  }
  return copy;
}

std::vector<WiFiScanResult> snapshotDisassocTargets() {
  std::vector<WiFiScanResult> copy;
  if (lockScanMutex()) {
    // 决策 A：严禁在未选择目标或 target_mode == false 时回退全量 scan_results
    if (target_mode && !target_aps.empty()) {
      copy = target_aps;
    }
    unlockScanMutex();
  }
  return copy;
}

//==========================================================
// Count Helpers
//==========================================================
size_t getScanCountSafe() {
  size_t count = 0;
  if (lockScanMutex()) {
    count = scan_results.size();
    unlockScanMutex();
  }
  return count;
}

size_t getTargetCountSafe() {
  size_t count = 0;
  if (lockScanMutex()) {
    count = target_aps.size();
    unlockScanMutex();
  }
  return count;
}

void getScanAndTargetCountsSafe(size_t &scanCountOut, size_t &targetCountOut, bool &targetModeOut) {
  scanCountOut = 0;
  targetCountOut = 0;
  targetModeOut = false;
  if (lockScanMutex()) {
    scanCountOut = scan_results.size();
    targetCountOut = target_aps.size();
    targetModeOut = target_mode;
    unlockScanMutex();
  }
}

void getScanMetaSnapshotSafe(ScanMetaSnapshot &out) {
  out = ScanMetaSnapshot();
  if (!lockScanMutex()) {
    out.failed = true;
    out.outcome = SCAN_OUTCOME_FAILED;
    return;
  } else {
    out.available = true;
    out.scanSeq = scan_seq;
    out.attemptSeq = last_scan_attempt_seq;
    out.outcome = last_scan_outcome;
    out.doneBatches = last_scan_done_batches;
    out.totalBatches = last_scan_total_batches;
    out.failed = last_scan_failed;
    out.scanCount = scan_results.size();
    out.targetCount = target_aps.size();
    out.targetMode = target_mode;
    unlockScanMutex();
  }
}

bool hasSelectedTargetsSafe() {
  bool ok = false;
  if (lockScanMutex()) {
    ok = (target_mode && !target_aps.empty());
    unlockScanMutex();
  }
  return ok;
}

bool markPendingScanCancelled() {
  if (lockScanMutex()) {
    last_scan_outcome = SCAN_OUTCOME_CANCELLED;
    last_scan_done_batches = 0U;
    last_scan_total_batches = 0U;
    last_scan_failed = true;
    last_scan_attempt_seq++;
    if (last_scan_attempt_seq == 0U) last_scan_attempt_seq = 1U;
    unlockScanMutex();
    return true;
  }
  return false;
}

//==========================================================
// Sorting Helper (in-place O(n log n), zero heap allocation)
//==========================================================
void sortByChannel(std::vector<WiFiScanResult> &results) {
  std::sort(results.begin(), results.end(), [](const WiFiScanResult &a, const WiFiScanResult &b) {
    return a.channel < b.channel;
  });
}

//==========================================================
// Wi-Fi Scan Callback (zero heap allocation inside scanMutex)
//==========================================================
rtw_result_t scanResultHandler(rtw_scan_handler_result_t *scan_result) {
  if (!scan_result) return RTW_SUCCESS;
  const uint32_t batch = reinterpret_cast<uintptr_t>(scan_result->user_data);
  if (!isScanAcceptingSafe(batch, scan_result->scan_complete != 0)) return RTW_SUCCESS;

  if (scan_result->scan_complete == 0) {
    rtw_scan_result_t *record = &scan_result->ap_details;
    if ((int)record->channel < start_channel) {
      return RTW_SUCCESS;
    }

    WiFiScanResult result;
    uint8_t ssidLen = (record->SSID.len > 32) ? 32 : record->SSID.len;
    sanitizeUtf8BytesToCstr((const uint8_t *)record->SSID.val, (size_t)ssidLen,
                            result.ssid, sizeof(result.ssid), false);
    formatMac(record->BSSID.octet, result.bssid_str, sizeof(result.bssid_str));
    result.channel = record->channel;
    result.rssi = record->signal_strength;
    memcpy(&result.bssid, &record->BSSID, 6);

    if (!lockScanMutex(pdMS_TO_TICKS(500))) {
      flagScanLockFault(batch);
      return RTW_SUCCESS;
    }
    if (isScanAcceptingSafe(batch)) {
      bool merged = false;
      for (size_t i = 0; i < scan_temp_results.size(); i++) {
        if (memcmp(scan_temp_results[i].bssid, result.bssid, 6) == 0) {
          if (result.rssi > scan_temp_results[i].rssi) {
            scan_temp_results[i].rssi = result.rssi;
            scan_temp_results[i].channel = result.channel;
          }
          if (scan_temp_results[i].ssid[0] == '\0' && result.ssid[0] != '\0') {
            memcpy(scan_temp_results[i].ssid, result.ssid, sizeof(scan_temp_results[i].ssid));
          }
          merged = true;
          break;
        }
      }
      if (!merged) {
        if (scan_temp_results.size() < MAX_SCAN_RESULTS) {
          scan_temp_results.push_back(result);
        } else {
          // Replace weakest AP when full so strong 5GHz APs in later batches are never starved
          size_t weakestIdx = 0;
          for (size_t i = 1; i < scan_temp_results.size(); i++) {
            if (scan_temp_results[i].rssi < scan_temp_results[weakestIdx].rssi) {
              weakestIdx = i;
            }
          }
          if (result.rssi > scan_temp_results[weakestIdx].rssi) {
            scan_temp_results[weakestIdx] = result;
          }
        }
      }
    }
    unlockScanMutex();
  }
  return RTW_SUCCESS;
}

//==========================================================
// Start a WiFi Scan (Segmented Dual-Band PartialScan + Temp Buffer + 5-State Outcome)
//==========================================================
ScanOutcome scanNetworks(bool emitBegin, bool isSync) {
  Serial.println("Starting WiFi scan...");
  processBleDiagAndNegotiation();

  if (lockScanMutex()) {
    // WD-07: write incoming scan results into temporary buffer so old scan_results & scan_seq stay intact on failure/cancel/timeout
    scan_temp_results.clear();
    scan_temp_results.reserve(MAX_SCAN_RESULTS);
    rtw_enter_critical(NULL, NULL);
    scanLockFault = false;
    rtw_exit_critical(NULL, NULL);
    setScanFlagsSafe(false, false);
    unlockScanMutex();
  } else {
    Serial.println("[ERROR] Scan table unavailable.");
    return SCAN_OUTCOME_FAILED;
  }

  // Why segmented PartialScan is mandatory on RTL8720DN (verified in application.asm):
  // 1) Monolithic wifi_scan_networks() under BLE coex (0x0202) stretches active channels
  //    (ScanType==1, max_step=2) via rtl8721d_btcoex_wifi_tdma_scan_start/handle to 50+50=100ms/ch
  //    and passive DFS channels (ScanType==0, CH 52-144 & CH 12-13, max_step=4) to 60+100+60+100=320ms/ch
  //    (~7.76s total), locking the single shared RF PLL (RF_0x18) on 5GHz continuously for
  //    9*100 + 16*320 = 6,020ms without retuning to 2.4GHz -> 100% BLE 0x0108 Supervision Timeout!
  // 2) rtw_wx_set_pscan_freq (0x0e0312b4) preserves init_channel_set & DFS passive ScanType
  //    only when length >= 2, and PSCAN_ENABLE (0x01, without PSCAN_FAST_SURVEY) scans each
  //    enabled channel in 1 dwell. By grouping passive DFS channels in pairs of 2 (2*320ms = 640ms)
  //    and active 5GHz channels in groups of 2-4 (200-400ms), every 5GHz batch stays on 5GHz <= 640ms
  //    and then parks on 2.4GHz CH 1 for 95ms with 0x55555555 BLE PTA priority so BLE never times out.
  struct ScanBatchSpec {
    uint8_t count;
    bool is5GHz;
    uint8_t chans[5];
  };
  static const ScanBatchSpec kBatches[] = {
    {5, false, {1, 2, 3, 4, 5}},
    {5, false, {6, 7, 8, 9, 10}},
    {3, false, {11, 12, 13, 0, 0}},
    // All 5GHz channels dwell ~330ms/ch under AmebaD TDMA coex; cap every 5GHz batch to 2 channels
    // (~690ms max continuous 5GHz RF PLL lock) followed by a 95ms 2.4GHz BLE breathing window.
    {2, true,  {36, 40, 0, 0, 0}},
    {2, true,  {44, 48, 0, 0, 0}},
    {2, true,  {52, 56, 0, 0, 0}},
    {2, true,  {60, 64, 0, 0, 0}},
    {2, true,  {100, 104, 0, 0, 0}},
    {2, true,  {108, 112, 0, 0, 0}},
    {2, true,  {116, 120, 0, 0, 0}},
    {2, true,  {124, 128, 0, 0, 0}},
    {2, true,  {132, 136, 0, 0, 0}},
    {2, true,  {140, 144, 0, 0, 0}},
    {2, true,  {149, 153, 0, 0, 0}},
    // 5GHz has 25 (odd) channels; rtw_wx_set_pscan_freq requires batch len >= 2 while BLE coex caps 5GHz to <= 2/batch,
    // so CH 161 is intentionally paired with CH 165 in the final batch.
    {2, true,  {157, 161, 0, 0, 0}},
    {2, true,  {161, 165, 0, 0, 0}},
  };
  const size_t totalBatches = sizeof(kBatches) / sizeof(kBatches[0]);

  const int minCh = start_channel;
  uint16_t plannedBatches = 0U;
  for (size_t b = 0; b < totalBatches; b++) {
    for (uint8_t k = 0; k < kBatches[b].count; k++) {
      if ((int)kBatches[b].chans[k] >= minCh) {
        plannedBatches++;
        break;
      }
    }
  }

  const unsigned long minWallBudgetMs = (minCh >= 36) ? 12000UL : 16500UL;
  unsigned long totalBudgetMs = (scan_time > minWallBudgetMs) ? (scan_time + 4500UL) : minWallBudgetMs;
  if (totalBudgetMs > 28000UL) totalBudgetMs = 28000UL;
  const unsigned long perBatchTimeoutMs = 2200UL;

  if (USE_LED) digitalWrite(LED_G, HIGH);

  // Anchor driver oper_channel ([padapter + 0x561]) on 2.4GHz CH 1 before scanning so that
  // site_survey's end-of-batch set_channel_bwmode(padapter, oper_channel, ...) always returns
  // the shared RF PLL (RF_0x18) to 2.4GHz rather than a previously locked 5GHz channel.
  restoreDefaultChannelIfNeeded(true);
  enforceBleCoexPta(!softApActive);

  unsigned long overallStartMs = millis();
  ScanBatchSummary summary = {plannedBatches, 0U, 0U, 0U, 0U, false, false};

  for (size_t b = 0; b < totalBatches; b++) {
    uint8_t batchChans[5] = {0};
    uint8_t pscanCfg[5] = {0};
    uint8_t batchLen = 0;
    for (uint8_t k = 0; k < kBatches[b].count; k++) {
      uint8_t ch = kBatches[b].chans[k];
      if ((int)ch >= minCh) {
        batchChans[batchLen] = ch;
        pscanCfg[batchLen] = PSCAN_ENABLE;
        batchLen++;
      }
    }
    if (batchLen == 0) {
      continue;
    }

    feedWatchdog();
    pollSerialInput();
    processBleDiagAndNegotiation();
    if (emergencyStopRequested || priorityStopPending || hasQueuedStopInCmdRing()) {
      summary.cancelled = true;
      break;
    }
    if (summary.attemptedBatches > 0U && (millis() - overallStartMs >= totalBudgetMs)) {
      Serial.println("[SCAN] Reached overall scan budget guard; finalizing results.");
      summary.budgetExceeded = true;
      break;
    }

    // Always pass length >= 2 to wifi_set_pscan_chan so rtw_wx_set_pscan_freq preserves the
    // full 38-channel regulatory table; scanResultHandler filters record->channel < start_channel.
    if (batchLen == 1 && kBatches[b].count >= 2) {
      batchChans[0] = kBatches[b].chans[kBatches[b].count - 2];
      batchChans[1] = kBatches[b].chans[kBatches[b].count - 1];
      pscanCfg[0] = PSCAN_ENABLE;
      pscanCfg[1] = PSCAN_ENABLE;
      batchLen = 2;
    }

    if (!lockScanMutex()) {
      flagScanLockFault();
      summary.failedBatches++;
      break;
    }
    setScanFlagsSafe(true, false);
    unlockScanMutex();

    summary.attemptedBatches++;
    bool pscanOk = (wifi_set_pscan_chan(batchChans, pscanCfg, batchLen) >= 0);
    if (!pscanOk && summary.attemptedBatches > 1U) {
      if (!lockScanMutex()) {
        flagScanLockFault();
        break;
      }
      setScanAcceptingSafe(false);
      unlockScanMutex();
      summary.failedBatches++;
      Serial.println("[WARN] wifi_set_pscan_chan failed on batch; skipping.");
      continue;
    }

    enforceBleCoexPta(true);
    if (wifi_scan_networks(scanResultHandler, reinterpret_cast<void *>(static_cast<uintptr_t>(scanBatchGen))) != RTW_SUCCESS) {
      if (!lockScanMutex()) {
        flagScanLockFault();
        break;
      }
      setScanAcceptingSafe(false);
      unlockScanMutex();
      summary.failedBatches++;
      Serial.println("[WARN] wifi_scan_networks batch start failed.");
      if (!pscanOk) {
        break;
      }
      serviceBleBreathingWindow(60UL, true);
      continue;
    }

    unsigned long batchStartMs = millis();
    bool stopTriggered = false;
    // Wait for current short batch's wifi_scan_done_hdl to set scan_done before breaking out,
    // preventing an in-flight site_survey in rtw_cmd_thread from racing subsequent commands.
    // Do NOT touch pcoex/PTA registers mid-survey: cmd_thread & survey_timer_hdl own TDMA scan slots.
    while (!isScanDoneSafe() && (millis() - batchStartMs < perBatchTimeoutMs)) {
      feedWatchdog();
      pollSerialInput();
      processBleDiagAndNegotiation();
      if (!stopTriggered &&
          (emergencyStopRequested || priorityStopPending || hasQueuedStopInCmdRing())) {
        stopTriggered = true;
      }
      delay(15);
    }

    bool batchDone = isScanDoneSafe();
    if (!lockScanMutex()) {
      flagScanLockFault();
      break;
    }
    setScanAcceptingSafe(false);
    unlockScanMutex();
    rtw_enter_critical(NULL, NULL);
    const bool lockFailed = scanLockFault;
    rtw_exit_critical(NULL, NULL);
    if (lockFailed) break;
    if (batchDone) {
      summary.completedBatches++;
    } else {
      summary.timedOutBatches++;
      Serial.println("[WARN] Scan batch timed out waiting for scan_done.");
    }

    // Allow wifi_scan_done_hdl (0x0e06e540) to finish freeing ap_details & clearing scan_running
    delay(15);
    feedWatchdog();
    processBleDiagAndNegotiation();

    if (stopTriggered || emergencyStopRequested || priorityStopPending || hasQueuedStopInCmdRing()) {
      summary.cancelled = true;
      break;
    }
    if (!pscanOk) {
      break;
    }

    // Check if there is any remaining batch >= minCh; if so, park on 2.4GHz CH 1 for BLE & SoftAP
    bool hasMoreBatches = false;
    for (size_t nextB = b + 1; nextB < totalBatches; nextB++) {
      for (uint8_t k = 0; k < kBatches[nextB].count; k++) {
        if ((int)kBatches[nextB].chans[k] >= minCh) {
          hasMoreBatches = true;
          break;
        }
      }
      if (hasMoreBatches) break;
    }
    if (hasMoreBatches) {
      serviceBleBreathingWindow(kBatches[b].is5GHz ? 95UL : 45UL, true);
    }
  }

  restoreDefaultChannelIfNeeded(true);
  enforceBleCoexPta(!softApActive);

  ScanOutcome outcome = classifyScanOutcome(summary);
  bool shouldCommit = scanOutcomeShouldCommitResults(outcome);
  uint32_t finalSeq = 0U;
  size_t finalCount = 0U;

  // WD-07: atomic commit or discard under scanMutex
  if (lockScanMutex()) {
    setScanAcceptingSafe(false);
    rtw_enter_critical(NULL, NULL);
    const bool failed = scanLockFault;
    rtw_exit_critical(NULL, NULL);
    if (failed) {
      outcome = SCAN_OUTCOME_FAILED;
      shouldCommit = false;
    }
    last_scan_outcome = outcome;
    last_scan_done_batches = summary.completedBatches;
    last_scan_total_batches = summary.plannedBatches;
    last_scan_attempt_seq++;
    if (last_scan_attempt_seq == 0U) last_scan_attempt_seq = 1U;

    if (shouldCommit) {
      sortByChannel(scan_temp_results);
      scan_results.swap(scan_temp_results);
      std::vector<WiFiScanResult>().swap(scan_temp_results);
      scan_seq++;
      if (scan_seq == 0U) scan_seq = 1U;
      last_scan_failed = false;

      if (!isSync) {
        target_aps.clear();
        target_mode = false;
        target_scan_seq = 0U;
      } else if (target_mode && !target_aps.empty()) {
        for (size_t t = 0; t < target_aps.size(); t++) {
          for (size_t i = 0; i < scan_results.size(); i++) {
            if (memcmp(scan_results[i].bssid, target_aps[t].bssid, 6) == 0) {
              scan_results[i].selected = true;
              target_aps[t].channel = scan_results[i].channel;
              target_aps[t].rssi = scan_results[i].rssi;
              break;
            }
          }
        }
        target_scan_seq = scan_seq;
      }
    } else {
      // CANCELLED / TIMEOUT / FAILED: discard tempResults and preserve old scan_results, target_aps & scan_seq
      std::vector<WiFiScanResult>().swap(scan_temp_results);
      last_scan_failed = true;
    }

    finalSeq = scan_seq;
    finalCount = scan_results.size();
    unlockScanMutex();
  } else {
    setScanAcceptingSafe(false);
    outcome = SCAN_OUTCOME_FAILED;
    shouldCommit = false;
    Serial.println("[ERROR] Scan table unavailable; no results committed.");
  }

  if (USE_LED) digitalWrite(LED_G, LOW);

  char scanLog[144];
  snprintf(scanLog, sizeof(scanLog),
           "[SCAN] outcome=%s batches=%u/%u seq=%lu aps=%lu%s",
           scanOutcomeToWireStr(outcome),
           (unsigned)summary.completedBatches,
           (unsigned)summary.plannedBatches,
           (unsigned long)finalSeq,
           (unsigned long)finalCount,
           shouldCommit ? "" : " (kept previous table)");
  Serial.println(scanLog);

  if (shouldCommit) {
    blePushScanResults(emitBegin, isSync);
  } else if (!isSync || !emitBegin) {
    blePushScanAbortedEnd(finalSeq, finalCount, outcome, summary.completedBatches, summary.plannedBatches, isSync);
  }

  return outcome;
}

//==========================================================
// Print Scan Results
//==========================================================
void printScanResults() {
  std::vector<WiFiScanResult> snap;
  ScanMetaSnapshot meta;
  snapshotScanResultsWithMeta(snap, meta);
  if (!meta.available) { Serial.println("[ERROR] Scan table unavailable."); return; }
  char hdr[96];
  snprintf(hdr, sizeof(hdr), "Detected networks (scan_seq=%lu, status=%s %u/%u):",
           (unsigned long)meta.scanSeq,
           scanOutcomeToWireStr(meta.outcome),
           (unsigned)meta.doneBatches,
           (unsigned)meta.totalBatches);
  Serial.println(hdr);
  for (size_t i = 0; i < snap.size(); i++) {
    const char *freq = (snap[i].channel >= 36) ? "5GHz" : "2.4GHz";
    Serial.print(i);
    Serial.print("\tSSID: ");
    Serial.print(snap[i].ssid);
    Serial.print("\tBSSID: ");
    Serial.print(snap[i].bssid_str);
    Serial.print("\tChannel: ");
    Serial.print(snap[i].channel);
    Serial.print("\tRSSI: ");
    Serial.print(snap[i].rssi);
    Serial.print(" dBm\t");
    Serial.println(freq);
  }
}

void printTargetApsToSerial(const char *prefix) {
  std::vector<WiFiScanResult> targets = snapshotTargetAps();
  ScanMetaSnapshot meta;
  getScanMetaSnapshotSafe(meta);
  char hdr[96];
  snprintf(hdr, sizeof(hdr), "[%s] Matched %lu target(s) (scan_seq=%lu):",
           (prefix && prefix[0]) ? prefix : "TARGET",
           (unsigned long)targets.size(),
           (unsigned long)meta.scanSeq);
  Serial.println(hdr);
  for (size_t i = 0; i < targets.size(); i++) {
    char line[128];
    snprintf(line, sizeof(line), "  -> SSID=\"%s\" BSSID=%s CH=%u RSSI=%d",
             targets[i].ssid[0] ? targets[i].ssid : "(hidden)",
             targets[i].bssid_str,
             (unsigned)targets[i].channel,
             (int)targets[i].rssi);
    Serial.println(line);
  }
}

//==========================================================
// Apply Target Spec (WD-06: scan_seq + immutable BSSID for BLE/HTTP; UART keeps numeric shortcuts)
//==========================================================
TargetResolveStatus applyTargetSpec(const String &rawSpec,
                                    ControlChannel source,
                                    bool allowClear,
                                    bool allowAppend,
                                    bool allowExisting,
                                    String &errMsg,
                                    bool printMatchedToSerial) {
  bool requireSeqBssid = (source != CTRL_CH_SERIAL);
  TargetBssid parsedBssids[MAX_SCAN_RESULTS];
  long parsedIndices[MAX_SCAN_RESULTS * 2];
  ParsedTargetRequest req;
  char errBuf[128];

  if (!parseTargetRequestCstr(rawSpec.c_str(), requireSeqBssid,
                              parsedBssids, MAX_SCAN_RESULTS,
                              parsedIndices, MAX_SCAN_RESULTS * 2,
                              req, errBuf, sizeof(errBuf))) {
    errMsg = errBuf[0] ? String(errBuf) : String("Invalid target specification.");
    return TARGET_RESOLVE_INVALID;
  }

  TargetResolveStatus st = TARGET_RESOLVE_INVALID;
  if (lockScanMutex()) {
    TargetBssid scanBssids[MAX_SCAN_RESULTS];
    size_t scanCount = (scan_results.size() < MAX_SCAN_RESULTS) ? scan_results.size() : MAX_SCAN_RESULTS;
    for (size_t i = 0; i < scanCount; i++) {
      memcpy(scanBssids[i].octets, scan_results[i].bssid, 6U);
    }

    TargetBssid existingBssids[MAX_SCAN_RESULTS];
    size_t existingCount = (target_aps.size() < MAX_SCAN_RESULTS) ? target_aps.size() : MAX_SCAN_RESULTS;
    for (size_t i = 0; i < existingCount; i++) {
      memcpy(existingBssids[i].octets, target_aps[i].bssid, 6U);
    }

    size_t matchedIndices[MAX_SCAN_RESULTS];
    size_t matchedCount = 0U;
    st = resolveTargetSelectionLocked(
        req, parsedBssids, parsedIndices,
        scan_seq, scanBssids, scanCount,
        existingBssids, existingCount, target_scan_seq,
        allowClear, allowAppend, allowExisting, false,
        matchedIndices, MAX_SCAN_RESULTS, matchedCount,
        errBuf, sizeof(errBuf));

    if (st == TARGET_RESOLVE_CLEARED) {
      target_aps.clear();
      target_mode = false;
      target_scan_seq = 0U;
      for (size_t i = 0; i < scan_results.size(); i++) {
        scan_results[i].selected = false;
      }
    } else if (st == TARGET_RESOLVE_OK) {
      target_aps.clear();
      for (size_t i = 0; i < scan_results.size(); i++) {
        scan_results[i].selected = false;
      }
      for (size_t k = 0; k < matchedCount; k++) {
        size_t idx = matchedIndices[k];
        if (idx < scan_results.size() && !scan_results[idx].selected) {
          scan_results[idx].selected = true;
          target_aps.push_back(scan_results[idx]);
        }
      }
      target_mode = !target_aps.empty();
      target_scan_seq = target_mode ? scan_seq : 0U;
    }
    unlockScanMutex();
  } else {
    errMsg = "Scan table busy; retry target selection.";
    return TARGET_RESOLVE_INVALID;
  }

  if (st == TARGET_RESOLVE_OK || st == TARGET_RESOLVE_CLEARED) {
    deauthSlice.reset();
    disassocSlice.reset();
    if (st == TARGET_RESOLVE_OK && (source == CTRL_CH_SERIAL || printMatchedToSerial)) {
      printTargetApsToSerial("TARGET");
    }
  } else {
    errMsg = errBuf[0] ? String(errBuf) : String("Target validation failed.");
  }
  return st;
}

TargetResolveStatus resolveSingleApTarget(const String &rawSpec,
                                          ControlChannel source,
                                          WiFiScanResult &outTarget,
                                          size_t &outIndex,
                                          String &errMsg) {
  bool requireSeqBssid = (source != CTRL_CH_SERIAL);
  TargetBssid parsedBssids[4];
  long parsedIndices[4];
  ParsedTargetRequest req;
  char errBuf[128];

  if (!parseTargetRequestCstr(rawSpec.c_str(), requireSeqBssid,
                              parsedBssids, 4U,
                              parsedIndices, 4U,
                              req, errBuf, sizeof(errBuf))) {
    errMsg = errBuf[0] ? String(errBuf) : String("Invalid single_ap target specification.");
    return TARGET_RESOLVE_INVALID;
  }

  TargetResolveStatus st = TARGET_RESOLVE_INVALID;
  if (lockScanMutex()) {
    TargetBssid scanBssids[MAX_SCAN_RESULTS];
    size_t scanCount = (scan_results.size() < MAX_SCAN_RESULTS) ? scan_results.size() : MAX_SCAN_RESULTS;
    for (size_t i = 0; i < scanCount; i++) {
      memcpy(scanBssids[i].octets, scan_results[i].bssid, 6U);
    }

    size_t matchedIndices[4];
    size_t matchedCount = 0U;
    st = resolveTargetSelectionLocked(
        req, parsedBssids, parsedIndices,
        scan_seq, scanBssids, scanCount,
        nullptr, 0U, 0U,
        false, false, false, true,
        matchedIndices, 4U, matchedCount,
        errBuf, sizeof(errBuf));

    if (st == TARGET_RESOLVE_OK && matchedCount == 1U && matchedIndices[0] < scan_results.size()) {
      outIndex = matchedIndices[0];
      outTarget = scan_results[outIndex];
    } else if (st == TARGET_RESOLVE_OK) {
      st = TARGET_RESOLVE_INVALID;
      boundedStrCopy(errBuf, sizeof(errBuf), "Single-target command requires exactly one valid AP.");
    }
    unlockScanMutex();
  } else {
    errMsg = "Scan table busy; retry single_ap.";
    return TARGET_RESOLVE_INVALID;
  }

  if (st != TARGET_RESOLVE_OK) {
    errMsg = errBuf[0] ? String(errBuf) : String("Single target validation failed.");
  }
  return st;
}
