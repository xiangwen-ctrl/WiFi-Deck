#include "ble.h"
#include "config.h"
#include "utils.h"
#include "sniff.h"
#include "wifi_scan.h"
#include "wifi_attack.h"
#include "command.h"

#include <strings.h>
#include "wifi_conf.h"
#include "wifi_util.h"
#include "osdep_service.h"
#include "FreeRTOS.h"
#include "wiring_watchdog.h"

extern "C" {
#include "gap_storage_le.h"
#include "bt_intf.h"
#include "app_msg.h"
}

//==========================================================
// BLE object definitions
//==========================================================
BLEService UartService(UART_SERVICE_UUID);
BLECharacteristic BleRx(CHARACTERISTIC_UUID_RX);
BLECharacteristic BleTx(CHARACTERISTIC_UUID_TX);
BLEAdvertData advdata;
BLEAdvertData scndata;
volatile bool bleNotifyEnabled = false;
volatile bool blePendingNotifyEnable = false;
volatile bool bleLinkAuthenticated = false;
volatile bool bleBondingInProgress = false;
volatile bool bleAuthVerifyInFlight = false;
volatile bool bleConnAlive = false;
volatile uint8_t activeConnId = 0;  // 当前 BLE 连接 ID（所有跨任务读写均受临界区保护）
volatile uint32_t activeBleConnGen = 0UL;  // 单槽连接单调代次（防 evAuthFailed/verify 误伤新连接）
volatile bool bleStarted = false;
volatile bool bleAdvUpdateInProgress = false;
volatile T_GAP_CONN_STATE bleGapConnState = GAP_CONN_STATE_DISCONNECTED;
BlePairingWindowState blePairingWindow;

BleGapTelemetry bleGapDiag;
volatile uint32_t bleDroppedLogCount = 0;
unsigned long lastBleDroppedWarnMs = 0;
static uint16_t bleMaxSeenCredits = 0U;

unsigned long bleLogBackoffMs = BLE_SNIFF_BASE_INTERVAL_MS;
unsigned long lastBleRoutineLogMs = 0;
unsigned long lastBlePriorityLogMs = 0;

// Cross-thread command ring queue (BLE task -> loop)
char cmdRing[CMD_RING_SIZE][BLE_BUF_SIZE];
uint32_t cmdRingEpoch[CMD_RING_SIZE] = {0};
uint32_t cmdRingBleGen[CMD_RING_SIZE] = {0};
volatile uint8_t cmdHead = 0;
volatile uint8_t cmdTail = 0;

// Non-blocking Serial line buffer & pending command queue (main loop only, flushed on cross-channel stop)
char serialRxBuf[BLE_BUF_SIZE];
size_t serialRxLen = 0;
bool serialRxOverflow = false;
char serialCmdQueue[SERIAL_CMD_QUEUE_SIZE][BLE_BUF_SIZE];
uint32_t serialCmdEpoch[SERIAL_CMD_QUEUE_SIZE] = {0};
volatile uint8_t serialCmdHead = 0;
volatile uint8_t serialCmdTail = 0;

volatile bool bleCmdQueueOverflow = false;
volatile bool bleCmdOversizeDrop = false;

//==========================================================
// BLE helpers (Nordic UART Service)
//==========================================================

void getBleStateSafe(uint8_t &connIdOut, bool &notifyOut) {
  rtw_enter_critical(NULL, NULL);
  connIdOut = activeConnId;
  notifyOut = bleNotifyEnabled;
  rtw_exit_critical(NULL, NULL);
}

bool isBleLinkMitmAuthenticated(uint8_t connId) {
  if (!bleStarted || !BLE.connected(connId)) return false;
  T_GAP_SEC_LEVEL secLevel = GAP_SEC_LEVEL_NO;
  if (le_bond_get_sec_level(connId, &secLevel) != GAP_CAUSE_SUCCESS) {
    return false;
  }
  return acceptsBleMitm(secLevel, GAP_SEC_LEVEL_AUTHEN, GAP_SEC_LEVEL_SC_AUTHEN);
}

static void applyPasskeyToBondManager(uint32_t passkey) {
  uint8_t useFixed = 1U;
  // AmebaD 3.1.7 btgap.a: FIXED_PASSKEY_ENABLE updates the internal flag only;
  // FIXED_PASSKEY reads that flag and dispatches btif_le_cfg_passkey_value(passkey | 0x80000000).
  le_bond_set_param(GAP_PARAM_BOND_FIXED_PASSKEY_ENABLE, sizeof(useFixed), &useFixed);
  le_bond_set_param(GAP_PARAM_BOND_FIXED_PASSKEY, sizeof(passkey), &passkey);
}

uint32_t openBlePairingWindow(uint32_t durationMs) {
  uint32_t pin = generateHardwareRandomPasskey();
  uint32_t nowMs = millis();
  rtw_enter_critical(NULL, NULL);
  blePairingWindow.openWindow(nowMs, pin, durationMs);
  rtw_exit_critical(NULL, NULL);
  if (bleStarted) {
    applyPasskeyToBondManager(pin);
  }
  char buf[160];
  snprintf(buf, sizeof(buf),
           "[BLE-SEC] Pairing window OPEN for %lus. One-time 6-digit passkey: %06lu",
           (unsigned long)(durationMs / 1000UL),
           (unsigned long)pin);
  Serial.println("============================================================");
  Serial.println(buf);
  Serial.println("[BLE-SEC] Enter this 6-digit PIN in your phone's Bluetooth pairing prompt.");
  Serial.println("============================================================");
  return pin;
}

void closeBlePairingWindow() {
  uint32_t rotatedUnusedPin = generateHardwareRandomPasskey();
  rtw_enter_critical(NULL, NULL);
  blePairingWindow.closeWindow(rotatedUnusedPin);
  rtw_exit_critical(NULL, NULL);
  if (bleStarted) {
    applyPasskeyToBondManager(rotatedUnusedPin);
  }
}

void setBleProvisioningPasskey(uint32_t passkey) {
  if (!isValidSixDigitPasskey(passkey)) return;
  rtw_enter_critical(NULL, NULL);
  blePairingWindow.reset();
  blePairingWindow.passkey = passkey;
  rtw_exit_critical(NULL, NULL);
  if (bleStarted) {
    applyPasskeyToBondManager(passkey);
  }
}

void clearAllBleBonds() {
  if (bleStarted) {
    le_bond_clear_all_keys();
    for (uint8_t i = 0; i < 20U && le_get_bond_dev_num(); ++i) {
      feedWatchdog();
      delay(5);
    }
  }
  if (!bleStarted || le_get_bond_dev_num()) {
    Serial.println("[BLE-SEC] Check FTL; retry unpair");
    return;
  }
  rtw_enter_critical(NULL, NULL);
  bleLinkAuthenticated = false;
  bleNotifyEnabled = false;
  blePendingNotifyEnable = false;
  bleAuthVerifyInFlight = false;
  bleGapDiag.evAuthVerifyPending = false;
  rtw_exit_critical(NULL, NULL);
  if (!isDeviceProvisioned()) {
    uint32_t freshPin = 0UL;
    resetUnprovisionedFirstBondAndPersistNewPasskey(freshPin);
    setBleProvisioningPasskey(freshPin);
    Serial.println("[BLE-SEC] Cleared all bonded BLE keys from FTL; generated new first-boot passkey.");
    printBleProvisioningPasskeyBanner();
  } else {
    Serial.println("[BLE-SEC] Cleared all bonded BLE keys from FTL. Re-pairing requires UART/WebUI 'pair' command.");
  }
}

void printBleProvisioningPasskeyBanner() {
  if (!bleStarted || isDeviceProvisioned()) return;
  if (isFirstBleBondCompleted()) {
    Serial.println("[BLE-SEC] First BLE bond already completed (unsolicited pairing locked). Reconnect bonded phone or run 'pair' for a 60s window.");
    return;
  }
  uint32_t pin = 0UL;
  rtw_enter_critical(NULL, NULL);
  pin = blePairingWindow.passkey;
  rtw_exit_critical(NULL, NULL);
  char buf[160];
  snprintf(buf, sizeof(buf),
           "[BLE-SEC] First-boot BLE 6-digit passkey: %06lu (%s; MITM required)",
           (unsigned long)pin,
           configBootPasskeySet ? "persisted until first bond" : "volatile");
  Serial.println(buf);
}

void blePushPairCode(uint32_t passkey, uint32_t ttlSec, bool open) {
  uint8_t connId = 0;
  if (!isBleReadyToNotifySafe(connId)) return;
  char line[96];
  size_t n = formatBlePairCodeJsonCstr(passkey, ttlSec, open, line, sizeof(line));
  if (n > 0U) {
    bleSendLineCstr(line, n, true, false, 1);
  }
}

bool isBleReadyToNotifySafe(uint8_t &connIdOut) {
  bool notifySnap = false;
  bool authSnap = false;
  rtw_enter_critical(NULL, NULL);
  connIdOut = activeConnId;
  notifySnap = bleNotifyEnabled;
  authSnap = bleLinkAuthenticated;
  rtw_exit_critical(NULL, NULL);
  return (bleStarted && notifySnap && authSnap && isBleLinkMitmAuthenticated(connIdOut));
}

bool isBleConnectedSafe() {
  if (!bleStarted) return false;
  uint8_t connIdSnap = 0;
  rtw_enter_critical(NULL, NULL);
  connIdSnap = activeConnId;
  rtw_exit_critical(NULL, NULL);
  return BLE.connected(connIdSnap);
}

uint16_t getEffectiveBleAttMtu(uint8_t connId) {
  uint16_t mtuSize = 23;
  if (le_get_conn_param(GAP_PARAM_CONN_MTU_SIZE, &mtuSize, connId) != GAP_CAUSE_SUCCESS || mtuSize < 23) {
    return 23;
  }
  return mtuSize;
}

/*
 * BLE GATT TX Credit Headroom & Backpressure Gate
 *
 * AmebaD's BLE stack shares a finite LE LL buffer credit pool (`GAP_PARAM_LE_REMAIN_CREDITS`,
 * typically 8-10 credits). Exhausting credits with non-critical packet logs starves the 1s
 * `st` status heartbeat and Link-Layer supervision frames, causing Android 0x0108 timeouts.
 *
 * Strategy:
 * - Auto-calibrates `maxSeenCredits` to support varying controller buffer sizes.
 * - Critical control frames (`cfg`, `cfg_ack`, `id`, `stop_ack`, `st`) require `minCredits = 1`
 *   (with up to 8ms cooperative wait for critical control lines); scan result push requires `minCredits = 2`.
 * - High-priority security alerts (`EAPOL`, `Deauth`, `Disassoc`, `Pwnagotchi`) require `minCredits = 2`
 *   (with >=75ms pacing in `loop()`).
 * - Routine sniff logs require `minCredits = 4` (`waitMs = 0` non-blocking drop + AIMD backoff
 *   100ms..800ms in `loop()`), reserving ample credit headroom for control/heartbeats & LL supervision.
 */
static bool hasBleTxCreditHeadroom(uint8_t connId, uint16_t minCredits, uint16_t maxWaitMs) {
  unsigned long waitStart = millis();
  while (true) {
    uint8_t curConn = 0;
    bool notifySnap = false;
    getBleStateSafe(curConn, notifySnap);
    if (!notifySnap || curConn != connId || !BLE.connected(connId)) {
      return false;
    }
    uint16_t remainCredits = 0;
    if (le_get_gap_param(GAP_PARAM_LE_REMAIN_CREDITS, &remainCredits) != GAP_CAUSE_SUCCESS) {
      return true;
    }
    if (remainCredits > bleMaxSeenCredits) {
      bleMaxSeenCredits = remainCredits;
    }
    uint16_t effectiveMin = computeEffectiveBleMinCredits(minCredits, bleMaxSeenCredits);
    if (remainCredits >= effectiveMin) {
      return true;
    }
    if (maxWaitMs == 0 || (millis() - waitStart >= maxWaitMs)) {
      return false;
    }
    feedWatchdog();
    vTaskDelay(1);
  }
}

void resetBleLogFlowControl() {
  bleLogBackoffMs = BLE_SNIFF_BASE_INTERVAL_MS;
  lastBleRoutineLogMs = 0;
  lastBlePriorityLogMs = 0;
  rtw_enter_critical(NULL, NULL);
  bleDroppedLogCount = 0;
  rtw_exit_critical(NULL, NULL);
}

bool waitForBleTxCredit(uint8_t connId) {
  return hasBleTxCreditHeadroom(connId, 1, 8);
}

struct BleLineTxCtx {
  uint8_t connId;
};

static bool bleLineTxIsLinkReady(void *ctx) {
  const BleLineTxCtx *c = static_cast<const BleLineTxCtx *>(ctx);
  uint8_t curConn = 0;
  bool notifySnap = false;
  bool authSnap = false;
  bool aliveSnap = false;
  rtw_enter_critical(NULL, NULL);
  curConn = activeConnId;
  notifySnap = bleNotifyEnabled;
  authSnap = bleLinkAuthenticated;
  aliveSnap = bleConnAlive;
  rtw_exit_critical(NULL, NULL);
  return (aliveSnap && notifySnap && authSnap && curConn == c->connId && BLE.connected(c->connId));
}

static bool bleLineTxGetRemainCredits(void * /*ctx*/, uint16_t &remainOut) {
  uint16_t remainCredits = 0;
  if (le_get_gap_param(GAP_PARAM_LE_REMAIN_CREDITS, &remainCredits) != GAP_CAUSE_SUCCESS) {
    return false;
  }
  remainOut = remainCredits;
  return true;
}

static bool bleLineTxSendChunk(void *ctx, const uint8_t *data, size_t len) {
  const BleLineTxCtx *c = static_cast<const BleLineTxCtx *>(ctx);
  if (!BleTx.setData(const_cast<uint8_t *>(data), static_cast<uint16_t>(len))) {
    Serial.println("[BLE] BleTx.setData failed");
    return false;
  }
  BleTx.notify(c->connId);
  return true;
}

static uint32_t bleLineTxNowMs(void * /*ctx*/) {
  return static_cast<uint32_t>(millis());
}

static void bleLineTxWaitMs(void * /*ctx*/, uint32_t ms) {
  feedWatchdog();
  vTaskDelay(ms);
}

bool bleSendLineCstr(const char *line, size_t lineLen, bool critical, bool isHeartbeat, uint16_t minCreditsOverride) {
  if (!line) return false;
  uint8_t connId = 0;
  if (!isBleReadyToNotifySafe(connId)) return false;

  // 2A + P0-3 流控：先在 chunk 0 前校验整行所需 credit 余量（非关键帧余量不足时整行静默放弃，绝不发半截 JSON）；
  // 分片途中失败时，下一行前先单发 LF，恢复行边界。
  uint16_t baseMinCredits = (minCreditsOverride > 0) ? minCreditsOverride : ((!critical && !isHeartbeat) ? 2 : 1);
  uint16_t preflightWaitMs = critical ? 8U : 0U;
  static const uint16_t BLE_COMMIT_CHUNK_WAIT_MS = 50U;

  uint16_t attMtu = getEffectiveBleAttMtu(connId);
  size_t mtuCap = (attMtu > 3) ? static_cast<size_t>(attMtu - 3) : 20U;
  size_t bufCap = static_cast<size_t>(BleTx.getBufferLen());
  if (bufCap == 0U) bufCap = 20U;
  size_t maxChunk = (mtuCap < bufCap) ? mtuCap : bufCap;
  if (maxChunk == 0U) maxChunk = 20U;

  static bool txNeedsLineResync = false;
  static uint8_t txChunkScratch[248];
  BleLineTxCtx txCtx = {connId};
  BleFramedTxOps ops = {
      bleLineTxIsLinkReady,
      bleLineTxGetRemainCredits,
      bleLineTxSendChunk,
      bleLineTxNowMs,
      bleLineTxWaitMs,
      &txCtx
  };
  return sendBleFramedLineCstr(line,
                               lineLen,
                               maxChunk,
                               baseMinCredits,
                               critical,
                               preflightWaitMs,
                               BLE_COMMIT_CHUNK_WAIT_MS,
                               bleMaxSeenCredits,
                               txChunkScratch,
                               sizeof(txChunkScratch),
                               ops, txNeedsLineResync);
}

void bleSendLine(const String &line) {
  bleSendLineCstr(line.c_str(), line.length(), true, false, 0);
}

bool bleSendSniffLog(const char *msg, bool highPriority) {
  if (!msg || msg[0] == '\0') return true;
  uint8_t connId = 0;
  if (!isBleReadyToNotifySafe(connId)) return false;
  char esc[240];
  jsonEscapeTruncatedToBuf(msg, esc, sizeof(esc), 180, "...");
  char line[280];
  int n = snprintf(line, sizeof(line), "{\"t\":\"log\",\"m\":\"%s\"}", esc);
  if (n <= 0 || (size_t)n >= sizeof(line)) return false;
  // Routine logs require >=4 free credits (auto-scaled on smaller pools) to leave ample headroom for heartbeat/control;
  // high-priority security alerts (EAPOL/Deauth/Disassoc/Pwnagotchi) require >=2 credits so LL supervision never starves.
  uint16_t minCredits = highPriority ? 2 : 4;
  return bleSendLineCstr(line, (size_t)n, false, highPriority, minCredits);
}

void bleSendLog(const char *msg) {
  if (!msg || msg[0] == '\0') return;
  uint8_t connId = 0;
  if (!isBleReadyToNotifySafe(connId)) return;
  if (!bleSendSniffLog(msg, false)) {
    rtw_enter_critical(NULL, NULL);
    uint32_t nextDropped = bleDroppedLogCount + 1U;
    bleDroppedLogCount = nextDropped;
    rtw_exit_critical(NULL, NULL);
  }
}

void bleSendLog(const String &msg) {
  bleSendLog(msg.c_str());
}

void bleWriteCB(BLECharacteristic* chr, uint8_t connID) {
  if (!chr) return;
  // WD-01 / A-04 + BLE_Peripheral_Task 1024B stack guard:
  // Never call le_bond_get_sec_level() / FTL Flash reads inside GATT write callbacks (stack is already
  // ~424B deep in BLE_Peripheral_Task and configCHECK_FOR_STACK_OVERFLOW=2 will halt in
  // vApplicationStackOverflowHook -> 8s WDT reset). Use the fail-closed cached MITM auth flag set
  // exclusively by GAP_MSG_LE_AUTHEN_STATE_CHANGE (reset on connect/disconnect/auth-start/fail/unpair);
  // loop() performs an additional defense-in-depth isBleLinkMitmAuthenticated() check on its 8KB stack.
  bool authOk = false;
  rtw_enter_critical(NULL, NULL);
  authOk = (bleLinkAuthenticated && bleConnAlive && activeConnId == connID);
  if (!authOk) {
    bleGapDiag.evUnauthWriteDropped = true;
  }
  rtw_exit_critical(NULL, NULL);
  if (!authOk) {
    return;
  }
  uint16_t rawLen = chr->getDataLen();
  const uint8_t *rawBuf = chr->getDataBuff();
  if (!rawBuf || rawLen == 0) return;

  // #7：BLE_Peripheral_Task 栈仅 1024B，严禁调用 readString()；使用 static 缓冲安全裁剪
  uint16_t start = 0;
  while (start < rawLen && (rawBuf[start] == ' ' || rawBuf[start] == '\t' || rawBuf[start] == '\r' || rawBuf[start] == '\n')) {
    start++;
  }
  uint16_t end = rawLen;
  while (end > start && (rawBuf[end - 1] == ' ' || rawBuf[end - 1] == '\t' || rawBuf[end - 1] == '\r' || rawBuf[end - 1] == '\n')) {
    end--;
  }
  uint16_t trimmedLen = end - start;
  if (trimmedLen == 0) return;
  if (trimmedLen >= BLE_BUF_SIZE) {
    rtw_enter_critical(NULL, NULL);
    bleCmdOversizeDrop = true;
    rtw_exit_critical(NULL, NULL);
    return;
  }

  static char rxScratch[BLE_BUF_SIZE];
  ScopedSecureZero wipe{rxScratch, sizeof(rxScratch)};
  memcpy(rxScratch, rawBuf + start, trimmedLen);
  rxScratch[trimmedLen] = '\0';

  uint32_t stopRid = 0U;
  bool hasStopRid = false;
  if (parseStopCommandCstr(rxScratch, stopRid, hasStopRid)) {
    triggerGlobalEmergencyStop(CTRL_CH_BLE, hasStopRid, stopRid);
    return;
  }

  rtw_enter_critical(NULL, NULL);
  uint8_t next = (cmdHead + 1) % CMD_RING_SIZE;
  if (next != cmdTail) {
    memcpy(cmdRing[cmdHead], rxScratch, trimmedLen + 1);
    cmdRingEpoch[cmdHead] = safetyStopState.stopEpoch;
    cmdRingBleGen[cmdHead] = safetyStopState.bleSessionGen;
    cmdHead = next;  // only advance the ring, never block the BLE task
  } else {
    bleCmdQueueOverflow = true;
  }
  rtw_exit_critical(NULL, NULL);
}

void bleNotifCB(BLECharacteristic* /*chr*/, uint8_t connID, uint16_t cccd) {
  bool enabled = ((cccd & GATT_CLIENT_CHAR_CONFIG_NOTIFY) != 0);
  if (!enabled) {
    rtw_enter_critical(NULL, NULL);
    if (activeConnId == connID) {
      bleNotifyEnabled = false;
      blePendingNotifyEnable = false;
    }
    rtw_exit_critical(NULL, NULL);
    return;
  }

  // WD-01 / A-04 + #31/#32: AmebaD V3.1.7 BLECharacteristic.cpp hardcodes CCCD 0x2902 to open R/W.
  // Enforce MITM-authenticated encryption via the fail-closed cached flag (avoiding FTL Flash reads on
  // BLE_Peripheral_Task's 1024B stack); loop() verifies le_bond_get_sec_level() after
  // GAP_AUTHEN_STATE_COMPLETE and promotes blePendingNotifyEnable once MITM is verified.
  // NEVER call le_bond_pair(connID) here: setupBLE() already enables sec->setSecReqEnable(true)
  // (automatic SMP Security Request on connect), and on bonded reconnect AmebaD auto-restores FTL
  // CCCD 0x0001 and invokes bleNotifCB() before GAP_AUTHEN_STATE_STARTED; firing a duplicate
  // le_bond_pair(connID) collides with Android's LL_ENC_REQ -> SM_ERR_INVALID_STATE (0x05E6).
  uint32_t nowMs = static_cast<uint32_t>(millis());
  rtw_enter_critical(NULL, NULL);
  uint32_t elapsedSinceConnectMs = nowMs - static_cast<uint32_t>(bleGapDiag.connectedAtMs);
  BleCccdNotifyAction action = decideBleCccdNotifyAction(
      bleConnAlive,
      (activeConnId == connID),
      bleLinkAuthenticated,
      bleGapDiag.evAuthVerifyPending,
      bleAuthVerifyInFlight,
      bleBondingInProgress,
      elapsedSinceConnectMs);
  if (action == BLE_CCCD_IGNORE_DISCONNECTED) {
    if (activeConnId == connID) {
      bleNotifyEnabled = false;
      blePendingNotifyEnable = false;
    }
  } else if (action == BLE_CCCD_ENABLE_NOW) {
    bleNotifyEnabled = true;
    blePendingNotifyEnable = false;
  } else if (action == BLE_CCCD_DEFER_QUIET) {
    // Bonded FTL CCCD auto-restore on initial connect, or SMP bonding / loop() MITM verification
    // already underway: stay strictly fail-closed and defer notify promotion without warning spam.
    bleNotifyEnabled = false;
    blePendingNotifyEnable = true;
  } else {
    activeConnId = connID;
    bleLinkAuthenticated = false;
    bleNotifyEnabled = false;
    blePendingNotifyEnable = true;
    bleGapDiag.evUnauthCccdRejected = true;
  }
  rtw_exit_critical(NULL, NULL);
}

// 1-OptB GAP App 回调（运行在 1024B 栈的 BLE_Peripheral_Task 中：严禁大栈变量/FTL/Serial/String）
static T_APP_RESULT appGapCallback(uint8_t cb_type, void *p_cb_data) {
  T_APP_RESULT result = APP_RESULT_SUCCESS;
  if (!p_cb_data) return result;
  const T_LE_CB_DATA *pCb = static_cast<const T_LE_CB_DATA *>(p_cb_data);

  switch (cb_type) {
    case GAP_MSG_LE_GAP_STATE_MSG: {
      const T_IO_MSG *p_gap_msg = static_cast<const T_IO_MSG *>(pCb->p_gap_state_msg);
      if (!p_gap_msg) break;
      T_LE_GAP_MSG gap_msg;
      memcpy(&gap_msg, &p_gap_msg->u.param, sizeof(p_gap_msg->u.param));

      switch (p_gap_msg->subtype) {
        case GAP_MSG_LE_DEV_STATE_CHANGE: {
          T_GAP_DEV_STATE ns = gap_msg.msg_data.gap_dev_state_change.new_state;
          if (ns.gap_init_state == GAP_INIT_STATE_STACK_READY &&
              ns.gap_adv_state == GAP_ADV_STATE_IDLE &&
              ns.gap_conn_state == GAP_CONN_DEV_STATE_IDLE &&
              !bleAdvUpdateInProgress &&
              bleGapConnState == GAP_CONN_STATE_DISCONNECTED) {
            le_adv_start();
          }
          break;
        }
        case GAP_MSG_LE_CONN_STATE_CHANGE: {
          uint8_t cid = gap_msg.msg_data.gap_conn_state_change.conn_id;
          T_GAP_CONN_STATE newState = (T_GAP_CONN_STATE)gap_msg.msg_data.gap_conn_state_change.new_state;
          uint16_t discCause = gap_msg.msg_data.gap_conn_state_change.disc_cause;
          bleGapConnState = newState;

          if (newState == GAP_CONN_STATE_DISCONNECTED) {
            rtw_enter_critical(NULL, NULL);
            if (cid == activeConnId) {
              bleConnAlive = false;
              bleNotifyEnabled = false;
              blePendingNotifyEnable = false;
              bleLinkAuthenticated = false;
              bleBondingInProgress = false;
              bleAuthVerifyInFlight = false;
              bleGapDiag.evAuthVerifyPending = false;
            }
            // WD-04: 断连瞬间清空 cmdRing、递增 BLE 会话代次，若 BLE 持有活跃射频或无定时混杂抓包则立即触发急停锁存
            handleBleDisconnectSafetyLocked();
            bleGapDiag.discConnId = cid;
            bleGapDiag.discCause = discCause;
            bleGapDiag.negotiatePending = false;
            bleGapDiag.phyReassertDone = false;
            bleGapDiag.phyReassertAttempts = 0;
            bleGapDiag.lastPhyReqMs = 0;
            bleGapDiag.evDisconnected = true;
            rtw_exit_critical(NULL, NULL);
            if (!bleAdvUpdateInProgress) {
              le_adv_start();
            }
          } else if (newState == GAP_CONN_STATE_CONNECTED) {
            uint16_t ci = 0, cl = 0, ct = 0;
            uint8_t tp = 0, rp = 0;
            le_get_conn_param(GAP_PARAM_CONN_INTERVAL, &ci, cid);
            le_get_conn_param(GAP_PARAM_CONN_LATENCY, &cl, cid);
            le_get_conn_param(GAP_PARAM_CONN_TIMEOUT, &ct, cid);
            le_get_conn_param(GAP_PARAM_CONN_TX_PHY_TYPE, &tp, cid);
            le_get_conn_param(GAP_PARAM_CONN_RX_PHY_TYPE, &rp, cid);

            rtw_enter_critical(NULL, NULL);
            uint32_t newGen = nextBleConnGen(activeBleConnGen);
            activeBleConnGen = newGen;
            activeConnId = cid;
            bleConnAlive = true;
            bleNotifyEnabled = false;
            blePendingNotifyEnable = false;
            bleLinkAuthenticated = false;
            bleBondingInProgress = false;
            bleAuthVerifyInFlight = false;
            bleGapDiag.evAuthVerifyPending = false;
            cmdHead = cmdTail;  // 确保新会话不继承任何旧连接残留队列项
            safetyStopState.onBleConnected();
            bleGapDiag.connId = cid;
            bleGapDiag.connGen = newGen;
            bleGapDiag.initInterval = ci;
            bleGapDiag.initLatency = cl;
            bleGapDiag.initTimeout = ct;
            bleGapDiag.initTxPhy = tp;
            bleGapDiag.initRxPhy = rp;
            bleGapDiag.phyCause = 0;
            bleGapDiag.phyTx = tp;
            bleGapDiag.phyRx = rp;
            bleGapDiag.mtuSize = 23;
            bleGapDiag.negotiatePending = true;
            bleGapDiag.negotiateAttempts = 0;
            bleGapDiag.connectedAtMs = millis();
            bleGapDiag.lastNegotiateMs = 0;
            bleGapDiag.phyReassertDone = false;
            bleGapDiag.phyReassertAttempts = 0;
            bleGapDiag.lastPhyReqMs = 0;
            bleGapDiag.evConnected = true;
            rtw_exit_critical(NULL, NULL);

            // 1A: 连接建立后主动请求 1M PHY 提升灵敏度及 2.4GHz Wi-Fi 共存稳定性
            le_set_phy(cid, GAP_PHYS_PREFER_ALL, GAP_PHYS_PREFER_1M_BIT, GAP_PHYS_PREFER_1M_BIT, GAP_PHYS_OPTIONS_CODED_PREFER_NO);
          }
          break;
        }
        case GAP_MSG_LE_CONN_PARAM_UPDATE: {
          uint8_t cid = gap_msg.msg_data.gap_conn_param_update.conn_id;
          uint8_t status = gap_msg.msg_data.gap_conn_param_update.status;
          uint16_t cause = gap_msg.msg_data.gap_conn_param_update.cause;
          if (status == GAP_CONN_PARAM_UPDATE_STATUS_SUCCESS) {
            uint16_t ci = 0, cl = 0, ct = 0;
            le_get_conn_param(GAP_PARAM_CONN_INTERVAL, &ci, cid);
            le_get_conn_param(GAP_PARAM_CONN_LATENCY, &cl, cid);
            le_get_conn_param(GAP_PARAM_CONN_TIMEOUT, &ct, cid);
            rtw_enter_critical(NULL, NULL);
            bleGapDiag.updInterval = ci;
            bleGapDiag.updLatency = cl;
            bleGapDiag.updTimeout = ct;
            bleGapDiag.evParamUpdated = true;
            if ((ci < 24 || ct < 400) && bleGapDiag.negotiateAttempts < 3) {
              bleGapDiag.negotiatePending = true;
            }
            rtw_exit_critical(NULL, NULL);
          } else if (status == GAP_CONN_PARAM_UPDATE_STATUS_FAIL) {
            rtw_enter_critical(NULL, NULL);
            bleGapDiag.paramFailCause = cause;
            bleGapDiag.evParamUpdateFailed = true;
            rtw_exit_critical(NULL, NULL);
          }
          break;
        }
        case GAP_MSG_LE_CONN_MTU_INFO: {
          rtw_enter_critical(NULL, NULL);
          bleGapDiag.mtuConnId = gap_msg.msg_data.gap_conn_mtu_info.conn_id;
          bleGapDiag.mtuSize = gap_msg.msg_data.gap_conn_mtu_info.mtu_size;
          bleGapDiag.evMtuUpdated = true;
          rtw_exit_critical(NULL, NULL);
          break;
        }
        case GAP_MSG_LE_AUTHEN_STATE_CHANGE: {
          uint8_t cid = gap_msg.msg_data.gap_authen_state.conn_id;
          uint8_t st = gap_msg.msg_data.gap_authen_state.new_state;
          uint16_t cause = gap_msg.msg_data.gap_authen_state.status;
          if (st == GAP_AUTHEN_STATE_STARTED) {
            rtw_enter_critical(NULL, NULL);
            if (cid == activeConnId) {
              bleBondingInProgress = true;
              bleLinkAuthenticated = false;
              bleAuthVerifyInFlight = false;
              bleGapDiag.evAuthVerifyPending = false;
            }
            bleGapDiag.evAuthStarted = true;
            rtw_exit_critical(NULL, NULL);
          } else if (st == GAP_AUTHEN_STATE_COMPLETE) {
            // P1-2 (1024B BLE_Peripheral_Task stack guard):
            // NEVER call le_bond_get_sec_level() here — btgap.a disassembly proves it invokes
            // le_get_key() -> flash_load_le_*_ltk() (FTL Flash read). Keep bleLinkAuthenticated
            // strictly fail-closed (false) and defer MITM verification to loop()'s 8KB stack.
            rtw_enter_critical(NULL, NULL);
            bleBondingInProgress = false;
            if (cause == GAP_SUCCESS && bleConnAlive && cid == activeConnId) {
              bleLinkAuthenticated = false;
              bleGapDiag.authVerifyConnId = cid;
              bleGapDiag.authVerifyConnGen = activeBleConnGen;
              bleGapDiag.evAuthVerifyPending = true;
            } else {
              uint32_t failGen = (bleConnAlive && cid == activeConnId) ? activeBleConnGen : 0UL;
              bool fatalAuthErr = shouldDisconnectOnBleAuthFailure(cause);
              if (cid == activeConnId) {
                bleLinkAuthenticated = false;
                bleNotifyEnabled = false;
                if (fatalAuthErr) {
                  blePendingNotifyEnable = false;
                  bleAuthVerifyInFlight = false;
                  bleGapDiag.evAuthVerifyPending = false;
                }
              }
              if (!bleGapDiag.evAuthFailed || fatalAuthErr ||
                  !shouldDisconnectOnBleAuthFailure(bleGapDiag.authFailStatus)) {
                bleGapDiag.authFailConnId = cid;
                bleGapDiag.authFailConnGen = failGen;
                bleGapDiag.authFailStatus = cause;
                bleGapDiag.authSecLevel = (uint8_t)GAP_SEC_LEVEL_NO;
                bleGapDiag.evAuthFailed = true;
              }
            }
            rtw_exit_critical(NULL, NULL);
          }
          break;
        }
        case GAP_MSG_LE_BOND_PASSKEY_DISPLAY: {
          uint8_t cid = gap_msg.msg_data.gap_bond_passkey_display.conn_id;
          bool allowed = false;
          uint32_t fallbackPin = 0UL;
          rtw_enter_critical(NULL, NULL);
          allowed = blePairingWindow.isPairingAllowed(millis(), isDeviceProvisioned(), isFirstBleBondCompleted());
          fallbackPin = blePairingWindow.passkey;
          rtw_exit_critical(NULL, NULL);
          if (allowed) {
            // btgap.a verified: le_bond_get_display_key() uses 16B stack & reads RAM gap_link_table only (0 FTL).
            uint32_t displayKey = fallbackPin;
            le_bond_get_display_key(cid, &displayKey);
            rtw_enter_critical(NULL, NULL);
            bleGapDiag.passkeyValue = displayKey;
            bleGapDiag.evPasskeyDisplay = true;
            rtw_exit_critical(NULL, NULL);
            // Tell local SMP stack we displayed the 6-digit passkey on UART; remote peer must still enter the exact PIN.
            le_bond_passkey_display_confirm(cid, GAP_CFM_CAUSE_ACCEPT);
          } else {
            rtw_enter_critical(NULL, NULL);
            bleGapDiag.evBondRejectedClosedWindow = true;
            rtw_exit_critical(NULL, NULL);
            le_bond_passkey_display_confirm(cid, GAP_CFM_CAUSE_REJECT);
          }
          break;
        }
        case GAP_MSG_LE_BOND_PASSKEY_INPUT: {
          uint8_t cid = gap_msg.msg_data.gap_bond_passkey_input.conn_id;
          rtw_enter_critical(NULL, NULL);
          bleGapDiag.evBondRejectedUnsupported = true;
          rtw_exit_critical(NULL, NULL);
          le_bond_passkey_input_confirm(cid, 0, GAP_CFM_CAUSE_REJECT);
          break;
        }
        case GAP_MSG_LE_BOND_OOB_INPUT: {
          uint8_t cid = gap_msg.msg_data.gap_bond_oob_input.conn_id;
          rtw_enter_critical(NULL, NULL);
          bleGapDiag.evBondRejectedUnsupported = true;
          rtw_exit_critical(NULL, NULL);
          le_bond_oob_input_confirm(cid, GAP_CFM_CAUSE_REJECT);
          break;
        }
        case GAP_MSG_LE_BOND_USER_CONFIRMATION: {
          uint8_t cid = gap_msg.msg_data.gap_bond_user_conf.conn_id;
          rtw_enter_critical(NULL, NULL);
          bleGapDiag.evBondRejectedUnsupported = true;
          rtw_exit_critical(NULL, NULL);
          le_bond_user_confirm(cid, GAP_CFM_CAUSE_REJECT);
          break;
        }
        case GAP_MSG_LE_BOND_JUST_WORK: {
          uint8_t cid = gap_msg.msg_data.gap_bond_just_work_conf.conn_id;
          rtw_enter_critical(NULL, NULL);
          bleGapDiag.evBondRejectedUnsupported = true;
          rtw_exit_critical(NULL, NULL);
          le_bond_just_work_confirm(cid, GAP_CFM_CAUSE_REJECT);
          break;
        }
        default:
          break;
      }
      break;
    }
    case GAP_MSG_LE_CONN_UPDATE_IND: {
      if (pCb->p_le_conn_update_ind) {
        uint16_t cmin = pCb->p_le_conn_update_ind->conn_interval_min;
        uint16_t cmax = pCb->p_le_conn_update_ind->conn_interval_max;
        uint16_t clat = pCb->p_le_conn_update_ind->conn_latency;
        uint16_t ctout = pCb->p_le_conn_update_ind->supervision_timeout;
        // 1C: 拦截过紧的连接参数请求（interval < 30ms、supv_tout < 4000ms 或 latency > 10）
        // 双频扫描/跳频期间 5GHz 批次最长驻留 ~700-960ms，必须保证 supervision_timeout >= 4000ms
        bool reject = (cmin < 24 || ctout < 400 || clat > 10);
        result = reject ? APP_RESULT_REJECT : APP_RESULT_ACCEPT;
        rtw_enter_critical(NULL, NULL);
        bleGapDiag.indMin = cmin;
        bleGapDiag.indMax = cmax;
        bleGapDiag.indLat = clat;
        bleGapDiag.indTout = ctout;
        bleGapDiag.indRejected = reject;
        bleGapDiag.evConnUpdateInd = true;
        if (reject) {
          bleGapDiag.negotiatePending = true;
        }
        rtw_exit_critical(NULL, NULL);
      }
      break;
    }
    case GAP_MSG_LE_PHY_UPDATE_INFO: {
      if (pCb->p_le_phy_update_info) {
        rtw_enter_critical(NULL, NULL);
        bleGapDiag.phyCause = pCb->p_le_phy_update_info->cause;
        bleGapDiag.phyTx = (uint8_t)pCb->p_le_phy_update_info->tx_phy;
        bleGapDiag.phyRx = (uint8_t)pCb->p_le_phy_update_info->rx_phy;
        bleGapDiag.evPhyUpdated = true;
        rtw_exit_critical(NULL, NULL);
      }
      break;
    }
    default:
      break;
  }
  return result;
}

static bool isBleConnGenCurrentSafe(uint8_t targetConnId, uint32_t targetConnGen) {
  bool aliveSnap = false;
  uint8_t activeCidSnap = 0;
  uint32_t activeGenSnap = 0UL;
  rtw_enter_critical(NULL, NULL);
  aliveSnap = bleConnAlive;
  activeCidSnap = activeConnId;
  activeGenSnap = activeBleConnGen;
  rtw_exit_critical(NULL, NULL);
  return isBleConnGenCurrent(aliveSnap, activeCidSnap, activeGenSnap, targetConnId, targetConnGen);
}

void processBleDiagAndNegotiation() {
  BleGapTelemetry snap;
  uint32_t droppedLogs = 0;
  bool curConnAlive = false;
  uint8_t curActiveConnId = 0;
  uint32_t curActiveConnGen = 0UL;
  unsigned long nowMs = millis();

  rtw_enter_critical(NULL, NULL);
  snap = bleGapDiag;
  curConnAlive = bleConnAlive;
  curActiveConnId = activeConnId;
  curActiveConnGen = activeBleConnGen;
  bleGapDiag.evConnected = false;
  bleGapDiag.evDisconnected = false;
  bleGapDiag.evParamUpdated = false;
  bleGapDiag.evParamUpdateFailed = false;
  bleGapDiag.evPhyUpdated = false;
  bleGapDiag.evMtuUpdated = false;
  bleGapDiag.evConnUpdateInd = false;
  bleGapDiag.evAuthStarted = false;
  if (bleGapDiag.evAuthVerifyPending) {
    bleAuthVerifyInFlight = true;
  }
  bleGapDiag.evAuthVerifyPending = false;
  bleGapDiag.evAuthFailed = false;
  bleGapDiag.evPasskeyDisplay = false;
  bleGapDiag.evBondRejectedClosedWindow = false;
  bleGapDiag.evBondRejectedUnsupported = false;
  bleGapDiag.evUnauthWriteDropped = false;
  bleGapDiag.evUnauthCccdRejected = false;
  bool windowExpiredNow = blePairingWindow.windowOpen && !blePairingWindow.isExplicitWindowActive(nowMs);
  if (bleDroppedLogCount > 0 && (nowMs - lastBleDroppedWarnMs >= 5000)) {
    droppedLogs = bleDroppedLogCount;
    bleDroppedLogCount = 0;
    lastBleDroppedWarnMs = nowMs;
  }
  rtw_exit_critical(NULL, NULL);

  if (windowExpiredNow) {
    closeBlePairingWindow();
    blePushPairCode(0UL, 0UL, false);
    Serial.println("[BLE-SEC] Pairing window expired (60s); closed and rotated passkey.");
  }
  if (snap.evDisconnected) {
    cancelBleScanPush();
    clearSniffLogRingSafe();
    resetBleLogFlowControl();
    if (!curConnAlive) {
      rtw_enter_critical(NULL, NULL);
      if (!bleConnAlive) {
        cmdHead = cmdTail;
      }
      rtw_exit_critical(NULL, NULL);
    }
    char buf[80];
    snprintf(buf, sizeof(buf), "[BLE] Disconnected conn=%u disc_cause=0x%04X",
             (unsigned)snap.discConnId, (unsigned)snap.discCause);
    Serial.println(buf);
    if (consumePriorityStopIfPending()) {
      Serial.println("[SAFETY] BLE disconnected during active RF session -> immediate emergency stop & latch.");
    }
    enforceBleCoexPta(!softApActive);
  }
  if (snap.evConnected) {
    char buf[144];
    snprintf(buf, sizeof(buf),
             "[BLE] Connected conn=%u gen=%lu int=%ums lat=%u tout=%ums phy=%u/%u",
             (unsigned)snap.connId,
             (unsigned long)snap.connGen,
             (unsigned)(snap.initInterval * 5U / 4U),
             (unsigned)snap.initLatency,
             (unsigned)(snap.initTimeout * 10U),
             (unsigned)snap.initTxPhy,
             (unsigned)snap.initRxPhy);
    Serial.println(buf);
    enforceBleCoexPta(!softApActive);
  }
  if (snap.evAuthStarted) {
    Serial.println("[BLE-SEC] SMP authentication / bonding started...");
  }
  if (snap.evPasskeyDisplay) {
    char buf[128];
    snprintf(buf, sizeof(buf),
             "[BLE-SEC] >>> PAIR PASSKEY (enter on phone): %06lu <<<",
             (unsigned long)snap.passkeyValue);
    Serial.println(buf);
  }
  if (snap.evAuthFailed) {
    if (!shouldDisconnectOnBleAuthFailure(snap.authFailStatus)) {
      char buf[160];
      snprintf(buf, sizeof(buf),
               "[BLE-SEC] Transient SMP state collision (conn=%u, gen=%lu, status=0x%04X); keeping link fail-closed.",
               (unsigned)snap.authFailConnId,
               (unsigned long)snap.authFailConnGen,
               (unsigned)snap.authFailStatus);
      Serial.println(buf);
    } else {
      char buf[160];
      snprintf(buf, sizeof(buf),
               "[BLE-SEC] BLE authentication FAILED (conn=%u, gen=%lu, status=0x%04X, sec_level=0x%02X). Access denied.",
               (unsigned)snap.authFailConnId,
               (unsigned long)snap.authFailConnGen,
               (unsigned)snap.authFailStatus,
               (unsigned)snap.authSecLevel);
      Serial.println(buf);
      // P1-2: Verify monotonic connGen before disconnecting single-slot connId=0 so a stale
      // evAuthFailed can NEVER disconnect a newly established replacement connection.
      if (isBleConnGenCurrentSafe(snap.authFailConnId, snap.authFailConnGen) &&
          BLE.connected(snap.authFailConnId)) {
        le_disconnect(snap.authFailConnId);
      } else if (snap.authFailConnGen != 0UL) {
        Serial.println("[BLE-SEC] Skipped auth-fail disconnect (link already closed or replaced).");
      }
    }
  }
  if (snap.evAuthVerifyPending) {
    bool canVerify = isBleConnGenCurrent(curConnAlive, curActiveConnId, curActiveConnGen,
                                         snap.authVerifyConnId, snap.authVerifyConnGen) &&
                     BLE.connected(snap.authVerifyConnId);
    if (!canVerify) {
      rtw_enter_critical(NULL, NULL);
      bleAuthVerifyInFlight = false;
      rtw_exit_critical(NULL, NULL);
    } else {
      // Safe on main loop's 8KB stack: read LTK security level from FTL and promote auth fail-closed.
      T_GAP_SEC_LEVEL secLevel = GAP_SEC_LEVEL_NO;
      T_GAP_CAUSE secCause = le_bond_get_sec_level(snap.authVerifyConnId, &secLevel);
      bool mitmOk = (secCause == GAP_CAUSE_SUCCESS) &&
                    acceptsBleMitm(secLevel, GAP_SEC_LEVEL_AUTHEN, GAP_SEC_LEVEL_SC_AUTHEN);

      bool promotedAuthOk = false;
      bool failedMitmCheck = false;
      rtw_enter_critical(NULL, NULL);
      bleAuthVerifyInFlight = false;
      bool stillCurrent = isBleConnGenCurrent(bleConnAlive, activeConnId, activeBleConnGen,
                                              snap.authVerifyConnId, snap.authVerifyConnGen) &&
                          !bleBondingInProgress;
      if (stillCurrent) {
        bleGapDiag.authSecLevel = (uint8_t)secLevel;
        if (mitmOk) {
          bleLinkAuthenticated = true;
          if (blePendingNotifyEnable) {
            bleNotifyEnabled = true;
            blePendingNotifyEnable = false;
          }
          promotedAuthOk = true;
        } else {
          bleLinkAuthenticated = false;
          bleNotifyEnabled = false;
          blePendingNotifyEnable = false;
          failedMitmCheck = true;
        }
      }
      rtw_exit_critical(NULL, NULL);

      if (promotedAuthOk) {
        Serial.println(secLevel == GAP_SEC_LEVEL_SC_AUTHEN ?
                       "[BLE-SEC] SC MITM" : "[BLE-SEC] Legacy MITM");
        bool wasExplicitWindow = blePairingWindow.windowOpen;
        if (!isFirstBleBondCompleted() || configBootPasskeySet) {
          markFirstBleBondCompletedAndPersist();
        }
        if (wasExplicitWindow) {
          closeBlePairingWindow();
          blePushPairCode(0UL, 0UL, false);
        } else {
          // Rotate runtime passkey after a successful bond so a second unauthorized peer cannot reuse it
          uint32_t nextPin = generateHardwareRandomPasskey();
          rtw_enter_critical(NULL, NULL);
          blePairingWindow.passkey = nextPin;
          rtw_exit_critical(NULL, NULL);
          applyPasskeyToBondManager(nextPin);
        }
        blePushInfo();
        blePushStatus(true);
      } else if (failedMitmCheck) {
        char buf[160];
        snprintf(buf, sizeof(buf),
                 "[BLE-SEC] BLE authentication FAILED (conn=%u, gen=%lu, status=0x0000, sec_level=0x%02X). Access denied; disconnecting.",
                 (unsigned)snap.authVerifyConnId,
                 (unsigned long)snap.authVerifyConnGen,
                 (unsigned)secLevel);
        Serial.println(buf);
        // Purge legacy unauthenticated (JustWorks 0x04/0x07) bond from FTL only while connGen still matches.
        if (secCause == GAP_CAUSE_SUCCESS &&
            (secLevel == GAP_SEC_LEVEL_UNAUTHEN || secLevel == GAP_SEC_LEVEL_SC_UNAUTHEN) &&
            isBleConnGenCurrentSafe(snap.authVerifyConnId, snap.authVerifyConnGen)) {
          uint8_t remoteBd[6] = {0};
          uint8_t remoteBdType = 0;
          if (le_get_conn_addr(snap.authVerifyConnId, remoteBd, &remoteBdType) &&
              isBleConnGenCurrentSafe(snap.authVerifyConnId, snap.authVerifyConnGen)) {
            le_bond_delete_by_bd(remoteBd, (T_GAP_REMOTE_ADDR_TYPE)remoteBdType);
            Serial.println("[BLE-SEC] Purged legacy unauthenticated bond from FTL (re-pair with 6-digit passkey required).");
          }
        }
        if (isBleConnGenCurrentSafe(snap.authVerifyConnId, snap.authVerifyConnGen) &&
            BLE.connected(snap.authVerifyConnId)) {
          le_disconnect(snap.authVerifyConnId);
        }
      }
    }
  }
  if (snap.evBondRejectedClosedWindow) {
    Serial.println("[BLE-SEC] Rejected new BLE pairing attempt (pairing window is CLOSED; run 'pair' on UART).");
  }
  if (snap.evBondRejectedUnsupported) {
    Serial.println("[BLE-SEC] Rejected unsupported/unauthenticated BLE pairing mode (JustWorks/OOB/Input).");
  }
  if (snap.evUnauthWriteDropped) {
    Serial.println("[BLE-SEC] Dropped unauthenticated BLE RX write (MITM encryption required).");
  }
  if (snap.evUnauthCccdRejected) {
    Serial.println("[BLE-SEC] Blocked unauthenticated BLE TX CCCD notify enable (waiting for MITM encryption).");
  }
  if (snap.evMtuUpdated) {
    char buf[64];
    snprintf(buf, sizeof(buf), "[BLE] ATT MTU=%u (conn=%u)",
             (unsigned)snap.mtuSize, (unsigned)snap.mtuConnId);
    Serial.println(buf);
  }
  if (snap.evPhyUpdated) {
    char buf[80];
    snprintf(buf, sizeof(buf), "[BLE] PHY updated cause=0x%04X tx=%u rx=%u",
             (unsigned)snap.phyCause, (unsigned)snap.phyTx, (unsigned)snap.phyRx);
    Serial.println(buf);
  }
  if (snap.evConnUpdateInd) {
    char buf[112];
    snprintf(buf, sizeof(buf),
             "[BLE] Peer ConnParamReq %u-%ums lat=%u tout=%ums -> %s",
             (unsigned)(snap.indMin * 5U / 4U),
             (unsigned)(snap.indMax * 5U / 4U),
             (unsigned)snap.indLat,
             (unsigned)(snap.indTout * 10U),
             snap.indRejected ? "REJECT" : "ACCEPT");
    Serial.println(buf);
  }
  if (snap.evParamUpdated) {
    char buf[96];
    snprintf(buf, sizeof(buf), "[BLE] ConnParam active int=%ums lat=%u tout=%ums",
             (unsigned)(snap.updInterval * 5U / 4U),
             (unsigned)snap.updLatency,
             (unsigned)(snap.updTimeout * 10U));
    Serial.println(buf);
    enforceBleCoexPta(!softApActive);
  }
  if (snap.evParamUpdateFailed) {
    char buf[64];
    snprintf(buf, sizeof(buf), "[BLE] ConnParam update fail cause=0x%04X",
             (unsigned)snap.paramFailCause);
    Serial.println(buf);
  }
  if (droppedLogs > 0) {
    char buf[96];
    snprintf(buf, sizeof(buf), "[BLE] Dropped %lu non-critical log frames (TX congestion)",
             (unsigned long)droppedLogs);
    Serial.println(buf);
  }

  // 1C: CCCD 订阅完成 (>=750ms) 或建链 1.5s 后协商双频抗扰连接参数：
  // interval 30-50ms (24..40*1.25ms) 确保每次 75-85ms 2.4GHz 喘息窗口内必含 >=1-2 个 BLE 锚点，
  // slave_latency=4 降低静置功耗，supervision_timeout=6000ms (600*10ms) 提供充裕跨频容错余量。
  uint8_t curStateCid = 0;
  bool notifyReady = false;
  getBleStateSafe(curStateCid, notifyReady);
  bool readyForParamReq = (nowMs - snap.connectedAtMs >= 1500UL) ||
                          (notifyReady && curStateCid == snap.connId && (nowMs - snap.connectedAtMs >= 750UL));
  if (snap.negotiatePending &&
      !bleBondingInProgress &&
      isBleConnGenCurrentSafe(snap.connId, snap.connGen) &&
      BLE.connected(snap.connId) &&
      readyForParamReq) {
    uint16_t curInt = 0, curLat = 0, curTout = 0;
    le_get_conn_param(GAP_PARAM_CONN_INTERVAL, &curInt, snap.connId);
    le_get_conn_param(GAP_PARAM_CONN_LATENCY, &curLat, snap.connId);
    le_get_conn_param(GAP_PARAM_CONN_TIMEOUT, &curTout, snap.connId);
    if (curInt >= 24 && curInt <= 72 && curLat <= 6 && curTout >= 450) {
      rtw_enter_critical(NULL, NULL);
      bleGapDiag.negotiatePending = false;
      rtw_exit_critical(NULL, NULL);
    } else if (snap.negotiateAttempts < 3 &&
               (snap.lastNegotiateMs == 0 || (nowMs - snap.lastNegotiateMs >= 2000UL))) {
      uint16_t targetTout = (snap.negotiateAttempts < 2) ? 600 : 500;
      T_GAP_CAUSE cause = le_update_conn_param(snap.connId, 24, 40, 4, targetTout, 46, 78);
      rtw_enter_critical(NULL, NULL);
      bleGapDiag.negotiateAttempts++;
      bleGapDiag.lastNegotiateMs = nowMs;
      if (bleGapDiag.negotiateAttempts >= 3) {
        bleGapDiag.negotiatePending = false;
      }
      rtw_exit_critical(NULL, NULL);
      if (cause != GAP_CAUSE_SUCCESS) {
        Serial.print("[BLE] le_update_conn_param cause=");
        Serial.println((int)cause);
      }
    }
  }

  // P1-2: Bounded per-connection 1M PHY protection in main loop (NEVER inside 1024B BLE_Peripheral_Task).
  // Android 16 (Xiaomi) negotiates 1M initially, then proactively upgrades to 2M (tx=2 rx=2) for air efficiency.
  // Rationale & Risk Control:
  // - Never re-request inside GAP_MSG_LE_PHY_UPDATE_INFO: unbounded replies cause a 1M<->2M ping-pong loop
  //   that saturates LL control frames and risks LMP timeout (0x0122) or 0x0108 disconnects.
  // - Wait >= 2000ms post-connect and until ConnParam negotiation finishes so initial GATT/MTU discovery settles.
  // - Issue AT MOST 1 gentle 1M re-suggestion per connection (`phyReassertAttempts < 1`). If peer accepts 1M,
  //   we gain ~3-5dB link budget under 2.4GHz coex; if peer insists on 2M, we accept 2M cleanly without looping.
  if (!snap.negotiatePending &&
      !snap.phyReassertDone &&
      snap.phyReassertAttempts < 1 &&
      isBleConnGenCurrentSafe(snap.connId, snap.connGen) &&
      BLE.connected(snap.connId) &&
      (nowMs - snap.connectedAtMs >= 2000)) {
    uint8_t curTxPhy = 0, curRxPhy = 0;
    le_get_conn_param(GAP_PARAM_CONN_TX_PHY_TYPE, &curTxPhy, snap.connId);
    le_get_conn_param(GAP_PARAM_CONN_RX_PHY_TYPE, &curRxPhy, snap.connId);
    if (curTxPhy == GAP_PHYS_2M || curRxPhy == GAP_PHYS_2M) {
      T_GAP_CAUSE phyCause = le_set_phy(
          snap.connId,
          GAP_PHYS_PREFER_ALL,
          GAP_PHYS_PREFER_1M_BIT,
          GAP_PHYS_PREFER_1M_BIT,
          GAP_PHYS_OPTIONS_CODED_PREFER_NO);
      rtw_enter_critical(NULL, NULL);
      bleGapDiag.phyReassertAttempts++;
      bleGapDiag.phyReassertDone = true;
      bleGapDiag.lastPhyReqMs = nowMs;
      rtw_exit_critical(NULL, NULL);
      char buf[96];
      snprintf(buf, sizeof(buf),
               "[BLE] Post-handshake 1M PHY re-suggest (1/1) from tx=%u/rx=%u cause=%d",
               (unsigned)curTxPhy, (unsigned)curRxPhy, (int)phyCause);
      Serial.println(buf);
    }
  }
}

void ensureBleAdvertisingIfDisconnected() {
  static unsigned long lastAdvCheckMs = 0;
  static unsigned long advStartStallSinceMs = 0;
  static bool advStartStallLogged = false;
  if (!bleStarted || bleAdvUpdateInProgress) return;
  unsigned long nowMs = millis();
  if (nowMs - lastAdvCheckMs < 1500) return;
  lastAdvCheckMs = nowMs;

  if (isBleConnectedSafe()) {
    advStartStallSinceMs = 0;
    advStartStallLogged = false;
    return;
  }
  T_GAP_DEV_STATE devState = {0, 0, 0, 0, 0};
  le_get_gap_param(GAP_PARAM_DEV_STATE, &devState);
  if (devState.gap_init_state == GAP_INIT_STATE_STACK_READY &&
      devState.gap_adv_state == GAP_ADV_STATE_IDLE &&
      devState.gap_conn_state == GAP_CONN_DEV_STATE_IDLE) {
    advStartStallSinceMs = 0;
    advStartStallLogged = false;
    T_GAP_CAUSE cause = le_adv_start();
    if (cause == GAP_CAUSE_SUCCESS) {
      Serial.println("[BLE] Restarted idle advertising.");
    } else {
      char buf[80];
      snprintf(buf, sizeof(buf), "[ERROR] [BLE] le_adv_start() failed (cause=%d).", (int)cause);
      Serial.println(buf);
    }
  } else if (devState.gap_init_state == GAP_INIT_STATE_STACK_READY &&
             devState.gap_adv_state == GAP_ADV_STATE_START) {
    if (advStartStallSinceMs == 0) {
      advStartStallSinceMs = (nowMs != 0) ? nowMs : 1UL;
      advStartStallLogged = false;
    } else if (!advStartStallLogged && (nowMs - advStartStallSinceMs >= 4500UL)) {
      advStartStallLogged = true;
      char buf[112];
      snprintf(buf, sizeof(buf),
               "[ERROR] [BLE] Advertising stalled in GAP_ADV_STATE_START for %lums (conn_state=%u).",
               (unsigned long)(nowMs - advStartStallSinceMs),
               (unsigned)devState.gap_conn_state);
      Serial.println(buf);
    }
  } else {
    advStartStallSinceMs = 0;
    advStartStallLogged = false;
  }
}

void updateBleName(const char *newName) {
  if (!newName || newName[0] == '\0') return;
  char nextName[sizeof(ble_name)];
  boundedStrCopy(nextName, sizeof(nextName), newName);
  if (strcmp(ble_name, nextName) == 0) {
    return;
  }
  boundedStrCopy(ble_name, sizeof(ble_name), nextName);
  if (!bleStarted) return;

  bleAdvUpdateInProgress = true;
  BLE.setDeviceName(String(ble_name));
  char gapName[GAP_DEVICE_NAME_LEN] = {0};
  boundedStrCopy(gapName, sizeof(gapName), ble_name);
  le_set_gap_param(GAP_PARAM_DEVICE_NAME, GAP_DEVICE_NAME_LEN, gapName);
  // 同步更新内置 GATT Device Name (0x2A00)，避免手机按 GATT 服务读取仍显示旧名
  size_t bleNameLen = boundedStrLen(ble_name, sizeof(ble_name) - 1);
  gaps_set_parameter(GAPS_PARAM_DEVICE_NAME, (uint8_t)bleNameLen, (void *)ble_name);

  // AmebaD GAP (#14): 先标记更新边界并停广播等待进入 IDLE，防止断连回调与参数更新竞态
  T_GAP_DEV_STATE devState = {0, 0, 0, 0, 0};
  le_get_gap_param(GAP_PARAM_DEV_STATE, &devState);
  bool wasAdvertising = (devState.gap_adv_state != GAP_ADV_STATE_IDLE);
  if (wasAdvertising) {
    le_adv_stop();
    unsigned long waitStart = millis();
    while (devState.gap_adv_state != GAP_ADV_STATE_IDLE && (millis() - waitStart < 300)) {
      feedWatchdog();
      delay(10);
      le_get_gap_param(GAP_PARAM_DEV_STATE, &devState);
    }
  }

  advdata.clear();
  advdata.addFlags(GAP_ADTYPE_FLAGS_GENERAL | GAP_ADTYPE_FLAGS_BREDR_NOT_SUPPORTED);
  advdata.addCompleteName(ble_name);
  BLE.configAdvert()->setAdvData(advdata);
  BLE.configAdvert()->updateAdvertParams();
  uint8_t all_phys = GAP_PHYS_PREFER_ALL;
  uint8_t tx_phys = GAP_PHYS_PREFER_1M_BIT;
  uint8_t rx_phys = GAP_PHYS_PREFER_1M_BIT;
  le_set_gap_param(GAP_PARAM_DEFAULT_PHYS_PREFER, sizeof(all_phys), &all_phys);
  le_set_gap_param(GAP_PARAM_DEFAULT_TX_PHYS_PREFER, sizeof(tx_phys), &tx_phys);
  le_set_gap_param(GAP_PARAM_DEFAULT_RX_PHYS_PREFER, sizeof(rx_phys), &rx_phys);
  uint8_t slave_init_mtu_req = 1;
  le_set_gap_param(GAP_PARAM_SLAVE_INIT_GATT_MTU_REQ, sizeof(slave_init_mtu_req), &slave_init_mtu_req);
  le_adv_update_param();
  delay(15);

  bleAdvUpdateInProgress = false;
  le_get_gap_param(GAP_PARAM_DEV_STATE, &devState);
  if (!isBleConnectedSafe() &&
      devState.gap_adv_state == GAP_ADV_STATE_IDLE &&
      devState.gap_conn_state == GAP_CONN_DEV_STATE_IDLE) {
    le_adv_start();
  }
}

void setupBLE() {
  advdata.clear();
  advdata.addFlags(GAP_ADTYPE_FLAGS_GENERAL | GAP_ADTYPE_FLAGS_BREDR_NOT_SUPPORTED);
  advdata.addCompleteName(ble_name);
  scndata.clear();
  scndata.addCompleteServices(BLEUUID(UART_SERVICE_UUID));

  BleRx.setWriteProperty(true);
  BleRx.setWriteNRProperty(true);
  BleRx.setWritePermissions(GATT_PERM_WRITE_AUTHEN_REQ);
  BleRx.setWriteCallback(bleWriteCB);
  BleRx.setBufferLen(CHAR_VALUE_MAX_LEN);

  BleTx.setNotifyProperty(true);
  BleTx.setPermissions(GATT_PERM_READ_AUTHEN_REQ | GATT_PERM_WRITE_AUTHEN_REQ);
  BleTx.setCCCDCallback(bleNotifCB);
  BleTx.setBufferLen(CHAR_VALUE_MAX_LEN);

  UartService.addCharacteristic(BleRx);
  UartService.addCharacteristic(BleTx);

  gap_config_max_mtu_size(247);
  BLE.init();
  BLE.setDeviceName(String(ble_name));

  // Use a disposable, undisclosed PIN until GAP has loaded the bond database.
  uint32_t initialPasskey = generateHardwareRandomPasskey();
  BLESecurity *sec = BLE.configSecurity();
  if (!sec) return;
  sec->setStaticPin(initialPasskey);
  sec->setPairable(false);
  sec->setIOCapability(GAP_IO_CAP_DISPLAY_ONLY);
  sec->setAuthFlags(GAP_AUTHEN_BIT_BONDING_FLAG | GAP_AUTHEN_BIT_MITM_FLAG | GAP_AUTHEN_BIT_SC_FLAG);
  sec->setSecReqEnable(true);
  sec->setSecReqFlags(GAP_AUTHEN_BIT_BONDING_FLAG | GAP_AUTHEN_BIT_MITM_FLAG | GAP_AUTHEN_BIT_SC_FLAG);
  uint8_t minKeySize = 16U;
  le_bond_set_param(GAP_PARAM_BOND_MIN_KEY_SIZE, sizeof(minKeySize), &minKeySize);

  BLE.configAdvert()->setAdvData(advdata);
  BLE.configAdvert()->setScanRspData(scndata);
  BLE.configServer(1);
  BLE.addService(UartService);
  BLE.beginPeripheral();
  feedWatchdog();

  BondSync sync = checkBondSync(isFirstBleBondCompleted(), le_get_bond_dev_num());
  if (sync == BOND_LOCK_AND_SAVE) markFirstBleBondCompletedAndPersist();
  if (sync == BOND_MISSING_KEYS) Serial.println("[BLE-SEC] FTL empty; locked. UART: pair");
  if (!isDeviceProvisioned() && !isFirstBleBondCompleted())
    ensurePersistedFirstBootPasskey(initialPasskey);
  setBleProvisioningPasskey(initialPasskey);

  // Re-assert the minimum after GAP initialization.
  if (le_bond_set_param(GAP_PARAM_BOND_MIN_KEY_SIZE, sizeof(minKeySize), &minKeySize) != GAP_CAUSE_SUCCESS) {
    Serial.println("[BLE-SEC] Key size error");
    return;
  }
  applyPasskeyToBondManager(initialPasskey);

  // 1A: 显式锁定默认首选 1M PHY，提升接收灵敏度与 2.4GHz Wi-Fi 共存抗扰能力
  uint8_t all_phys = GAP_PHYS_PREFER_ALL;
  uint8_t tx_phys = GAP_PHYS_PREFER_1M_BIT;
  uint8_t rx_phys = GAP_PHYS_PREFER_1M_BIT;
  le_set_gap_param(GAP_PARAM_DEFAULT_PHYS_PREFER, sizeof(all_phys), &all_phys);
  le_set_gap_param(GAP_PARAM_DEFAULT_TX_PHYS_PREFER, sizeof(tx_phys), &tx_phys);
  le_set_gap_param(GAP_PARAM_DEFAULT_RX_PHYS_PREFER, sizeof(rx_phys), &rx_phys);

  // BLEAdvert::updateAdvertParams() 会在 beginPeripheral() 内重置 GAP_PARAM_SLAVE_INIT_GATT_MTU_REQ=false，
  // 必须在 beginPeripheral() 之后显式重新开启从机主动 MTU 协商请求（最大 247B）。
  uint8_t slave_init_mtu_req = 1;
  le_set_gap_param(GAP_PARAM_SLAVE_INIT_GATT_MTU_REQ, sizeof(slave_init_mtu_req), &slave_init_mtu_req);

  // 1-OptB: 通过合法 SDK 接口将 GAP 状态消息导流至 appGapCallback 以采集诊断并执行协商
  le_gap_msg_info_way(false);
  le_register_app_cb(appGapCallback);
  uint8_t pairMode = GAP_PAIRING_MODE_PAIRABLE;
  if (gap_set_param(GAP_PARAM_BOND_PAIRING_MODE, sizeof(pairMode), &pairMode) != GAP_CAUSE_SUCCESS ||
      gap_set_pairable_mode() != GAP_CAUSE_SUCCESS)
    Serial.println("[BLE-SEC] Pair mode error");

  bleStarted = true;
  restoreBleCoex(true);
  Serial.print("[INFO] BLE UART service started (");
  Serial.print(ble_name);
  Serial.println(")");
}

void cancelBleScanPush() {
  bleScanPush.reset();
}

void blePushScanBegin(uint32_t seq, bool isSync) {
  uint8_t connId = 0;
  if (!isBleReadyToNotifySafe(connId)) return;
  char line[64];
  int n = snprintf(line, sizeof(line),
                   isSync ? "{\"t\":\"sync_begin\",\"seq\":%lu}" : "{\"t\":\"scan_begin\",\"seq\":%lu}",
                   (unsigned long)seq);
  if (n > 0 && (size_t)n < sizeof(line)) {
    bleSendLineCstr(line, (size_t)n, true, false);
  }
}

void blePushScanAbortedEnd(uint32_t seq, size_t keptCount, ScanOutcome outcome,
                           uint16_t doneBatches, uint16_t totalBatches, bool isSync) {
  uint8_t connId = 0;
  if (!isBleReadyToNotifySafe(connId)) return;
  char line[128];
  int n = snprintf(line, sizeof(line),
                   isSync
                     ? "{\"t\":\"sync_end\",\"n\":%lu,\"seq\":%lu,\"st\":\"%s\",\"done\":%u,\"tot\":%u,\"err\":1,\"kept\":1}"
                     : "{\"t\":\"scan_end\",\"n\":%lu,\"seq\":%lu,\"st\":\"%s\",\"done\":%u,\"tot\":%u,\"err\":1,\"kept\":1}",
                   (unsigned long)keptCount,
                   (unsigned long)seq,
                   scanOutcomeToWireStr(outcome),
                   (unsigned)doneBatches,
                   (unsigned)totalBatches);
  if (n > 0 && (size_t)n < sizeof(line)) {
    bleSendLineCstr(line, (size_t)n, true, false);
  }
}

void pumpBleScanPush() {
  if (!bleScanPush.active) return;
  uint8_t connId = 0;
  if (!isBleReadyToNotifySafe(connId)) {
    cancelBleScanPush();
    return;
  }
  unsigned long nowMs = millis();
  if (nowMs - bleScanPush.lastProgressAt > 8000) {
    Serial.println("[BLE] Aborted stalled scan result push.");
    cancelBleScanPush();
    return;
  }

  const uint8_t MAX_LINES_PER_TICK = 4;
  uint8_t sentCount = 0;
  while (sentCount < MAX_LINES_PER_TICK) {
    if (!hasBleTxCreditHeadroom(connId, 2, 0)) {
      break;
    }
    if (!bleScanPush.beginSent) {
      char beginBuf[64];
      int bn = snprintf(beginBuf, sizeof(beginBuf),
                        bleScanPush.isSync ? "{\"t\":\"sync_begin\",\"seq\":%lu}" : "{\"t\":\"scan_begin\",\"seq\":%lu}",
                        (unsigned long)bleScanPush.scanSeq);
      if (bn <= 0 || (size_t)bn >= sizeof(beginBuf) || !bleSendLineCstr(beginBuf, (size_t)bn, true, false)) {
        break;
      }
      bleScanPush.beginSent = true;
      bleScanPush.lastProgressAt = millis();
      sentCount++;
      continue;
    }

    if (bleScanPush.idx < bleScanPush.snap.size()) {
      const WiFiScanResult &ap = bleScanPush.snap[bleScanPush.idx];
      char escSsid[140];
      jsonEscapeTruncatedToBuf(ap.ssid, escSsid, sizeof(escSsid), 96, "...");
      char line[272];
      int n = snprintf(line, sizeof(line),
                       "{\"t\":\"ap\",\"seq\":%lu,\"i\":%lu,\"s\":\"%s\",\"b\":\"%s\",\"c\":%u,\"r\":%d%s}",
                       (unsigned long)bleScanPush.scanSeq,
                       (unsigned long)bleScanPush.idx,
                       escSsid,
                       ap.bssid_str,
                       (unsigned)ap.channel,
                       (int)ap.rssi,
                       ap.selected ? ",\"sel\":1" : "");
      if (n > 0 && (size_t)n < sizeof(line)) {
        if (!bleSendLineCstr(line, (size_t)n, true, false)) {
          break;
        }
      }
      bleScanPush.idx++;
      bleScanPush.lastProgressAt = millis();
      sentCount++;
    } else {
      char endLine[112];
      int n = snprintf(endLine, sizeof(endLine),
                       bleScanPush.isSync
                         ? "{\"t\":\"sync_end\",\"n\":%lu,\"seq\":%lu,\"st\":\"%s\",\"done\":%u,\"tot\":%u}"
                         : "{\"t\":\"scan_end\",\"n\":%lu,\"seq\":%lu,\"st\":\"%s\",\"done\":%u,\"tot\":%u}",
                       (unsigned long)bleScanPush.snap.size(),
                       (unsigned long)bleScanPush.scanSeq,
                       scanOutcomeToWireStr(bleScanPush.outcome),
                       (unsigned)bleScanPush.doneBatches,
                       (unsigned)bleScanPush.totalBatches);
      if (n > 0 && (size_t)n < sizeof(endLine)) {
        if (!bleSendLineCstr(endLine, (size_t)n, true, false)) {
          break;
        }
      }
      cancelBleScanPush();
      break;
    }
  }
}

void blePushScanResults(bool emitBegin, bool isSync) {
  uint8_t connId = 0;
  if (!isBleReadyToNotifySafe(connId)) {
    cancelBleScanPush();
    return;
  }
  if (shouldKeepActiveBleScanPush(bleScanPush.active, bleScanPush.isSync, isSync)) {
    pumpBleScanPush();
    return;
  }
  bleScanPush.reset();
  ScanMetaSnapshot meta;
  snapshotScanResultsWithMeta(bleScanPush.snap, meta);
  if (!meta.available) {
    bleSendLog("[ERROR] Scan table unavailable.");
    return;
  }
  bleScanPush.active = true;
  bleScanPush.emitBegin = emitBegin;
  bleScanPush.isSync = isSync;
  bleScanPush.beginSent = !emitBegin;
  bleScanPush.scanSeq = meta.scanSeq;
  bleScanPush.outcome = meta.outcome;
  bleScanPush.doneBatches = meta.doneBatches;
  bleScanPush.totalBatches = meta.totalBatches;
  bleScanPush.idx = 0;
  bleScanPush.lastProgressAt = millis();
  pumpBleScanPush();
}

void blePushStatus(bool critical) {
  uint8_t connId = 0;
  if (!isBleReadyToNotifySafe(connId)) return;
  unsigned long remSec = 0;
  unsigned long nowMs = millis();
  if (timedAttackEnabled && (nowMs - attackStartTime < attackDuration)) {
    remSec = (attackDuration - (nowMs - attackStartTime) + 999) / 1000;
  } else if (timedSniffEnabled && (nowMs - sniffStartTime < sniffDuration)) {
    remSec = (sniffDuration - (nowMs - sniffStartTime) + 999) / 1000;
  }
  bool deauthSniffSnap = false;
  bool sniffingSnap = false;
  SniffMode modeSnap = SNIFF_STOP;
  int chSnap = WIFI_CHANNEL;
  uint32_t stopEpochSnap = 0U;
  bool stopLatchedSnap = false;
  rtw_enter_critical(NULL, NULL);
  deauthSniffSnap = deauth_sniff_enabled;
  sniffingSnap = isSniffing;
  modeSnap = currentMode;
  chSnap = currentChannel;
  stopEpochSnap = safetyStopState.stopEpoch;
  stopLatchedSnap = safetyStopState.stopLatched;
  rtw_exit_critical(NULL, NULL);

  char line[256];
  int n = snprintf(line, sizeof(line),
                   "{\"t\":\"st\",\"atk\":%d,\"dis\":%d,\"bcn\":%d,\"prb\":%d,\"jam\":%d,\"snf\":%d,\"snfOn\":%d,\"sMode\":%d,\"hop\":%d,\"ch\":%d,\"ok\":%lu,\"fail\":%lu,\"rem\":%lu,\"ap\":%d,\"se\":%lu,\"lk\":%d,\"active\":%d}",
                   attack_enabled ? 1 : 0,
                   disassoc_enabled ? 1 : 0,
                   beacon_flood_enabled ? 1 : 0,
                   probe_flood_enabled ? 1 : 0,
                   signal_jam_enabled ? 1 : 0,
                   deauthSniffSnap ? 1 : 0,
                   sniffingSnap ? 1 : 0,
                   (int)modeSnap,
                   isHopping ? 1 : 0,
                   chSnap,
                   (unsigned long)tx_success_count,
                   (unsigned long)tx_fail_count,
                   remSec,
                   apEnabled ? 1 : 0,
                   (unsigned long)stopEpochSnap,
                   stopLatchedSnap ? 1 : 0,
                   isAnyRfActiveSafe() ? 1 : 0);
  if (n > 0 && (size_t)n < sizeof(line)) {
    bleSendLineCstr(line, (size_t)n, critical, !critical);
  }
}

void blePushStopAck(uint32_t rid, uint32_t stopEpoch, bool locked, bool active) {
  uint8_t connId = 0;
  if (!isBleReadyToNotifySafe(connId)) return;
  char line[96];
  int n = snprintf(line, sizeof(line),
                   "{\"t\":\"stop_ack\",\"rid\":%lu,\"epoch\":%lu,\"locked\":%d,\"active\":%d}",
                   (unsigned long)rid,
                   (unsigned long)stopEpoch,
                   locked ? 1 : 0,
                   active ? 1 : 0);
  if (n > 0 && (size_t)n < sizeof(line)) {
    bleSendLineCstr(line, (size_t)n, true, false, 1);
  }
}

void blePushInfo() {
  uint8_t connId = 0;
  if (!isBleReadyToNotifySafe(connId)) return;
  char cfgLine[224];
  int cn = snprintf(cfgLine, sizeof(cfgLine),
                    "{\"t\":\"cfg\",\"delay\":%lu,\"scan\":%lu,\"frames\":%lu,\"ch\":%d,\"sc\":%d,\"led\":%d,\"ap\":%d,\"prov\":%d,\"adminSet\":%d,\"ver\":\"%s\"}",
                    cycle_delay,
                    scan_time,
                    num_send_frames,
                    start_channel,
                    scan_between_cycles ? 1 : 0,
                    USE_LED ? 1 : 0,
                    apEnabled ? 1 : 0,
                    isDeviceProvisioned() ? 1 : 0,
                    isAdminPasswordSet() ? 1 : 0,
                    FIRMWARE_VERSION);
  if (cn > 0 && (size_t)cn < sizeof(cfgLine)) {
    bleSendLineCstr(cfgLine, (size_t)cn, true, false);
  }

  // WD-05: 彻底移除明文 "pass" 回显，仅推送 passSet/passVer 与 adminSet/adminVer 元数据
  char idLine[288];
  size_t idLen = formatBleIdentityJsonCstr(
      ap_ssid,
      isDeviceProvisioned(),
      configPassVer,
      isAdminPasswordSet(),
      configAdminVer,
      ble_name,
      idLine,
      sizeof(idLine));
  if (idLen > 0U) {
    bleSendLineCstr(idLine, idLen, true, false);
  }
}

void blePushConfigAck(const char *key, bool ok, const char *errMsg, bool apPending, uint32_t rid) {
  uint8_t connId = 0;
  if (!isBleReadyToNotifySafe(connId)) return;
  char ackLine[256];
  size_t ackLen = formatBleConfigAckJsonCstr(
      key,
      ok,
      configPassVer,
      configAdminVer,
      apPending,
      errMsg,
      ackLine,
      sizeof(ackLine), rid);
  if (ackLen > 0U) {
    bleSendLineCstr(ackLine, ackLen, true, false, 1);
  }
}

bool isStopCmdCstr(const char *s) {
  uint32_t dummyRid = 0U;
  bool dummyHasRid = false;
  return parseStopCommandCstr(s, dummyRid, dummyHasRid);
}

bool handleBleDisconnectSafetyLocked() {
  // Caller MUST hold rtw_enter_critical()
  cmdHead = cmdTail;
  bool untimedPromisc = (isSniffing && !timedSniffEnabled);
  bool needStop = safetyStopState.onBleDisconnected(untimedPromisc);
  if (needStop) {
    emergencyStopRequested = true;
    priorityStopPending = true;
    serialCmdHead = serialCmdTail;
    pendingWebScan.cancel();
    pendingApRestart = false;
  }
  return needStop;
}

bool hasQueuedStopInCmdRing() {
  bool found = false;
  rtw_enter_critical(NULL, NULL);
  if (priorityStopPending || safetyStopState.priorityStopPending) {
    found = true;
  } else {
    uint8_t idx = cmdTail;
    while (idx != cmdHead) {
      if (isStopCmdCstr(cmdRing[idx])) {
        found = true;
        break;
      }
      idx = (idx + 1) % CMD_RING_SIZE;
    }
  }
  rtw_exit_critical(NULL, NULL);
  return found;
}

bool consumePriorityStopIfPending() {
  uint32_t stopEpoch = 0U;
  uint32_t rid = 0U;
  bool hasRid = false;
  bool pending = false;
  rtw_enter_critical(NULL, NULL);
  if (safetyStopState.consumePendingStop(stopEpoch, hasRid, rid)) {
    priorityStopPending = false;
    pending = true;
  } else if (priorityStopPending) {
    priorityStopPending = false;
    stopEpoch = safetyStopState.stopEpoch;
    pending = true;
  }
  rtw_exit_critical(NULL, NULL);
  if (pending) {
    executeEmergencyStopNow(stopEpoch, hasRid, rid);
  }
  return pending;
}

void pollSerialInput() {
  while (Serial.available() > 0) {
    int raw = Serial.read();
    if (raw < 0) break;
    char c = (char)raw;
    if (c == '\0') continue;
    if (c == '\r' || c == '\n') {
      ScopedSecureZero wipe{serialRxBuf, sizeof(serialRxBuf)};
      if (serialRxOverflow) {
        serialRxOverflow = false;
        serialRxLen = 0;
        Serial.println("[ERROR] Serial line too long; discarded.");
        continue;
      }
      serialRxBuf[serialRxLen] = '\0';
      size_t start = 0;
      while (start < serialRxLen && (serialRxBuf[start] == ' ' || serialRxBuf[start] == '\t')) {
        start++;
      }
      size_t end = serialRxLen;
      while (end > start && (serialRxBuf[end - 1] == ' ' || serialRxBuf[end - 1] == '\t')) {
        end--;
      }
      serialRxBuf[end] = '\0';
      if (end > start) {
        const char *line = &serialRxBuf[start];
        uint32_t stopRid = 0U;
        bool hasStopRid = false;
        if (parseStopCommandCstr(line, stopRid, hasStopRid)) {
          Serial.print("> ");
          Serial.println(line);
          // WD-03: 跨通道全局急停，原子递增代次、锁存并同时清空串口与 BLE 双队列
          triggerGlobalEmergencyStop(CTRL_CH_SERIAL, hasStopRid, stopRid);
        } else {
          bool pushed = false;
          rtw_enter_critical(NULL, NULL);
          uint8_t next = (serialCmdHead + 1) % SERIAL_CMD_QUEUE_SIZE;
          if (next != serialCmdTail) {
            boundedStrCopy(serialCmdQueue[serialCmdHead], sizeof(serialCmdQueue[0]), line);
            serialCmdEpoch[serialCmdHead] = safetyStopState.stopEpoch;
            serialCmdHead = next;
            pushed = true;
          }
          rtw_exit_critical(NULL, NULL);
          if (pushed) {
            char safeEcho[BLE_BUF_SIZE];
            redactSensitiveCommandCstr(line, safeEcho, sizeof(safeEcho));
            Serial.print("> ");
            Serial.println(safeEcho);
          } else {
            Serial.println("[WARN] Serial command queue full; dropped command.");
          }
        }
      }
      serialRxLen = 0;
    } else if (!serialRxOverflow) {
      if (serialRxLen + 1 < sizeof(serialRxBuf)) {
        serialRxBuf[serialRxLen++] = c;
      } else {
        serialRxOverflow = true;
      }
    }
  }
}
