/*
 * config.cpp — PersistConfig, Flash R/W, global constants & user settings
 * Part of WiFi-Deck multi-file refactor.
 */
#include "config.h"
#include "utils.h"

extern "C" {
#include "flash_api.h"
#include "osdep_service.h"
}

//==========================
// Global Configuration Variable Definitions
//==========================
char ap_ssid[33]  = DEFAULT_WIFI_SSID;
char ap_pass[65]  = "";
char ble_name[27] = DEFAULT_BLE_NAME;

bool USE_LED = true;
bool apEnabled = false;
volatile bool softApActive = false;
bool pendingApRestart = false;
unsigned long pendingApRestartAt = 0;
uint32_t pendingApRestartEpoch = 0;
ApCredentialState apCredentials;

bool configProvisioned = false;
uint32_t configPassVer = 0;
bool configAdminSet = false;
uint32_t configAdminVer = 0;
uint8_t configAdminSalt[ADMIN_SALT_LEN] = {0};
uint8_t configAdminHash[ADMIN_HASH_LEN] = {0};
bool configFirstBondDone = false;
bool configBootPasskeySet = false;
uint32_t configBootPasskey = 0UL;
FlashLoadStatus configLoadStatus = FLASH_LOAD_BLANK_UNPROVISIONED;
DualSlotFlashStore configFlashStore;

// Attack parameters
unsigned long last_cycle     = 0;
unsigned long cycle_delay    = 2000;
unsigned long scan_time      = 5000;
unsigned long num_send_frames = 3;
int start_channel            = 1;
bool scan_between_cycles     = false;

uint8_t dst_mac[6]  = {0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF};

// Timed Attack & Timed Sniff
bool timedAttackEnabled      = false;
unsigned long attackStartTime = 0;
unsigned long attackDuration  = 10000;

bool timedSniffEnabled       = false;
unsigned long sniffStartTime  = 0;
unsigned long sniffDuration   = 15000;

int single_ap_index = 0;

// Rotating sequence number counter (must be nonzero; real APs increment)
uint16_t seq_num_counter = 1;

//==========================
// AmebaD Direct flash_api.h Storage Backend (WD-09)
//==========================
static flash_t gConfigFlashObj;

static bool isAllowedConfigReadOrEraseAddr(uint32_t addr) {
  return (addr == FLASH_CFG_SLOT_A_ADDR ||
          addr == FLASH_CFG_SLOT_B_ADDR ||
          addr == FLASH_CFG_LEGACY_ADDR);
}

static bool isAllowedConfigWriteAddr(uint32_t addr) {
  return (addr == FLASH_CFG_SLOT_A_ADDR || addr == FLASH_CFG_SLOT_B_ADDR);
}

static bool amebaFlashRead(void *ctx, uint32_t addr, uint8_t *buf, size_t len) {
  (void)ctx;
  if (!buf || len == 0 || len > FLASH_CFG_SECTOR_SIZE || !isAllowedConfigReadOrEraseAddr(addr)) {
    return false;
  }
  return flash_stream_read(&gConfigFlashObj, addr, (uint32_t)len, buf) == 1;
}

static bool amebaFlashEraseSector(void *ctx, uint32_t addr) {
  (void)ctx;
  if (!isAllowedConfigReadOrEraseAddr(addr)) {
    return false;
  }
  feedWatchdog();
  flash_erase_sector(&gConfigFlashObj, addr);
  feedWatchdog();

  // Verify the record footprint in the erased sector actually reads back as 0xFF
  uint8_t verifyBlank[sizeof(PersistSlotV6)];
  if (flash_stream_read(&gConfigFlashObj, addr, (uint32_t)sizeof(verifyBlank), verifyBlank) != 1) {
    return false;
  }
  for (size_t i = 0; i < sizeof(verifyBlank); i++) {
    if (verifyBlank[i] != 0xFFU) {
      return false;
    }
  }
  return true;
}

static bool amebaFlashWrite(void *ctx, uint32_t addr, const uint8_t *buf, size_t len) {
  (void)ctx;
  if (!buf || len == 0 || len > sizeof(PersistSlotV6) || !isAllowedConfigWriteAddr(addr)) {
    return false;
  }
  uint8_t writeCopy[sizeof(PersistSlotV6)];
  memcpy(writeCopy, buf, len);
  feedWatchdog();
  int rc = flash_stream_write(&gConfigFlashObj, addr, (uint32_t)len, writeCopy);
  feedWatchdog();
  secureZeroMemory(writeCopy, sizeof(writeCopy));
  return rc == 1;
}

static FlashStorageOps makeAmebaFlashOps() {
  FlashStorageOps ops;
  ops.read = amebaFlashRead;
  ops.eraseSector = amebaFlashEraseSector;
  ops.write = amebaFlashWrite;
  ops.ctx = nullptr;
  return ops;
}

static void applyPersistDataToRuntime(const PersistConfigData &data) {
  boundedStrCopy(ap_ssid, sizeof(ap_ssid), data.ap_ssid);
  boundedStrCopy(ap_pass, sizeof(ap_pass), data.ap_pass);
  boundedStrCopy(ble_name, sizeof(ble_name), data.ble_name);
  cycle_delay = data.cycle_delay;
  scan_time = data.scan_time;
  num_send_frames = data.num_send_frames;
  start_channel = data.start_channel;
  scan_between_cycles = (data.scan_between_cycles == 1U);
  USE_LED = (data.use_led == 1U);
  configPassVer = data.pass_ver;
  configProvisioned = ((data.flags & CFG_FLAG_PROVISIONED) != 0UL) &&
                      isValidCustomApPasswordCstr(ap_pass);
  if (!configProvisioned) {
    ap_pass[0] = '\0';
  }
  configAdminVer = data.admin_ver;
  configAdminSet = ((data.flags & CFG_FLAG_ADMIN_SET) != 0UL);
  if (configAdminSet) {
    memcpy(configAdminSalt, data.admin_salt, sizeof(configAdminSalt));
    memcpy(configAdminHash, data.admin_hash, sizeof(configAdminHash));
  } else {
    memset(configAdminSalt, 0, sizeof(configAdminSalt));
    memset(configAdminHash, 0, sizeof(configAdminHash));
  }
  configFirstBondDone = ((data.flags & CFG_FLAG_FIRST_BOND_DONE) != 0UL);
  if (!configProvisioned && !configFirstBondDone &&
      ((data.flags & CFG_FLAG_BOOT_PASSKEY_SET) != 0UL) &&
      isValidSixDigitPasskey(data.boot_passkey)) {
    configBootPasskeySet = true;
    configBootPasskey = data.boot_passkey;
  } else {
    configBootPasskeySet = false;
    configBootPasskey = 0UL;
  }
}

static void collectRuntimeToPersistData(PersistConfigData &out) {
  out.initSafeDefaults();
  boundedStrCopy(out.ap_ssid, sizeof(out.ap_ssid), ap_ssid);
  out.flags = 0UL;
  if (configProvisioned && isValidCustomApPasswordCstr(ap_pass)) {
    boundedStrCopy(out.ap_pass, sizeof(out.ap_pass), ap_pass);
    out.flags |= CFG_FLAG_PROVISIONED;
  } else {
    out.ap_pass[0] = '\0';
  }
  if (configAdminSet) {
    out.flags |= CFG_FLAG_ADMIN_SET;
    memcpy(out.admin_salt, configAdminSalt, sizeof(out.admin_salt));
    memcpy(out.admin_hash, configAdminHash, sizeof(out.admin_hash));
  }
  if (configFirstBondDone) {
    out.flags |= CFG_FLAG_FIRST_BOND_DONE;
  }
  if (!configProvisioned && !configFirstBondDone &&
      configBootPasskeySet && isValidSixDigitPasskey(configBootPasskey)) {
    out.flags |= CFG_FLAG_BOOT_PASSKEY_SET;
    out.boot_passkey = configBootPasskey;
  } else {
    out.boot_passkey = 0UL;
  }
  boundedStrCopy(out.ble_name, sizeof(out.ble_name), ble_name);
  out.cycle_delay = (uint32_t)cycle_delay;
  out.scan_time = (uint32_t)scan_time;
  out.num_send_frames = (uint32_t)num_send_frames;
  out.start_channel = (int32_t)start_channel;
  out.scan_between_cycles = scan_between_cycles ? 1U : 0U;
  out.use_led = USE_LED ? 1U : 0U;
  out.pass_ver = configPassVer;
  out.admin_ver = configAdminVer;
}

//==========================
// Hardware RNG & Admin Password Hashing (WD-01 / WD-02)
//==========================
void generateHardwareRandomBytes(uint8_t *dst, size_t len) {
  if (!dst || len == 0U) return;
  rtw_get_random_bytes(dst, (u32)len);
}

uint32_t generateHardwareRandomPasskey() {
  for (uint8_t tries = 0; tries < 16U; tries++) {
    uint32_t rawWord = 0UL;
    generateHardwareRandomBytes(reinterpret_cast<uint8_t *>(&rawWord), sizeof(rawWord));
    uint32_t pin = 0UL;
    if (tryMapRandomU32ToPasskey(rawWord, pin)) {
      return pin;
    }
  }
  uint32_t fallbackWord = 0UL;
  generateHardwareRandomBytes(reinterpret_cast<uint8_t *>(&fallbackWord), sizeof(fallbackWord));
  return 100000UL + (fallbackWord % 900000UL);
}

bool isAdminPasswordSet() {
  return configAdminSet;
}

void clearAdminPasswordRuntime() {
  configAdminSet = false;
  memset(configAdminSalt, 0, sizeof(configAdminSalt));
  memset(configAdminHash, 0, sizeof(configAdminHash));
}

bool setAdminPasswordFromPlaintext(const char *plainPass) {
  if (!isValidCustomApPasswordCstr(plainPass)) {
    return false;
  }
  uint8_t salt[ADMIN_SALT_LEN];
  uint8_t hash[ADMIN_HASH_LEN];
  generateHardwareRandomBytes(salt, sizeof(salt));
  bool allZero = true;
  for (size_t i = 0; i < sizeof(salt); i++) {
    if (salt[i] != 0U) { allZero = false; break; }
  }
  if (allZero) salt[0] = 0xA5U;

  size_t passLen = boundedStrLen(plainPass, 64U);
  feedWatchdog();
  deriveAdminPassHash(salt, plainPass, passLen, hash);
  feedWatchdog();

  memcpy(configAdminSalt, salt, sizeof(configAdminSalt));
  memcpy(configAdminHash, hash, sizeof(configAdminHash));
  configAdminSet = true;
  configAdminVer++;
  if (configAdminVer == 0U) configAdminVer = 1U;
  secureZeroMemory(salt, sizeof(salt));
  secureZeroMemory(hash, sizeof(hash));
  return true;
}

bool verifyWebAdminPassword(const char *candidate) {
  if (!candidate || !isDeviceProvisioned()) {
    return false;
  }
  size_t candLen = boundedStrLen(candidate, 65U);
  if (candLen < 8U || candLen > 63U || isPublicDefaultApPasswordCstr(candidate)) {
    return false;
  }
  if (configAdminSet) {
    feedWatchdog();
    bool ok = verifyAdminPassHash(configAdminSalt, configAdminHash, candidate, candLen);
    feedWatchdog();
    return ok;
  }
  // Until a dedicated admin_pass is configured, allow login with the user's custom (non-default) AP password.
  return constantTimeStrEquals(candidate, 64U, ap_pass, sizeof(ap_pass));
}

//==========================
// Runtime Helpers & Flash Load / Save (WD-09)
//==========================
bool isDeviceProvisioned() {
  return configProvisioned && isValidCustomApPasswordCstr(ap_pass);
}

bool isFirstBleBondCompleted() {
  return configFirstBondDone;
}

void clearPersistedBootPasskeyRuntime() {
  configBootPasskeySet = false;
  configBootPasskey = 0UL;
}

bool ensurePersistedFirstBootPasskey(uint32_t &passkeyOut) {
  if (isDeviceProvisioned() || configFirstBondDone) {
    passkeyOut = 0UL;
    return false;
  }
  if (configBootPasskeySet && isValidSixDigitPasskey(configBootPasskey)) {
    passkeyOut = configBootPasskey;
    return true;
  }
  uint32_t generated = generateHardwareRandomPasskey();
  if (configFlashStore.recoveryReadOnly || configFlashStore.commitUnknown) {
    passkeyOut = generated;
    Serial.println("[WARN] Storage unresolved; first-boot passkey is RAM-only. Retry recovery on reboot.");
    return false;
  }
  RuntimeConfigSnapshot prev;
  captureRuntimeConfig(prev);
  configBootPasskey = generated;
  configBootPasskeySet = true;
  FlashSaveResult saveRes = FLASH_SAVE_OK;
  bool persisted = saveConfigToFlash(&saveRes);
  if (!persisted) {
    restoreRuntimeConfig(prev);
    Serial.print("[WARN] Failed to persist first-boot BLE passkey to Flash (");
    Serial.print(flashSaveResultToStr(saveRes));
    Serial.println("); using volatile passkey.");
  }
  secureZeroMemory(&prev, sizeof(prev));
  passkeyOut = generated;
  return persisted;
}

static bool bondSavePending = false;
static uint32_t lastBondSave = 0;

void retryFirstBondSave() {
  if (bondRetryDue(bondSavePending, configFlashStore.recoveryReadOnly, millis(), lastBondSave))
    markFirstBleBondCompletedAndPersist();
}

bool markFirstBleBondCompletedAndPersist() {
  if (!bondSavePending && configFirstBondDone && !configBootPasskeySet && configBootPasskey == 0UL) {
    return true;
  }
  configFirstBondDone = true;
  configBootPasskeySet = false;
  configBootPasskey = 0UL;
  FlashSaveResult saveRes = FLASH_SAVE_OK;
  bool ok = saveConfigToFlash(&saveRes);
  if (!ok && !bondSavePending) Serial.println("[WARN] First bond RAM-only; locked");
  bondSavePending = !ok && !configFlashStore.recoveryReadOnly;
  lastBondSave = millis();
  return ok;
}

bool resetUnprovisionedFirstBondAndPersistNewPasskey(uint32_t &passkeyOut) {
  uint32_t generated = generateHardwareRandomPasskey();
  bondSavePending = false;
  configFirstBondDone = false;
  configBootPasskey = generated;
  configBootPasskeySet = true;
  FlashSaveResult saveRes = FLASH_SAVE_OK;
  bool ok = saveConfigToFlash(&saveRes);
  if (!ok) {
    configBootPasskeySet = false;
    configBootPasskey = 0UL;
    Serial.print("[WARN] Failed to persist rotated first-boot passkey to Flash (");
    Serial.print(flashSaveResultToStr(saveRes));
    Serial.println("); using volatile passkey.");
  }
  passkeyOut = generated;
  return ok;
}

void captureRuntimeConfig(RuntimeConfigSnapshot &snap) {
  boundedStrCopy(snap.ap_ssid, sizeof(snap.ap_ssid), ap_ssid);
  boundedStrCopy(snap.ap_pass, sizeof(snap.ap_pass), ap_pass);
  boundedStrCopy(snap.ble_name, sizeof(snap.ble_name), ble_name);
  snap.cycle_delay = cycle_delay;
  snap.scan_time = scan_time;
  snap.num_send_frames = num_send_frames;
  snap.start_channel = start_channel;
  snap.scan_between_cycles = scan_between_cycles;
  snap.use_led = USE_LED;
  snap.provisioned = configProvisioned;
  snap.pass_ver = configPassVer;
  snap.admin_set = configAdminSet;
  snap.admin_ver = configAdminVer;
  memcpy(snap.admin_salt, configAdminSalt, sizeof(snap.admin_salt));
  memcpy(snap.admin_hash, configAdminHash, sizeof(snap.admin_hash));
  snap.first_bond_done = configFirstBondDone;
  snap.boot_passkey_set = configBootPasskeySet;
  snap.boot_passkey = configBootPasskey;
}

void restoreRuntimeConfig(const RuntimeConfigSnapshot &snap) {
  boundedStrCopy(ap_ssid, sizeof(ap_ssid), snap.ap_ssid);
  boundedStrCopy(ap_pass, sizeof(ap_pass), snap.ap_pass);
  boundedStrCopy(ble_name, sizeof(ble_name), snap.ble_name);
  cycle_delay = snap.cycle_delay;
  scan_time = snap.scan_time;
  num_send_frames = snap.num_send_frames;
  start_channel = snap.start_channel;
  scan_between_cycles = snap.scan_between_cycles;
  USE_LED = snap.use_led;
  configProvisioned = snap.provisioned;
  configPassVer = snap.pass_ver;
  configAdminSet = snap.admin_set;
  configAdminVer = snap.admin_ver;
  memcpy(configAdminSalt, snap.admin_salt, sizeof(configAdminSalt));
  memcpy(configAdminHash, snap.admin_hash, sizeof(configAdminHash));
  configFirstBondDone = snap.first_bond_done;
  configBootPasskeySet = snap.boot_passkey_set;
  configBootPasskey = snap.boot_passkey;
  if (!USE_LED) {
    digitalWrite(LED_R, LOW);
    digitalWrite(LED_G, LOW);
    digitalWrite(LED_B, LOW);
  }
}

FlashLoadStatus loadConfigFromFlash() {
  PersistConfigData loaded;
  FlashStorageOps ops = makeAmebaFlashOps();
  configLoadStatus = configFlashStore.load(ops, loaded);
  applyPersistDataToRuntime(loaded);
  apCredentials.committed(configPassVer, isDeviceProvisioned());
  secureZeroMemory(&loaded, sizeof(loaded));

  const char *slotLabel = (configFlashStore.activeSlot == 0) ? "A" :
                          ((configFlashStore.activeSlot == 1) ? "B" : "NONE");
  char msg[192];
  snprintf(msg, sizeof(msg),
           "[CFG] Flash load status=%s slot=%s gen=%lu prov=%d bonded=%d SSID='%s' BLE='%s'",
           flashLoadStatusToStr(configLoadStatus),
           slotLabel,
           (unsigned long)configFlashStore.activeGen,
           isDeviceProvisioned() ? 1 : 0,
           configFirstBondDone ? 1 : 0,
           ap_ssid,
           ble_name);
  Serial.println(msg);

  if (configLoadStatus == FLASH_LOAD_OK_RECOVERED_SINGLE) {
    Serial.println("[CFG] Recovered cleanly from valid partner slot after interrupted Flash write.");
  } else if (configLoadStatus == FLASH_LOAD_MIGRATED_PROVISIONED) {
    Serial.println("[CFG] Migrated legacy WDK3 (0x00100000) custom config to dual-slot V4 (0x001F0000).");
    if (!configFlashStore.legacyCleanupOk) {
      Serial.println("[WARN] Legacy WDK3 sector cleanup failed; new V4 slot is active.");
    }
  } else if (configLoadStatus == FLASH_LOAD_MIGRATED_NEEDS_PROVISIONING) {
    Serial.println("[CFG] Migrated legacy WDK3 non-secret settings; public default password rejected -> SAFE UNPROVISIONED MODE.");
    if (!configFlashStore.legacyCleanupOk) {
      Serial.println("[WARN] Legacy WDK3 sector cleanup failed; new V4 slot is active.");
    }
  } else if (configLoadStatus == FLASH_LOAD_DUAL_CORRUPT_RECOVERY) {
    Serial.println("[ERROR] Both Flash config slots (0x001F0000 / 0x001F1000) are corrupted! Entering SAFE RECOVERY MODE (no default weak AP).");
  } else if (configLoadStatus == FLASH_LOAD_LEGACY_CORRUPT_RECOVERY) {
    Serial.println("[ERROR] Legacy Flash config (0x00100000) is corrupted! Entering SAFE RECOVERY MODE.");
  } else if (configLoadStatus == FLASH_LOAD_MIGRATION_COMMIT_FAILED) {
    Serial.println("[ERROR] Legacy WDK3 migration commit/verify failed! Legacy sector preserved; entering SAFE RECOVERY MODE.");
  } else if (configLoadStatus == FLASH_LOAD_IO_ERROR) {
    Serial.println("[ERROR] Flash I/O read failure! Entering SAFE RECOVERY MODE.");
  } else if (configLoadStatus == FLASH_LOAD_BLANK_UNPROVISIONED) {
    Serial.println("[CFG] Blank Flash detected (first boot). Entering SAFE UNPROVISIONED MODE.");
  }

  return configLoadStatus;
}

bool saveConfigToFlash(FlashSaveResult *resultOut, bool explicitReset) {
  PersistConfigData payload;
  collectRuntimeToPersistData(payload);

  FlashStorageOps ops = makeAmebaFlashOps();
  const bool recovering = explicitReset && configFlashStore.recoveryReadOnly;
  FlashSaveResult res = recovering ? configFlashStore.forceRecoverReset(ops, payload)
                                   : configFlashStore.save(ops, payload, false);
  if (recovering && res == FLASH_SAVE_OK && !configFlashStore.legacyCleanupOk) {
    Serial.println("[WARN] Reset verified; legacy sector cleanup incomplete.");
  }
  secureZeroMemory(&payload, sizeof(payload));
  if (!recovering && res == FLASH_SAVE_COMMIT_UNKNOWN) {
    // One bounded attempt to reinstate the previous verified record before replying.
    res = configFlashStore.compensateUnknown(ops);
  }
  if (resultOut) {
    *resultOut = res;
  }

  if (res == FLASH_SAVE_OK || res == FLASH_SAVE_UNCHANGED) {
    bondSavePending = false;
    apCredentials.committed(configPassVer, isDeviceProvisioned());
  }
  if (res == FLASH_SAVE_UNCHANGED) {
    Serial.println("[CFG] Flash config unchanged, skip erase/write.");
    return true;
  }
  if (res == FLASH_SAVE_OK) {
    const char *slotLabel = (configFlashStore.activeSlot == 0) ? "A(0x001F0000)" : "B(0x001F1000)";
    char msg[128];
    snprintf(msg, sizeof(msg),
             "[CFG] Atomic Flash commit OK -> Slot %s gen=%lu prov=%d",
             slotLabel,
             (unsigned long)configFlashStore.activeGen,
             isDeviceProvisioned() ? 1 : 0);
    Serial.println(msg);
    return true;
  }

  char errBuf[128];
  snprintf(errBuf, sizeof(errBuf),
           "[ERROR] Flash save not confirmed (%s).",
           flashSaveResultToStr(res));
  Serial.println(errBuf);
  return false;
}

//==========================
// Config Validation Helpers
//==========================
bool parseStrictLong(const String &s, long &out) {
  if (s.length() == 0) return false;
  return parseStrictLongCstr(s.c_str(), out);
}

bool validateConfigSetting(const String &key, const String &rawValue, String &errMsg) {
  String value = rawValue;
  value.trim();
  long num = 0;
  if (key.equalsIgnoreCase("cycle_delay")) {
    if (!parseStrictLong(value, num) || num < 100 || num > 60000) {
      errMsg = "cycle_delay must be 100..60000 ms";
      return false;
    }
  } else if (key.equalsIgnoreCase("scan_time")) {
    if (!parseStrictLong(value, num) || num < 500 || num > 30000) {
      errMsg = "scan_time must be 500..30000 ms";
      return false;
    }
  } else if (key.equalsIgnoreCase("num_frames")) {
    if (!parseStrictLong(value, num) || num < 1 || num > 100) {
      errMsg = "num_frames must be 1..100";
      return false;
    }
  } else if (key.equalsIgnoreCase("start_channel")) {
    if (!parseStrictLong(value, num) || !(num == 1 || (num >= 36 && num <= 165))) {
      errMsg = "start_channel must be 1 or 36..165";
      return false;
    }
  } else if (key.equalsIgnoreCase("ap_ssid")) {
    if (rawValue.length() < 1 || rawValue.length() > 32) {
      errMsg = "AP SSID must be 1..32 bytes";
      return false;
    }
  } else if (key.equalsIgnoreCase("ap_pass")) {
    if (rawValue.length() < 8 || rawValue.length() > 63) {
      errMsg = "AP password must be 8..63 chars (WPA2)";
      return false;
    }
    if (isPublicDefaultApPasswordCstr(rawValue.c_str())) {
      errMsg = "AP password cannot be the public default '12345678'";
      return false;
    }
  } else if (key.equalsIgnoreCase("admin_pass")) {
    if (rawValue.length() < 8 || rawValue.length() > 63) {
      errMsg = "WebUI admin password must be 8..63 chars";
      return false;
    }
    if (isPublicDefaultApPasswordCstr(rawValue.c_str())) {
      errMsg = "WebUI admin password cannot be the public default '12345678'";
      return false;
    }
  } else if (key.equalsIgnoreCase("ble_name")) {
    if (rawValue.length() < 1 || rawValue.length() > 26) {
      errMsg = "BLE name must be 1..26 bytes";
      return false;
    }
  } else if (key.equalsIgnoreCase("scan_cycles") || key.equalsIgnoreCase("led")) {
    if (!value.equalsIgnoreCase("on") && !value.equalsIgnoreCase("off")) {
      errMsg = key + " must be on or off";
      return false;
    }
  }
  return true;
}

bool applyConfigSetting(const String &key, const String &rawValue, bool &apChanged) {
  String value = rawValue;
  value.trim();
  long num = 0;
  if (key.equalsIgnoreCase("cycle_delay")) {
    parseStrictLong(value, num);
    cycle_delay = (unsigned long)num;
    return true;
  } else if (key.equalsIgnoreCase("scan_time")) {
    parseStrictLong(value, num);
    scan_time = (unsigned long)num;
    return true;
  } else if (key.equalsIgnoreCase("num_frames")) {
    parseStrictLong(value, num);
    num_send_frames = (unsigned long)num;
    return true;
  } else if (key.equalsIgnoreCase("start_channel")) {
    parseStrictLong(value, num);
    start_channel = (int)num;
    return true;
  } else if (key.equalsIgnoreCase("scan_cycles")) {
    scan_between_cycles = value.equalsIgnoreCase("on");
    return true;
  } else if (key.equalsIgnoreCase("led")) {
    USE_LED = value.equalsIgnoreCase("on");
    if (!USE_LED) {
      digitalWrite(LED_R, LOW);
      digitalWrite(LED_G, LOW);
      digitalWrite(LED_B, LOW);
    }
    return true;
  } else if (key.equalsIgnoreCase("ap_ssid")) {
    if (String(ap_ssid) != rawValue) {
      boundedStrCopy(ap_ssid, sizeof(ap_ssid), rawValue.c_str());
      apChanged = true;
    }
    Serial.println("[CFG] AP SSID updated to: " + String(ap_ssid));
    return true;
  } else if (key.equalsIgnoreCase("ap_pass")) {
    bool wasProvisioned = isDeviceProvisioned();
    bool passDiff = !constantTimeStrEquals(ap_pass, sizeof(ap_pass), rawValue.c_str(), 64U);
    if (passDiff || !wasProvisioned) {
      boundedStrCopy(ap_pass, sizeof(ap_pass), rawValue.c_str());
      configProvisioned = isValidCustomApPasswordCstr(ap_pass);
      if (configProvisioned) {
        clearPersistedBootPasskeyRuntime();
      }
      configPassVer++;
      if (configPassVer == 0U) configPassVer = 1U;
      apChanged = true;
    }
    Serial.println("[CFG] AP password updated.");
    return true;
  } else if (key.equalsIgnoreCase("admin_pass")) {
    if (!setAdminPasswordFromPlaintext(rawValue.c_str())) {
      return false;
    }
    Serial.println("[CFG] WebUI admin password hash updated (plaintext not stored).");
    return true;
  } else if (key.equalsIgnoreCase("ble_name")) {
    boundedStrCopy(ble_name, sizeof(ble_name), rawValue.c_str());
    Serial.println("[CFG] BLE name queued for commit: " + String(ble_name));
    return true;
  }
  return false;
}
