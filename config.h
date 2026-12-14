/*
 * config.h — PersistConfig, Flash R/W, global constants & user settings
 * Part of WiFi-Deck multi-file refactor.
 */
#pragma once

#include <Arduino.h>
#include <cstddef>
#include <cstring>
#include <errno.h>
#include "core_logic.h"

//==========================
// Firmware Version & Defaults
//==========================
#define FIRMWARE_VERSION  "3.0.0"
#define DEFAULT_WIFI_SSID "WiFi-Deck"
#define DEFAULT_WIFI_PASS "12345678"
#define DEFAULT_BLE_NAME  "WiFi-Deck"
#define WIFI_CHANNEL      1

//==========================
// Runtime Snapshot for Atomic Config Rollback (WD-09)
//==========================
struct RuntimeConfigSnapshot {
  char ap_ssid[33];
  char ap_pass[65];
  char ble_name[27];
  unsigned long cycle_delay;
  unsigned long scan_time;
  unsigned long num_send_frames;
  int start_channel;
  bool scan_between_cycles;
  bool use_led;
  bool provisioned;
  uint32_t pass_ver;
  bool admin_set;
  uint32_t admin_ver;
  uint8_t admin_salt[ADMIN_SALT_LEN];
  uint8_t admin_hash[ADMIN_HASH_LEN];
  bool first_bond_done;
  bool boot_passkey_set;
  uint32_t boot_passkey;
};

//==========================
// Global Configuration Variables (extern)
//==========================
extern char ap_ssid[33];
extern char ap_pass[65];
extern char ble_name[27];

extern bool USE_LED;
extern bool apEnabled;
extern volatile bool softApActive;
extern bool pendingApRestart;
extern unsigned long pendingApRestartAt;
extern uint32_t pendingApRestartEpoch;
extern ApCredentialState apCredentials;
void retireObsoleteAp();

extern bool configProvisioned;
extern uint32_t configPassVer;
extern bool configAdminSet;
extern uint32_t configAdminVer;
extern uint8_t configAdminSalt[ADMIN_SALT_LEN];
extern uint8_t configAdminHash[ADMIN_HASH_LEN];
extern bool configFirstBondDone;
extern bool configBootPasskeySet;
extern uint32_t configBootPasskey;
extern FlashLoadStatus configLoadStatus;
extern DualSlotFlashStore configFlashStore;

// Attack parameters
extern unsigned long last_cycle;
extern unsigned long cycle_delay;
extern unsigned long scan_time;
extern unsigned long num_send_frames;
extern int start_channel;
extern bool scan_between_cycles;

extern uint8_t dst_mac[6];

// Timed Attack & Timed Sniff
extern bool timedAttackEnabled;
extern unsigned long attackStartTime;
extern unsigned long attackDuration;
extern bool timedSniffEnabled;
extern unsigned long sniffStartTime;
extern unsigned long sniffDuration;

extern int single_ap_index;

// Rotating sequence number counter
extern uint16_t seq_num_counter;

//==========================
// Function Prototypes
//==========================
bool isDeviceProvisioned();
bool isAdminPasswordSet();
bool isFirstBleBondCompleted();
void clearPersistedBootPasskeyRuntime();
bool ensurePersistedFirstBootPasskey(uint32_t &passkeyOut);
bool markFirstBleBondCompletedAndPersist();
void retryFirstBondSave();
bool resetUnprovisionedFirstBondAndPersistNewPasskey(uint32_t &passkeyOut);
void generateHardwareRandomBytes(uint8_t *dst, size_t len);
uint32_t generateHardwareRandomPasskey();
bool setAdminPasswordFromPlaintext(const char *plainPass);
bool verifyWebAdminPassword(const char *candidate);
void clearAdminPasswordRuntime();
void captureRuntimeConfig(RuntimeConfigSnapshot &snap);
void restoreRuntimeConfig(const RuntimeConfigSnapshot &snap);
FlashLoadStatus loadConfigFromFlash();
bool saveConfigToFlash(FlashSaveResult *resultOut = nullptr, bool explicitReset = false);
bool parseStrictLong(const String &s, long &out);
bool validateConfigSetting(const String &key, const String &rawValue, String &errMsg);
bool applyConfigSetting(const String &key, const String &rawValue, bool &apChanged);
