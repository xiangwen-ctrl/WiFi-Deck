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
#define FIRMWARE_VERSION  "2.3.0"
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
extern bool pendingApShutdown;
extern unsigned long pendingApShutdownAt;

extern bool configProvisioned;
extern uint32_t configPassVer;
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
void captureRuntimeConfig(RuntimeConfigSnapshot &snap);
void restoreRuntimeConfig(const RuntimeConfigSnapshot &snap);
FlashLoadStatus loadConfigFromFlash();
bool saveConfigToFlash(FlashSaveResult *resultOut = nullptr);
bool parseStrictLong(const String &s, long &out);
bool validateConfigSetting(const String &key, const String &rawValue, String &errMsg);
bool applyConfigSetting(const String &key, const String &rawValue, bool &apChanged);
