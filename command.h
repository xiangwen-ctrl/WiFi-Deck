/*
 * command.h — Unified command parser & dispatcher for Serial CLI, BLE NUS, and WebUI HTTP API
 * Part of WiFi-Deck multi-file refactor.
 */
#pragma once

#include <Arduino.h>
#include "core_logic.h"
#include "sniff.h"

// Parse 'sniff_time <duration_ms> [all|beacon|probe|deauth|eapol|pwnagotchi]'
bool parseSniffTimeCmd(const String &command, unsigned long &durOut, SniffMode &modeOut, String &errMsg);

// Global emergency stop & latch helpers (WD-03, WD-04, A-02; stack-safe / critical-section protected)
uint32_t triggerGlobalEmergencyStop(ControlChannel source, bool hasRid = false, uint32_t rid = 0);
void executeEmergencyStopNow(uint32_t stopEpoch, bool hasRid = false, uint32_t rid = 0);
void getStopLatchSnapshotSafe(uint32_t &epochOut, bool &latchedOut);
bool isAnyRfActiveSafe();
void refreshRfOwnerIfIdle();

// Unified command execution entry point.
// - errOut: optional human-readable error message output (used by HTTP API)
// - fromHttp: true when invoked from WebUI HTTP API (enforces Decision B: rejects 'ap off')
// - source: originating control channel (inferred from fromHttp when CTRL_CH_NONE)
bool executeCommand(String command, String *errOut = nullptr, bool fromHttp = false, ControlChannel source = CTRL_CH_NONE);

// Convenience wrapper for Serial / BLE command queues
void handleCommand(String command, ControlChannel source = CTRL_CH_SERIAL);
