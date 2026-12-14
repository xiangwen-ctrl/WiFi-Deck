"""Host-only integration checks for firmware access, locking and cancellation guards."""

from pathlib import Path
import subprocess
import tempfile
import unittest


ROOT = Path(__file__).resolve().parents[2]


def function_text(file, signature):
    text = (ROOT / file).read_text(encoding="utf-8")
    start = text.index(signature)
    return text[start:text.index("\n}", start) + 2]


# Only the synchronization helpers are compiled. No Arduino SDK or radio access.
STUBS = r"""
#include "core_logic.h"
#include <cassert>
using TickType_t = int;
static const int pdTRUE = 1;
static const int portMAX_DELAY = 100;
static int *scanMutex = nullptr;
static int take = 0, give = 0, critical = 0;
static int xSemaphoreTake(int *m, int) { assert(!critical); ++take; return *m; }
static void xSemaphoreGive(int *) { ++give; }
static void rtw_enter_critical(void *, void *) { ++critical; }
static void rtw_exit_critical(void *, void *) { --critical; }
DeferredScan pendingWebScan;
ScanOutcome last_scan_outcome = SCAN_OUTCOME_COMPLETED;
unsigned last_scan_done_batches = 1, last_scan_total_batches = 1;
uint32_t last_scan_attempt_seq = 41;
bool last_scan_failed = false;
"""

CHECK = r"""
int main() {
  assert(!lockScanMutex());
  unlockScanMutex();
  assert(!give && !take);
  pendingWebScan.queue(0, 0);
  pendingWebScan.cancel();
  pendingWebScan.cancel();
  publishPendingScanCancellation();
  assert(last_scan_attempt_seq == 41 && pendingWebScan.cancelled && !critical);
  int gate = 0;
  scanMutex = &gate;
  publishPendingScanCancellation();
  assert(last_scan_attempt_seq == 41 && take == 1 && !give);
  gate = 1;
  publishPendingScanCancellation();
  publishPendingScanCancellation();
  assert(last_scan_attempt_seq == 42 && take == 2 && give == 1 && !critical);
  assert(last_scan_failed && last_scan_outcome == SCAN_OUTCOME_CANCELLED);
}
"""


class FirmwareGuardTest(unittest.TestCase):
    def test_bond_commit_retries_after_ram_lock(self):
        self.build_and_run([
            """
            #include "core_logic.h"
            #include <cassert>
            struct { void println(const char*) {} } Serial;
            struct { bool recoveryReadOnly; } configFlashStore;
            bool configFirstBondDone, configBootPasskeySet = true, bondSavePending;
            uint32_t configBootPasskey = 123456, lastBondSave, now;
            unsigned attempts;
            uint32_t millis() { return now; }
            bool saveConfigToFlash(FlashSaveResult *) {
              assert(configFirstBondDone && !configBootPasskeySet && !configBootPasskey);
              return ++attempts == 3;
            }
            """,
            function_text("config.cpp", "bool markFirstBleBondCompletedAndPersist()"),
            function_text("config.cpp", "void retryFirstBondSave()"),
            """
            int main() {
              assert(!markFirstBleBondCompletedAndPersist());
              assert(configFirstBondDone && bondSavePending && attempts == 1);
              now = 9999;
              retryFirstBondSave();
              assert(attempts == 1);
              now = 10000;
              retryFirstBondSave();
              assert(attempts == 2 && bondSavePending);
              now = 20000;
              retryFirstBondSave();
              assert(attempts == 3 && !bondSavePending);
              now = 30000;
              retryFirstBondSave();
              assert(attempts == 3);
              configFirstBondDone = false;
              configFlashStore.recoveryReadOnly = true;
              assert(!markFirstBleBondCompletedAndPersist());
              now = 40000;
              retryFirstBondSave();
              assert(attempts == 4 && configFirstBondDone && !bondSavePending);
            }
            """,
        ])

    def test_version_gate(self):
        source = (ROOT / "wifi_attack.cpp").read_text(encoding="utf-8")
        start = source.index("#if !defined(WIFIDECK_ALLOW_UNVERIFIED_AMEBAD_SDK)")
        gate = source[start:source.index("static_assert", start)]
        with tempfile.TemporaryDirectory() as path:
            Path(path, "bt_intf.h").touch()
            for flags, fails, warns in [
                ([], False, True),
                (["-DWIFIDECK_AMEBAD_SDK_VERSION=30107"], False, False),
                (["-DWIFIDECK_AMEBAD_SDK_VERSION=30200"], True, False),
                (["-DWIFIDECK_ALLOW_UNVERIFIED_AMEBAD_SDK"], False, False),
            ]:
                with self.subTest(flags=flags):
                    result = subprocess.run([
                        "g++", "-E", "-x", "c++", "-DARDUINO_SDK", "-Dyield",
                        "-DCONFIG_PLATFORM_8721D", "-DBOARD_AITHINKER_BW16",
                        "-DSCAN_LONGEST_WAIT_TIME=12000", *flags, "-",
                    ], cwd=path, input=gate, capture_output=True, text=True)
                    self.assertEqual(result.returncode != 0, fails, result.stderr)
                    self.assertEqual("Verify BW16" in result.stderr, warns)

    def test_http_whitelist_and_read_token(self):
        self.build_and_run([
            """
            #include "core_logic.h"
            #include <cassert>
            #include <cstdio>
            #include <cstring>
            #include <string>
            HttpAuthManager gHttpAuthManager;
            unsigned millis() { return 100; }
            int status;
            void sendHttpResponse(int, int code, const char*, const char*, size_t) { status = code; }
            """,
            function_text("web.cpp", "static bool authorizeHttpRequest("),
            r"""
            int main() {
              for (const char *path : {"/", "/api/auth/status", "/api/auth/login"})
                assert(authorizeHttpRequest(path, 0, "", 0, nullptr, false));
              uint8_t random[HTTP_TOKEN_BYTES] = {1};
              char token[HTTP_TOKEN_HEX_LEN+1];
              assert(gHttpAuthManager.attemptLogin(true, random, 50, token, sizeof(token), nullptr) == HTTP_LOGIN_OK);
              const std::string hdr = std::string("GET / HTTP/1.1\r\nX-WD-Token: ") + token;
              for (const char *path : {"/api/status", "/api/scan", "/api/logs", "/api/info",
                                       "/api/config", "/api/auth/logout", "/api/auth/status/extra"}) {
                status = 0;
                assert(!authorizeHttpRequest(path, 0, "", 0, nullptr, false) && status == 401);
                assert(authorizeHttpRequest(path, 0, hdr.c_str(), hdr.size(), "?q", false));
              }
              assert(!authorizeHttpRequest("/api/config", 0, hdr.c_str(), hdr.size(), "?q", true));
              assert(status == 400);
            }
            """,
        ])

    def test_coex_guard_rejects_absent_and_busy_mutex(self):
        self.build_and_run([
            """
            #include <cassert>
            #include <cstdint>
            #include <cstddef>
            using _mutex = void*;
            struct State { uint8_t flags[8]; _mutex slot; } state;
            uint8_t *pcoex = nullptr;
            int result = -1, releases = 0;
            int rtw_mutex_get_timeout(_mutex *, uint32_t) { return result; }
            void rtw_mutex_put(_mutex *) { ++releases; }
            """,
            function_text("wifi_attack.cpp", "struct CoexMutexGuard {") + ";",
            """
            int main() {
              {
                CoexMutexGuard guard;
                assert(!guard.tryLock());
                pcoex = reinterpret_cast<uint8_t *>(&state);
                assert(!guard.tryLock());
                state.flags[0] = 1;
                assert(!guard.tryLock());
                state.slot = &result;
                assert(!guard.tryLock() && !guard.locked && !releases);
                result = 0;
                assert(guard.tryLock() && guard.locked);
              }
              assert(releases == 1);
            }
            """,
        ])

    def test_batch_and_drain(self):
        self.build_and_run([
            '#include "core_logic.h"\n#include <cassert>',
            "void rtw_enter_critical(void*,void*) {} void rtw_exit_critical(void*,void*) {}",
            "uint32_t scanBatchGen=0xffffffff, promiscCallbackInFlight=1;",
            "bool scan_accepting, scan_done, scanLockFault, promiscDrainPending=true, restoreAfterDrain=true;",
            "void feedWatchdog() {} void delay(int) {}",
            "int restored; void resetPromiscLogThrottle() {} void restoreRadioAfterSniff(){ ++restored; }",
            function_text("wifi_scan.cpp", "static void flagScanLockFault("),
            function_text("wifi_scan.cpp", "static inline bool isScanAcceptingSafe("),
            function_text("wifi_scan.cpp", "static inline void setScanFlagsSafe("),
            function_text("sniff.cpp", "static bool callbacksIdle()"),
            function_text("sniff.cpp", "bool waitForPromiscCallbacksIdle()"),
            function_text("sniff.cpp", "void pollPromiscDrain()"),
            """
            int main() {
              setScanFlagsSafe(true, false);
              assert(scanBatchGen == 1 && isScanAcceptingSafe(1));
              setScanFlagsSafe(true, false);
              flagScanLockFault(1);
              assert(!scanLockFault && !isScanAcceptingSafe(1, true) && !scan_done);
              assert(!isScanAcceptingSafe(0) && isScanAcceptingSafe(2, true));
              assert(scan_done && !isScanAcceptingSafe(2));
              assert(!waitForPromiscCallbacksIdle());
              pollPromiscDrain();
              assert(promiscDrainPending && !restored);
              promiscCallbackInFlight = 0;
              assert(waitForPromiscCallbacksIdle());
              pollPromiscDrain();
              pollPromiscDrain();
              assert(!promiscDrainPending && restored == 1);
            }
            """,
        ])

    def test_missing_lock_and_one_shot_cancel(self):
        self.build_and_run([
            STUBS,
            function_text("wifi_scan.h", "static inline bool lockScanMutex("),
            function_text("wifi_scan.h", "static inline void unlockScanMutex("),
            function_text("wifi_scan.cpp", "bool markPendingScanCancelled()"),
            function_text("wifi_scan.cpp", "void publishPendingScanCancellation()"),
            CHECK,
        ])

    def test_results_sync_does_not_drop_active_scan_end(self):
        self.build_and_run([
            """
            #include "core_logic.h"
            #include <cassert>
            #include <vector>
            struct WiFiScanResult { int id = 0; };
            struct ScanMetaSnapshot {
              bool available = true;
              uint32_t scanSeq = 0;
              ScanOutcome outcome = SCAN_OUTCOME_COMPLETED;
              uint16_t doneBatches = 16;
              uint16_t totalBatches = 16;
            };
            struct BleScanPushState {
              bool active = false;
              bool emitBegin = false;
              bool isSync = false;
              bool beginSent = false;
              uint32_t scanSeq = 0;
              ScanOutcome outcome = SCAN_OUTCOME_COMPLETED;
              uint16_t doneBatches = 0;
              uint16_t totalBatches = 0;
              size_t idx = 0;
              unsigned long lastProgressAt = 0;
              std::vector<WiFiScanResult> snap;
              void reset() {
                active = false;
                emitBegin = false;
                isSync = false;
                beginSent = false;
                scanSeq = 0;
                outcome = SCAN_OUTCOME_COMPLETED;
                doneBatches = 0;
                totalBatches = 0;
                idx = 0;
                lastProgressAt = 0;
                snap.clear();
              }
            } bleScanPush;
            bool bleReady = true;
            bool tableAvailable = true;
            uint32_t currentSeq = 2;
            int cancelCalls = 0, pumpCalls = 0, logCalls = 0, snapCalls = 0;
            unsigned long nowMs = 1000;
            unsigned long millis() { return nowMs; }
            bool isBleReadyToNotifySafe(uint8_t &connId) { connId = 0; return bleReady; }
            void cancelBleScanPush() { ++cancelCalls; bleScanPush.reset(); }
            void bleSendLog(const char *) { ++logCalls; }
            void snapshotScanResultsWithMeta(std::vector<WiFiScanResult> &out, ScanMetaSnapshot &meta) {
              ++snapCalls;
              out.clear();
              meta = ScanMetaSnapshot();
              meta.available = tableAvailable;
              meta.scanSeq = currentSeq;
              if (tableAvailable) {
                for (int i = 0; i < 8; ++i) {
                  WiFiScanResult item;
                  item.id = i;
                  out.push_back(item);
                }
              }
            }
            void pumpBleScanPush() {
              ++pumpCalls;
              if (bleScanPush.active && bleScanPush.idx < bleScanPush.snap.size()) {
                bleScanPush.idx += 4;
                if (bleScanPush.idx > bleScanPush.snap.size()) bleScanPush.idx = bleScanPush.snap.size();
              }
            }
            """,
            function_text("ble.cpp", "void blePushScanResults(bool emitBegin, bool isSync)"),
            """
            int main() {
              // 1) Active scan starts streaming (first 4 of 8 sent, scan_end pending)
              blePushScanResults(false, false);
              assert(bleScanPush.active && !bleScanPush.isSync && bleScanPush.beginSent);
              assert(bleScanPush.scanSeq == 2 && bleScanPush.idx == 4);
              assert(snapCalls == 1 && pumpCalls == 1);

              // 2) Concurrent `results` (isSync=true) must NOT reset active scan push
              blePushScanResults(true, true);
              assert(bleScanPush.active && !bleScanPush.isSync && bleScanPush.beginSent);
              assert(bleScanPush.scanSeq == 2 && bleScanPush.idx == 8);
              assert(snapCalls == 1 && pumpCalls == 2);

              // 3) Once active scan finishes, `results` starts a normal sync push
              bleScanPush.reset();
              blePushScanResults(true, true);
              assert(bleScanPush.active && bleScanPush.isSync && !bleScanPush.beginSent);
              assert(bleScanPush.emitBegin && bleScanPush.scanSeq == 2 && snapCalls == 2);

              // 4) A new active scan may preempt an in-flight sync push
              currentSeq = 3;
              blePushScanResults(false, false);
              assert(bleScanPush.active && !bleScanPush.isSync && bleScanPush.beginSent);
              assert(bleScanPush.scanSeq == 3 && snapCalls == 3);

              // 5) If BLE notify is no longer ready, cancel immediately
              bleReady = false;
              blePushScanResults(true, true);
              assert(!bleScanPush.active && cancelCalls == 1);
            }
            """,
        ])

    def build_and_run(self, pieces):
        source = "\n".join(pieces)
        with tempfile.TemporaryDirectory() as path:
            binary = Path(path) / "guard"
            subprocess.run(["g++", "-std=c++11", "-Wall", "-Wextra", "-Werror", "-pedantic",
                            "-fsanitize=address,undefined", "-I.", "core_logic.cpp", "-x", "c++",
                            "-", "-o", binary], cwd=ROOT, input=source, text=True, check=True)
            subprocess.run([binary], check=True)


if __name__ == "__main__":
    unittest.main()
