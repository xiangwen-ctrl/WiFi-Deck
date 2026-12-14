"""Host-only integration check of the firmware's actual lock and cancellation helpers."""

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


class ScanMutexTest(unittest.TestCase):
    def test_missing_lock_and_one_shot_cancel(self):
        source = "\n".join([
            STUBS,
            function_text("wifi_scan.h", "static inline bool lockScanMutex("),
            function_text("wifi_scan.h", "static inline void unlockScanMutex("),
            function_text("wifi_scan.cpp", "bool markPendingScanCancelled()"),
            function_text("wifi_scan.cpp", "void publishPendingScanCancellation()"),
            CHECK,
        ])
        with tempfile.TemporaryDirectory() as path:
            binary = Path(path) / "guard"
            subprocess.run(["g++", "-std=c++11", "-Wall", "-Wextra", "-Werror", "-pedantic",
                            "-fsanitize=address,undefined", "-I.", "core_logic.cpp", "-x", "c++",
                            "-", "-o", binary], cwd=ROOT, input=source, text=True, check=True)
            subprocess.run([binary], check=True)


if __name__ == "__main__":
    unittest.main()
