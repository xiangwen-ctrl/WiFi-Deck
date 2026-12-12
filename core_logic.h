/*
 * core_logic.h -- Hardware-agnostic pure C++11 protocol, UTF-8, JSON, HTTP & CRC32 utilities
 * Shared directly between BW16 firmware (arduino-cli) and host-side unit tests (g++ / MSVC).
 */
#pragma once

#include <stddef.h>
#include <stdint.h>

// Bounded C-string helpers (zero heap)
static inline size_t boundedStrLen(const char *s, size_t maxLen) {
  if (!s) return 0;
  size_t len = 0;
  while (len < maxLen && s[len] != '\0') {
    len++;
  }
  return len;
}

static inline size_t boundedStrCopy(char *dst, size_t dstSize, const char *src) {
  if (!dst || dstSize == 0) return 0;
  if (!src) {
    dst[0] = '\0';
    return 0;
  }
  size_t maxCopy = dstSize - 1;
  size_t i = 0;
  while (i < maxCopy && src[i] != '\0') {
    dst[i] = src[i];
    i++;
  }
  dst[i] = '\0';
  return i;
}

// UTF-8 & JSON escaping (zero heap)
size_t validUtf8CharLen(const uint8_t *p, size_t rem);
void   sanitizeUtf8BytesToCstr(const uint8_t *src, size_t srcLen,
                               char *out, size_t outSize, bool stripCtrl);
size_t jsonEscapeTruncatedToBuf(const char *src, char *out, size_t outSize,
                                size_t maxEscapedBytes,
                                const char *ellipsis = "...");
size_t jsonEscapeToBuf(const char *src, char *out, size_t outSize);

// 802.11 frame analysis (zero heap)
void extractSsidCstr(const uint8_t *frame, int totalLen, int possibleOffset,
                     char *out, size_t outSize);
bool isEAPOL(const uint8_t *buf, int len);

// HTTP header parsing (zero heap)
void parseHttpRequestLineCstr(const char *hdrBuf, size_t hdrLen,
                              char *methodOut, size_t methodCap,
                              char *fullPathOut, size_t pathCap);
// 1 = valid Content-Length, 0 = not present, -1 = malformed/negative
int parseContentLengthHeaderCstr(const char *hdrBuf, size_t hdrLen, long &outLen);

// Config integrity & strict integer parsing
uint32_t calcCrc32(const uint8_t *data, size_t len);
bool parseStrictLongCstr(const char *cstr, long &out);

// Target spec parsing (zero heap, rejects embedded spaces inside tokens — A-03)
enum TargetSpecKind {
  TARGET_SPEC_INVALID = 0,
  TARGET_SPEC_EMPTY = 1,
  TARGET_SPEC_ALL = 2,
  TARGET_SPEC_INDICES = 3
};

TargetSpecKind parseTargetSpecCstr(const char *rawSpec,
                                   long *outIndices, size_t maxIndices,
                                   size_t &outCount,
                                   char *errBuf, size_t errCap);

// Control channel identity & global emergency-stop / disconnect safety latch (WD-03, WD-04, A-02)
enum ControlChannel {
  CTRL_CH_NONE = 0,
  CTRL_CH_BLE = 1,
  CTRL_CH_HTTP = 2,
  CTRL_CH_SERIAL = 3
};

bool parseStopCommandCstr(const char *raw, uint32_t &ridOut, bool &hasRidOut);
bool parseUnlockCommandCstr(const char *raw, uint32_t &epochOut, bool &hasEpochOut);
bool isRfStartCommandWhileLatchedCstr(const char *raw);

struct StopLatchState {
  uint32_t stopEpoch;
  bool stopLatched;
  bool abortActive;
  bool priorityStopPending;
  uint32_t pendingStopAckRid;
  bool pendingStopAckHasRid;
  ControlChannel activeRfOwner;
  uint32_t bleSessionGen;

  void reset();
  uint32_t triggerEmergencyStop(bool hasRid, uint32_t rid);
  bool consumePendingStop(uint32_t &epochOut, bool &hasRidOut, uint32_t &ridOut);
  void completeStopExecution();
  bool shouldDropQueuedCommand(uint32_t enqueueEpoch, ControlChannel ch, uint32_t enqueueBleGen) const;
  bool canExecuteCommand(const char *cmd, ControlChannel ch, char *errBuf, size_t errCap) const;
  bool tryUnlock(ControlChannel ch, bool hasEpoch, uint32_t reqEpoch, char *errBuf, size_t errCap);
  bool onBleDisconnected(bool untimedPromiscActive);
  void onBleConnected();
  void markRfStarted(ControlChannel owner);
  void markRfIdle();
};

// Bounded HTTP streaming send with wall-clock cap, stall timeout & stop preemption (WD-13)
enum BoundedSendResult {
  BOUNDED_SEND_OK = 0,
  BOUNDED_SEND_ABORTED_BY_STOP = 1,
  BOUNDED_SEND_WALL_TIMEOUT = 2,
  BOUNDED_SEND_STALL_TIMEOUT = 3,
  BOUNDED_SEND_IO_ERROR = 4
};

struct BoundedSendOps {
  // Returns >0 bytes written, 0 for EAGAIN/would-block, <0 for fatal I/O error
  int (*writeChunk)(void *ctx, const uint8_t *buf, size_t len);
  uint32_t (*nowMs)(void *ctx);
  bool (*shouldAbort)(void *ctx);
  void (*onWait)(void *ctx, uint32_t waitMs);
  void *ctx;
};

BoundedSendResult sendBufferBounded(const uint8_t *data,
                                    size_t totalLen,
                                    size_t maxChunkSize,
                                    uint32_t wallBudgetMs,
                                    uint32_t stallTimeoutMs,
                                    const BoundedSendOps &ops,
                                    size_t *bytesSentOut = nullptr);

//==========================================================
// WD-09: Dual-Slot Atomic Flash Persistence & Safe Recovery
//==========================================================
static const uint32_t FLASH_CFG_SECTOR_SIZE = 0x1000UL;
static const uint32_t FLASH_CFG_SLOT_A_ADDR = 0x001F0000UL;
static const uint32_t FLASH_CFG_SLOT_B_ADDR = 0x001F1000UL;
static const uint32_t FLASH_CFG_LEGACY_ADDR = 0x00100000UL;

static const uint32_t CFG_MAGIC_V3 = 0x57444B33UL;          // "WDK3"
static const uint16_t CFG_VERSION_V3 = 3U;

static const uint32_t CFG_MAGIC_V4 = 0x57444B34UL;          // "WDK4"
static const uint32_t CFG_TRAILER_MAGIC_V4 = 0x344B4457UL;  // "4KDW"
static const uint16_t CFG_VERSION_V4 = 4U;

static const uint32_t CFG_FLAG_PROVISIONED = (1UL << 0);

static const char *const CFG_DEFAULT_SSID_STR = "WiFi-Deck";
static const char *const CFG_DEFAULT_BLE_NAME_STR = "WiFi-Deck";
static const char *const CFG_LEGACY_PUBLIC_PASS_STR = "12345678";

#pragma pack(push, 1)
struct PersistConfigV3 {
  uint32_t magic;
  uint16_t version;
  uint16_t size;
  char ap_ssid[33];
  char ap_pass[65];
  char ble_name[27];
  uint32_t cycle_delay;
  uint32_t scan_time;
  uint32_t num_send_frames;
  int32_t start_channel;
  uint8_t scan_between_cycles;
  uint8_t use_led;
  uint32_t crc32;
};

struct PersistSlotV4 {
  uint32_t magic;
  uint16_t version;
  uint16_t size;
  uint32_t gen;
  uint32_t flags;
  uint32_t pass_ver;
  char ap_ssid[33];
  char ap_pass[65];
  char ble_name[27];
  uint32_t cycle_delay;
  uint32_t scan_time;
  uint32_t num_send_frames;
  int32_t start_channel;
  uint8_t scan_between_cycles;
  uint8_t use_led;
  uint8_t reserved[1];
  uint32_t crc32;
  uint32_t trailer_magic;
};
#pragma pack(pop)

static_assert(sizeof(PersistConfigV3) == 155U, "PersistConfigV3 must match legacy v2.3.0 WDK3 layout");
static_assert(sizeof(PersistSlotV4) == 172U, "PersistSlotV4 must be 172 bytes");
static_assert((sizeof(PersistSlotV4) % 4U) == 0U, "PersistSlotV4 must be 4-byte aligned");

struct PersistConfigData {
  char ap_ssid[33];
  char ap_pass[65];
  char ble_name[27];
  uint32_t cycle_delay;
  uint32_t scan_time;
  uint32_t num_send_frames;
  int32_t start_channel;
  uint8_t scan_between_cycles;
  uint8_t use_led;
  uint32_t flags;
  uint32_t pass_ver;

  void initSafeDefaults();
  bool equals(const PersistConfigData &other) const;
};

enum FlashLoadStatus {
  FLASH_LOAD_OK_SLOT_A = 0,
  FLASH_LOAD_OK_SLOT_B = 1,
  FLASH_LOAD_OK_RECOVERED_SINGLE = 2,
  FLASH_LOAD_OK_UNPROVISIONED = 3,
  FLASH_LOAD_MIGRATED_PROVISIONED = 4,
  FLASH_LOAD_MIGRATED_NEEDS_PROVISIONING = 5,
  FLASH_LOAD_BLANK_UNPROVISIONED = 6,
  FLASH_LOAD_DUAL_CORRUPT_RECOVERY = 7,
  FLASH_LOAD_LEGACY_CORRUPT_RECOVERY = 8,
  FLASH_LOAD_MIGRATION_COMMIT_FAILED = 9,
  FLASH_LOAD_IO_ERROR = 10
};

enum FlashSaveResult {
  FLASH_SAVE_OK = 0,
  FLASH_SAVE_UNCHANGED = 1,
  FLASH_SAVE_INVALID_DATA = 2,
  FLASH_SAVE_ERASE_FAILED = 3,
  FLASH_SAVE_WRITE_FAILED = 4,
  FLASH_SAVE_VERIFY_READ_FAILED = 5,
  FLASH_SAVE_VERIFY_MISMATCH = 6
};

struct FlashStorageOps {
  bool (*read)(void *ctx, uint32_t addr, uint8_t *buf, size_t len);
  bool (*eraseSector)(void *ctx, uint32_t addr);
  bool (*write)(void *ctx, uint32_t addr, const uint8_t *buf, size_t len);
  void *ctx;
};

struct DualSlotFlashStore {
  int8_t activeSlot;
  uint32_t activeGen;
  bool hasValidSlot;
  bool legacyCleanupOk;
  PersistConfigData lastCommitted;

  DualSlotFlashStore()
      : activeSlot(-1),
        activeGen(0UL),
        hasValidSlot(false),
        legacyCleanupOk(true) {
    lastCommitted.initSafeDefaults();
  }

  void reset();
  FlashLoadStatus load(const FlashStorageOps &ops, PersistConfigData &outData);
  FlashSaveResult save(const FlashStorageOps &ops, const PersistConfigData &data, bool forceWrite = false);
};

bool isPublicDefaultApPasswordCstr(const char *pass);
bool isValidCustomApPasswordCstr(const char *pass);
bool validatePersistConfigData(const PersistConfigData &data);
bool validatePersistSlotV4(const PersistSlotV4 &slot);
bool validatePersistConfigV3(const PersistConfigV3 &legacy);
void packPersistSlotV4(const PersistConfigData &data, uint32_t gen, PersistSlotV4 &outSlot);
bool unpackPersistSlotV4(const PersistSlotV4 &slot, PersistConfigData &outData);
const char *flashLoadStatusToStr(FlashLoadStatus status);
const char *flashSaveResultToStr(FlashSaveResult res);
