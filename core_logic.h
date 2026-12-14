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

// HTTP header parsing (zero heap; WD-15 strict validation)
void parseHttpRequestLineCstr(const char *hdrBuf, size_t hdrLen,
                              char *methodOut, size_t methodCap,
                              char *fullPathOut, size_t pathCap,
                              bool *pathTooLongOut = nullptr);
// Pure C-string character scan & HTTP path/query split avoiding libc strchr()
// (AmebaD 3.1.7's linker script maps __wrap_strchr to ROM _strcmp 0x10111745 instead of _strchr 0x10111675).
const char *findCharInCstr(const char *s, char target);
size_t extractHttpPathWithoutQueryCstr(const char *fullPath,
                                       char *pathOut, size_t pathCap,
                                       const char **queryMarkOut = nullptr);
// 1 = valid single Content-Length, 0 = not present, -1 = malformed/duplicate, -2 = unsupported Transfer-Encoding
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

uint32_t bleConfigRid(const char *cmd, size_t &start, size_t &count);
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

inline uint32_t httpBudgetLeft(uint32_t start, uint32_t now) {
  const uint32_t elapsed = now - start;
  return elapsed < 2500U ? 2500U - elapsed : 0U;
}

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

static const uint32_t CFG_MAGIC_V5 = 0x57444B35UL;          // "WDK5"
static const uint32_t CFG_TRAILER_MAGIC_V5 = 0x354B4457UL;  // "5KDW"
static const uint16_t CFG_VERSION_V5 = 5U;

static const uint32_t CFG_MAGIC_V6 = 0x57444B36UL;          // "WDK6"
static const uint32_t CFG_TRAILER_MAGIC_V6 = 0x364B4457UL;  // "6KDW"
static const uint16_t CFG_VERSION_V6 = 6U;

static const uint32_t CFG_FLAG_PROVISIONED      = (1UL << 0);
static const uint32_t CFG_FLAG_ADMIN_SET        = (1UL << 1);
static const uint32_t CFG_FLAG_BOOT_PASSKEY_SET = (1UL << 2);
static const uint32_t CFG_FLAG_FIRST_BOND_DONE  = (1UL << 3);

static const size_t ADMIN_SALT_LEN = 16U;
static const size_t ADMIN_HASH_LEN = 32U;
static const uint32_t ADMIN_KDF_ROUNDS = 2048UL;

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

struct PersistSlotV5 {
  uint32_t magic;
  uint16_t version;
  uint16_t size;
  uint32_t gen;
  uint32_t flags;
  uint32_t pass_ver;
  uint32_t admin_ver;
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
  uint8_t admin_salt[ADMIN_SALT_LEN];
  uint8_t admin_hash[ADMIN_HASH_LEN];
  uint32_t crc32;
  uint32_t trailer_magic;
};

struct PersistSlotV6 {
  uint32_t magic;
  uint16_t version;
  uint16_t size;
  uint32_t gen;
  uint32_t flags;
  uint32_t pass_ver;
  uint32_t admin_ver;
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
  uint8_t admin_salt[ADMIN_SALT_LEN];
  uint8_t admin_hash[ADMIN_HASH_LEN];
  uint32_t boot_passkey;  // 100000..999999 while unprovisioned & pre-first-bond; 0 otherwise
  uint32_t crc32;
  uint32_t trailer_magic;
};
#pragma pack(pop)

static_assert(sizeof(PersistConfigV3) == 155U, "PersistConfigV3 must match legacy v2.3.0 WDK3 layout");
static_assert(sizeof(PersistSlotV4) == 172U, "PersistSlotV4 must be 172 bytes");
static_assert((sizeof(PersistSlotV4) % 4U) == 0U, "PersistSlotV4 must be 4-byte aligned");
static_assert(sizeof(PersistSlotV5) == 224U, "PersistSlotV5 must be 224 bytes");
static_assert((sizeof(PersistSlotV5) % 4U) == 0U, "PersistSlotV5 must be 4-byte aligned");
static_assert(sizeof(PersistSlotV6) == 228U, "PersistSlotV6 must be 228 bytes");
static_assert((sizeof(PersistSlotV6) % 4U) == 0U, "PersistSlotV6 must be 4-byte aligned");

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
  uint32_t admin_ver;
  uint8_t admin_salt[ADMIN_SALT_LEN];
  uint8_t admin_hash[ADMIN_HASH_LEN];
  uint32_t boot_passkey;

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
  FLASH_SAVE_COMMIT_UNKNOWN = 5,
  FLASH_SAVE_RECOVERY_READ_ONLY = 6,
  FLASH_SAVE_COMPENSATED = 7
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
  bool recoveryReadOnly;  // Only load() can establish a writable medium.
  bool commitUnknown;     // Never deduplicate against a pre-failure snapshot.
  PersistConfigData lastCommitted;

  DualSlotFlashStore()
      : activeSlot(-1),
        activeGen(0UL),
        hasValidSlot(false),
        legacyCleanupOk(true),
        recoveryReadOnly(true),
        commitUnknown(false) {
    lastCommitted.initSafeDefaults();
  }

  void reset();
  FlashLoadStatus load(const FlashStorageOps &ops, PersistConfigData &outData);
  FlashSaveResult save(const FlashStorageOps &ops, const PersistConfigData &data, bool forceWrite = false);
  FlashSaveResult compensateUnknown(const FlashStorageOps &ops);
  FlashSaveResult forceRecoverReset(const FlashStorageOps &ops, const PersistConfigData &data);

 private:
  FlashSaveResult writeVerified(const FlashStorageOps &ops, const PersistConfigData &data,
                                int8_t head, uint32_t gen);
};

// Main-loop owned. A Flash commit does not prove that a running AP uses its credentials.
struct ApCredentialState {
  uint32_t storedVersion = 0;
  uint32_t appliedVersion = 0;
  bool provisioned = false;
  bool applied = false;
  bool hasAppliedVersion = false;
  bool resumeAfterUnlock = false;
  bool retirementPending = false;
  bool pendingApShutdown = false;
  uint32_t shutdownVersion = 0;
  uint32_t shutdownAt = 0;

  void committed(uint32_t version, bool ready);
  void activated();
  void stopped();
  bool needsApply() const;
  bool holdForStop(bool enabled, bool mayBeRunning);
  bool takeResume(bool locked);
  void scheduleShutdown(uint32_t now);
  bool consumeShutdown(uint32_t now);
};

bool isPublicDefaultApPasswordCstr(const char *pass);
bool isValidCustomApPasswordCstr(const char *pass);
bool isValidSixDigitPasskey(uint32_t passkey);
bool validatePersistConfigData(const PersistConfigData &data);
bool validatePersistSlotV4(const PersistSlotV4 &slot);
bool validatePersistSlotV5(const PersistSlotV5 &slot);
bool validatePersistSlotV6(const PersistSlotV6 &slot);
bool validatePersistConfigV3(const PersistConfigV3 &legacy);
void packPersistSlotV4(const PersistConfigData &data, uint32_t gen, PersistSlotV4 &outSlot);
bool unpackPersistSlotV4(const PersistSlotV4 &slot, PersistConfigData &outData);
void packPersistSlotV5(const PersistConfigData &data, uint32_t gen, PersistSlotV5 &outSlot);
bool unpackPersistSlotV5(const PersistSlotV5 &slot, PersistConfigData &outData);
void packPersistSlotV6(const PersistConfigData &data, uint32_t gen, PersistSlotV6 &outSlot);
bool unpackPersistSlotV6(const PersistSlotV6 &slot, PersistConfigData &outData);
const char *flashLoadStatusToStr(FlashLoadStatus status);
const char *flashSaveResultToStr(FlashSaveResult res);

//==========================================================
// WD-01 / WD-02: SHA-256, Admin Password Hash, BLE Pairing Window & HTTP Auth/CSRF
//==========================================================
void sha256Compute(const uint8_t *data, size_t len, uint8_t out32[32]);
void secureZeroMemory(void *ptr, size_t len);
struct ScopedSecureZero {
  void *ptr;
  size_t size;
  ~ScopedSecureZero() { secureZeroMemory(ptr, size); }
};

enum BondSync { BOND_IN_SYNC, BOND_LOCK_AND_SAVE, BOND_MISSING_KEYS };
BondSync checkBondSync(bool done, unsigned bonds);
bool bondRetryDue(bool pending, bool readOnly, uint32_t now, uint32_t last);
bool acceptsBleMitm(unsigned level, unsigned legacy, unsigned sc);
bool constantTimeEquals(const uint8_t *a, const uint8_t *b, size_t len);
bool constantTimeStrEquals(const char *a, size_t aMax, const char *b, size_t bMax);
void deriveAdminPassHash(const uint8_t salt[ADMIN_SALT_LEN],
                         const char *pass, size_t passLen,
                         uint8_t outHash[ADMIN_HASH_LEN]);
bool verifyAdminPassHash(const uint8_t salt[ADMIN_SALT_LEN],
                         const uint8_t expectedHash[ADMIN_HASH_LEN],
                         const char *candidate, size_t candidateLen);
void bytesToLowerHex(const uint8_t *in, size_t inLen, char *outHex, size_t outCap);
// Unbiased mapping from 32-bit hardware random words to 6-digit passkey [100000..999999]
bool tryMapRandomU32ToPasskey(uint32_t randWord, uint32_t &passkeyOut);

static const uint32_t BLE_PAIR_WINDOW_DEFAULT_MS = 60000UL;

struct BlePairingWindowState {
  bool windowOpen;
  uint32_t openedAtMs;
  uint32_t durationMs;
  uint32_t passkey;  // 100000..999999

  BlePairingWindowState()
      : windowOpen(false),
        openedAtMs(0UL),
        durationMs(BLE_PAIR_WINDOW_DEFAULT_MS),
        passkey(0UL) {}

  void reset();
  void openWindow(uint32_t nowMs, uint32_t newPasskey, uint32_t durMs = BLE_PAIR_WINDOW_DEFAULT_MS);
  void closeWindow(uint32_t rotatedUnusedPasskey = 0UL);
  bool isExplicitWindowActive(uint32_t nowMs) const;
  bool isPairingAllowed(uint32_t nowMs, bool deviceProvisioned, bool firstBondDone = false) const;
  uint32_t remainingMs(uint32_t nowMs) const;
};

static const size_t HTTP_TOKEN_BYTES = 16U;
static const size_t HTTP_TOKEN_HEX_LEN = 32U;
static const uint32_t HTTP_SESSION_IDLE_TTL_MS = 1800000UL;   // 30 minutes
static const uint32_t HTTP_AUTH_LOCKOUT_MS = 30000UL;         // 30 seconds
static const uint8_t HTTP_AUTH_MAX_FAILURES = 5U;

enum HttpLoginResult {
  HTTP_LOGIN_OK = 0,
  HTTP_LOGIN_BAD_CREDENTIALS = 1,
  HTTP_LOGIN_LOCKED_OUT = 2,
  HTTP_LOGIN_UNAVAILABLE = 3
};

struct HttpAuthManager {
  bool sessionActive;
  char sessionToken[HTTP_TOKEN_HEX_LEN + 1];
  uint32_t lastActivityMs;
  uint8_t consecutiveFailures;
  bool lockedOut;
  uint32_t lockoutUntilMs;

  HttpAuthManager()
      : sessionActive(false),
        lastActivityMs(0UL),
        consecutiveFailures(0U),
        lockedOut(false),
        lockoutUntilMs(0UL) {
    sessionToken[0] = '\0';
  }

  void reset();
  void invalidateSession();
  bool isLockedOut(uint32_t nowMs, uint32_t *remainSecOut = nullptr);
  bool isSessionValid(uint32_t nowMs) const;
  bool acceptsHeaders(const char *headers, size_t len, uint32_t now);
  bool validateToken(const char *providedToken, uint32_t nowMs);
  HttpLoginResult attemptLogin(bool passwordMatches,
                               const uint8_t randomTokenBytes[HTTP_TOKEN_BYTES],
                               uint32_t nowMs,
                               char *tokenOut, size_t tokenCap,
                               uint32_t *lockRemainSecOut = nullptr);
};

// Extract single HTTP header value (case-insensitive header name, trimmed); returns false if missing or duplicated
bool extractHttpHeaderValueCstr(const char *hdrBuf, size_t hdrLen,
                                const char *headerName,
                                char *valOut, size_t valCap,
                                bool *duplicateOut = nullptr);

// Strict WD-02 CSRF validation for state-changing HTTP endpoints (checks Host, Origin, Sec-Fetch-Site)
bool validateHttpCsrfHeadersCstr(const char *hdrBuf, size_t hdrLen,
                                 char *errOut, size_t errCap);

//==========================================================
// WD-05 / A-07: Credential Redaction & Secret-Free BLE Identity / Config Ack
//==========================================================
// Redacts sensitive credential commands (e.g. "set ap_pass ...", "set admin_pass ...") for logs & HTTP echoes.
size_t redactSensitiveCommandCstr(const char *rawCmd, char *out, size_t outSize);

// Formats BLE "id" JSON without any plaintext password field (passSet/passVer/adminSet/adminVer only).
size_t formatBleIdentityJsonCstr(const char *apSsid,
                                 bool passSet,
                                 uint32_t passVer,
                                 bool adminSet,
                                 uint32_t adminVer,
                                 const char *bleName,
                                 char *out,
                                 size_t outSize);

// Formats BLE "cfg_ack" JSON after config validation / Flash commit verification (never includes secrets).
size_t formatBleConfigAckJsonCstr(const char *key,
                                  bool ok,
                                  uint32_t passVer,
                                  uint32_t adminVer,
                                  bool apPending,
                                  const char *errMsg,
                                  char *out,
                                  size_t outSize, uint32_t rid = 0);

// Formats BLE "pair_code" JSON sent over an already MITM-authenticated BLE link for PC-free secondary pairing.
size_t formatBlePairCodeJsonCstr(uint32_t passkey,
                                 uint32_t ttlSec,
                                 bool open,
                                 char *out,
                                 size_t outSize);

//==========================================================
// WD-06: Scan-Generation + Immutable BSSID Target Validation
//==========================================================
bool parseStrictBssidCstr(const char *s, size_t len, uint8_t outMac[6]);
void formatMacUpperCstr(const uint8_t mac[6], char out[18]);

enum TargetSpecMode {
  TARGET_MODE_INVALID = 0,
  TARGET_MODE_EMPTY = 1,         // "" or "clear"
  TARGET_MODE_ALL_LEGACY = 2,    // "all" (UART only)
  TARGET_MODE_INDICES = 3,       // "0,1,2" (UART only)
  TARGET_MODE_SEQ_ALL = 4,       // "@<seq> all"
  TARGET_MODE_SEQ_BSSIDS = 5,    // "@<seq> <BSSID,...>"
  TARGET_MODE_SEQ_APPEND = 6,    // "+@<seq> <BSSID,...>"
  TARGET_MODE_SEQ_EXISTING = 7   // "@<seq>" or "@<seq>#<count>"
};

struct TargetBssid {
  uint8_t octets[6];
};

struct ParsedTargetRequest {
  TargetSpecMode mode;
  uint32_t scanSeq;
  bool hasExpectedCount;
  uint32_t expectedCount;
  size_t count;
};

enum TargetResolveStatus {
  TARGET_RESOLVE_OK = 0,
  TARGET_RESOLVE_CLEARED = 1,
  TARGET_RESOLVE_NO_SCAN = 2,
  TARGET_RESOLVE_STALE_SEQ = 3,
  TARGET_RESOLVE_BSSID_NOT_FOUND = 4,
  TARGET_RESOLVE_COUNT_MISMATCH = 5,
  TARGET_RESOLVE_INVALID = 6
};

bool parseTargetRequestCstr(const char *rawSpec,
                            bool requireSeqBssid,
                            TargetBssid *outBssids, size_t maxBssids,
                            long *outIndices, size_t maxIndices,
                            ParsedTargetRequest &outReq,
                            char *errBuf, size_t errCap);

TargetResolveStatus resolveTargetSelectionLocked(const ParsedTargetRequest &req,
                                                 const TargetBssid *reqBssids,
                                                 const long *reqIndices,
                                                 uint32_t currentScanSeq,
                                                 const TargetBssid *scanBssids, size_t scanCount,
                                                 const TargetBssid *existingTargetBssids, size_t existingTargetCount,
                                                 uint32_t existingTargetScanSeq,
                                                 bool allowClear,
                                                 bool allowAppend,
                                                 bool allowExisting,
                                                 bool singleOnly,
                                                 size_t *outMatchedIndices, size_t maxMatched,
                                                 size_t &outMatchedCount,
                                                 char *errBuf, size_t errCap);

//==========================================================
// WD-07: Five-State Scan Outcome Classification
//==========================================================
// Access under the device critical section; publish cancellation only on the main loop.
struct DeferredScan {
  bool queued = false;
  bool cancelled = false;
  uint32_t queuedAt = 0;
  uint32_t epoch = 0;

  bool queue(uint32_t now, uint32_t currentEpoch);
  void cancel();
  bool takeDue(uint32_t now, uint32_t currentEpoch, bool blocked);
  bool takeCancellation();
};

enum ScanOutcome {
  SCAN_OUTCOME_COMPLETED = 0,
  SCAN_OUTCOME_PARTIAL   = 1,
  SCAN_OUTCOME_TIMEOUT   = 2,
  SCAN_OUTCOME_CANCELLED = 3,
  SCAN_OUTCOME_FAILED    = 4
};

struct ScanBatchSummary {
  uint16_t plannedBatches;
  uint16_t attemptedBatches;
  uint16_t completedBatches;
  uint16_t timedOutBatches;
  uint16_t failedBatches;
  bool cancelled;
  bool budgetExceeded;
};

ScanOutcome classifyScanOutcome(const ScanBatchSummary &summary);
bool scanOutcomeShouldCommitResults(ScanOutcome outcome);
bool scanOutcomeIsFailure(ScanOutcome outcome);
const char *scanOutcomeToWireStr(ScanOutcome outcome);

// Preserve an in-flight active scan BLE push (awaiting scan_end) against
// concurrent sync/results requests so scan_end is never silently dropped.
inline bool shouldKeepActiveBleScanPush(bool currentActive,
                                        bool currentIsSync,
                                        bool incomingIsSync) {
  return currentActive && !currentIsSync && incomingIsSync;
}

//==========================================================
// BLE Framed Line TX Credit Admission & Atomic Completion (P0-3)
//==========================================================
uint16_t computeEffectiveBleMinCredits(uint16_t requestedMin, uint16_t maxSeenCredits);
uint16_t computeBleLinePreflightCredits(uint16_t baseMinCredits, size_t chunksNeeded, bool critical);

struct BleFramedTxOps {
  bool (*isLinkReady)(void *ctx);
  // Returns true and writes remaining credits if available; false means unknown (fail-open).
  bool (*getRemainCredits)(void *ctx, uint16_t &remainOut);
  bool (*sendChunk)(void *ctx, const uint8_t *data, size_t len);
  uint32_t (*nowMs)(void *ctx);
  void (*onWaitMs)(void *ctx, uint32_t ms);
  void *ctx;
};

bool sendBleFramedLineCstr(const char *line,
                           size_t lineLen,
                           size_t maxChunk,
                           uint16_t baseMinCredits,
                           bool critical,
                           uint16_t preflightWaitMs,
                           uint16_t commitChunkWaitMs,
                           uint16_t &maxSeenCreditsInOut,
                           uint8_t *chunkScratch,
                           size_t chunkScratchCap,
                           const BleFramedTxOps &ops, bool &txNeedsLineResync);

//==========================================================
// BLE Single-Slot Connection Generation Guard (P1-2)
//==========================================================
static inline uint32_t nextBleConnGen(uint32_t currentGen) {
  uint32_t next = currentGen + 1UL;
  return (next == 0UL) ? 1UL : next;
}

static inline bool isBleConnGenCurrent(bool connAlive,
                                       uint8_t activeConnId,
                                       uint32_t activeConnGen,
                                       uint8_t targetConnId,
                                       uint32_t targetConnGen) {
  return connAlive &&
         targetConnGen != 0UL &&
         activeConnId == targetConnId &&
         activeConnGen == targetConnGen;
}

// BLE CCCD write gating & transient SM_ERR_INVALID_STATE policy (#31 / #32)
static const uint32_t BLE_CONNECT_AUTH_GRACE_MS = 500UL;
static const uint16_t BLE_SM_ERR_INVALID_STATE  = 0x05E6U;  // SM_ERR (0x0500) | SM_ERR_INVALID_STATE (0xE6)

static inline bool shouldDisconnectOnBleAuthFailure(uint16_t authFailStatus) {
  // 0x05E6 occurs when a Security Request collides with an active Central LL_ENC_REQ;
  // keep link fail-closed without tearing down the in-progress encryption handshake.
  return authFailStatus != BLE_SM_ERR_INVALID_STATE;
}

enum BleCccdNotifyAction {
  BLE_CCCD_IGNORE_DISCONNECTED = 0,
  BLE_CCCD_ENABLE_NOW = 1,
  BLE_CCCD_DEFER_QUIET = 2,
  BLE_CCCD_DEFER_LOGGED = 3
};

static inline BleCccdNotifyAction decideBleCccdNotifyAction(bool connAlive,
                                                            bool sameActiveConn,
                                                            bool linkAuthenticated,
                                                            bool authVerifyPending,
                                                            bool authVerifyInFlight,
                                                            bool bondingInProgress,
                                                            uint32_t elapsedSinceConnectMs) {
  if (!connAlive) {
    return BLE_CCCD_IGNORE_DISCONNECTED;
  }
  if (sameActiveConn && linkAuthenticated) {
    return BLE_CCCD_ENABLE_NOW;
  }
  if (sameActiveConn &&
      (authVerifyPending || authVerifyInFlight || bondingInProgress ||
       elapsedSinceConnectMs < BLE_CONNECT_AUTH_GRACE_MS)) {
    return BLE_CCCD_DEFER_QUIET;
  }
  return BLE_CCCD_DEFER_LOGGED;
}

//==========================================================
// HTTP Session Auth Invalidation Policy (P1-5 / P1-6)
//==========================================================
static inline bool shouldInvalidateHttpSessionOnConfigChange(bool adminPassChanged,
                                                             bool apPassChanged) {
  return adminPassChanged || apPassChanged;
}
