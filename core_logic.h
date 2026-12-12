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
