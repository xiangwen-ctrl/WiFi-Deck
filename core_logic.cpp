/*
 * core_logic.cpp -- Hardware-agnostic pure C++11 protocol, UTF-8, JSON, HTTP & CRC32 utilities
 * Shared directly between BW16 firmware (arduino-cli) and host-side unit tests (g++ / MSVC).
 */
#include "core_logic.h"

#include <ctype.h>
#include <errno.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

static bool asciiPrefixEqualsIgnoreCase(const char *s, const char *prefix, size_t len) {
  for (size_t i = 0; i < len; i++) {
    if (tolower(static_cast<unsigned char>(s[i])) !=
        tolower(static_cast<unsigned char>(prefix[i]))) {
      return false;
    }
  }
  return true;
}

// UTF-8 helpers

size_t validUtf8CharLen(const uint8_t *p, size_t rem) {
  if (!p || rem == 0) return 0;
  uint8_t b0 = p[0];
  if (b0 < 0x80) return 1;
  if (b0 >= 0xC2 && b0 <= 0xDF) {
    if (rem >= 2 && (p[1] & 0xC0) == 0x80) return 2;
    return 0;
  }
  if (b0 >= 0xE0 && b0 <= 0xEF) {
    if (rem >= 3 && (p[1] & 0xC0) == 0x80 && (p[2] & 0xC0) == 0x80) {
      if (b0 == 0xE0 && p[1] < 0xA0) return 0;  // overlong
      if (b0 == 0xED && p[1] > 0x9F) return 0;  // UTF-16 surrogate range
      return 3;
    }
    return 0;
  }
  if (b0 >= 0xF0 && b0 <= 0xF4) {
    if (rem >= 4 && (p[1] & 0xC0) == 0x80 && (p[2] & 0xC0) == 0x80 && (p[3] & 0xC0) == 0x80) {
      if (b0 == 0xF0 && p[1] < 0x90) return 0;  // overlong
      if (b0 == 0xF4 && p[1] > 0x8F) return 0;  // > U+10FFFF
      return 4;
    }
    return 0;
  }
  return 0;
}

void sanitizeUtf8BytesToCstr(const uint8_t *src, size_t srcLen, char *out, size_t outSize, bool stripCtrl) {
  if (!out || outSize == 0) return;
  out[0] = '\0';
  if (!src || srcLen == 0) return;

  size_t pos = 0;
  size_t i = 0;
  while (i < srcLen && pos + 1 < outSize) {
    uint8_t c = src[i];
    if (c == 0x00) {
      i++;
      continue;
    }
    if (c < 0x80) {
      if (!stripCtrl || (c >= 0x20 && c != 0x7F)) {
        out[pos++] = static_cast<char>(c);
      }
      i++;
      continue;
    }
    size_t seqLen = validUtf8CharLen(&src[i], srcLen - i);
    if (seqLen > 0) {
      if (pos + seqLen >= outSize) break;
      for (size_t k = 0; k < seqLen; k++) {
        out[pos++] = static_cast<char>(src[i + k]);
      }
      i += seqLen;
    } else {
      out[pos++] = '?';
      i++;
    }
  }
  out[pos] = '\0';
}

// JSON escape

size_t jsonEscapeTruncatedToBuf(const char *src, char *out, size_t outSize, size_t maxEscapedBytes, const char *ellipsis) {
  if (!out || outSize == 0) return 0;
  out[0] = '\0';
  if (!src || src[0] == '\0' || maxEscapedBytes == 0) return 0;

  size_t cap = outSize - 1;
  if (maxEscapedBytes != static_cast<size_t>(-1) && maxEscapedBytes < cap) {
    cap = maxEscapedBytes;
  }
  size_t ellLen = (ellipsis != nullptr) ? boundedStrLen(ellipsis, cap + 1) : 0;
  if (ellLen > cap) ellLen = 0;

  const uint8_t *data = reinterpret_cast<const uint8_t *>(src);
  size_t i = 0;
  size_t pos = 0;
  size_t lastEllipsisCut = 0;
  bool truncated = false;

  while (data[i] != 0x00) {
    uint8_t c = data[i];

    char seqBuf[8];
    size_t seqLen = 0;
    size_t consume = 1;

    if (c == '"') {
      seqBuf[0] = '\\'; seqBuf[1] = '"'; seqLen = 2;
    } else if (c == '\\') {
      seqBuf[0] = '\\'; seqBuf[1] = '\\'; seqLen = 2;
    } else if (c == '\b') {
      seqBuf[0] = '\\'; seqBuf[1] = 'b'; seqLen = 2;
    } else if (c == '\f') {
      seqBuf[0] = '\\'; seqBuf[1] = 'f'; seqLen = 2;
    } else if (c == '\n') {
      seqBuf[0] = '\\'; seqBuf[1] = 'n'; seqLen = 2;
    } else if (c == '\r') {
      seqBuf[0] = '\\'; seqBuf[1] = 'r'; seqLen = 2;
    } else if (c == '\t') {
      seqBuf[0] = '\\'; seqBuf[1] = 't'; seqLen = 2;
    } else if (c < 0x20 || c == 0x7F) {
      snprintf(seqBuf, sizeof(seqBuf), "\\u%04x", static_cast<unsigned>(c));
      seqLen = 6;
    } else if (c < 0x80) {
      seqBuf[0] = static_cast<char>(c);
      seqLen = 1;
    } else {
      size_t avail = 1;
      while (avail < 4 && data[i + avail] != 0x00) {
        avail++;
      }
      size_t utf8Len = validUtf8CharLen(&data[i], avail);
      if (utf8Len > 0 && utf8Len <= 4) {
        memcpy(seqBuf, &data[i], utf8Len);
        seqLen = utf8Len;
        consume = utf8Len;
      } else {
        seqBuf[0] = '?';
        seqLen = 1;
        consume = 1;
      }
    }

    if (pos + seqLen > cap) {
      truncated = true;
      break;
    }
    memcpy(out + pos, seqBuf, seqLen);
    pos += seqLen;
    if (pos + ellLen <= cap) {
      lastEllipsisCut = pos;
    }
    i += consume;
  }

  if (truncated && ellLen > 0) {
    pos = lastEllipsisCut;
    memcpy(out + pos, ellipsis, ellLen);
    pos += ellLen;
  }
  out[pos] = '\0';
  return pos;
}

size_t jsonEscapeToBuf(const char *src, char *out, size_t outSize) {
  return jsonEscapeTruncatedToBuf(src, out, outSize, static_cast<size_t>(-1), "");
}

// 802.11 frame parsers

void extractSsidCstr(const uint8_t *frame, int totalLen, int possibleOffset, char *out, size_t outSize) {
  if (!out || outSize == 0) return;
  out[0] = '\0';
  if (!frame || possibleOffset < 0 || totalLen < possibleOffset + 2) {
    return;
  }
  int offset = possibleOffset;
  // Walk IE TLVs until SSID (tag 0) is found or frame bounds end (zero heap allocation, RX-safe)
  while (offset + 2 <= totalLen) {
    uint8_t tagNumber = frame[offset];
    uint8_t tagLength = frame[offset + 1];
    if (offset + 2 + static_cast<int>(tagLength) > totalLen) break;  // malformed TLV length
    if (tagNumber == 0) {
      sanitizeUtf8BytesToCstr(&frame[offset + 2], static_cast<size_t>(tagLength), out, outSize, true);
      return;
    }
    offset += 2 + static_cast<int>(tagLength);
  }
}

bool isEAPOL(const uint8_t *buf, int len) {
  if (!buf || len < 32) return false;
  uint8_t ftype = static_cast<uint8_t>((buf[0] & 0x0C) >> 2);
  if (ftype != 2) return false;  // must be 802.11 Data frame
  // Compute exact 802.11 MAC header length across 4-Address(WDS), QoS, and QoS+HTC variants
  int hdrLen = 24;
  if ((buf[1] & 0x03) == 0x03) hdrLen += 6;  // ToDS=1 & FromDS=1 -> 4-Address (+6B)
  bool isQoS = ((buf[0] & 0x80) != 0);
  if (isQoS) {
    hdrLen += 2;  // QoS Data (Subtype bit3)
    if ((buf[1] & 0x80) != 0) {
      hdrLen += 4;  // +HTC is present only when QoS Data and Order bit are both set
    }
  }
  if (len < hdrLen + 8) return false;
  // LLC/SNAP (AA AA 03 00 00 00) + EtherType 0x888E (EAPOL)
  return (buf[hdrLen] == 0xAA && buf[hdrLen + 1] == 0xAA && buf[hdrLen + 2] == 0x03 &&
          buf[hdrLen + 3] == 0x00 && buf[hdrLen + 4] == 0x00 && buf[hdrLen + 5] == 0x00 &&
          buf[hdrLen + 6] == 0x88 && buf[hdrLen + 7] == 0x8E);
}

// HTTP header parsers

void parseHttpRequestLineCstr(const char *hdrBuf, size_t hdrLen,
                              char *methodOut, size_t methodCap,
                              char *fullPathOut, size_t pathCap) {
  if (methodOut && methodCap > 0) methodOut[0] = '\0';
  if (fullPathOut && pathCap > 0) {
    boundedStrCopy(fullPathOut, pathCap, "/");
  }
  if (!hdrBuf || hdrLen == 0) return;

  size_t lineEnd = 0;
  while (lineEnd < hdrLen && hdrBuf[lineEnd] != '\n') lineEnd++;
  if (lineEnd > 0 && hdrBuf[lineEnd - 1] == '\r') lineEnd--;

  size_t sp1 = 0;
  while (sp1 < lineEnd && hdrBuf[sp1] != ' ') sp1++;
  if (sp1 == 0 || sp1 >= lineEnd) return;

  if (methodOut && methodCap > 0) {
    if (sp1 >= methodCap) {
      methodOut[0] = '\0';
      return;
    }
    for (size_t i = 0; i < sp1; i++) {
      methodOut[i] = static_cast<char>(toupper(static_cast<unsigned char>(hdrBuf[i])));
    }
    methodOut[sp1] = '\0';
  }

  size_t pathStart = sp1 + 1;
  while (pathStart < lineEnd && hdrBuf[pathStart] == ' ') pathStart++;
  size_t pathEnd = pathStart;
  while (pathEnd < lineEnd && hdrBuf[pathEnd] != ' ') pathEnd++;

  if (fullPathOut && pathCap > 0 && pathEnd > pathStart) {
    size_t copyLen = pathEnd - pathStart;
    if (copyLen >= pathCap) copyLen = pathCap - 1;
    memcpy(fullPathOut, hdrBuf + pathStart, copyLen);
    fullPathOut[copyLen] = '\0';
  }
}

int parseContentLengthHeaderCstr(const char *hdrBuf, size_t hdrLen, long &outLen) {
  outLen = 0;
  if (!hdrBuf || hdrLen == 0) return 0;

  size_t pos = 0;
  while (pos < hdrLen) {
    size_t nl = pos;
    while (nl < hdrLen && hdrBuf[nl] != '\n') nl++;
    size_t lineEnd = nl;
    if (lineEnd > pos && hdrBuf[lineEnd - 1] == '\r') lineEnd--;

    size_t lineLen = lineEnd - pos;
    if (lineLen >= 15 && asciiPrefixEqualsIgnoreCase(hdrBuf + pos, "Content-Length:", 15)) {
      size_t vStart = pos + 15;
      while (vStart < lineEnd && isspace(static_cast<unsigned char>(hdrBuf[vStart]))) vStart++;
      size_t vEnd = lineEnd;
      while (vEnd > vStart && isspace(static_cast<unsigned char>(hdrBuf[vEnd - 1]))) vEnd--;

      size_t vLen = vEnd - vStart;
      if (vLen == 0 || vLen >= 24) return -1;
      char valBuf[24];
      memcpy(valBuf, hdrBuf + vStart, vLen);
      valBuf[vLen] = '\0';

      if (!isdigit(static_cast<unsigned char>(valBuf[0]))) {
        return -1;
      }
      long parsed = 0;
      if (!parseStrictLongCstr(valBuf, parsed) || parsed < 0) {
        return -1;
      }
      outLen = parsed;
      return 1;
    }
    pos = nl + 1;
  }
  return 0;
}

// CRC32 & strict integer parsing

uint32_t calcCrc32(const uint8_t *data, size_t len) {
  if (!data && len > 0) return 0;
  uint32_t crc = 0xFFFFFFFFU;
  for (size_t i = 0; i < len; i++) {
    crc ^= data[i];
    for (int b = 0; b < 8; b++) {
      crc = (crc & 1U) ? ((crc >> 1) ^ 0xEDB88320U) : (crc >> 1);
    }
  }
  return crc ^ 0xFFFFFFFFU;
}

bool parseStrictLongCstr(const char *cstr, long &out) {
  if (!cstr || cstr[0] == '\0' || isspace(static_cast<unsigned char>(cstr[0]))) return false;
  char *endPtr = nullptr;
  errno = 0;
  long val = strtol(cstr, &endPtr, 10);
  if (errno == ERANGE || endPtr == cstr || *endPtr != '\0') return false;
  out = val;
  return true;
}

TargetSpecKind parseTargetSpecCstr(const char *rawSpec,
                                   long *outIndices, size_t maxIndices,
                                   size_t &outCount,
                                   char *errBuf, size_t errCap) {
  outCount = 0;
  if (errBuf && errCap > 0) errBuf[0] = '\0';
  if (!rawSpec) return TARGET_SPEC_EMPTY;

  size_t len = boundedStrLen(rawSpec, 4096U);
  size_t start = 0;
  while (start < len && isspace(static_cast<unsigned char>(rawSpec[start]))) start++;
  size_t end = len;
  while (end > start && isspace(static_cast<unsigned char>(rawSpec[end - 1]))) end--;

  if (start == end) {
    return TARGET_SPEC_EMPTY;
  }

  size_t trimmedLen = end - start;
  if (trimmedLen == 3 && asciiPrefixEqualsIgnoreCase(rawSpec + start, "all", 3)) {
    return TARGET_SPEC_ALL;
  }

  size_t pos = start;
  while (pos <= end) {
    size_t comma = pos;
    while (comma < end && rawSpec[comma] != ',') comma++;

    size_t tokStart = pos;
    while (tokStart < comma && isspace(static_cast<unsigned char>(rawSpec[tokStart]))) tokStart++;
    size_t tokEnd = comma;
    while (tokEnd > tokStart && isspace(static_cast<unsigned char>(rawSpec[tokEnd - 1]))) tokEnd--;

    size_t tokLen = tokEnd - tokStart;
    if (tokLen == 0) {
      boundedStrCopy(errBuf, errCap, "Empty token in target index list.");
      outCount = 0;
      return TARGET_SPEC_INVALID;
    }

    char tokBuf[32];
    if (tokLen >= sizeof(tokBuf)) {
      boundedStrCopy(errBuf, errCap, "Target index token too long.");
      outCount = 0;
      return TARGET_SPEC_INVALID;
    }
    memcpy(tokBuf, rawSpec + tokStart, tokLen);
    tokBuf[tokLen] = '\0';

    long parsedIdx = -1;
    if (!parseStrictLongCstr(tokBuf, parsedIdx) || parsedIdx < 0) {
      if (errBuf && errCap > 0) {
        static const char prefix[] = "Invalid target index: ";
        size_t pLen = boundedStrCopy(errBuf, errCap, prefix);
        if (pLen + 1 < errCap) {
          boundedStrCopy(errBuf + pLen, errCap - pLen, tokBuf);
        }
      }
      outCount = 0;
      return TARGET_SPEC_INVALID;
    }

    if (!outIndices || outCount >= maxIndices) {
      boundedStrCopy(errBuf, errCap, "Too many target indices.");
      outCount = 0;
      return TARGET_SPEC_INVALID;
    }
    outIndices[outCount++] = parsedIdx;

    if (comma == end) break;
    pos = comma + 1;
  }

  if (outCount == 0) {
    boundedStrCopy(errBuf, errCap, "No valid target indices provided.");
    return TARGET_SPEC_INVALID;
  }
  return TARGET_SPEC_INDICES;
}

// Strict positive uint32 decimal parser (no whitespace, no sign, 1..UINT32_MAX)
static bool parsePositiveU32Span(const char *s, size_t len, uint32_t &out) {
  if (!s || len == 0 || len > 10) return false;
  uint64_t acc = 0;
  for (size_t i = 0; i < len; i++) {
    unsigned char ch = static_cast<unsigned char>(s[i]);
    if (ch < '0' || ch > '9') return false;
    acc = acc * 10ULL + static_cast<uint64_t>(ch - '0');
    if (acc > 0xFFFFFFFFULL) return false;
  }
  if (acc == 0ULL) return false;
  out = static_cast<uint32_t>(acc);
  return true;
}

static bool asciiSpanEqualsIgnoreCase(const char *s, size_t len, const char *lit) {
  size_t litLen = boundedStrLen(lit, 64U);
  if (len != litLen) return false;
  return asciiPrefixEqualsIgnoreCase(s, lit, litLen);
}

static bool asciiSpanHasWordPrefixIgnoreCase(const char *s, size_t len, const char *word) {
  size_t wLen = boundedStrLen(word, 64U);
  if (len < wLen) return false;
  if (!asciiPrefixEqualsIgnoreCase(s, word, wLen)) return false;
  return (len == wLen) || isspace(static_cast<unsigned char>(s[wLen]));
}

static void trimSpan(const char *raw, size_t &startOut, size_t &endOut) {
  startOut = 0;
  endOut = 0;
  if (!raw) return;
  size_t len = boundedStrLen(raw, 4096U);
  size_t s = 0;
  while (s < len && isspace(static_cast<unsigned char>(raw[s]))) s++;
  size_t e = len;
  while (e > s && isspace(static_cast<unsigned char>(raw[e - 1]))) e--;
  startOut = s;
  endOut = e;
}

bool parseStopCommandCstr(const char *raw, uint32_t &ridOut, bool &hasRidOut) {
  ridOut = 0;
  hasRidOut = false;
  size_t start = 0, end = 0;
  trimSpan(raw, start, end);
  if (start >= end) return false;

  const char *p = raw + start;
  size_t len = end - start;
  if (!asciiSpanHasWordPrefixIgnoreCase(p, len, "stop")) {
    return false;
  }
  if (len == 4) {
    return true;
  }

  size_t pos = 4;
  while (pos < len && isspace(static_cast<unsigned char>(p[pos]))) pos++;
  if (pos >= len) return true;

  // Check for "stop #<rid>"
  if (p[pos] == '#') {
    uint32_t parsed = 0;
    if (!parsePositiveU32Span(p + pos + 1, len - (pos + 1), parsed)) {
      return false;
    }
    ridOut = parsed;
    hasRidOut = true;
    return true;
  }

  // Check for "stop deauther"
  if (asciiSpanEqualsIgnoreCase(p + pos, len - pos, "deauther")) {
    return true;
  }

  // Check for "stop all" or "stop all #<rid>"
  if (asciiSpanHasWordPrefixIgnoreCase(p + pos, len - pos, "all")) {
    size_t afterAll = pos + 3;
    while (afterAll < len && isspace(static_cast<unsigned char>(p[afterAll]))) afterAll++;
    if (afterAll == len) {
      return true;
    }
    if (p[afterAll] == '#') {
      uint32_t parsed = 0;
      if (!parsePositiveU32Span(p + afterAll + 1, len - (afterAll + 1), parsed)) {
        return false;
      }
      ridOut = parsed;
      hasRidOut = true;
      return true;
    }
  }
  return false;
}

bool parseUnlockCommandCstr(const char *raw, uint32_t &epochOut, bool &hasEpochOut) {
  epochOut = 0;
  hasEpochOut = false;
  size_t start = 0, end = 0;
  trimSpan(raw, start, end);
  if (start >= end) return false;

  const char *p = raw + start;
  size_t len = end - start;
  if (!asciiSpanHasWordPrefixIgnoreCase(p, len, "unlock")) {
    return false;
  }
  if (len == 6) {
    return true;
  }
  size_t pos = 6;
  while (pos < len && isspace(static_cast<unsigned char>(p[pos]))) pos++;
  if (pos >= len) return true;

  uint32_t parsed = 0;
  if (!parsePositiveU32Span(p + pos, len - pos, parsed)) {
    return false;
  }
  epochOut = parsed;
  hasEpochOut = true;
  return true;
}

bool isRfStartCommandWhileLatchedCstr(const char *raw) {
  size_t start = 0, end = 0;
  trimSpan(raw, start, end);
  if (start >= end) return false;

  const char *p = raw + start;
  size_t len = end - start;

  if (asciiSpanHasWordPrefixIgnoreCase(p, len, "start") ||
      asciiSpanHasWordPrefixIgnoreCase(p, len, "disassoc") ||
      asciiSpanHasWordPrefixIgnoreCase(p, len, "attack_time") ||
      asciiSpanHasWordPrefixIgnoreCase(p, len, "single_ap") ||
      asciiSpanHasWordPrefixIgnoreCase(p, len, "single") ||
      asciiSpanEqualsIgnoreCase(p, len, "random_attack") ||
      asciiSpanEqualsIgnoreCase(p, len, "beacon_flood") ||
      asciiSpanEqualsIgnoreCase(p, len, "beacon flood") ||
      asciiSpanEqualsIgnoreCase(p, len, "probe_flood") ||
      asciiSpanEqualsIgnoreCase(p, len, "probe flood") ||
      asciiSpanEqualsIgnoreCase(p, len, "signal_jam") ||
      asciiSpanEqualsIgnoreCase(p, len, "signal jam") ||
      asciiSpanEqualsIgnoreCase(p, len, "deauth_sniff") ||
      asciiSpanEqualsIgnoreCase(p, len, "deauth sniff") ||
      asciiSpanHasWordPrefixIgnoreCase(p, len, "sniff") ||
      asciiSpanHasWordPrefixIgnoreCase(p, len, "sniff_time") ||
      asciiSpanEqualsIgnoreCase(p, len, "scan")) {
    return true;
  }
  // Block "set ch ..." while latched so radio channel cannot be mutated under stop lock
  if (asciiSpanHasWordPrefixIgnoreCase(p, len, "set")) {
    size_t pos = 3;
    while (pos < len && isspace(static_cast<unsigned char>(p[pos]))) pos++;
    if (pos < len && asciiSpanHasWordPrefixIgnoreCase(p + pos, len - pos, "ch")) {
      return true;
    }
  }
  return false;
}

void StopLatchState::reset() {
  stopEpoch = 0U;
  stopLatched = false;
  abortActive = false;
  priorityStopPending = false;
  pendingStopAckRid = 0U;
  pendingStopAckHasRid = false;
  activeRfOwner = CTRL_CH_NONE;
  bleSessionGen = 1U;
}

uint32_t StopLatchState::triggerEmergencyStop(bool hasRid, uint32_t rid) {
  stopEpoch++;
  if (stopEpoch == 0U) stopEpoch = 1U;  // avoid 0 sentinel on 32-bit wrap
  stopLatched = true;
  abortActive = true;
  priorityStopPending = true;
  if (hasRid) {
    pendingStopAckRid = rid;
    pendingStopAckHasRid = true;
  } else if (!pendingStopAckHasRid) {
    pendingStopAckRid = 0U;
  }
  activeRfOwner = CTRL_CH_NONE;
  return stopEpoch;
}

bool StopLatchState::consumePendingStop(uint32_t &epochOut, bool &hasRidOut, uint32_t &ridOut) {
  if (!priorityStopPending) {
    return false;
  }
  priorityStopPending = false;
  epochOut = stopEpoch;
  hasRidOut = pendingStopAckHasRid;
  ridOut = pendingStopAckRid;
  pendingStopAckHasRid = false;
  pendingStopAckRid = 0U;
  return true;
}

void StopLatchState::completeStopExecution() {
  if (!priorityStopPending) {
    abortActive = false;
  }
}

bool StopLatchState::shouldDropQueuedCommand(uint32_t enqueueEpoch, ControlChannel ch, uint32_t enqueueBleGen) const {
  if (enqueueEpoch != stopEpoch) {
    return true;
  }
  if (ch == CTRL_CH_BLE && enqueueBleGen != bleSessionGen) {
    return true;
  }
  return false;
}

bool StopLatchState::canExecuteCommand(const char *cmd, ControlChannel ch, char *errBuf, size_t errCap) const {
  (void)ch;
  if (errBuf && errCap > 0) errBuf[0] = '\0';
  if (!stopLatched) return true;
  if (!isRfStartCommandWhileLatchedCstr(cmd)) return true;
  if (errBuf && errCap > 0) {
    snprintf(errBuf, errCap,
             "Emergency stop latched (epoch=%lu). Send 'unlock %lu' to resume.",
             static_cast<unsigned long>(stopEpoch),
             static_cast<unsigned long>(stopEpoch));
  }
  return false;
}

bool StopLatchState::tryUnlock(ControlChannel ch, bool hasEpoch, uint32_t reqEpoch, char *errBuf, size_t errCap) {
  if (errBuf && errCap > 0) errBuf[0] = '\0';
  if (!stopLatched) {
    return true;
  }
  if (ch != CTRL_CH_SERIAL) {
    if (!hasEpoch || reqEpoch != stopEpoch) {
      if (errBuf && errCap > 0) {
        snprintf(errBuf, errCap,
                 "Unlock epoch mismatch (current=%lu). Send 'unlock %lu'.",
                 static_cast<unsigned long>(stopEpoch),
                 static_cast<unsigned long>(stopEpoch));
      }
      return false;
    }
  } else if (hasEpoch && reqEpoch != stopEpoch) {
    if (errBuf && errCap > 0) {
      snprintf(errBuf, errCap,
               "Unlock epoch mismatch (current=%lu). Send 'unlock %lu'.",
               static_cast<unsigned long>(stopEpoch),
               static_cast<unsigned long>(stopEpoch));
    }
    return false;
  }
  stopLatched = false;
  if (!priorityStopPending) {
    abortActive = false;
  }
  return true;
}

bool StopLatchState::onBleDisconnected(bool untimedPromiscActive) {
  bleSessionGen++;
  if (bleSessionGen == 0U) bleSessionGen = 1U;
  if (activeRfOwner == CTRL_CH_BLE || untimedPromiscActive) {
    triggerEmergencyStop(false, 0U);
    return true;
  }
  return false;
}

void StopLatchState::onBleConnected() {
  bleSessionGen++;
  if (bleSessionGen == 0U) bleSessionGen = 1U;
}

void StopLatchState::markRfStarted(ControlChannel owner) {
  if (owner != CTRL_CH_NONE) {
    activeRfOwner = owner;
  }
}

void StopLatchState::markRfIdle() {
  activeRfOwner = CTRL_CH_NONE;
}

BoundedSendResult sendBufferBounded(const uint8_t *data,
                                    size_t totalLen,
                                    size_t maxChunkSize,
                                    uint32_t wallBudgetMs,
                                    uint32_t stallTimeoutMs,
                                    const BoundedSendOps &ops,
                                    size_t *bytesSentOut) {
  if (bytesSentOut) *bytesSentOut = 0;
  if (totalLen == 0) return BOUNDED_SEND_OK;
  if (!data || !ops.writeChunk || !ops.nowMs) return BOUNDED_SEND_IO_ERROR;
  if (maxChunkSize == 0) maxChunkSize = 1024U;

  uint32_t startMs = ops.nowMs(ops.ctx);
  uint32_t lastProgressMs = startMs;
  size_t sent = 0;

  while (sent < totalLen) {
    if (ops.shouldAbort && ops.shouldAbort(ops.ctx)) {
      if (bytesSentOut) *bytesSentOut = sent;
      return BOUNDED_SEND_ABORTED_BY_STOP;
    }
    uint32_t nowMs = ops.nowMs(ops.ctx);
    if (wallBudgetMs > 0 && static_cast<uint32_t>(nowMs - startMs) >= wallBudgetMs) {
      if (bytesSentOut) *bytesSentOut = sent;
      return BOUNDED_SEND_WALL_TIMEOUT;
    }

    size_t remain = totalLen - sent;
    size_t toSend = (remain > maxChunkSize) ? maxChunkSize : remain;
    int r = ops.writeChunk(ops.ctx, data + sent, toSend);
    if (r > 0) {
      sent += static_cast<size_t>(r);
      lastProgressMs = ops.nowMs(ops.ctx);
      if (sent < totalLen) {
        if (ops.shouldAbort && ops.shouldAbort(ops.ctx)) {
          if (bytesSentOut) *bytesSentOut = sent;
          return BOUNDED_SEND_ABORTED_BY_STOP;
        }
        uint32_t afterMs = ops.nowMs(ops.ctx);
        if (wallBudgetMs > 0 && static_cast<uint32_t>(afterMs - startMs) >= wallBudgetMs) {
          if (bytesSentOut) *bytesSentOut = sent;
          return BOUNDED_SEND_WALL_TIMEOUT;
        }
        if (ops.onWait) {
          ops.onWait(ops.ctx, 2U);
        }
      }
    } else if (r == 0) {
      uint32_t afterMs = ops.nowMs(ops.ctx);
      if (ops.shouldAbort && ops.shouldAbort(ops.ctx)) {
        if (bytesSentOut) *bytesSentOut = sent;
        return BOUNDED_SEND_ABORTED_BY_STOP;
      }
      if (wallBudgetMs > 0 && static_cast<uint32_t>(afterMs - startMs) >= wallBudgetMs) {
        if (bytesSentOut) *bytesSentOut = sent;
        return BOUNDED_SEND_WALL_TIMEOUT;
      }
      if (stallTimeoutMs > 0 && static_cast<uint32_t>(afterMs - lastProgressMs) >= stallTimeoutMs) {
        if (bytesSentOut) *bytesSentOut = sent;
        return BOUNDED_SEND_STALL_TIMEOUT;
      }
      if (ops.onWait) {
        ops.onWait(ops.ctx, 5U);
      }
    } else {
      if (bytesSentOut) *bytesSentOut = sent;
      return BOUNDED_SEND_IO_ERROR;
    }
  }

  if (bytesSentOut) *bytesSentOut = sent;
  return BOUNDED_SEND_OK;
}

//==========================================================
// WD-09: Dual-Slot Atomic Flash Persistence & Safe Recovery
//==========================================================

static bool isAllErasedBytes(const uint8_t *buf, size_t len) {
  if (!buf) return false;
  for (size_t i = 0; i < len; i++) {
    if (buf[i] != 0xFFU) return false;
  }
  return true;
}

static bool isNewerGen(uint32_t candidateGen, uint32_t currentGen) {
  if (candidateGen == 0U || candidateGen == currentGen) return false;
  if (currentGen == 0U) return true;
  return static_cast<uint32_t>(candidateGen - currentGen) < 0x80000000UL;
}

static uint32_t nextMonotonicGen(uint32_t currentGen) {
  uint32_t next = currentGen + 1UL;
  if (next == 0UL) next = 1UL;
  return next;
}

static bool isBoundedNulTerminated(const char *buf, size_t bufSize, size_t &outLen) {
  if (!buf || bufSize == 0U) return false;
  for (size_t i = 0; i < bufSize; i++) {
    if (buf[i] == '\0') {
      outLen = i;
      return true;
    }
  }
  return false;
}

bool isPublicDefaultApPasswordCstr(const char *pass) {
  if (!pass) return false;
  size_t passLen = boundedStrLen(pass, 65U);
  size_t defLen = boundedStrLen(CFG_LEGACY_PUBLIC_PASS_STR, 65U);
  if (passLen != defLen) return false;
  return memcmp(pass, CFG_LEGACY_PUBLIC_PASS_STR, defLen) == 0;
}

bool isValidCustomApPasswordCstr(const char *pass) {
  if (!pass) return false;
  size_t passLen = boundedStrLen(pass, 65U);
  if (passLen < 8U || passLen > 63U) return false;
  if (isPublicDefaultApPasswordCstr(pass)) return false;
  return true;
}

void PersistConfigData::initSafeDefaults() {
  memset(this, 0, sizeof(PersistConfigData));
  boundedStrCopy(ap_ssid, sizeof(ap_ssid), CFG_DEFAULT_SSID_STR);
  ap_pass[0] = '\0';  // NEVER silently fall back to public default weak password
  boundedStrCopy(ble_name, sizeof(ble_name), CFG_DEFAULT_BLE_NAME_STR);
  cycle_delay = 2000UL;
  scan_time = 5000UL;
  num_send_frames = 3UL;
  start_channel = 1;
  scan_between_cycles = 0U;
  use_led = 1U;
  flags = 0UL;
  pass_ver = 0UL;
}

bool PersistConfigData::equals(const PersistConfigData &other) const {
  return (strncmp(ap_ssid, other.ap_ssid, sizeof(ap_ssid)) == 0) &&
         (strncmp(ap_pass, other.ap_pass, sizeof(ap_pass)) == 0) &&
         (strncmp(ble_name, other.ble_name, sizeof(ble_name)) == 0) &&
         (cycle_delay == other.cycle_delay) &&
         (scan_time == other.scan_time) &&
         (num_send_frames == other.num_send_frames) &&
         (start_channel == other.start_channel) &&
         (scan_between_cycles == other.scan_between_cycles) &&
         (use_led == other.use_led) &&
         (flags == other.flags) &&
         (pass_ver == other.pass_ver);
}

bool validatePersistConfigData(const PersistConfigData &data) {
  size_t ssidLen = 0U;
  if (!isBoundedNulTerminated(data.ap_ssid, sizeof(data.ap_ssid), ssidLen) ||
      ssidLen < 1U || ssidLen > 32U) {
    return false;
  }
  size_t bleLen = 0U;
  if (!isBoundedNulTerminated(data.ble_name, sizeof(data.ble_name), bleLen) ||
      bleLen < 1U || bleLen > 26U) {
    return false;
  }
  size_t passLen = 0U;
  if (!isBoundedNulTerminated(data.ap_pass, sizeof(data.ap_pass), passLen)) {
    return false;
  }
  if ((data.flags & CFG_FLAG_PROVISIONED) != 0UL) {
    if (!isValidCustomApPasswordCstr(data.ap_pass)) {
      return false;
    }
  } else {
    // Unprovisioned records must not carry the public weak default password
    if (passLen != 0U && isPublicDefaultApPasswordCstr(data.ap_pass)) {
      return false;
    }
    if (passLen != 0U && (passLen < 8U || passLen > 63U)) {
      return false;
    }
  }
  if (data.cycle_delay < 100UL || data.cycle_delay > 60000UL) return false;
  if (data.scan_time < 500UL || data.scan_time > 30000UL) return false;
  if (data.num_send_frames < 1UL || data.num_send_frames > 100UL) return false;
  if (!(data.start_channel == 1 || (data.start_channel >= 36 && data.start_channel <= 165))) return false;
  if (data.scan_between_cycles > 1U) return false;
  if (data.use_led > 1U) return false;
  return true;
}

void packPersistSlotV4(const PersistConfigData &data, uint32_t gen, PersistSlotV4 &outSlot) {
  memset(&outSlot, 0, sizeof(PersistSlotV4));
  outSlot.magic = CFG_MAGIC_V4;
  outSlot.version = CFG_VERSION_V4;
  outSlot.size = static_cast<uint16_t>(sizeof(PersistSlotV4));
  outSlot.gen = (gen == 0UL) ? 1UL : gen;
  outSlot.flags = data.flags;
  outSlot.pass_ver = data.pass_ver;
  boundedStrCopy(outSlot.ap_ssid, sizeof(outSlot.ap_ssid), data.ap_ssid);
  boundedStrCopy(outSlot.ap_pass, sizeof(outSlot.ap_pass), data.ap_pass);
  boundedStrCopy(outSlot.ble_name, sizeof(outSlot.ble_name), data.ble_name);
  outSlot.cycle_delay = data.cycle_delay;
  outSlot.scan_time = data.scan_time;
  outSlot.num_send_frames = data.num_send_frames;
  outSlot.start_channel = data.start_channel;
  outSlot.scan_between_cycles = data.scan_between_cycles;
  outSlot.use_led = data.use_led;
  outSlot.reserved[0] = 0U;
  outSlot.crc32 = calcCrc32(reinterpret_cast<const uint8_t *>(&outSlot), offsetof(PersistSlotV4, crc32));
  outSlot.trailer_magic = CFG_TRAILER_MAGIC_V4;
}

bool unpackPersistSlotV4(const PersistSlotV4 &slot, PersistConfigData &outData) {
  outData.initSafeDefaults();
  if (!validatePersistSlotV4(slot)) {
    return false;
  }
  boundedStrCopy(outData.ap_ssid, sizeof(outData.ap_ssid), slot.ap_ssid);
  boundedStrCopy(outData.ap_pass, sizeof(outData.ap_pass), slot.ap_pass);
  boundedStrCopy(outData.ble_name, sizeof(outData.ble_name), slot.ble_name);
  outData.cycle_delay = slot.cycle_delay;
  outData.scan_time = slot.scan_time;
  outData.num_send_frames = slot.num_send_frames;
  outData.start_channel = slot.start_channel;
  outData.scan_between_cycles = slot.scan_between_cycles;
  outData.use_led = slot.use_led;
  outData.flags = slot.flags;
  outData.pass_ver = slot.pass_ver;
  return true;
}

bool validatePersistSlotV4(const PersistSlotV4 &slot) {
  if (slot.magic != CFG_MAGIC_V4 ||
      slot.version != CFG_VERSION_V4 ||
      slot.size != static_cast<uint16_t>(sizeof(PersistSlotV4)) ||
      slot.gen == 0UL ||
      slot.trailer_magic != CFG_TRAILER_MAGIC_V4) {
    return false;
  }
  uint32_t expectedCrc = calcCrc32(reinterpret_cast<const uint8_t *>(&slot), offsetof(PersistSlotV4, crc32));
  if (slot.crc32 != expectedCrc) {
    return false;
  }
  PersistConfigData checkData;
  memset(&checkData, 0, sizeof(PersistConfigData));
  memcpy(checkData.ap_ssid, slot.ap_ssid, sizeof(checkData.ap_ssid));
  memcpy(checkData.ap_pass, slot.ap_pass, sizeof(checkData.ap_pass));
  memcpy(checkData.ble_name, slot.ble_name, sizeof(checkData.ble_name));
  checkData.cycle_delay = slot.cycle_delay;
  checkData.scan_time = slot.scan_time;
  checkData.num_send_frames = slot.num_send_frames;
  checkData.start_channel = slot.start_channel;
  checkData.scan_between_cycles = slot.scan_between_cycles;
  checkData.use_led = slot.use_led;
  checkData.flags = slot.flags;
  checkData.pass_ver = slot.pass_ver;
  return validatePersistConfigData(checkData);
}

bool validatePersistConfigV3(const PersistConfigV3 &legacy) {
  if (legacy.magic != CFG_MAGIC_V3 ||
      legacy.version != CFG_VERSION_V3 ||
      legacy.size != static_cast<uint16_t>(sizeof(PersistConfigV3))) {
    return false;
  }
  uint32_t expectedCrc = calcCrc32(reinterpret_cast<const uint8_t *>(&legacy), offsetof(PersistConfigV3, crc32));
  return legacy.crc32 == expectedCrc;
}

static bool migrateLegacyV3ToData(const PersistConfigV3 &legacy, PersistConfigData &outData) {
  outData.initSafeDefaults();
  char ssidBuf[33];
  char passBuf[65];
  char bleBuf[27];
  memcpy(ssidBuf, legacy.ap_ssid, sizeof(ssidBuf));
  memcpy(passBuf, legacy.ap_pass, sizeof(passBuf));
  memcpy(bleBuf, legacy.ble_name, sizeof(bleBuf));
  ssidBuf[sizeof(ssidBuf) - 1U] = '\0';
  passBuf[sizeof(passBuf) - 1U] = '\0';
  bleBuf[sizeof(bleBuf) - 1U] = '\0';

  size_t ssidLen = boundedStrLen(ssidBuf, sizeof(ssidBuf));
  if (ssidLen >= 1U && ssidLen <= 32U) {
    boundedStrCopy(outData.ap_ssid, sizeof(outData.ap_ssid), ssidBuf);
  }
  size_t bleLen = boundedStrLen(bleBuf, sizeof(bleBuf));
  if (bleLen >= 1U && bleLen <= 26U) {
    boundedStrCopy(outData.ble_name, sizeof(outData.ble_name), bleBuf);
  }
  if (legacy.cycle_delay >= 100UL && legacy.cycle_delay <= 60000UL) {
    outData.cycle_delay = legacy.cycle_delay;
  }
  if (legacy.scan_time >= 500UL && legacy.scan_time <= 30000UL) {
    outData.scan_time = legacy.scan_time;
  }
  if (legacy.num_send_frames >= 1UL && legacy.num_send_frames <= 100UL) {
    outData.num_send_frames = legacy.num_send_frames;
  }
  if (legacy.start_channel == 1 || (legacy.start_channel >= 36 && legacy.start_channel <= 165)) {
    outData.start_channel = legacy.start_channel;
  }
  if (legacy.scan_between_cycles <= 1U) {
    outData.scan_between_cycles = legacy.scan_between_cycles;
  }
  if (legacy.use_led <= 1U) {
    outData.use_led = legacy.use_led;
  }

  if (isValidCustomApPasswordCstr(passBuf)) {
    boundedStrCopy(outData.ap_pass, sizeof(outData.ap_pass), passBuf);
    outData.flags = CFG_FLAG_PROVISIONED;
    outData.pass_ver = 1UL;
    return true;
  }

  // Public default password ("12345678") or malformed password -> safe unprovisioned state
  outData.ap_pass[0] = '\0';
  outData.flags = 0UL;
  outData.pass_ver = 0UL;
  return false;
}

void DualSlotFlashStore::reset() {
  activeSlot = -1;
  activeGen = 0UL;
  hasValidSlot = false;
  legacyCleanupOk = true;
  lastCommitted.initSafeDefaults();
}

FlashLoadStatus DualSlotFlashStore::load(const FlashStorageOps &ops, PersistConfigData &outData) {
  reset();
  outData.initSafeDefaults();
  if (!ops.read) {
    return FLASH_LOAD_IO_ERROR;
  }

  PersistSlotV4 slotA;
  PersistSlotV4 slotB;
  memset(&slotA, 0xFF, sizeof(slotA));
  memset(&slotB, 0xFF, sizeof(slotB));

  bool readAOk = ops.read(ops.ctx, FLASH_CFG_SLOT_A_ADDR,
                          reinterpret_cast<uint8_t *>(&slotA), sizeof(slotA));
  bool readBOk = ops.read(ops.ctx, FLASH_CFG_SLOT_B_ADDR,
                          reinterpret_cast<uint8_t *>(&slotB), sizeof(slotB));
  if (!readAOk || !readBOk) {
    return FLASH_LOAD_IO_ERROR;
  }

  bool blankA = isAllErasedBytes(reinterpret_cast<const uint8_t *>(&slotA), sizeof(slotA));
  bool blankB = isAllErasedBytes(reinterpret_cast<const uint8_t *>(&slotB), sizeof(slotB));
  bool validA = !blankA && validatePersistSlotV4(slotA);
  bool validB = !blankB && validatePersistSlotV4(slotB);

  if (validA || validB) {
    int8_t chosen = -1;
    bool otherCorrupt = false;
    if (validA && validB) {
      chosen = isNewerGen(slotB.gen, slotA.gen) ? 1 : 0;
    } else if (validA) {
      chosen = 0;
      otherCorrupt = !blankB;
    } else {
      chosen = 1;
      otherCorrupt = !blankA;
    }

    const PersistSlotV4 &winner = (chosen == 0) ? slotA : slotB;
    if (!unpackPersistSlotV4(winner, outData)) {
      outData.initSafeDefaults();
      return FLASH_LOAD_DUAL_CORRUPT_RECOVERY;
    }

    activeSlot = chosen;
    activeGen = winner.gen;
    hasValidSlot = true;
    lastCommitted = outData;

    if (otherCorrupt) {
      return FLASH_LOAD_OK_RECOVERED_SINGLE;
    }
    if ((outData.flags & CFG_FLAG_PROVISIONED) == 0UL) {
      return FLASH_LOAD_OK_UNPROVISIONED;
    }
    return (chosen == 0) ? FLASH_LOAD_OK_SLOT_A : FLASH_LOAD_OK_SLOT_B;
  }

  // Neither Slot A nor Slot B is valid.
  // If both slots contain non-0xFF corrupt bytes, enter Safe Recovery Mode immediately (4.2-A).
  if (!blankA && !blankB) {
    outData.initSafeDefaults();
    return FLASH_LOAD_DUAL_CORRUPT_RECOVERY;
  }

  // At least one new slot is still blank (fresh upgrade or power loss mid-migration):
  // probe legacy WDK3 at 0x00100000.
  PersistConfigV3 legacy;
  memset(&legacy, 0xFF, sizeof(legacy));
  if (!ops.read(ops.ctx, FLASH_CFG_LEGACY_ADDR,
                reinterpret_cast<uint8_t *>(&legacy), sizeof(legacy))) {
    outData.initSafeDefaults();
    return FLASH_LOAD_IO_ERROR;
  }

  bool legacyBlank = isAllErasedBytes(reinterpret_cast<const uint8_t *>(&legacy), sizeof(legacy));
  if (!legacyBlank && validatePersistConfigV3(legacy)) {
    PersistConfigData migrated;
    bool customPassKept = migrateLegacyV3ToData(legacy, migrated);

    // Commit migrated V4 config into Slot A first, with full readback verification.
    // Legacy sector (0x00100000) remains untouched until Slot A commit is verified!
    FlashSaveResult commitRes = save(ops, migrated, true);
    if (commitRes != FLASH_SAVE_OK) {
      reset();
      outData.initSafeDefaults();
      return FLASH_LOAD_MIGRATION_COMMIT_FAILED;
    }

    // Only erase legacy 0x00100000 AFTER Slot A readback verification succeeded
    if (ops.eraseSector) {
      legacyCleanupOk = ops.eraseSector(ops.ctx, FLASH_CFG_LEGACY_ADDR);
    } else {
      legacyCleanupOk = false;
    }

    outData = migrated;
    return customPassKept ? FLASH_LOAD_MIGRATED_PROVISIONED : FLASH_LOAD_MIGRATED_NEEDS_PROVISIONING;
  }

  // No valid legacy WDK3 found:
  if (!blankA || !blankB) {
    // At least one V4 slot had corrupt non-0xFF data and no valid fallback exists -> Safe Recovery Mode
    outData.initSafeDefaults();
    return FLASH_LOAD_DUAL_CORRUPT_RECOVERY;
  }
  if (legacyBlank) {
    outData.initSafeDefaults();
    return FLASH_LOAD_BLANK_UNPROVISIONED;
  }
  outData.initSafeDefaults();
  return FLASH_LOAD_LEGACY_CORRUPT_RECOVERY;
}

FlashSaveResult DualSlotFlashStore::save(const FlashStorageOps &ops,
                                         const PersistConfigData &data,
                                         bool forceWrite) {
  if (!ops.read || !ops.eraseSector || !ops.write) {
    return FLASH_SAVE_WRITE_FAILED;
  }
  if (!validatePersistConfigData(data)) {
    return FLASH_SAVE_INVALID_DATA;
  }
  if (!forceWrite && hasValidSlot && lastCommitted.equals(data)) {
    return FLASH_SAVE_UNCHANGED;
  }

  int8_t targetSlot = (hasValidSlot && activeSlot == 0) ? 1 : 0;
  uint32_t targetAddr = (targetSlot == 0) ? FLASH_CFG_SLOT_A_ADDR : FLASH_CFG_SLOT_B_ADDR;
  uint32_t nextGen = hasValidSlot ? nextMonotonicGen(activeGen) : 1UL;

  PersistSlotV4 record;
  packPersistSlotV4(data, nextGen, record);

  if (!ops.eraseSector(ops.ctx, targetAddr)) {
    return FLASH_SAVE_ERASE_FAILED;
  }
  if (!ops.write(ops.ctx, targetAddr,
                 reinterpret_cast<const uint8_t *>(&record), sizeof(record))) {
    return FLASH_SAVE_WRITE_FAILED;
  }

  // Mandatory byte-for-byte readback + structural/CRC32 verification
  PersistSlotV4 verifyBuf;
  memset(&verifyBuf, 0, sizeof(verifyBuf));
  if (!ops.read(ops.ctx, targetAddr,
                reinterpret_cast<uint8_t *>(&verifyBuf), sizeof(verifyBuf))) {
    return FLASH_SAVE_VERIFY_READ_FAILED;
  }
  if (memcmp(&verifyBuf, &record, sizeof(record)) != 0 || !validatePersistSlotV4(verifyBuf)) {
    return FLASH_SAVE_VERIFY_MISMATCH;
  }

  activeSlot = targetSlot;
  activeGen = nextGen;
  hasValidSlot = true;
  lastCommitted = data;
  return FLASH_SAVE_OK;
}

const char *flashLoadStatusToStr(FlashLoadStatus status) {
  switch (status) {
    case FLASH_LOAD_OK_SLOT_A:                   return "OK_SLOT_A";
    case FLASH_LOAD_OK_SLOT_B:                   return "OK_SLOT_B";
    case FLASH_LOAD_OK_RECOVERED_SINGLE:         return "RECOVERED_SINGLE_SLOT";
    case FLASH_LOAD_OK_UNPROVISIONED:            return "OK_UNPROVISIONED";
    case FLASH_LOAD_MIGRATED_PROVISIONED:        return "MIGRATED_V3_PROVISIONED";
    case FLASH_LOAD_MIGRATED_NEEDS_PROVISIONING: return "MIGRATED_V3_WEAK_PASS_LOCKED";
    case FLASH_LOAD_BLANK_UNPROVISIONED:         return "BLANK_UNPROVISIONED";
    case FLASH_LOAD_DUAL_CORRUPT_RECOVERY:       return "DUAL_SLOT_CORRUPT_RECOVERY";
    case FLASH_LOAD_LEGACY_CORRUPT_RECOVERY:     return "LEGACY_CORRUPT_RECOVERY";
    case FLASH_LOAD_MIGRATION_COMMIT_FAILED:     return "MIGRATION_COMMIT_FAILED";
    case FLASH_LOAD_IO_ERROR:                    return "FLASH_IO_ERROR";
    default:                                     return "UNKNOWN";
  }
}

const char *flashSaveResultToStr(FlashSaveResult res) {
  switch (res) {
    case FLASH_SAVE_OK:                 return "OK";
    case FLASH_SAVE_UNCHANGED:          return "UNCHANGED";
    case FLASH_SAVE_INVALID_DATA:       return "INVALID_DATA";
    case FLASH_SAVE_ERASE_FAILED:       return "ERASE_FAILED";
    case FLASH_SAVE_WRITE_FAILED:       return "WRITE_FAILED";
    case FLASH_SAVE_VERIFY_READ_FAILED: return "VERIFY_READ_FAILED";
    case FLASH_SAVE_VERIFY_MISMATCH:    return "VERIFY_MISMATCH";
    default:                            return "UNKNOWN";
  }
}
