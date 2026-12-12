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

  size_t len = strlen(rawSpec);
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
