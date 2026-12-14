/*
 * tests/firmware/test_firmware_logic.cpp
 * Zero-dependency C++11 host-side unit tests for WiFi-Deck firmware pure logic (core_logic.cpp).
 *
 * Build & run examples:
 *   Linux/macOS/MinGW:
 *     g++ -std=c++11 -Wall -Wextra -Werror -pedantic -fsanitize=address,undefined \
 *       -I. core_logic.cpp tests/firmware/test_firmware_logic.cpp -o ./test_firmware_logic \
 *       && ./test_firmware_logic
 *   Windows MSVC (Developer Command Prompt):
 *     cl /nologo /std:c++14 /W4 /WX /EHsc /I. core_logic.cpp tests\firmware\test_firmware_logic.cpp \
 *       /Fo:build_out\ /Fe:build_out\test_firmware_logic.exe && build_out\test_firmware_logic.exe
 */
#include "core_logic.h"

#include <climits>
#include <cstdio>
#include <cstring>
#include <string>
#include <vector>

namespace {

int g_totalAssertions = 0;
int g_failedAssertions = 0;
const char *g_currentTest = "";

void failAssertion(int line, const char *expr) {
  g_failedAssertions++;
  std::fprintf(stderr, "  [FAIL] %s (line %d): %s\n", g_currentTest, line, expr);
}

#define EXPECT_TRUE(cond) \
  do { \
    g_totalAssertions++; \
    if (!(cond)) { failAssertion(__LINE__, #cond); } \
  } while (0)

#define EXPECT_FALSE(cond) EXPECT_TRUE(!(cond))

#define EXPECT_EQ(actual, expected) \
  do { \
    g_totalAssertions++; \
    auto _act = (actual); \
    auto _exp = (expected); \
    if (!(_act == _exp)) { \
      g_failedAssertions++; \
      std::fprintf(stderr, "  [FAIL] %s (line %d): %s != %s\n", g_currentTest, __LINE__, #actual, #expected); \
    } \
  } while (0)

#define EXPECT_STREQ(actual, expected) \
  do { \
    g_totalAssertions++; \
    const char *_act = (actual); \
    const char *_exp = (expected); \
    if (!_act || !_exp || std::strcmp(_act, _exp) != 0) { \
      g_failedAssertions++; \
      std::fprintf(stderr, "  [FAIL] %s (line %d): \"%s\" != \"%s\"\n", \
                   g_currentTest, __LINE__, _act ? _act : "(null)", _exp ? _exp : "(null)"); \
    } \
  } while (0)

// Helper: build a valid 802.11 Data frame with LLC/SNAP + custom EtherType at hdrLen
std::vector<uint8_t> makeDataFrame(uint8_t fc0, uint8_t fc1, int hdrLen, uint16_t etherType) {
  std::vector<uint8_t> frame(static_cast<size_t>(hdrLen + 8), 0x00);
  frame[0] = fc0;
  frame[1] = fc1;
  // LLC/SNAP header: AA AA 03 00 00 00
  frame[static_cast<size_t>(hdrLen + 0)] = 0xAA;
  frame[static_cast<size_t>(hdrLen + 1)] = 0xAA;
  frame[static_cast<size_t>(hdrLen + 2)] = 0x03;
  frame[static_cast<size_t>(hdrLen + 3)] = 0x00;
  frame[static_cast<size_t>(hdrLen + 4)] = 0x00;
  frame[static_cast<size_t>(hdrLen + 5)] = 0x00;
  // EtherType (big-endian on wire)
  frame[static_cast<size_t>(hdrLen + 6)] = static_cast<uint8_t>((etherType >> 8) & 0xFFU);
  frame[static_cast<size_t>(hdrLen + 7)] = static_cast<uint8_t>(etherType & 0xFFU);
  return frame;
}

// 1. isEAPOL tests

void test_isEAPOL_standard_data() {
  // Type=2 (Data): (0x08 & 0x0C) >> 2 == 2, Subtype=0, ToDS=1 FromDS=0 -> hdrLen=24
  std::vector<uint8_t> frame = makeDataFrame(0x08, 0x01, 24, 0x888E);
  EXPECT_TRUE(isEAPOL(frame.data(), static_cast<int>(frame.size())));

  // Non-EAPOL EtherType (IPv4 0x0800) must return false
  std::vector<uint8_t> ipv4 = makeDataFrame(0x08, 0x01, 24, 0x0800);
  EXPECT_FALSE(isEAPOL(ipv4.data(), static_cast<int>(ipv4.size())));
}

void test_isEAPOL_four_addr_wds() {
  // Data frame with ToDS=1 & FromDS=1 (fc1 & 0x03 == 0x03) -> hdrLen=30
  std::vector<uint8_t> frame = makeDataFrame(0x08, 0x03, 30, 0x888E);
  EXPECT_TRUE(isEAPOL(frame.data(), static_cast<int>(frame.size())));
  // Truncated by 1 byte -> must return false without OOB read
  EXPECT_FALSE(isEAPOL(frame.data(), static_cast<int>(frame.size()) - 1));
}

void test_isEAPOL_qos_and_htc() {
  // QoS Data: fc0 = 0x88 (Type=2, Subtype=8), Order=0 -> hdrLen=26
  std::vector<uint8_t> qos = makeDataFrame(0x88, 0x01, 26, 0x888E);
  EXPECT_TRUE(isEAPOL(qos.data(), static_cast<int>(qos.size())));
  EXPECT_FALSE(isEAPOL(qos.data(), static_cast<int>(qos.size()) - 1));

  // QoS+HTC Data: fc0 = 0x88, Order=1 (fc1 = 0x81) -> hdrLen=30
  std::vector<uint8_t> qosHtc = makeDataFrame(0x88, 0x81, 30, 0x888E);
  EXPECT_TRUE(isEAPOL(qosHtc.data(), static_cast<int>(qosHtc.size())));
  EXPECT_FALSE(isEAPOL(qosHtc.data(), static_cast<int>(qosHtc.size()) - 1));

  // 4-Address + QoS + HTC: fc0 = 0x88, fc1 = 0x83 -> hdrLen=36
  std::vector<uint8_t> wdsQosHtc = makeDataFrame(0x88, 0x83, 36, 0x888E);
  EXPECT_TRUE(isEAPOL(wdsQosHtc.data(), static_cast<int>(wdsQosHtc.size())));
  EXPECT_FALSE(isEAPOL(wdsQosHtc.data(), static_cast<int>(wdsQosHtc.size()) - 1));

  // Non-QoS Data with Order=1: +HTC is only present on QoS Data -> hdrLen remains 24
  std::vector<uint8_t> nonQosOrder = makeDataFrame(0x08, 0x80, 24, 0x888E);
  EXPECT_TRUE(isEAPOL(nonQosOrder.data(), static_cast<int>(nonQosOrder.size())));
}

void test_isEAPOL_non_data_and_malformed() {
  // Management frame (Type=0, Beacon 0x80) carrying 0x888E at offset 24 -> false
  std::vector<uint8_t> mgmt = makeDataFrame(0x80, 0x00, 24, 0x888E);
  EXPECT_FALSE(isEAPOL(mgmt.data(), static_cast<int>(mgmt.size())));

  // Control frame (Type=1, 0x04) -> false
  std::vector<uint8_t> ctrl = makeDataFrame(0x04, 0x00, 24, 0x888E);
  EXPECT_FALSE(isEAPOL(ctrl.data(), static_cast<int>(ctrl.size())));

  // Null / short / negative lengths
  uint8_t smallBuf[32] = {0x08, 0x00};
  EXPECT_FALSE(isEAPOL(nullptr, 64));
  EXPECT_FALSE(isEAPOL(smallBuf, 0));
  EXPECT_FALSE(isEAPOL(smallBuf, -5));
  EXPECT_FALSE(isEAPOL(smallBuf, 31));
}

// 2. extractSsidCstr tests

void test_extractSsidCstr_basic_and_hidden() {
  // Beacon fixed header = 36 bytes, then Tag 0 (SSID) = "TestAP"
  std::vector<uint8_t> beacon(36, 0x00);
  beacon.push_back(0x00);
  beacon.push_back(0x06);
  const char *name = "TestAP";
  beacon.insert(beacon.end(), name, name + 6);

  char out[36];
  extractSsidCstr(beacon.data(), static_cast<int>(beacon.size()), 36, out, sizeof(out));
  EXPECT_STREQ(out, "TestAP");

  // Hidden SSID (Tag 0, len 0) -> empty string
  std::vector<uint8_t> hidden(24, 0x00);
  hidden.push_back(0x00);
  hidden.push_back(0x00);
  out[0] = 'X';
  out[1] = '\0';
  extractSsidCstr(hidden.data(), static_cast<int>(hidden.size()), 24, out, sizeof(out));
  EXPECT_STREQ(out, "");

  // Non-SSID IE before Tag 0 (Tag 1 len 2, then Tag 0 "Lab5G")
  std::vector<uint8_t> probe(24, 0x00);
  probe.push_back(0x01);
  probe.push_back(0x02);
  probe.push_back(0x82);
  probe.push_back(0x84);
  probe.push_back(0x00);
  probe.push_back(0x05);
  const char *lab = "Lab5G";
  probe.insert(probe.end(), lab, lab + 5);
  extractSsidCstr(probe.data(), static_cast<int>(probe.size()), 24, out, sizeof(out));
  EXPECT_STREQ(out, "Lab5G");
}

void test_extractSsidCstr_malformed_tlv_and_bounds() {
  char out[32];

  // Tag 0 declares length 20, but only 4 bytes follow -> must stop safely and return ""
  std::vector<uint8_t> oobSsid(36, 0x00);
  oobSsid.push_back(0x00);
  oobSsid.push_back(20);
  oobSsid.push_back('A');
  oobSsid.push_back('B');
  oobSsid.push_back('C');
  oobSsid.push_back('D');
  extractSsidCstr(oobSsid.data(), static_cast<int>(oobSsid.size()), 36, out, sizeof(out));
  EXPECT_STREQ(out, "");

  // Preceding Tag 1 declares huge length exceeding frame -> stops safely
  std::vector<uint8_t> oobPrev(24, 0x00);
  oobPrev.push_back(0x01);
  oobPrev.push_back(100);
  oobPrev.push_back(0x00);
  oobPrev.push_back(0x02);
  oobPrev.push_back('O');
  oobPrev.push_back('K');
  extractSsidCstr(oobPrev.data(), static_cast<int>(oobPrev.size()), 24, out, sizeof(out));
  EXPECT_STREQ(out, "");

  // Single trailing byte at offset (incomplete TLV header)
  std::vector<uint8_t> shortTail(37, 0x00);
  extractSsidCstr(shortTail.data(), static_cast<int>(shortTail.size()), 36, out, sizeof(out));
  EXPECT_STREQ(out, "");

  // Invalid inputs: null frame, negative offset, zero outSize
  extractSsidCstr(nullptr, 64, 36, out, sizeof(out));
  EXPECT_STREQ(out, "");
  extractSsidCstr(shortTail.data(), static_cast<int>(shortTail.size()), -1, out, sizeof(out));
  EXPECT_STREQ(out, "");
  extractSsidCstr(shortTail.data(), static_cast<int>(shortTail.size()), 36, nullptr, 16);
  out[0] = 'Z';
  extractSsidCstr(shortTail.data(), static_cast<int>(shortTail.size()), 36, out, 0);
  EXPECT_EQ(out[0], 'Z');
}

void test_extractSsidCstr_utf8_and_ctrl_filter() {
  // SSID with control chars (0x01, '\n', 0x7F, 0x00) + UTF-8 U+4E2D (\xE4\xB8\xAD) + U+6587 (\xE6\x96\x87)
  std::vector<uint8_t> frame(24, 0x00);
  const uint8_t payload[] = {
      0x01, 'A', '\n', 0x7F, 0x00,
      0xE4, 0xB8, 0xAD,
      0xE6, 0x96, 0x87,
      '!'
  };
  frame.push_back(0x00);
  frame.push_back(static_cast<uint8_t>(sizeof(payload)));
  frame.insert(frame.end(), payload, payload + sizeof(payload));

  // Full buffer: control chars & NUL stripped, UTF-8 intact
  char fullOut[32];
  extractSsidCstr(frame.data(), static_cast<int>(frame.size()), 24, fullOut, sizeof(fullOut));
  EXPECT_STREQ(fullOut, "A\xE4\xB8\xAD\xE6\x96\x87!");

  // Narrow buffer (6 bytes = 5 chars + NUL): fits 'A' (1B) + U+4E2D (3B) = 4B; next 3B char does not fit
  char smallOut[6];
  extractSsidCstr(frame.data(), static_cast<int>(frame.size()), 24, smallOut, sizeof(smallOut));
  EXPECT_STREQ(smallOut, "A\xE4\xB8\xAD");
}

// 3. sanitizeUtf8BytesToCstr tests

void test_sanitizeUtf8BytesToCstr_valid_and_ctrl() {
  // ASCII + 2B (U+00E9) + 3B (U+4E2D) + 4B (U+1F600) + tab + DEL + NUL
  const uint8_t src[] = {
      'H', 'i', '\t', 0x7F, 0x00,
      0xC3, 0xA9,
      0xE4, 0xB8, 0xAD,
      0xF0, 0x9F, 0x98, 0x80
  };
  char out[32];

  sanitizeUtf8BytesToCstr(src, sizeof(src), out, sizeof(out), true);
  EXPECT_STREQ(out, "Hi\xC3\xA9\xE4\xB8\xAD\xF0\x9F\x98\x80");

  sanitizeUtf8BytesToCstr(src, sizeof(src), out, sizeof(out), false);
  EXPECT_STREQ(out, "Hi\t\x7F\xC3\xA9\xE4\xB8\xAD\xF0\x9F\x98\x80");
}

void test_sanitizeUtf8BytesToCstr_invalid_sequences() {
  char out[32];

  // Overlong 2-byte (C0 80), overlong 3-byte (E0 80 AF), surrogate (ED A0 80), >U+10FFFF (F4 90 80 80)
  const uint8_t overlong2[] = {0xC0, 0x80};
  sanitizeUtf8BytesToCstr(overlong2, sizeof(overlong2), out, sizeof(out), true);
  EXPECT_STREQ(out, "??");

  const uint8_t overlong3[] = {0xE0, 0x80, 0xAF};
  sanitizeUtf8BytesToCstr(overlong3, sizeof(overlong3), out, sizeof(out), true);
  EXPECT_STREQ(out, "???");

  const uint8_t surrogate[] = {0xED, 0xA0, 0x80};
  sanitizeUtf8BytesToCstr(surrogate, sizeof(surrogate), out, sizeof(out), true);
  EXPECT_STREQ(out, "???");

  const uint8_t aboveMax[] = {0xF4, 0x90, 0x80, 0x80};
  sanitizeUtf8BytesToCstr(aboveMax, sizeof(aboveMax), out, sizeof(out), true);
  EXPECT_STREQ(out, "????");

  // Lone continuation byte + truncated 3-byte char at end
  const uint8_t broken[] = {0x80, 'x', 0xE4, 0xB8};
  sanitizeUtf8BytesToCstr(broken, sizeof(broken), out, sizeof(out), true);
  EXPECT_STREQ(out, "?x??");
}

// 4. jsonEscapeTruncatedToBuf tests

void test_jsonEscape_specials_and_ctrl() {
  char out[128];
  const char *src = "a\"b\\c\bd\fe\nf\rg\th\x01\x7f";
  size_t len = jsonEscapeToBuf(src, out, sizeof(out));
  EXPECT_STREQ(out, "a\\\"b\\\\c\\bd\\fe\\nf\\rg\\th\\u0001\\u007f");
  EXPECT_EQ(len, std::strlen(out));
}

void test_jsonEscapeTruncated_boundaries() {
  char out[64];

  // UTF-8 intact + invalid byte -> '?'
  const char mixed[] = {'O', 'K', '\xE4', '\xB8', '\xAD', static_cast<char>(0xFF), '\0'};
  jsonEscapeToBuf(mixed, out, sizeof(out));
  EXPECT_STREQ(out, "OK\xE4\xB8\xAD?");

  // Truncate 4x 3-byte UTF-8 chars (12B) to maxEscapedBytes=9 with "..." -> 6B + 3B = 9B
  const char *cn = "\xE4\xB8\xAD\xE6\x96\x87\xE6\xB5\x8B\xE8\xAF\x95";
  size_t truncLen = jsonEscapeTruncatedToBuf(cn, out, sizeof(out), 9, "...");
  EXPECT_STREQ(out, "\xE4\xB8\xAD\xE6\x96\x87...");
  EXPECT_EQ(truncLen, static_cast<size_t>(9));

  // Truncate across 6-byte \u0001 escape without splitting escape sequence
  const char *escSrc = "ab\x01" "cd";
  size_t escTrunc = jsonEscapeTruncatedToBuf(escSrc, out, sizeof(out), 7, "...");
  EXPECT_STREQ(out, "ab...");
  EXPECT_EQ(escTrunc, static_cast<size_t>(5));

  // Edge cases: null, empty, maxEscapedBytes == 0, outSize == 1
  EXPECT_EQ(jsonEscapeTruncatedToBuf(nullptr, out, sizeof(out), 10, "..."), static_cast<size_t>(0));
  EXPECT_STREQ(out, "");
  EXPECT_EQ(jsonEscapeTruncatedToBuf("abc", out, sizeof(out), 0, "..."), static_cast<size_t>(0));
  EXPECT_STREQ(out, "");
  char oneByte[1] = {'x'};
  EXPECT_EQ(jsonEscapeTruncatedToBuf("abc", oneByte, sizeof(oneByte), 10, "..."), static_cast<size_t>(0));
  EXPECT_STREQ(oneByte, "");
}

// 5. parseHttpRequestLineCstr tests

void test_parseHttpRequestLineCstr_cases() {
  char method[16];
  char path[64];

  const char *req1 = "GET /api/status HTTP/1.1\r\nHost: 192.168.1.1\r\n";
  parseHttpRequestLineCstr(req1, std::strlen(req1), method, sizeof(method), path, sizeof(path));
  EXPECT_STREQ(method, "GET");
  EXPECT_STREQ(path, "/api/status");

  // Lowercase method + query string + multiple spaces + LF-only
  const char *req2 = "post   /api/logs?since=42 HTTP/1.1\nUser-Agent: test\n";
  parseHttpRequestLineCstr(req2, std::strlen(req2), method, sizeof(method), path, sizeof(path));
  EXPECT_STREQ(method, "POST");
  EXPECT_STREQ(path, "/api/logs?since=42");

  // Method exceeds methodCap -> rejected (empty method)
  char tinyMethod[4];
  const char *req3 = "DELETE /api/x HTTP/1.1\r\n";
  parseHttpRequestLineCstr(req3, std::strlen(req3), tinyMethod, sizeof(tinyMethod), path, sizeof(path));
  EXPECT_STREQ(tinyMethod, "");

  // Path exceeds pathCap -> safely truncated and flagged via pathTooLongOut (WD-15 -> HTTP 414)
  char tinyPath[6];
  bool pathTooLong = false;
  const size_t req1Len = boundedStrLen(req1, 256U);
  parseHttpRequestLineCstr(req1, req1Len, method, sizeof(method), path, sizeof(path), &pathTooLong);
  EXPECT_FALSE(pathTooLong);
  parseHttpRequestLineCstr(req1, req1Len, method, sizeof(method), tinyPath, sizeof(tinyPath), &pathTooLong);
  EXPECT_STREQ(method, "GET");
  EXPECT_STREQ(tinyPath, "/api/");
  EXPECT_TRUE(pathTooLong);

  // Malformed / empty / null outputs
  const char *malformed = "INVALIDLINE\r\n";
  parseHttpRequestLineCstr(malformed, std::strlen(malformed), method, sizeof(method), path, sizeof(path));
  EXPECT_STREQ(method, "");
  EXPECT_STREQ(path, "/");

  parseHttpRequestLineCstr(req1, std::strlen(req1), nullptr, 0, path, sizeof(path));
  EXPECT_STREQ(path, "/api/status");
  parseHttpRequestLineCstr(req1, std::strlen(req1), method, sizeof(method), nullptr, 0);
  EXPECT_STREQ(method, "GET");
}

// 6. parseContentLengthHeaderCstr tests

void test_parseContentLengthHeaderCstr_cases() {
  long len = -99;

  const char *hdr1 = "POST /api/config HTTP/1.1\r\nHost: 192.168.1.1\r\nContent-Length: 128\r\n";
  EXPECT_EQ(parseContentLengthHeaderCstr(hdr1, std::strlen(hdr1), len), 1);
  EXPECT_EQ(len, 128L);

  // Case-insensitive + extra spaces + zero length + LF-only
  const char *hdr2 = "POST /api/scan HTTP/1.1\ncontent-length:   0   \n";
  EXPECT_EQ(parseContentLengthHeaderCstr(hdr2, std::strlen(hdr2), len), 1);
  EXPECT_EQ(len, 0L);

  // Missing header -> 0
  const char *hdr3 = "GET / HTTP/1.1\r\nHost: 192.168.1.1\r\n";
  EXPECT_EQ(parseContentLengthHeaderCstr(hdr3, std::strlen(hdr3), len), 0);
  EXPECT_EQ(len, 0L);

  // Malformed values -> -1
  const char *badNeg = "POST / HTTP/1.1\r\nContent-Length: -5\r\n";
  EXPECT_EQ(parseContentLengthHeaderCstr(badNeg, std::strlen(badNeg), len), -1);

  const char *badPlus = "POST / HTTP/1.1\r\nContent-Length: +5\r\n";
  EXPECT_EQ(parseContentLengthHeaderCstr(badPlus, std::strlen(badPlus), len), -1);

  const char *badEmpty = "POST / HTTP/1.1\r\nContent-Length:   \r\n";
  EXPECT_EQ(parseContentLengthHeaderCstr(badEmpty, std::strlen(badEmpty), len), -1);

  const char *badAlpha = "POST / HTTP/1.1\r\nContent-Length: 12abc\r\n";
  EXPECT_EQ(parseContentLengthHeaderCstr(badAlpha, std::strlen(badAlpha), len), -1);

  const char *badHuge = "POST / HTTP/1.1\r\nContent-Length: 99999999999999999999999999\r\n";
  EXPECT_EQ(parseContentLengthHeaderCstr(badHuge, std::strlen(badHuge), len), -1);

  // WD-15: Duplicate/conflicting Content-Length rejected (-1), Transfer-Encoding rejected (-2)
  const char *dupSame = "POST /api/command HTTP/1.1\r\nContent-Length: 10\r\nContent-Length: 10\r\n";
  EXPECT_EQ(parseContentLengthHeaderCstr(dupSame, boundedStrLen(dupSame, 256U), len), -1);

  const char *dupDiff = "POST /api/command HTTP/1.1\r\nContent-Length: 10\r\ncontent-length: 20\r\n";
  EXPECT_EQ(parseContentLengthHeaderCstr(dupDiff, boundedStrLen(dupDiff, 256U), len), -1);

  const char *teOnly = "POST /api/command HTTP/1.1\r\nTransfer-Encoding: chunked\r\n";
  EXPECT_EQ(parseContentLengthHeaderCstr(teOnly, boundedStrLen(teOnly, 256U), len), -2);

  const char *clThenTe = "POST /api/command HTTP/1.1\r\nContent-Length: 12\r\nTransfer-Encoding: chunked\r\n";
  EXPECT_EQ(parseContentLengthHeaderCstr(clThenTe, boundedStrLen(clThenTe, 256U), len), -2);

  // Null / empty buffer
  EXPECT_EQ(parseContentLengthHeaderCstr(nullptr, 10, len), 0);
  EXPECT_EQ(parseContentLengthHeaderCstr("", 0, len), 0);
}

// 7. calcCrc32 tests

void test_calcCrc32_vectors() {
  // Standard IEEE 802.3 CRC-32 check value for "123456789" is 0xCBF43926
  const uint8_t vec[] = {'1', '2', '3', '4', '5', '6', '7', '8', '9'};
  EXPECT_EQ(calcCrc32(vec, sizeof(vec)), static_cast<uint32_t>(0xCBF43926U));

  // Empty buffer -> 0
  EXPECT_EQ(calcCrc32(vec, 0), static_cast<uint32_t>(0x00000000U));
  EXPECT_EQ(calcCrc32(nullptr, 0), static_cast<uint32_t>(0x00000000U));
  EXPECT_EQ(calcCrc32(nullptr, 4), static_cast<uint32_t>(0x00000000U));

  // Single bit flip produces different CRC
  uint8_t flipped[sizeof(vec)];
  std::memcpy(flipped, vec, sizeof(vec));
  flipped[4] ^= 0x01U;
  EXPECT_TRUE(calcCrc32(flipped, sizeof(flipped)) != static_cast<uint32_t>(0xCBF43926U));
}

// 8. parseStrictLongCstr tests

void test_parseStrictLongCstr_cases() {
  long val = 777;

  EXPECT_TRUE(parseStrictLongCstr("0", val));
  EXPECT_EQ(val, 0L);

  EXPECT_TRUE(parseStrictLongCstr("42", val));
  EXPECT_EQ(val, 42L);

  EXPECT_TRUE(parseStrictLongCstr("-42", val));
  EXPECT_EQ(val, -42L);

  EXPECT_TRUE(parseStrictLongCstr("+123", val));
  EXPECT_EQ(val, 123L);

  // Platform-adaptive LONG_MAX / LONG_MIN (works on both 32-bit LLP64/ARM and 64-bit LP64)
  std::string maxStr = std::to_string(LONG_MAX);
  std::string minStr = std::to_string(LONG_MIN);
  EXPECT_TRUE(parseStrictLongCstr(maxStr.c_str(), val));
  EXPECT_EQ(val, LONG_MAX);
  EXPECT_TRUE(parseStrictLongCstr(minStr.c_str(), val));
  EXPECT_EQ(val, LONG_MIN);

  // Invalid inputs must return false and leave out unchanged
  val = 999;
  EXPECT_FALSE(parseStrictLongCstr(nullptr, val));
  EXPECT_FALSE(parseStrictLongCstr("", val));
  EXPECT_FALSE(parseStrictLongCstr(" 42", val));
  EXPECT_FALSE(parseStrictLongCstr("\t42", val));
  EXPECT_FALSE(parseStrictLongCstr("42 ", val));
  EXPECT_FALSE(parseStrictLongCstr("42ms", val));
  EXPECT_FALSE(parseStrictLongCstr("0x10", val));
  EXPECT_FALSE(parseStrictLongCstr("+", val));
  EXPECT_FALSE(parseStrictLongCstr("-", val));
  EXPECT_FALSE(parseStrictLongCstr("99999999999999999999999999999", val));
  EXPECT_FALSE(parseStrictLongCstr("-99999999999999999999999999999", val));
  EXPECT_EQ(val, 999L);
}

// 9. boundedStrLen / boundedStrCopy tests

void test_bounded_cstr_helpers() {
  EXPECT_EQ(boundedStrLen(nullptr, 10), static_cast<size_t>(0));
  EXPECT_EQ(boundedStrLen("hello", 10), static_cast<size_t>(5));
  EXPECT_EQ(boundedStrLen("hello", 3), static_cast<size_t>(3));

  char dst[4];
  EXPECT_EQ(boundedStrCopy(dst, sizeof(dst), "abcdef"), static_cast<size_t>(3));
  EXPECT_STREQ(dst, "abc");
  EXPECT_EQ(boundedStrCopy(dst, sizeof(dst), nullptr), static_cast<size_t>(0));
  EXPECT_STREQ(dst, "");
  EXPECT_EQ(boundedStrCopy(nullptr, 4, "abc"), static_cast<size_t>(0));
  EXPECT_EQ(boundedStrCopy(dst, 0, "abc"), static_cast<size_t>(0));
}

// 10. parseTargetSpecCstr tests (A-03 regression)

void test_parseTargetSpecCstr_cases() {
  long indices[16];
  size_t count = 99;
  char err[96];

  // Empty & whitespace-only
  EXPECT_EQ(parseTargetSpecCstr(nullptr, indices, 16, count, err, sizeof(err)), TARGET_SPEC_EMPTY);
  EXPECT_EQ(count, static_cast<size_t>(0));
  EXPECT_EQ(parseTargetSpecCstr("   \t ", indices, 16, count, err, sizeof(err)), TARGET_SPEC_EMPTY);
  EXPECT_EQ(count, static_cast<size_t>(0));

  // Explicit "all" with outer whitespace allowed, but embedded spaces rejected
  EXPECT_EQ(parseTargetSpecCstr("  AlL  ", indices, 16, count, err, sizeof(err)), TARGET_SPEC_ALL);
  EXPECT_EQ(parseTargetSpecCstr("a l l", indices, 16, count, err, sizeof(err)), TARGET_SPEC_INVALID);

  // Valid comma-separated list with spaces around commas
  EXPECT_EQ(parseTargetSpecCstr(" 0 , 2 , 12 ", indices, 16, count, err, sizeof(err)), TARGET_SPEC_INDICES);
  EXPECT_EQ(count, static_cast<size_t>(3));
  EXPECT_EQ(indices[0], 0L);
  EXPECT_EQ(indices[1], 2L);
  EXPECT_EQ(indices[2], 12L);

  // A-03: embedded spaces MUST NOT merge "1 2" into 12
  EXPECT_EQ(parseTargetSpecCstr("1 2", indices, 16, count, err, sizeof(err)), TARGET_SPEC_INVALID);
  EXPECT_EQ(count, static_cast<size_t>(0));
  EXPECT_STREQ(err, "Invalid target index: 1 2");

  EXPECT_EQ(parseTargetSpecCstr("0, 1 2, 3", indices, 16, count, err, sizeof(err)), TARGET_SPEC_INVALID);
  EXPECT_EQ(count, static_cast<size_t>(0));
  EXPECT_EQ(parseTargetSpecCstr("1\t2", indices, 16, count, err, sizeof(err)), TARGET_SPEC_INVALID);

  // Empty tokens, negative values, and capacity overflow rejected
  EXPECT_EQ(parseTargetSpecCstr("1,,2", indices, 16, count, err, sizeof(err)), TARGET_SPEC_INVALID);
  EXPECT_EQ(parseTargetSpecCstr(",1", indices, 16, count, err, sizeof(err)), TARGET_SPEC_INVALID);
  EXPECT_EQ(parseTargetSpecCstr("1,", indices, 16, count, err, sizeof(err)), TARGET_SPEC_INVALID);
  EXPECT_EQ(parseTargetSpecCstr("-1", indices, 16, count, err, sizeof(err)), TARGET_SPEC_INVALID);
  EXPECT_EQ(parseTargetSpecCstr("0,1,2", indices, 2, count, err, sizeof(err)), TARGET_SPEC_INVALID);
}

// 11. Stop & unlock command parsing + RF-latch classification (WD-03 / A-02)

void test_parseStopAndUnlockCommands() {
  uint32_t rid = 999U;
  bool hasRid = true;

  EXPECT_TRUE(parseStopCommandCstr("stop", rid, hasRid));
  EXPECT_FALSE(hasRid);
  EXPECT_EQ(rid, static_cast<uint32_t>(0U));

  EXPECT_TRUE(parseStopCommandCstr("  STOP   ALL  ", rid, hasRid));
  EXPECT_FALSE(hasRid);

  EXPECT_TRUE(parseStopCommandCstr("Stop Deauther", rid, hasRid));
  EXPECT_FALSE(hasRid);

  EXPECT_TRUE(parseStopCommandCstr("stop #42", rid, hasRid));
  EXPECT_TRUE(hasRid);
  EXPECT_EQ(rid, static_cast<uint32_t>(42U));

  EXPECT_TRUE(parseStopCommandCstr("STOP all #1009\r\n", rid, hasRid));
  EXPECT_TRUE(hasRid);
  EXPECT_EQ(rid, static_cast<uint32_t>(1009U));

  // Non-emergency or malformed stop strings
  EXPECT_FALSE(parseStopCommandCstr("stop sniff", rid, hasRid));
  EXPECT_FALSE(parseStopCommandCstr("pause deauth", rid, hasRid));
  EXPECT_FALSE(parseStopCommandCstr("stop #0", rid, hasRid));
  EXPECT_FALSE(parseStopCommandCstr("stop #abc", rid, hasRid));
  EXPECT_FALSE(parseStopCommandCstr("stop #-1", rid, hasRid));
  EXPECT_FALSE(parseStopCommandCstr("stop #4294967296", rid, hasRid));
  EXPECT_FALSE(parseStopCommandCstr("stop #", rid, hasRid));

  // Unlock parsing
  uint32_t ep = 999U;
  bool hasEp = true;
  EXPECT_TRUE(parseUnlockCommandCstr("unlock", ep, hasEp));
  EXPECT_FALSE(hasEp);
  EXPECT_TRUE(parseUnlockCommandCstr("  UNLOCK   7  ", ep, hasEp));
  EXPECT_TRUE(hasEp);
  EXPECT_EQ(ep, static_cast<uint32_t>(7U));

  EXPECT_FALSE(parseUnlockCommandCstr("unlock 0", ep, hasEp));
  EXPECT_FALSE(parseUnlockCommandCstr("unlock abc", ep, hasEp));
  EXPECT_FALSE(parseUnlockCommandCstr("unlock 1 2", ep, hasEp));

  // RF-mutating commands blocked while latched
  EXPECT_TRUE(isRfStartCommandWhileLatchedCstr("start deauther 0"));
  EXPECT_TRUE(isRfStartCommandWhileLatchedCstr("disassoc all"));
  EXPECT_TRUE(isRfStartCommandWhileLatchedCstr("attack_time 10000 0"));
  EXPECT_TRUE(isRfStartCommandWhileLatchedCstr("single_ap 0"));
  EXPECT_TRUE(isRfStartCommandWhileLatchedCstr("random_attack"));
  EXPECT_TRUE(isRfStartCommandWhileLatchedCstr("beacon_flood"));
  EXPECT_TRUE(isRfStartCommandWhileLatchedCstr("probe_flood"));
  EXPECT_TRUE(isRfStartCommandWhileLatchedCstr("signal_jam"));
  EXPECT_TRUE(isRfStartCommandWhileLatchedCstr("deauth_sniff"));
  EXPECT_TRUE(isRfStartCommandWhileLatchedCstr("start sniff"));
  EXPECT_TRUE(isRfStartCommandWhileLatchedCstr("sniff eapol"));
  EXPECT_TRUE(isRfStartCommandWhileLatchedCstr("sniff_time 15000 all"));
  EXPECT_TRUE(isRfStartCommandWhileLatchedCstr("scan"));
  EXPECT_TRUE(isRfStartCommandWhileLatchedCstr("set ch 36"));

  // Safe inspection / stop / unlock / config commands allowed while latched
  EXPECT_FALSE(isRfStartCommandWhileLatchedCstr("stop"));
  EXPECT_FALSE(isRfStartCommandWhileLatchedCstr("unlock 1"));
  EXPECT_FALSE(isRfStartCommandWhileLatchedCstr("pause deauth"));
  EXPECT_FALSE(isRfStartCommandWhileLatchedCstr("stop sniff"));
  EXPECT_FALSE(isRfStartCommandWhileLatchedCstr("info"));
  EXPECT_FALSE(isRfStartCommandWhileLatchedCstr("results"));
  EXPECT_FALSE(isRfStartCommandWhileLatchedCstr("clear_logs"));
  EXPECT_FALSE(isRfStartCommandWhileLatchedCstr("set led off"));
  EXPECT_FALSE(isRfStartCommandWhileLatchedCstr("ap on"));
}

// 12. WD-03 global stop epoch, cross-channel queue invalidation & explicit unlock

void test_stopLatch_crossChannelQueueInvalidation() {
  StopLatchState st;
  st.reset();
  EXPECT_EQ(st.stopEpoch, static_cast<uint32_t>(0U));
  EXPECT_FALSE(st.stopLatched);

  // Queue commands from BLE and Serial at epoch=0 before stop
  uint32_t bleEnqEpoch = st.stopEpoch;
  uint32_t bleEnqGen = st.bleSessionGen;
  uint32_t serEnqEpoch = st.stopEpoch;
  EXPECT_FALSE(st.shouldDropQueuedCommand(bleEnqEpoch, CTRL_CH_BLE, bleEnqGen));
  EXPECT_FALSE(st.shouldDropQueuedCommand(serEnqEpoch, CTRL_CH_SERIAL, 0U));

  // Trigger emergency stop with rid=17 (e.g. from BLE)
  uint32_t ep1 = st.triggerEmergencyStop(true, 17U);
  EXPECT_EQ(ep1, static_cast<uint32_t>(1U));
  EXPECT_TRUE(st.stopLatched);
  EXPECT_TRUE(st.abortActive);
  EXPECT_TRUE(st.priorityStopPending);

  // Both pre-stop BLE and Serial queued commands MUST be invalidated
  EXPECT_TRUE(st.shouldDropQueuedCommand(bleEnqEpoch, CTRL_CH_BLE, bleEnqGen));
  EXPECT_TRUE(st.shouldDropQueuedCommand(serEnqEpoch, CTRL_CH_SERIAL, 0U));

  // Consume pending stop & complete execution -> abortActive clears, stopLatched REMAINS true
  uint32_t outEp = 0U, outRid = 0U;
  bool outHasRid = false;
  EXPECT_TRUE(st.consumePendingStop(outEp, outHasRid, outRid));
  EXPECT_EQ(outEp, static_cast<uint32_t>(1U));
  EXPECT_TRUE(outHasRid);
  EXPECT_EQ(outRid, static_cast<uint32_t>(17U));
  st.completeStopExecution();
  EXPECT_FALSE(st.abortActive);
  EXPECT_TRUE(st.stopLatched);

  // RF-starting commands are blocked across ALL channels while latched
  char err[128];
  EXPECT_FALSE(st.canExecuteCommand("start deauther 0", CTRL_CH_BLE, err, sizeof(err)));
  EXPECT_FALSE(st.canExecuteCommand("scan", CTRL_CH_HTTP, err, sizeof(err)));
  EXPECT_FALSE(st.canExecuteCommand("beacon_flood", CTRL_CH_SERIAL, err, sizeof(err)));
  EXPECT_TRUE(st.canExecuteCommand("info", CTRL_CH_BLE, err, sizeof(err)));

  // BLE/HTTP unlock requires exact epoch; mismatched or missing epoch rejected
  EXPECT_FALSE(st.tryUnlock(CTRL_CH_BLE, false, 0U, err, sizeof(err)));
  EXPECT_FALSE(st.tryUnlock(CTRL_CH_HTTP, true, 99U, err, sizeof(err)));
  EXPECT_TRUE(st.stopLatched);

  // Matching epoch unlocks cleanly
  EXPECT_TRUE(st.tryUnlock(CTRL_CH_BLE, true, 1U, err, sizeof(err)));
  EXPECT_FALSE(st.stopLatched);
  EXPECT_TRUE(st.canExecuteCommand("start deauther 0", CTRL_CH_BLE, err, sizeof(err)));

  // Local Serial bare 'unlock' is permitted after a subsequent stop
  uint32_t ep2 = st.triggerEmergencyStop(false, 0U);
  EXPECT_EQ(ep2, static_cast<uint32_t>(2U));
  EXPECT_TRUE(st.stopLatched);
  EXPECT_FALSE(st.tryUnlock(CTRL_CH_SERIAL, true, 1U, err, sizeof(err)));
  EXPECT_TRUE(st.tryUnlock(CTRL_CH_SERIAL, false, 0U, err, sizeof(err)));
  EXPECT_FALSE(st.stopLatched);
}

// 13. WD-04 BLE disconnect owner auto-stop & session generation reuse protection

void test_bleDisconnect_ownerAutoStopAndSessionReuse() {
  StopLatchState st;
  st.reset();
  st.onBleConnected();
  uint32_t gen1 = st.bleSessionGen;

  // Case 1: BLE owns active RF -> disconnect triggers immediate emergency stop & latch
  st.markRfStarted(CTRL_CH_BLE);
  EXPECT_TRUE(st.onBleDisconnected(false));
  EXPECT_TRUE(st.stopLatched);
  EXPECT_TRUE(st.priorityStopPending);
  EXPECT_EQ(st.activeRfOwner, CTRL_CH_NONE);

  // Reconnect reusing same connId=0 bumps bleSessionGen -> stale command from gen1 dropped
  st.onBleConnected();
  EXPECT_TRUE(st.bleSessionGen != gen1);
  EXPECT_TRUE(st.shouldDropQueuedCommand(st.stopEpoch, CTRL_CH_BLE, gen1));

  // Unlock and verify Case 2: HTTP owns normal attack -> unrelated BLE disconnect does NOT stop HTTP
  char err[128];
  EXPECT_TRUE(st.tryUnlock(CTRL_CH_BLE, true, st.stopEpoch, err, sizeof(err)));
  st.markRfStarted(CTRL_CH_HTTP);
  uint32_t gen2 = st.bleSessionGen;
  EXPECT_FALSE(st.onBleDisconnected(false));
  EXPECT_FALSE(st.stopLatched);
  EXPECT_EQ(st.activeRfOwner, CTRL_CH_HTTP);
  EXPECT_TRUE(st.shouldDropQueuedCommand(st.stopEpoch, CTRL_CH_BLE, gen2));

  // Case 3: Untimed promiscuous sniff active (SoftAP suspended without timer) -> BLE disconnect MUST stop
  st.onBleConnected();
  st.markRfStarted(CTRL_CH_HTTP);
  EXPECT_TRUE(st.onBleDisconnected(true));
  EXPECT_TRUE(st.stopLatched);
  EXPECT_EQ(st.activeRfOwner, CTRL_CH_NONE);
}

// 14. WD-13 bounded HTTP streaming send: slow client wall-clock cap, stall & stop preemption

struct FakeSendCtx {
  uint32_t nowMs;
  int bytesPerCall;
  uint32_t advancePerWriteMs;
  bool abortFlag;
  int abortAfterCalls;
  int calls;
};

static int fakeWriteChunk(void *raw, const uint8_t * /*buf*/, size_t len) {
  FakeSendCtx *c = static_cast<FakeSendCtx *>(raw);
  c->calls++;
  c->nowMs += c->advancePerWriteMs;
  if (c->abortAfterCalls > 0 && c->calls >= c->abortAfterCalls) {
    c->abortFlag = true;
  }
  if (c->bytesPerCall < 0) return -1;
  if (c->bytesPerCall == 0) return 0;
  return (static_cast<size_t>(c->bytesPerCall) < len) ? c->bytesPerCall : static_cast<int>(len);
}

static uint32_t fakeNowMs(void *raw) {
  return static_cast<FakeSendCtx *>(raw)->nowMs;
}

static bool fakeShouldAbort(void *raw) {
  return static_cast<FakeSendCtx *>(raw)->abortFlag;
}

static void fakeOnWait(void *raw, uint32_t waitMs) {
  static_cast<FakeSendCtx *>(raw)->nowMs += waitMs;
}

void test_sendBufferBounded_slowClientAndStopPreemption() {
  std::vector<uint8_t> payload(4096U, 'A');
  size_t sent = 0;

  // 1) Normal fast transfer completes cleanly
  FakeSendCtx fastCtx = {1000U, 1024, 5U, false, 0, 0};
  BoundedSendOps ops = {fakeWriteChunk, fakeNowMs, fakeShouldAbort, fakeOnWait, &fastCtx};
  EXPECT_EQ(sendBufferBounded(payload.data(), payload.size(), 1024U, 2500U, 1000U, ops, &sent), BOUNDED_SEND_OK);
  EXPECT_EQ(sent, payload.size());

  // 2) Malicious 1 B / 400ms client (never hits EAGAIN stall, keeps resetting progress) -> capped by wallBudgetMs
  FakeSendCtx slowCtx = {1000U, 1, 400U, false, 0, 0};
  ops.ctx = &slowCtx;
  EXPECT_EQ(sendBufferBounded(payload.data(), payload.size(), 1024U, 2500U, 1000U, ops, &sent), BOUNDED_SEND_WALL_TIMEOUT);
  EXPECT_TRUE(sent < 16U);
  EXPECT_TRUE((slowCtx.nowMs - 1000U) <= 3000U);

  // 3) Stalled EAGAIN client (returns 0 every call) -> capped by stallTimeoutMs
  FakeSendCtx stallCtx = {5000U, 0, 100U, false, 0, 0};
  ops.ctx = &stallCtx;
  EXPECT_EQ(sendBufferBounded(payload.data(), payload.size(), 1024U, 2500U, 1000U, ops, &sent), BOUNDED_SEND_STALL_TIMEOUT);
  EXPECT_EQ(sent, static_cast<size_t>(0U));

  // 4) Emergency stop arrives after 2nd chunk -> immediately preempts remaining chunks
  FakeSendCtx stopCtx = {10000U, 1024, 10U, false, 2, 0};
  ops.ctx = &stopCtx;
  EXPECT_EQ(sendBufferBounded(payload.data(), payload.size(), 1024U, 2500U, 1000U, ops, &sent), BOUNDED_SEND_ABORTED_BY_STOP);
  EXPECT_EQ(sent, static_cast<size_t>(2048U));

  // Multiple response pieces share the time left after reading the request.
  FakeSendCtx pieces = {2200U, 1, 100U, false, 0, 0};
  ops.ctx = &pieces;
  EXPECT_EQ(sendBufferBounded(payload.data(), 1, 1, httpBudgetLeft(0, pieces.nowMs), 1000U, ops, &sent), BOUNDED_SEND_OK);
  EXPECT_EQ(sendBufferBounded(payload.data(), 4, 1, httpBudgetLeft(0, pieces.nowMs), 1000U, ops, &sent), BOUNDED_SEND_WALL_TIMEOUT);
  EXPECT_EQ(pieces.calls, 3);

  // 5) Fatal socket write error -> BOUNDED_SEND_IO_ERROR
  FakeSendCtx errCtx = {20000U, -1, 1U, false, 0, 0};
  ops.ctx = &errCtx;
  EXPECT_EQ(sendBufferBounded(payload.data(), payload.size(), 1024U, 2500U, 1000U, ops, &sent), BOUNDED_SEND_IO_ERROR);
}

// 15. WD-09 Dual-Slot Atomic Flash Persistence, Power-Loss Recovery & Legacy V3 Migration

struct FakeFlashDev {
  uint8_t slotA[FLASH_CFG_SECTOR_SIZE];
  uint8_t slotB[FLASH_CFG_SECTOR_SIZE];
  uint8_t legacy[FLASH_CFG_SECTOR_SIZE];
  int eraseCountA;
  int eraseCountB;
  int eraseCountLegacy;
  int writeCountA;
  int writeCountB;
  bool failRead;
  bool failErase;
  bool failLegacyErase;
  bool failReadAfterWrite;
  bool corruptWriteBit;
  int partialWriteBytes;  // <0 = full write; >=0 = write only N bytes then simulate power loss (return false)
  bool writeHappened;

  void initBlank() {
    std::memset(slotA, 0xFF, sizeof(slotA));
    std::memset(slotB, 0xFF, sizeof(slotB));
    std::memset(legacy, 0xFF, sizeof(legacy));
    eraseCountA = 0;
    eraseCountB = 0;
    eraseCountLegacy = 0;
    writeCountA = 0;
    writeCountB = 0;
    clearFaults();
  }

  void clearFaults() {
    failRead = false;
    failErase = false;
    failLegacyErase = false;
    failReadAfterWrite = false;
    corruptWriteBit = false;
    partialWriteBytes = -1;
    writeHappened = false;
  }

  uint8_t *sectorPtr(uint32_t addr) {
    if (addr == FLASH_CFG_SLOT_A_ADDR) return slotA;
    if (addr == FLASH_CFG_SLOT_B_ADDR) return slotB;
    if (addr == FLASH_CFG_LEGACY_ADDR) return legacy;
    return nullptr;
  }
};

static bool fakeFlashRead(void *raw, uint32_t addr, uint8_t *buf, size_t len) {
  FakeFlashDev *d = static_cast<FakeFlashDev *>(raw);
  if (d->failRead || (d->failReadAfterWrite && d->writeHappened)) return false;
  uint8_t *sec = d->sectorPtr(addr);
  if (!sec || !buf || len > FLASH_CFG_SECTOR_SIZE) return false;
  std::memcpy(buf, sec, len);
  return true;
}

static bool fakeFlashErase(void *raw, uint32_t addr) {
  FakeFlashDev *d = static_cast<FakeFlashDev *>(raw);
  if (addr == FLASH_CFG_LEGACY_ADDR && d->failLegacyErase) return false;
  if (d->failErase) return false;
  uint8_t *sec = d->sectorPtr(addr);
  if (!sec) return false;
  std::memset(sec, 0xFF, FLASH_CFG_SECTOR_SIZE);
  if (addr == FLASH_CFG_SLOT_A_ADDR) d->eraseCountA++;
  else if (addr == FLASH_CFG_SLOT_B_ADDR) d->eraseCountB++;
  else if (addr == FLASH_CFG_LEGACY_ADDR) d->eraseCountLegacy++;
  return true;
}

static bool fakeFlashWrite(void *raw, uint32_t addr, const uint8_t *buf, size_t len) {
  FakeFlashDev *d = static_cast<FakeFlashDev *>(raw);
  // Legacy sector must never be written by DualSlotFlashStore
  if (addr != FLASH_CFG_SLOT_A_ADDR && addr != FLASH_CFG_SLOT_B_ADDR) return false;
  uint8_t *sec = d->sectorPtr(addr);
  if (!sec || !buf || len > FLASH_CFG_SECTOR_SIZE) return false;

  if (addr == FLASH_CFG_SLOT_A_ADDR) d->writeCountA++;
  else if (addr == FLASH_CFG_SLOT_B_ADDR) d->writeCountB++;
  d->writeHappened = true;

  size_t toWrite = len;
  bool simulatePowerLoss = false;
  if (d->partialWriteBytes >= 0 && static_cast<size_t>(d->partialWriteBytes) < len) {
    toWrite = static_cast<size_t>(d->partialWriteBytes);
    simulatePowerLoss = true;
  }
  // Simulate NOR Flash programming semantics (1 -> 0 only)
  for (size_t i = 0; i < toWrite; i++) {
    sec[i] &= buf[i];
  }
  if (d->corruptWriteBit && toWrite > 24U) {
    sec[24U] ^= 0x01U;  // flip bit so readback verification catches corruption
  }
  return !simulatePowerLoss;
}

static FlashStorageOps makeFakeFlashOps(FakeFlashDev &dev) {
  FlashStorageOps ops;
  ops.read = fakeFlashRead;
  ops.eraseSector = fakeFlashErase;
  ops.write = fakeFlashWrite;
  ops.ctx = &dev;
  return ops;
}

static PersistConfigV3 makeLegacyV3(const char *ssid, const char *pass, const char *ble, uint32_t delayMs) {
  PersistConfigV3 v3;
  std::memset(&v3, 0, sizeof(v3));
  v3.magic = CFG_MAGIC_V3;
  v3.version = CFG_VERSION_V3;
  v3.size = static_cast<uint16_t>(sizeof(PersistConfigV3));
  boundedStrCopy(v3.ap_ssid, sizeof(v3.ap_ssid), ssid);
  boundedStrCopy(v3.ap_pass, sizeof(v3.ap_pass), pass);
  boundedStrCopy(v3.ble_name, sizeof(v3.ble_name), ble);
  v3.cycle_delay = delayMs;
  v3.scan_time = 6000UL;
  v3.num_send_frames = 5UL;
  v3.start_channel = 36;
  v3.scan_between_cycles = 1U;
  v3.use_led = 0U;
  v3.crc32 = calcCrc32(reinterpret_cast<const uint8_t *>(&v3), offsetof(PersistConfigV3, crc32));
  return v3;
}

void test_flashDualSlot_pingPongAndUnchangedSkip() {
  FakeFlashDev dev;
  dev.initBlank();
  FlashStorageOps ops = makeFakeFlashOps(dev);

  DualSlotFlashStore store;
  PersistConfigData cfg;

  // 1) Fresh blank Flash -> safe unprovisioned state (never defaults to "12345678")
  EXPECT_EQ(store.load(ops, cfg), FLASH_LOAD_BLANK_UNPROVISIONED);
  EXPECT_STREQ(cfg.ap_ssid, "WiFi-Deck");
  EXPECT_STREQ(cfg.ap_pass, "");
  EXPECT_EQ(cfg.flags, 0UL);
  EXPECT_FALSE(store.hasValidSlot);

  // 2) Attempting to save public weak default password as provisioned must be rejected
  PersistConfigData badWeak = cfg;
  boundedStrCopy(badWeak.ap_pass, sizeof(badWeak.ap_pass), "12345678");
  badWeak.flags = CFG_FLAG_PROVISIONED;
  EXPECT_EQ(store.save(ops, badWeak), FLASH_SAVE_INVALID_DATA);
  EXPECT_EQ(dev.eraseCountA, 0);
  EXPECT_EQ(dev.eraseCountB, 0);

  // 3) First valid commit writes Slot A (gen=1)
  PersistConfigData v1 = cfg;
  boundedStrCopy(v1.ap_pass, sizeof(v1.ap_pass), "DeckSecret!2026");
  v1.flags = CFG_FLAG_PROVISIONED;
  v1.pass_ver = 1UL;
  EXPECT_EQ(store.save(ops, v1), FLASH_SAVE_OK);
  EXPECT_EQ(store.activeSlot, static_cast<int8_t>(0));
  EXPECT_EQ(store.activeGen, 1UL);
  EXPECT_EQ(dev.eraseCountA, 1);
  EXPECT_EQ(dev.eraseCountB, 0);

  // 4) Unchanged save skips erase/write completely
  EXPECT_EQ(store.save(ops, v1), FLASH_SAVE_UNCHANGED);
  EXPECT_EQ(dev.eraseCountA, 1);
  EXPECT_EQ(dev.eraseCountB, 0);

  // 5) Reboot loads Slot A (gen=1)
  DualSlotFlashStore boot1;
  PersistConfigData loaded1;
  EXPECT_EQ(boot1.load(ops, loaded1), FLASH_LOAD_OK_SLOT_A);
  EXPECT_TRUE(loaded1.equals(v1));
  EXPECT_EQ(boot1.activeSlot, static_cast<int8_t>(0));
  EXPECT_EQ(boot1.activeGen, 1UL);

  // 6) Next update alternates to Slot B (gen=2) without touching Slot A
  PersistConfigData v2 = loaded1;
  boundedStrCopy(v2.ap_ssid, sizeof(v2.ap_ssid), "Lab-Deck-5G");
  v2.cycle_delay = 3200UL;
  EXPECT_EQ(boot1.save(ops, v2), FLASH_SAVE_OK);
  EXPECT_EQ(boot1.activeSlot, static_cast<int8_t>(1));
  EXPECT_EQ(boot1.activeGen, 2UL);
  EXPECT_EQ(dev.eraseCountA, 1);
  EXPECT_EQ(dev.eraseCountB, 1);

  // 7) Reboot selects newer Slot B (gen=2) over older Slot A (gen=1)
  DualSlotFlashStore boot2;
  PersistConfigData loaded2;
  EXPECT_EQ(boot2.load(ops, loaded2), FLASH_LOAD_OK_SLOT_B);
  EXPECT_STREQ(loaded2.ap_ssid, "Lab-Deck-5G");
  EXPECT_EQ(loaded2.cycle_delay, 3200UL);
  EXPECT_EQ(boot2.activeSlot, static_cast<int8_t>(1));
  EXPECT_EQ(boot2.activeGen, 2UL);

  // 8) Third update alternates back to Slot A (gen=3)
  PersistConfigData v3 = loaded2;
  v3.num_send_frames = 12UL;
  EXPECT_EQ(boot2.save(ops, v3), FLASH_SAVE_OK);
  EXPECT_EQ(boot2.activeSlot, static_cast<int8_t>(0));
  EXPECT_EQ(boot2.activeGen, 3UL);
  EXPECT_EQ(dev.eraseCountA, 2);
  EXPECT_EQ(dev.eraseCountB, 1);

  DualSlotFlashStore boot3;
  PersistConfigData loaded3;
  EXPECT_EQ(boot3.load(ops, loaded3), FLASH_LOAD_OK_SLOT_A);
  EXPECT_EQ(loaded3.num_send_frames, 12UL);
  EXPECT_EQ(boot3.activeGen, 3UL);
}

void test_flashDualSlot_powerLossRecovery() {
  FakeFlashDev dev;
  dev.initBlank();
  FlashStorageOps ops = makeFakeFlashOps(dev);

  DualSlotFlashStore store;
  PersistConfigData blank;
  EXPECT_EQ(store.load(ops, blank), FLASH_LOAD_BLANK_UNPROVISIONED);
  PersistConfigData base;
  base.initSafeDefaults();
  boundedStrCopy(base.ap_ssid, sizeof(base.ap_ssid), "Anchor-AP");
  boundedStrCopy(base.ap_pass, sizeof(base.ap_pass), "AnchorPass#99");
  base.flags = CFG_FLAG_PROVISIONED;
  base.pass_ver = 1UL;
  EXPECT_EQ(store.save(ops, base), FLASH_SAVE_OK);
  EXPECT_EQ(store.activeSlot, static_cast<int8_t>(0));

  // Case A: Power loss right after erasing Slot B (0 bytes written)
  PersistConfigData nextCfg = base;
  boundedStrCopy(nextCfg.ap_ssid, sizeof(nextCfg.ap_ssid), "Interrupted-AP");
  dev.partialWriteBytes = 0;
  EXPECT_EQ(store.save(ops, nextCfg), FLASH_SAVE_WRITE_FAILED);
  EXPECT_EQ(store.activeSlot, static_cast<int8_t>(0));  // active slot unchanged

  dev.clearFaults();
  DualSlotFlashStore rebootA;
  PersistConfigData recA;
  EXPECT_EQ(rebootA.load(ops, recA), FLASH_LOAD_OK_SLOT_A);
  EXPECT_STREQ(recA.ap_ssid, "Anchor-AP");
  EXPECT_STREQ(recA.ap_pass, "AnchorPass#99");

  // Case B: Power loss mid-write of Slot B (80 bytes written, rest 0xFF)
  dev.partialWriteBytes = 80;
  EXPECT_EQ(rebootA.save(ops, nextCfg), FLASH_SAVE_WRITE_FAILED);

  dev.clearFaults();
  DualSlotFlashStore rebootB;
  PersistConfigData recB;
  EXPECT_EQ(rebootB.load(ops, recB), FLASH_LOAD_OK_RECOVERED_SINGLE);
  EXPECT_STREQ(recB.ap_ssid, "Anchor-AP");
  EXPECT_EQ(rebootB.activeSlot, static_cast<int8_t>(0));
  EXPECT_EQ(rebootB.activeGen, 1UL);

  // Case C: Power loss right before final 4-byte trailer_magic (224/228 bytes written)
  dev.partialWriteBytes = static_cast<int>(offsetof(PersistSlotV6, trailer_magic));
  EXPECT_EQ(rebootB.save(ops, nextCfg), FLASH_SAVE_WRITE_FAILED);

  dev.clearFaults();
  DualSlotFlashStore rebootC;
  PersistConfigData recC;
  EXPECT_EQ(rebootC.load(ops, recC), FLASH_LOAD_OK_RECOVERED_SINGLE);
  EXPECT_STREQ(recC.ap_ssid, "Anchor-AP");

  // Case D: Bit-flip during write -> mandatory readback verify rejects commit
  dev.corruptWriteBit = true;
  EXPECT_EQ(rebootC.save(ops, nextCfg), FLASH_SAVE_COMMIT_UNKNOWN);
  EXPECT_EQ(rebootC.activeSlot, static_cast<int8_t>(0));

  dev.clearFaults();
  DualSlotFlashStore rebootD;
  PersistConfigData recD;
  EXPECT_EQ(rebootD.load(ops, recD), FLASH_LOAD_OK_RECOVERED_SINGLE);
  EXPECT_STREQ(recD.ap_ssid, "Anchor-AP");

  // Case E: Erase failure preserves previous valid slot
  dev.failErase = true;
  EXPECT_EQ(rebootD.save(ops, nextCfg), FLASH_SAVE_ERASE_FAILED);
  dev.clearFaults();

  // Case F: Readback I/O failure reports FLASH_SAVE_COMMIT_UNKNOWN
  dev.failReadAfterWrite = true;
  EXPECT_EQ(rebootD.save(ops, nextCfg), FLASH_SAVE_COMMIT_UNKNOWN);
  dev.clearFaults();

  // Case G: Subsequent clean save succeeds into Slot B (gen=2)
  EXPECT_EQ(rebootD.save(ops, nextCfg), FLASH_SAVE_OK);
  // Slot B actually contains gen 2. The retry must verify a fresh gen 3.
  EXPECT_EQ(rebootD.activeSlot, static_cast<int8_t>(0));
  EXPECT_EQ(rebootD.activeGen, 3UL);

  DualSlotFlashStore rebootG;
  PersistConfigData recG;
  EXPECT_EQ(rebootG.load(ops, recG), FLASH_LOAD_OK_SLOT_A);
  EXPECT_STREQ(recG.ap_ssid, "Interrupted-AP");
}

void test_flashDualSlot_bothSlotsCorruptSafeRecovery() {
  FakeFlashDev dev;
  dev.initBlank();
  FlashStorageOps ops = makeFakeFlashOps(dev);

  DualSlotFlashStore store;
  PersistConfigData blank;
  EXPECT_EQ(store.load(ops, blank), FLASH_LOAD_BLANK_UNPROVISIONED);
  PersistConfigData c1;
  c1.initSafeDefaults();
  boundedStrCopy(c1.ap_pass, sizeof(c1.ap_pass), "CustomPass#1");
  c1.flags = CFG_FLAG_PROVISIONED;
  c1.pass_ver = 1UL;
  EXPECT_EQ(store.save(ops, c1), FLASH_SAVE_OK);

  PersistConfigData c2 = c1;
  boundedStrCopy(c2.ap_pass, sizeof(c2.ap_pass), "CustomPass#2");
  c2.pass_ver = 2UL;
  EXPECT_EQ(store.save(ops, c2), FLASH_SAVE_OK);

  // Corrupt BOTH Slot A and Slot B
  dev.slotA[offsetof(PersistSlotV6, crc32)] ^= 0xFFU;
  dev.slotB[offsetof(PersistSlotV6, trailer_magic)] ^= 0xAAU;

  DualSlotFlashStore recoveryBoot;
  PersistConfigData rec;
  EXPECT_EQ(recoveryBoot.load(ops, rec), FLASH_LOAD_DUAL_CORRUPT_RECOVERY);
  EXPECT_STREQ(rec.ap_pass, "");  // Must NEVER fall back to "12345678"
  EXPECT_EQ(rec.flags, 0UL);
  EXPECT_FALSE(recoveryBoot.hasValidSlot);

  // Normal saves (including forceWrite) cannot authorize erasure of an unresolved medium.
  const int erases = dev.eraseCountA + dev.eraseCountB;
  EXPECT_TRUE(recoveryBoot.recoveryReadOnly);
  EXPECT_EQ(recoveryBoot.save(ops, rec, true), FLASH_SAVE_RECOVERY_READ_ONLY);
  EXPECT_EQ(dev.eraseCountA + dev.eraseCountB, erases);
}

void test_v304_explicitResetOnlyAfterVerifiedRecovery() {
  for (int legacyBad = 0; legacyBad < 2; ++legacyBad) {
    FakeFlashDev dev;
    dev.initBlank();
    if (legacyBad) dev.legacy[0] = 0;
    else dev.slotA[0] = dev.slotB[0] = 0;
    FlashStorageOps ops = makeFakeFlashOps(dev);
    DualSlotFlashStore store;
    PersistConfigData reset;
    EXPECT_EQ(store.load(ops, reset), legacyBad ? FLASH_LOAD_LEGACY_CORRUPT_RECOVERY
                                                : FLASH_LOAD_DUAL_CORRUPT_RECOVERY);
    EXPECT_TRUE(store.recoveryReadOnly);
    reset.cycle_delay = 3000;
    EXPECT_EQ(store.save(ops, reset, true), FLASH_SAVE_RECOVERY_READ_ONLY);
    EXPECT_EQ(store.forceRecoverReset(ops, reset), FLASH_SAVE_INVALID_DATA);
    reset.initSafeDefaults();
    reset.flags = CFG_FLAG_BOOT_PASSKEY_SET;
    reset.boot_passkey = 321654;
    dev.failErase = true;
    EXPECT_EQ(store.forceRecoverReset(ops, reset), FLASH_SAVE_ERASE_FAILED);
    EXPECT_TRUE(store.recoveryReadOnly);
    dev.clearFaults();
    dev.failReadAfterWrite = true;
    EXPECT_EQ(store.forceRecoverReset(ops, reset), FLASH_SAVE_COMMIT_UNKNOWN);
    EXPECT_TRUE(store.recoveryReadOnly);
    EXPECT_EQ(dev.eraseCountLegacy, 0);
    EXPECT_EQ(store.save(ops, reset), FLASH_SAVE_RECOVERY_READ_ONLY);
    dev.clearFaults();
    EXPECT_EQ(store.forceRecoverReset(ops, reset), FLASH_SAVE_OK);
    EXPECT_FALSE(store.recoveryReadOnly);
    EXPECT_FALSE(store.commitUnknown);
    EXPECT_EQ(dev.eraseCountLegacy, legacyBad);
    DualSlotFlashStore cold;
    PersistConfigData actual;
    EXPECT_EQ(cold.load(ops, actual), FLASH_LOAD_OK_UNPROVISIONED);
    EXPECT_TRUE(actual.equals(reset));
    actual.cycle_delay = 3500;
    EXPECT_EQ(store.save(ops, actual), FLASH_SAVE_OK);
    EXPECT_EQ(cold.load(ops, reset), FLASH_LOAD_OK_UNPROVISIONED);
    EXPECT_TRUE(actual.equals(reset));
  }
}

void test_v309_deferredScanCancellationPublishedOnce() {
  DeferredScan state;
  state.cancel();
  EXPECT_FALSE(state.takeCancellation());
  EXPECT_TRUE(state.queue(100, 7));
  EXPECT_TRUE(state.queue(110, 7));
  EXPECT_FALSE(state.takeDue(219, 7, false));
  state.cancel();
  state.cancel();
  EXPECT_FALSE(state.queued);
  EXPECT_FALSE(state.queue(220, 8));
  EXPECT_FALSE(state.takeDue(220, 8, true));
  EXPECT_TRUE(state.takeCancellation());
  EXPECT_FALSE(state.takeCancellation());
  EXPECT_TRUE(state.queue(300, 8));
  EXPECT_FALSE(state.takeDue(420, 9, false));
  EXPECT_TRUE(state.takeCancellation());
  EXPECT_TRUE(state.queue(500, 9));
  EXPECT_FALSE(state.takeDue(501, 9, true));
  EXPECT_TRUE(state.takeCancellation());
  EXPECT_TRUE(state.queue(0xfffffff0U, 10));
  EXPECT_TRUE(state.takeDue(104, 10, false));
  state.cancel();  // Already dispatched; the running attempt owns its own outcome.
  EXPECT_FALSE(state.takeCancellation());
}

void test_v305_stopRetiresOldApUntilUnlock() {
  ApCredentialState ap;
  ap.committed(7, true);
  ap.activated();
  EXPECT_FALSE(ap.needsApply());
  EXPECT_FALSE(ap.holdForStop(true, true));  // No credential change.
  ap.committed(8, true);
  EXPECT_TRUE(ap.needsApply());
  EXPECT_EQ(ap.appliedVersion, 7UL);
  EXPECT_TRUE(ap.holdForStop(true, true));    // Must request physical shutdown.
  EXPECT_TRUE(ap.retirementPending);
  EXPECT_FALSE(ap.takeResume(false));         // No driver confirmation yet.
  ap.stopped();
  EXPECT_FALSE(ap.applied);
  EXPECT_TRUE(ap.needsApply());
  EXPECT_FALSE(ap.takeResume(true));          // Stop latch still held.
  ap.committed(9, true);                      // Newer commit during the hold.
  EXPECT_TRUE(ap.takeResume(false));
  EXPECT_FALSE(ap.takeResume(false));         // Resume exactly once.
  ap.activated();
  EXPECT_EQ(ap.appliedVersion, 9UL);
  EXPECT_FALSE(ap.needsApply());
  ap.stopped();
  EXPECT_FALSE(ap.needsApply());  // A mode change with the same credentials is not a rotation.
  EXPECT_FALSE(ap.holdForStop(true, false));
  EXPECT_FALSE(ap.resumeAfterUnlock);
  ap.committed(10, true);
  EXPECT_FALSE(ap.holdForStop(false, false));
  EXPECT_FALSE(ap.takeResume(false));         // Never re-enable a deliberately disabled AP.
}

void test_v310_reprovisionInvalidatesDeferredShutdown() {
  ApCredentialState ap;
  ap.committed(3, true);
  ap.activated();
  ap.committed(4, false);
  ap.scheduleShutdown(100);
  EXPECT_FALSE(ap.consumeShutdown(349));
  ap.committed(5, true);
  EXPECT_FALSE(ap.pendingApShutdown);
  EXPECT_FALSE(ap.consumeShutdown(350));
  EXPECT_TRUE(ap.needsApply());
  ap.activated();
  EXPECT_EQ(ap.appliedVersion, 5UL);
  ap.committed(6, false);
  ap.scheduleShutdown(0xffffff80U);
  EXPECT_FALSE(ap.consumeShutdown(121U));
  EXPECT_TRUE(ap.consumeShutdown(122U));
  EXPECT_FALSE(ap.consumeShutdown(123U));
  ap.scheduleShutdown(200);
  ap.committed(7, false);
  EXPECT_FALSE(ap.consumeShutdown(500));
}

void test_v303_uncertainReadbackReconcilesBeforeDedup() {
  for (int distortion = 0; distortion < 2; ++distortion) {
    FakeFlashDev dev;
    dev.initBlank();
    FlashStorageOps ops = makeFakeFlashOps(dev);
    DualSlotFlashStore store;
    PersistConfigData old;
    EXPECT_EQ(store.load(ops, old), FLASH_LOAD_BLANK_UNPROVISIONED);
    old.cycle_delay = 2100;
    EXPECT_EQ(store.save(ops, old), FLASH_SAVE_OK);
    PersistConfigData changed = old;
    changed.cycle_delay = 3100;
    dev.clearFaults();
    if (distortion) {
      ops.read = [](void *ctx, uint32_t addr, uint8_t *out, size_t len) -> bool {
        bool ok = fakeFlashRead(ctx, addr, out, len);
        if (ok && static_cast<FakeFlashDev *>(ctx)->writeHappened) out[0] ^= 1U;
        return ok;
      };
    } else {
      dev.failReadAfterWrite = true;
    }
    EXPECT_EQ(store.save(ops, changed), FLASH_SAVE_COMMIT_UNKNOWN);
    EXPECT_TRUE(store.commitUnknown);
    EXPECT_EQ(store.activeGen, 1UL);
    const int erases = dev.eraseCountA + dev.eraseCountB;
    EXPECT_EQ(store.compensateUnknown(ops), FLASH_SAVE_COMMIT_UNKNOWN);
    EXPECT_EQ(dev.eraseCountA + dev.eraseCountB, erases);
    dev.clearFaults();
    ops = makeFakeFlashOps(dev);
    if (distortion) {
      EXPECT_EQ(store.compensateUnknown(ops), FLASH_SAVE_COMPENSATED);
    } else {
      EXPECT_EQ(store.save(ops, old), FLASH_SAVE_OK);
    }
    EXPECT_FALSE(store.commitUnknown);
    EXPECT_EQ(dev.eraseCountA + dev.eraseCountB, erases + 1);
    EXPECT_EQ(store.activeGen, 3UL);
    EXPECT_EQ(store.save(ops, old), FLASH_SAVE_UNCHANGED);
    DualSlotFlashStore cold;
    PersistConfigData actual;
    EXPECT_EQ(cold.load(ops, actual), FLASH_LOAD_OK_UNPROVISIONED);
    EXPECT_TRUE(actual.equals(old));
  }
}

void test_v304_faultBlocksAutomaticFirstBootWrites() {
  for (int readError = 0; readError < 2; ++readError) {
    FakeFlashDev dev;
    dev.initBlank();
    FlashStorageOps ops = makeFakeFlashOps(dev);
    DualSlotFlashStore store;
    PersistConfigData cfg;
    if (readError) {
      EXPECT_EQ(store.load(ops, cfg), FLASH_LOAD_BLANK_UNPROVISIONED);
      cfg.cycle_delay = 3500;
      EXPECT_EQ(store.save(ops, cfg), FLASH_SAVE_OK);
      dev.failRead = true;
      EXPECT_EQ(store.load(ops, cfg), FLASH_LOAD_IO_ERROR);
    } else {
      PersistConfigV3 v3 = makeLegacyV3("Sample", "Example-Only", "Test", 3500);
      std::memcpy(dev.legacy, &v3, sizeof(v3));
      dev.failErase = true;
      EXPECT_EQ(store.load(ops, cfg), FLASH_LOAD_MIGRATION_COMMIT_FAILED);
    }
    dev.clearFaults();
    const int erases = dev.eraseCountA + dev.eraseCountB;
    cfg.flags |= CFG_FLAG_BOOT_PASSKEY_SET;
    cfg.boot_passkey = 123789;
    EXPECT_TRUE(store.recoveryReadOnly);
    EXPECT_EQ(store.save(ops, cfg), FLASH_SAVE_RECOVERY_READ_ONLY);
    EXPECT_EQ(dev.eraseCountA + dev.eraseCountB, erases);
    EXPECT_EQ(dev.eraseCountLegacy, 0);
    DualSlotFlashStore cold;
    PersistConfigData recovered;
    EXPECT_EQ(cold.load(ops, recovered),
              readError ? FLASH_LOAD_OK_UNPROVISIONED : FLASH_LOAD_MIGRATED_PROVISIONED);
    EXPECT_EQ(recovered.cycle_delay, 3500UL);
    EXPECT_FALSE(cold.recoveryReadOnly);
  }
}

void test_flashDualSlot_legacyV3Migration() {
  // 1) Legacy WDK3 with custom password -> migrates cleanly, keeps custom pass, wipes legacy sector
  {
    FakeFlashDev dev;
    dev.initBlank();
    FlashStorageOps ops = makeFakeFlashOps(dev);
    PersistConfigV3 v3 = makeLegacyV3("CustomV3", "StrongLegacy#42", "LegacyBLE", 3500UL);
    std::memcpy(dev.legacy, &v3, sizeof(v3));

    DualSlotFlashStore store;
    PersistConfigData cfg;
    EXPECT_EQ(store.load(ops, cfg), FLASH_LOAD_MIGRATED_PROVISIONED);
    EXPECT_STREQ(cfg.ap_ssid, "CustomV3");
    EXPECT_STREQ(cfg.ap_pass, "StrongLegacy#42");
    EXPECT_STREQ(cfg.ble_name, "LegacyBLE");
    EXPECT_EQ(cfg.cycle_delay, 3500UL);
    EXPECT_EQ(cfg.start_channel, 36);
    EXPECT_EQ(cfg.flags, CFG_FLAG_PROVISIONED);
    EXPECT_EQ(cfg.pass_ver, 1UL);
    EXPECT_EQ(dev.eraseCountA, 1);
    EXPECT_EQ(dev.eraseCountLegacy, 1);
    EXPECT_TRUE(store.legacyCleanupOk);
    EXPECT_EQ(dev.legacy[0], static_cast<uint8_t>(0xFFU));

    // Next boot loads directly from Slot A without touching legacy again
    DualSlotFlashStore boot2;
    PersistConfigData cfg2;
    EXPECT_EQ(boot2.load(ops, cfg2), FLASH_LOAD_OK_SLOT_A);
    EXPECT_TRUE(cfg2.equals(cfg));
    EXPECT_EQ(dev.eraseCountLegacy, 1);
  }

  // 2) Legacy WDK3 with public weak default "12345678" -> keeps non-secret settings, locks into unprovisioned state
  {
    FakeFlashDev dev;
    dev.initBlank();
    FlashStorageOps ops = makeFakeFlashOps(dev);
    PersistConfigV3 v3 = makeLegacyV3("WeakLegacyAP", "12345678", "WeakBLE", 4200UL);
    std::memcpy(dev.legacy, &v3, sizeof(v3));

    DualSlotFlashStore store;
    PersistConfigData cfg;
    EXPECT_EQ(store.load(ops, cfg), FLASH_LOAD_MIGRATED_NEEDS_PROVISIONING);
    EXPECT_STREQ(cfg.ap_ssid, "WeakLegacyAP");
    EXPECT_STREQ(cfg.ap_pass, "");
    EXPECT_STREQ(cfg.ble_name, "WeakBLE");
    EXPECT_EQ(cfg.cycle_delay, 4200UL);
    EXPECT_EQ(cfg.flags, 0UL);
    EXPECT_EQ(dev.eraseCountLegacy, 1);

    // Reboot stays safely unprovisioned while retaining non-secret settings
    DualSlotFlashStore boot2;
    PersistConfigData cfg2;
    EXPECT_EQ(boot2.load(ops, cfg2), FLASH_LOAD_OK_UNPROVISIONED);
    EXPECT_STREQ(cfg2.ap_ssid, "WeakLegacyAP");
    EXPECT_STREQ(cfg2.ap_pass, "");
    EXPECT_EQ(cfg2.flags, 0UL);
  }

  // 3) Power loss MID-MIGRATION while writing Slot A -> legacy 0x00100000 stays intact and retries cleanly on next boot
  {
    FakeFlashDev dev;
    dev.initBlank();
    FlashStorageOps ops = makeFakeFlashOps(dev);
    PersistConfigV3 v3 = makeLegacyV3("MidMigAP", "KeepMeSafe!88", "MigBLE", 2800UL);
    std::memcpy(dev.legacy, &v3, sizeof(v3));

    dev.partialWriteBytes = 48;  // simulate power loss halfway through Slot A write
    DualSlotFlashStore bootFail;
    PersistConfigData cfgFail;
    EXPECT_EQ(bootFail.load(ops, cfgFail), FLASH_LOAD_MIGRATION_COMMIT_FAILED);
    EXPECT_EQ(dev.eraseCountLegacy, 0);  // legacy MUST NOT be erased on failed commit!
    EXPECT_STREQ(cfgFail.ap_pass, "");

    // Next boot after power returns retries migration cleanly and succeeds
    dev.clearFaults();
    DualSlotFlashStore bootRetry;
    PersistConfigData cfgOk;
    EXPECT_EQ(bootRetry.load(ops, cfgOk), FLASH_LOAD_MIGRATED_PROVISIONED);
    EXPECT_STREQ(cfgOk.ap_ssid, "MidMigAP");
    EXPECT_STREQ(cfgOk.ap_pass, "KeepMeSafe!88");
    EXPECT_EQ(dev.eraseCountLegacy, 1);
  }

  // 4) Corrupted legacy WDK3 sector -> safe recovery mode
  {
    FakeFlashDev dev;
    dev.initBlank();
    FlashStorageOps ops = makeFakeFlashOps(dev);
    PersistConfigV3 v3 = makeLegacyV3("BadLegacy", "ValidPass123", "BadBLE", 2000UL);
    v3.crc32 ^= 0xDEADBEEFUL;
    std::memcpy(dev.legacy, &v3, sizeof(v3));

    DualSlotFlashStore store;
    PersistConfigData cfg;
    EXPECT_EQ(store.load(ops, cfg), FLASH_LOAD_LEGACY_CORRUPT_RECOVERY);
    EXPECT_STREQ(cfg.ap_pass, "");
    EXPECT_EQ(cfg.flags, 0UL);
  }
}

// 16. WD-01 / WD-02: SHA-256 NIST vectors, salted admin hash, V4->V5 upgrade, BLE pair window & HTTP Auth/CSRF

void test_sha256_nistVectorsAndAdminPassHash() {
  uint8_t digest[32];
  char hex[65];

  // Empty string ""
  sha256Compute(reinterpret_cast<const uint8_t *>(""), 0U, digest);
  bytesToLowerHex(digest, sizeof(digest), hex, sizeof(hex));
  EXPECT_STREQ(hex, "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855");

  // "abc"
  sha256Compute(reinterpret_cast<const uint8_t *>("abc"), 3U, digest);
  bytesToLowerHex(digest, sizeof(digest), hex, sizeof(hex));
  EXPECT_STREQ(hex, "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad");

  // 56-byte two-block NIST vector
  const char *msg56 = "abcdbcdecdefdefgefghfghighijhijkijkljklmklmnlmnomnopnopq";
  sha256Compute(reinterpret_cast<const uint8_t *>(msg56), 56U, digest);
  bytesToLowerHex(digest, sizeof(digest), hex, sizeof(hex));
  EXPECT_STREQ(hex, "248d6a61d20638b8e5c026930c3e6039a33ce45964ff2167f6ecedd419db06c1");

  // Salted iterated admin password hash
  uint8_t saltA[ADMIN_SALT_LEN] = {1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15, 16};
  uint8_t saltB[ADMIN_SALT_LEN] = {16, 15, 14, 13, 12, 11, 10, 9, 8, 7, 6, 5, 4, 3, 2, 1};
  uint8_t hashA[ADMIN_HASH_LEN];
  uint8_t hashB[ADMIN_HASH_LEN];
  deriveAdminPassHash(saltA, "DeckAdmin#2026", 14U, hashA);
  deriveAdminPassHash(saltB, "DeckAdmin#2026", 14U, hashB);

  EXPECT_FALSE(constantTimeEquals(hashA, hashB, ADMIN_HASH_LEN));
  EXPECT_TRUE(verifyAdminPassHash(saltA, hashA, "DeckAdmin#2026", 14U));
  EXPECT_FALSE(verifyAdminPassHash(saltA, hashA, "DeckAdmin#2027", 14U));
  EXPECT_FALSE(verifyAdminPassHash(saltA, hashA, "short", 5U));
}

void test_flashDualSlot_v4ToV5BackwardCompatAndAdminHash() {
  FakeFlashDev dev;
  dev.initBlank();
  FlashStorageOps ops = makeFakeFlashOps(dev);

  // Seed a genuine PR-2a PersistSlotV4 (WDK4) record on Slot A (gen=7)
  PersistConfigData v4Data;
  v4Data.initSafeDefaults();
  boundedStrCopy(v4Data.ap_ssid, sizeof(v4Data.ap_ssid), "V4-Deck");
  boundedStrCopy(v4Data.ap_pass, sizeof(v4Data.ap_pass), "V4CustomPass!");
  v4Data.flags = CFG_FLAG_PROVISIONED;
  v4Data.pass_ver = 3UL;

  PersistSlotV4 v4Rec;
  packPersistSlotV4(v4Data, 7UL, v4Rec);
  std::memcpy(dev.slotA, &v4Rec, sizeof(v4Rec));

  // New firmware seamlessly reads WDK4 from Slot A
  DualSlotFlashStore store;
  PersistConfigData loaded;
  EXPECT_EQ(store.load(ops, loaded), FLASH_LOAD_OK_SLOT_A);
  EXPECT_EQ(store.activeSlot, static_cast<int8_t>(0));
  EXPECT_EQ(store.activeGen, 7UL);
  EXPECT_STREQ(loaded.ap_ssid, "V4-Deck");
  EXPECT_STREQ(loaded.ap_pass, "V4CustomPass!");
  EXPECT_EQ(loaded.flags, CFG_FLAG_PROVISIONED);

  // Setting salted admin password upgrades cleanly to WDK5 on Slot B (gen=8) without storing plaintext
  uint8_t salt[ADMIN_SALT_LEN] = {0x11, 0x22, 0x33, 0x44, 0x55, 0x66, 0x77, 0x88,
                                  0x99, 0xAA, 0xBB, 0xCC, 0xDD, 0xEE, 0xFF, 0x01};
  std::memcpy(loaded.admin_salt, salt, sizeof(salt));
  deriveAdminPassHash(salt, "SuperAdmin!99", 13U, loaded.admin_hash);
  loaded.flags |= CFG_FLAG_ADMIN_SET;
  loaded.admin_ver = 1UL;

  EXPECT_EQ(store.save(ops, loaded), FLASH_SAVE_OK);
  EXPECT_EQ(store.activeSlot, static_cast<int8_t>(1));
  EXPECT_EQ(store.activeGen, 8UL);

  // Confirm plaintext admin password does NOT appear anywhere in Slot B raw bytes
  bool foundPlaintext = false;
  for (size_t i = 0; i + 13U <= sizeof(PersistSlotV6); i++) {
    if (std::memcmp(dev.slotB + i, "SuperAdmin!99", 13U) == 0) {
      foundPlaintext = true;
      break;
    }
  }
  EXPECT_FALSE(foundPlaintext);

  // Reboot loads WDK5 from Slot B (gen=8) over older WDK4 on Slot A (gen=7)
  DualSlotFlashStore boot2;
  PersistConfigData loaded2;
  EXPECT_EQ(boot2.load(ops, loaded2), FLASH_LOAD_OK_SLOT_B);
  EXPECT_EQ(boot2.activeGen, 8UL);
  EXPECT_TRUE((loaded2.flags & CFG_FLAG_ADMIN_SET) != 0UL);
  EXPECT_TRUE(verifyAdminPassHash(loaded2.admin_salt, loaded2.admin_hash, "SuperAdmin!99", 13U));
  EXPECT_FALSE(verifyAdminPassHash(loaded2.admin_salt, loaded2.admin_hash, "WrongAdmin!99", 13U));
}

void test_blePairingWindow_andPasskeyRange() {
  uint32_t pin = 0UL;
  EXPECT_TRUE(tryMapRandomU32ToPasskey(0UL, pin));
  EXPECT_EQ(pin, 100000UL);
  EXPECT_TRUE(tryMapRandomU32ToPasskey(899999UL, pin));
  EXPECT_EQ(pin, 999999UL);
  EXPECT_FALSE(tryMapRandomU32ToPasskey(4294800000UL, pin));
  EXPECT_FALSE(tryMapRandomU32ToPasskey(0xFFFFFFFFUL, pin));

  BlePairingWindowState win;
  // Unprovisioned board always permits first-boot pairing; provisioned board denies when closed
  EXPECT_TRUE(win.isPairingAllowed(1000UL, false));
  EXPECT_FALSE(win.isPairingAllowed(1000UL, true));

  // Open 60s window across 32-bit millis() wrap
  uint32_t nearWrap = 0xFFFFF000UL;
  win.openWindow(nearWrap, 654321UL, 60000UL);
  EXPECT_TRUE(win.isPairingAllowed(nearWrap + 1000UL, true));
  EXPECT_TRUE(win.isPairingAllowed(nearWrap + 59999UL, true));
  EXPECT_FALSE(win.isPairingAllowed(nearWrap + 60000UL, true));
  EXPECT_EQ(win.remainingMs(nearWrap + 60000UL), 0UL);

  win.closeWindow(123456UL);
  EXPECT_FALSE(win.isPairingAllowed(nearWrap + 5000UL, true));
  EXPECT_EQ(win.passkey, 123456UL);
}

void test_httpAuthManager_lockoutSessionAndTtl() {
  HttpAuthManager mgr;
  uint8_t randTok[HTTP_TOKEN_BYTES] = {0x10, 0x20, 0x30, 0x40, 0x50, 0x60, 0x70, 0x80,
                                       0x90, 0xA0, 0xB0, 0xC0, 0xD0, 0xE0, 0xF0, 0x0A};
  char tokOut[HTTP_TOKEN_HEX_LEN + 1];
  uint32_t lockSec = 0UL;

  // 4 consecutive bad attempts -> HTTP_LOGIN_BAD_CREDENTIALS
  for (int i = 0; i < 4; i++) {
    EXPECT_EQ(mgr.attemptLogin(false, randTok, 1000UL + static_cast<uint32_t>(i * 100),
                               tokOut, sizeof(tokOut), &lockSec),
              HTTP_LOGIN_BAD_CREDENTIALS);
  }
  // 5th bad attempt -> 30s lockout
  EXPECT_EQ(mgr.attemptLogin(false, randTok, 2000UL, tokOut, sizeof(tokOut), &lockSec),
            HTTP_LOGIN_LOCKED_OUT);
  EXPECT_EQ(lockSec, 30UL);

  // Even correct password must be rejected while locked out
  EXPECT_EQ(mgr.attemptLogin(true, randTok, 10000UL, tokOut, sizeof(tokOut), &lockSec),
            HTTP_LOGIN_LOCKED_OUT);
  EXPECT_TRUE(lockSec >= 20UL && lockSec <= 23UL);

  // After 30s lockout expires -> valid login succeeds and issues 32-hex-char token
  EXPECT_EQ(mgr.attemptLogin(true, randTok, 33000UL, tokOut, sizeof(tokOut), &lockSec),
            HTTP_LOGIN_OK);
  EXPECT_STREQ(tokOut, "102030405060708090a0b0c0d0e0f00a");
  const std::string header = std::string("GET /api/logs HTTP/1.1\r\nX-WD-Token: ") + tokOut;
  EXPECT_TRUE(mgr.acceptsHeaders(header.c_str(), header.size(), 34000UL));
  EXPECT_FALSE(mgr.acceptsHeaders(header.c_str(), 22U, 34000UL));
  const std::string dup = header + "\r\nx-wd-token: " + tokOut;
  EXPECT_FALSE(mgr.acceptsHeaders(dup.c_str(), dup.size(), 34000UL));
  EXPECT_TRUE(mgr.validateToken(tokOut, 34000UL));
  EXPECT_FALSE(mgr.validateToken("102030405060708090a0b0c0d0e0f00b", 34000UL));

  // Sliding 30-min idle TTL: activity at +20min keeps session alive for another 30min
  EXPECT_TRUE(mgr.validateToken(tokOut, 34000UL + 1200000UL));
  EXPECT_TRUE(mgr.validateToken(tokOut, 34000UL + 1200000UL + 1799999UL));
  // Idle >= 30min expires session
  EXPECT_FALSE(mgr.validateToken(tokOut, 34000UL + 1200000UL + 1799999UL + 1800000UL));

  // Explicit logout invalidates session immediately
  EXPECT_EQ(mgr.attemptLogin(true, randTok, 9000000UL, tokOut, sizeof(tokOut), &lockSec),
            HTTP_LOGIN_OK);
  EXPECT_TRUE(mgr.validateToken(tokOut, 9001000UL));
  mgr.invalidateSession();
  EXPECT_FALSE(mgr.validateToken(tokOut, 9002000UL));
}

void test_httpCsrfHeaders_originAndSecFetchSite() {
  char err[96];
  char tok[64];
  bool dup = false;

  // 1) Valid same-origin POST with X-WD-Token
  const char *validReq =
      "POST /api/command HTTP/1.1\r\n"
      "Host: 192.168.1.1\r\n"
      "Origin: http://192.168.1.1\r\n"
      "Sec-Fetch-Site: same-origin\r\n"
      "x-wd-token: 0123456789abcdef0123456789abcdef\r\n";
  EXPECT_TRUE(validateHttpCsrfHeadersCstr(validReq, std::strlen(validReq), err, sizeof(err)));
  EXPECT_TRUE(extractHttpHeaderValueCstr(validReq, std::strlen(validReq), "X-WD-Token", tok, sizeof(tok), &dup));
  EXPECT_FALSE(dup);
  EXPECT_STREQ(tok, "0123456789abcdef0123456789abcdef");

  // 2) Valid Origin with explicit :80 port
  const char *validPort80 =
      "POST /api/scan HTTP/1.1\r\n"
      "Host: 192.168.1.1\r\n"
      "Origin: http://192.168.1.1:80\r\n";
  EXPECT_TRUE(validateHttpCsrfHeadersCstr(validPort80, std::strlen(validPort80), err, sizeof(err)));

  // 3) Cross-site Origin rejected
  const char *evilOrigin =
      "POST /api/command HTTP/1.1\r\n"
      "Host: 192.168.1.1\r\n"
      "Origin: http://192.168.1.1.evil.com\r\n";
  EXPECT_FALSE(validateHttpCsrfHeadersCstr(evilOrigin, std::strlen(evilOrigin), err, sizeof(err)));

  // 4) Null Origin (sandboxed iframe / data URL) rejected
  const char *nullOrigin =
      "POST /api/command HTTP/1.1\r\n"
      "Host: 192.168.1.1\r\n"
      "Origin: null\r\n";
  EXPECT_FALSE(validateHttpCsrfHeadersCstr(nullOrigin, std::strlen(nullOrigin), err, sizeof(err)));

  // 5) Sec-Fetch-Site: cross-site rejected even without Origin
  const char *crossSite =
      "POST /api/command HTTP/1.1\r\n"
      "Host: 192.168.1.1\r\n"
      "Sec-Fetch-Site: cross-site\r\n";
  EXPECT_FALSE(validateHttpCsrfHeadersCstr(crossSite, std::strlen(crossSite), err, sizeof(err)));

  // 6) Missing Host rejected
  const char *noHost =
      "POST /api/command HTTP/1.1\r\n"
      "Origin: http://192.168.1.1\r\n";
  EXPECT_FALSE(validateHttpCsrfHeadersCstr(noHost, std::strlen(noHost), err, sizeof(err)));

  // 7) Duplicate X-WD-Token rejected
  const char *dupTokenReq =
      "POST /api/command HTTP/1.1\r\n"
      "Host: 192.168.1.1\r\n"
      "X-WD-Token: aaaa\r\n"
      "X-WD-Token: bbbb\r\n";
  EXPECT_FALSE(extractHttpHeaderValueCstr(dupTokenReq, std::strlen(dupTokenReq), "X-WD-Token", tok, sizeof(tok), &dup));
  EXPECT_TRUE(dup);
}

// 17. WD-05 / A-07: Credential redaction, plaintext-free BLE "id", and "cfg_ack"

void test_wd05_redactionIdentityAndConfigAck() {
  const char *sentinel = "SYNTH_SECRET_99X7!";
  char out[256];

  // Redact sensitive commands across single-space, multi-space, tabs, and mistyped forms
  std::string cmd1 = std::string("set ap_pass ") + sentinel;
  redactSensitiveCommandCstr(cmd1.c_str(), out, sizeof(out));
  EXPECT_STREQ(out, "set ap_pass");
  EXPECT_TRUE(std::strstr(out, sentinel) == nullptr);

  std::string cmd2 = std::string("  SET   ap_pass   ") + sentinel + " extra";
  redactSensitiveCommandCstr(cmd2.c_str(), out, sizeof(out));
  EXPECT_STREQ(out, "set ap_pass");
  EXPECT_TRUE(std::strstr(out, sentinel) == nullptr);

  std::string cmd3 = std::string("SET\tADMIN_PASS\t") + sentinel;
  redactSensitiveCommandCstr(cmd3.c_str(), out, sizeof(out));
  EXPECT_STREQ(out, "set admin_pass");
  EXPECT_TRUE(std::strstr(out, sentinel) == nullptr);

  std::string cmd4 = std::string("set custom_token ") + sentinel;
  redactSensitiveCommandCstr(cmd4.c_str(), out, sizeof(out));
  EXPECT_STREQ(out, "set custom_token");

  std::string cmd5 = std::string("login ") + sentinel;
  redactSensitiveCommandCstr(cmd5.c_str(), out, sizeof(out));
  EXPECT_STREQ(out, "login");
  EXPECT_TRUE(std::strstr(out, sentinel) == nullptr);

  // Non-sensitive commands remain intact
  redactSensitiveCommandCstr("  set ap_ssid LabDeck-5G  ", out, sizeof(out));
  EXPECT_STREQ(out, "set ap_ssid LabDeck-5G");
  redactSensitiveCommandCstr("start deauther @3 AA:BB:CC:DD:EE:01", out, sizeof(out));
  EXPECT_STREQ(out, "start deauther @3 AA:BB:CC:DD:EE:01");

  // BLE "id" frame MUST NOT contain plaintext "pass" field
  char idJson[288];
  size_t idLen = formatBleIdentityJsonCstr("LabAP", true, 5UL, true, 2UL, "DeckBLE", idJson, sizeof(idJson));
  EXPECT_TRUE(idLen > 0U);
  EXPECT_TRUE(std::strstr(idJson, "\"pass\":") == nullptr);
  EXPECT_TRUE(std::strstr(idJson, "\"passSet\":1") != nullptr);
  EXPECT_TRUE(std::strstr(idJson, "\"passVer\":5") != nullptr);
  EXPECT_TRUE(std::strstr(idJson, "\"adminSet\":1") != nullptr);
  EXPECT_TRUE(std::strstr(idJson, "\"adminVer\":2") != nullptr);
  EXPECT_TRUE(std::strstr(idJson, "\"ssid\":\"LabAP\"") != nullptr);
  EXPECT_TRUE(std::strstr(idJson, "\"ble\":\"DeckBLE\"") != nullptr);

  // BLE "cfg_ack" frame on success & failure (zero secrets)
  char ackJson[256];
  size_t okLen = formatBleConfigAckJsonCstr("ap_pass", true, 6UL, 2UL, true, nullptr, ackJson, sizeof(ackJson));
  EXPECT_TRUE(okLen > 0U);
  EXPECT_STREQ(ackJson, "{\"t\":\"cfg_ack\",\"rid\":0,\"key\":\"ap_pass\",\"ok\":1,\"passVer\":6,\"adminVer\":2,\"apPending\":1}");

  size_t errLen = formatBleConfigAckJsonCstr("ap_pass", false, 6UL, 2UL, true, "AP password must be 8..63 chars (WPA2)", ackJson, sizeof(ackJson));
  EXPECT_TRUE(errLen > 0U);
  EXPECT_TRUE(std::strstr(ackJson, "\"ok\":0") != nullptr);
  EXPECT_TRUE(std::strstr(ackJson, "\"apPending\":0") != nullptr);
  EXPECT_TRUE(std::strstr(ackJson, "\"err\":\"AP password must be 8..63 chars (WPA2)\"") != nullptr);
  EXPECT_TRUE(std::strstr(ackJson, sentinel) == nullptr);
}

// 18. WD-06: Scan-generation + immutable BSSID target parsing & atomic validation

void test_wd06_scanSeqAndBssidTargetValidation() {
  uint8_t mac[6];
  char macStr[18];
  EXPECT_TRUE(parseStrictBssidCstr("aa:bb:cc:dd:ee:01", 17U, mac));
  formatMacUpperCstr(mac, macStr);
  EXPECT_STREQ(macStr, "AA:BB:CC:DD:EE:01");
  EXPECT_FALSE(parseStrictBssidCstr("AA:BB:CC:DD:EE:0", 16U, mac));
  EXPECT_FALSE(parseStrictBssidCstr("AA-BB-CC-DD-EE-01", 17U, mac));
  EXPECT_FALSE(parseStrictBssidCstr("AA:BB:CC:DD:EE:GG", 17U, mac));

  TargetBssid parsedBssids[8];
  long parsedIndices[8];
  ParsedTargetRequest req;
  char err[128];

  // Remote (BLE/HTTP) MUST reject numeric indices, bare 'all', bare BSSID, and '@0'
  EXPECT_FALSE(parseTargetRequestCstr("0,1", true, parsedBssids, 8U, parsedIndices, 8U, req, err, sizeof(err)));
  EXPECT_FALSE(parseTargetRequestCstr("all", true, parsedBssids, 8U, parsedIndices, 8U, req, err, sizeof(err)));
  EXPECT_FALSE(parseTargetRequestCstr("AA:BB:CC:DD:EE:01", true, parsedBssids, 8U, parsedIndices, 8U, req, err, sizeof(err)));
  EXPECT_FALSE(parseTargetRequestCstr("@0 AA:BB:CC:DD:EE:01", true, parsedBssids, 8U, parsedIndices, 8U, req, err, sizeof(err)));
  EXPECT_FALSE(parseTargetRequestCstr("@3 0,1", true, parsedBssids, 8U, parsedIndices, 8U, req, err, sizeof(err)));
  EXPECT_FALSE(parseTargetRequestCstr("+@3 all", true, parsedBssids, 8U, parsedIndices, 8U, req, err, sizeof(err)));
  EXPECT_FALSE(parseTargetRequestCstr("+@3", true, parsedBssids, 8U, parsedIndices, 8U, req, err, sizeof(err)));

  // Build synthetic scan table at scan_seq = 4
  TargetBssid scanTable[3];
  EXPECT_TRUE(parseStrictBssidCstr("AA:BB:CC:DD:EE:01", 17U, scanTable[0].octets));
  EXPECT_TRUE(parseStrictBssidCstr("AA:BB:CC:DD:EE:02", 17U, scanTable[1].octets));
  EXPECT_TRUE(parseStrictBssidCstr("AA:BB:CC:DD:EE:03", 17U, scanTable[2].octets));

  size_t matched[8];
  size_t matchedCount = 0U;

  // 1) Stale scan_seq (3 != 4) -> rejected with TARGET_RESOLVE_STALE_SEQ, zero matches
  EXPECT_TRUE(parseTargetRequestCstr("@3 AA:BB:CC:DD:EE:01", true, parsedBssids, 8U, parsedIndices, 8U, req, err, sizeof(err)));
  EXPECT_EQ(req.mode, TARGET_MODE_SEQ_BSSIDS);
  EXPECT_EQ(resolveTargetSelectionLocked(
                req, parsedBssids, parsedIndices, 4UL, scanTable, 3U,
                nullptr, 0U, 0UL, false, false, false, false,
                matched, 8U, matchedCount, err, sizeof(err)),
            TARGET_RESOLVE_STALE_SEQ);
  EXPECT_EQ(matchedCount, static_cast<size_t>(0U));

  // 2) Current scan_seq but one BSSID not in table -> whole request rejected (zero partial selection)
  EXPECT_TRUE(parseTargetRequestCstr("@4 AA:BB:CC:DD:EE:01,FF:EE:DD:CC:BB:99", true,
                                     parsedBssids, 8U, parsedIndices, 8U, req, err, sizeof(err)));
  EXPECT_EQ(resolveTargetSelectionLocked(
                req, parsedBssids, parsedIndices, 4UL, scanTable, 3U,
                nullptr, 0U, 0UL, false, false, false, false,
                matched, 8U, matchedCount, err, sizeof(err)),
            TARGET_RESOLVE_BSSID_NOT_FOUND);
  EXPECT_EQ(matchedCount, static_cast<size_t>(0U));

  // 3) Valid remote @4 BSSID list resolves exact indices & deduplicates
  EXPECT_TRUE(parseTargetRequestCstr("@4 aa:bb:cc:dd:ee:03, AA:BB:CC:DD:EE:01, AA:BB:CC:DD:EE:03", true,
                                     parsedBssids, 8U, parsedIndices, 8U, req, err, sizeof(err)));
  EXPECT_EQ(resolveTargetSelectionLocked(
                req, parsedBssids, parsedIndices, 4UL, scanTable, 3U,
                nullptr, 0U, 0UL, false, false, false, false,
                matched, 8U, matchedCount, err, sizeof(err)),
            TARGET_RESOLVE_OK);
  EXPECT_EQ(matchedCount, static_cast<size_t>(2U));
  EXPECT_EQ(matched[0], static_cast<size_t>(2U));
  EXPECT_EQ(matched[1], static_cast<size_t>(0U));

  // 4) Multi-chunk append (+@4) merges onto existing same-seq targets, rejects stale existing seq
  TargetBssid existing[2] = {scanTable[2], scanTable[0]};
  EXPECT_TRUE(parseTargetRequestCstr("+@4 AA:BB:CC:DD:EE:02", true,
                                     parsedBssids, 8U, parsedIndices, 8U, req, err, sizeof(err)));
  EXPECT_EQ(req.mode, TARGET_MODE_SEQ_APPEND);
  EXPECT_EQ(resolveTargetSelectionLocked(
                req, parsedBssids, parsedIndices, 4UL, scanTable, 3U,
                existing, 2U, 3UL, false, true, false, false,
                matched, 8U, matchedCount, err, sizeof(err)),
            TARGET_RESOLVE_STALE_SEQ);
  EXPECT_EQ(resolveTargetSelectionLocked(
                req, parsedBssids, parsedIndices, 4UL, scanTable, 3U,
                existing, 2U, 4UL, false, true, false, false,
                matched, 8U, matchedCount, err, sizeof(err)),
            TARGET_RESOLVE_OK);
  EXPECT_EQ(matchedCount, static_cast<size_t>(3U));

  // 5) Launch guard @4#3 verifies exact count (detects dropped BLE chunk!)
  EXPECT_TRUE(parseTargetRequestCstr("@4#3", true, parsedBssids, 8U, parsedIndices, 8U, req, err, sizeof(err)));
  EXPECT_EQ(req.mode, TARGET_MODE_SEQ_EXISTING);
  EXPECT_EQ(resolveTargetSelectionLocked(
                req, parsedBssids, parsedIndices, 4UL, scanTable, 3U,
                existing, 2U, 4UL, false, false, true, false,
                matched, 8U, matchedCount, err, sizeof(err)),
            TARGET_RESOLVE_COUNT_MISMATCH);
  EXPECT_TRUE(parseTargetRequestCstr("@4#2", true, parsedBssids, 8U, parsedIndices, 8U, req, err, sizeof(err)));
  EXPECT_EQ(resolveTargetSelectionLocked(
                req, parsedBssids, parsedIndices, 4UL, scanTable, 3U,
                existing, 2U, 4UL, false, false, true, false,
                matched, 8U, matchedCount, err, sizeof(err)),
            TARGET_RESOLVE_OK);
  EXPECT_EQ(matchedCount, static_cast<size_t>(2U));

  // 6) Remote @4 all selects all 3 APs; singleOnly rejects @4 all and 2-BSSID list
  EXPECT_TRUE(parseTargetRequestCstr("@4 all", true, parsedBssids, 8U, parsedIndices, 8U, req, err, sizeof(err)));
  EXPECT_EQ(resolveTargetSelectionLocked(
                req, parsedBssids, parsedIndices, 4UL, scanTable, 3U,
                nullptr, 0U, 0UL, false, false, false, false,
                matched, 8U, matchedCount, err, sizeof(err)),
            TARGET_RESOLVE_OK);
  EXPECT_EQ(matchedCount, static_cast<size_t>(3U));
  EXPECT_EQ(resolveTargetSelectionLocked(
                req, parsedBssids, parsedIndices, 4UL, scanTable, 3U,
                nullptr, 0U, 0UL, false, false, false, true,
                matched, 8U, matchedCount, err, sizeof(err)),
            TARGET_RESOLVE_INVALID);

  // 7) Local UART (requireSeqBssid=false) retains numeric shortcuts for debugging
  EXPECT_TRUE(parseTargetRequestCstr("0,2", false, parsedBssids, 8U, parsedIndices, 8U, req, err, sizeof(err)));
  EXPECT_EQ(req.mode, TARGET_MODE_INDICES);
  EXPECT_EQ(resolveTargetSelectionLocked(
                req, parsedBssids, parsedIndices, 4UL, scanTable, 3U,
                nullptr, 0U, 0UL, false, false, false, false,
                matched, 8U, matchedCount, err, sizeof(err)),
            TARGET_RESOLVE_OK);
  EXPECT_EQ(matchedCount, static_cast<size_t>(2U));
  EXPECT_EQ(matched[0], static_cast<size_t>(0U));
  EXPECT_EQ(matched[1], static_cast<size_t>(2U));
}

// 19. WD-07: Five-state scan outcome classification & batch-0 cancel regression

void test_wd07_fiveStateScanOutcomeAndBatch0Cancel() {
  // 1) Regression: cancelled BEFORE batch 0 starts MUST return CANCELLED (NOT COMPLETED!) and NOT commit
  ScanBatchSummary cancelBeforeBatch0 = {16U, 0U, 0U, 0U, 0U, true, false};
  EXPECT_EQ(classifyScanOutcome(cancelBeforeBatch0), SCAN_OUTCOME_CANCELLED);
  EXPECT_FALSE(scanOutcomeShouldCommitResults(SCAN_OUTCOME_CANCELLED));
  EXPECT_TRUE(scanOutcomeIsFailure(SCAN_OUTCOME_CANCELLED));
  EXPECT_STREQ(scanOutcomeToWireStr(SCAN_OUTCOME_CANCELLED), "cancelled");

  // 2) Cancelled mid-scan after 5 completed batches -> CANCELLED (preserves old table)
  ScanBatchSummary cancelMid = {16U, 6U, 5U, 0U, 0U, true, false};
  EXPECT_EQ(classifyScanOutcome(cancelMid), SCAN_OUTCOME_CANCELLED);
  EXPECT_FALSE(scanOutcomeShouldCommitResults(classifyScanOutcome(cancelMid)));

  // 3) All batches completed -> COMPLETED (commits new table & advances scan_seq)
  ScanBatchSummary fullOk = {16U, 16U, 16U, 0U, 0U, false, false};
  EXPECT_EQ(classifyScanOutcome(fullOk), SCAN_OUTCOME_COMPLETED);
  EXPECT_TRUE(scanOutcomeShouldCommitResults(SCAN_OUTCOME_COMPLETED));
  EXPECT_FALSE(scanOutcomeIsFailure(SCAN_OUTCOME_COMPLETED));
  EXPECT_STREQ(scanOutcomeToWireStr(SCAN_OUTCOME_COMPLETED), "completed");

  // 4) Some batches completed, others timed out or hit budget -> PARTIAL (commits with warning)
  ScanBatchSummary partialBudget = {16U, 12U, 12U, 0U, 0U, false, true};
  EXPECT_EQ(classifyScanOutcome(partialBudget), SCAN_OUTCOME_PARTIAL);
  EXPECT_TRUE(scanOutcomeShouldCommitResults(SCAN_OUTCOME_PARTIAL));
  EXPECT_FALSE(scanOutcomeIsFailure(SCAN_OUTCOME_PARTIAL));
  EXPECT_STREQ(scanOutcomeToWireStr(SCAN_OUTCOME_PARTIAL), "partial");

  ScanBatchSummary partialTimeout = {16U, 16U, 14U, 2U, 0U, false, false};
  EXPECT_EQ(classifyScanOutcome(partialTimeout), SCAN_OUTCOME_PARTIAL);

  // 5) Zero completed batches with timeouts (driver accepted start, scan_done never fired) -> TIMEOUT
  ScanBatchSummary allTimedOut = {16U, 16U, 0U, 16U, 0U, false, false};
  EXPECT_EQ(classifyScanOutcome(allTimedOut), SCAN_OUTCOME_TIMEOUT);
  EXPECT_FALSE(scanOutcomeShouldCommitResults(SCAN_OUTCOME_TIMEOUT));
  EXPECT_STREQ(scanOutcomeToWireStr(SCAN_OUTCOME_TIMEOUT), "timeout");

  // 6) Zero completed batches with start failures -> FAILED
  ScanBatchSummary allFailed = {16U, 16U, 0U, 0U, 16U, false, false};
  EXPECT_EQ(classifyScanOutcome(allFailed), SCAN_OUTCOME_FAILED);
  EXPECT_FALSE(scanOutcomeShouldCommitResults(SCAN_OUTCOME_FAILED));
  EXPECT_STREQ(scanOutcomeToWireStr(SCAN_OUTCOME_FAILED), "failed");

  // 7) Zero planned batches -> FAILED (or CANCELLED if cancelled)
  ScanBatchSummary zeroPlanned = {0U, 0U, 0U, 0U, 0U, false, false};
  EXPECT_EQ(classifyScanOutcome(zeroPlanned), SCAN_OUTCOME_FAILED);
}

void test_flashDualSlot_v5ToV6BackwardCompatAndBootPasskeyLifecycle() {
  FakeFlashDev dev;
  dev.initBlank();
  FlashStorageOps ops = makeFakeFlashOps(dev);

  // 1) Seed a genuine WDK5 unprovisioned record on Slot A (gen=5)
  PersistConfigData v5Data;
  v5Data.initSafeDefaults();
  boundedStrCopy(v5Data.ble_name, sizeof(v5Data.ble_name), "DeckV5");
  v5Data.flags = 0UL;

  PersistSlotV5 v5Rec;
  packPersistSlotV5(v5Data, 5UL, v5Rec);
  std::memcpy(dev.slotA, &v5Rec, sizeof(v5Rec));

  DualSlotFlashStore boot1;
  PersistConfigData loaded1;
  EXPECT_EQ(boot1.load(ops, loaded1), FLASH_LOAD_OK_UNPROVISIONED);
  EXPECT_EQ(boot1.activeSlot, static_cast<int8_t>(0));
  EXPECT_EQ(boot1.activeGen, 5UL);
  EXPECT_STREQ(loaded1.ble_name, "DeckV5");
  EXPECT_EQ(loaded1.boot_passkey, 0UL);
  EXPECT_EQ(loaded1.flags & CFG_FLAG_FIRST_BOND_DONE, 0UL);

  // 2) Persist first-boot hardware-random passkey -> upgrades seamlessly to WDK6 on Slot B (gen=6)
  loaded1.flags |= CFG_FLAG_BOOT_PASSKEY_SET;
  loaded1.boot_passkey = 844189UL;
  EXPECT_EQ(boot1.save(ops, loaded1), FLASH_SAVE_OK);
  EXPECT_EQ(boot1.activeSlot, static_cast<int8_t>(1));
  EXPECT_EQ(boot1.activeGen, 6UL);

  // 3) Reboot / power-bank switch reloads exact same 6-digit passkey from Slot B
  DualSlotFlashStore boot2;
  PersistConfigData loaded2;
  EXPECT_EQ(boot2.load(ops, loaded2), FLASH_LOAD_OK_UNPROVISIONED);
  EXPECT_EQ(boot2.activeSlot, static_cast<int8_t>(1));
  EXPECT_EQ(boot2.activeGen, 6UL);
  EXPECT_TRUE((loaded2.flags & CFG_FLAG_BOOT_PASSKEY_SET) != 0UL);
  EXPECT_EQ(loaded2.boot_passkey, 844189UL);
  EXPECT_STREQ(loaded2.ble_name, "DeckV5");

  // 4) Fail-closed invariants: invalid passkey combinations MUST be rejected
  PersistConfigData badFirstBondWithKey = loaded2;
  badFirstBondWithKey.flags |= CFG_FLAG_FIRST_BOND_DONE;
  EXPECT_EQ(boot2.save(ops, badFirstBondWithKey), FLASH_SAVE_INVALID_DATA);

  PersistConfigData badProvWithKey = loaded2;
  boundedStrCopy(badProvWithKey.ap_pass, sizeof(badProvWithKey.ap_pass), "CustomPass#2026");
  badProvWithKey.flags |= CFG_FLAG_PROVISIONED;
  EXPECT_EQ(boot2.save(ops, badProvWithKey), FLASH_SAVE_INVALID_DATA);

  PersistConfigData badOutOfRangeKey = loaded2;
  badOutOfRangeKey.boot_passkey = 99999UL;
  EXPECT_EQ(boot2.save(ops, badOutOfRangeKey), FLASH_SAVE_INVALID_DATA);

  PersistConfigData badLingeringKey = loaded2;
  badLingeringKey.flags &= ~CFG_FLAG_BOOT_PASSKEY_SET;
  EXPECT_EQ(boot2.save(ops, badLingeringKey), FLASH_SAVE_INVALID_DATA);

  // 5) First successful BLE bond clears boot_passkey and commits CFG_FLAG_FIRST_BOND_DONE to Slot A (gen=7)
  PersistConfigData bonded = loaded2;
  bonded.flags = (bonded.flags & ~CFG_FLAG_BOOT_PASSKEY_SET) | CFG_FLAG_FIRST_BOND_DONE;
  bonded.boot_passkey = 0UL;
  EXPECT_EQ(boot2.save(ops, bonded), FLASH_SAVE_OK);
  EXPECT_EQ(boot2.activeSlot, static_cast<int8_t>(0));
  EXPECT_EQ(boot2.activeGen, 7UL);

  DualSlotFlashStore boot3;
  PersistConfigData loaded3;
  EXPECT_EQ(boot3.load(ops, loaded3), FLASH_LOAD_OK_UNPROVISIONED);
  EXPECT_EQ(boot3.activeGen, 7UL);
  EXPECT_TRUE((loaded3.flags & CFG_FLAG_FIRST_BOND_DONE) != 0UL);
  EXPECT_FALSE((loaded3.flags & CFG_FLAG_BOOT_PASSKEY_SET) != 0UL);
  EXPECT_EQ(loaded3.boot_passkey, 0UL);
}

void test_blePairingWindow_firstBondLocksUnsolicitedPairing() {
  BlePairingWindowState win;
  // Pre-first-bond unprovisioned board permits pairing; post-first-bond locks unsolicited pairing even before AP provisioning
  EXPECT_TRUE(win.isPairingAllowed(1000UL, false, false));
  EXPECT_FALSE(win.isPairingAllowed(1000UL, false, true));
  EXPECT_FALSE(win.isPairingAllowed(1000UL, true, false));
  EXPECT_FALSE(win.isPairingAllowed(1000UL, true, true));

  // Explicit 60s window re-opens pairing for secondary phone even when firstBondDone=true
  win.openWindow(5000UL, 482910UL, 60000UL);
  EXPECT_TRUE(win.isPairingAllowed(10000UL, false, true));
  EXPECT_TRUE(win.isPairingAllowed(64999UL, true, true));
  EXPECT_FALSE(win.isPairingAllowed(65000UL, false, true));
  win.closeWindow(111111UL);
  EXPECT_FALSE(win.isPairingAllowed(12000UL, false, true));
}

void test_formatBlePairCodeJson() {
  char buf[96];
  size_t nOpen = formatBlePairCodeJsonCstr(482910UL, 60UL, true, buf, sizeof(buf));
  EXPECT_TRUE(nOpen > 0U);
  EXPECT_STREQ(buf, "{\"t\":\"pair_code\",\"open\":1,\"pin\":\"482910\",\"ttl\":60}");

  size_t nClose = formatBlePairCodeJsonCstr(0UL, 0UL, false, buf, sizeof(buf));
  EXPECT_TRUE(nClose > 0U);
  EXPECT_STREQ(buf, "{\"t\":\"pair_code\",\"open\":0,\"pin\":\"\",\"ttl\":0}");

  // Reject out-of-range passkey or zero TTL when opening
  EXPECT_EQ(formatBlePairCodeJsonCstr(99999UL, 60UL, true, buf, sizeof(buf)), 0U);
  EXPECT_STREQ(buf, "");
  EXPECT_EQ(formatBlePairCodeJsonCstr(1000000UL, 60UL, true, buf, sizeof(buf)), 0U);
  EXPECT_EQ(formatBlePairCodeJsonCstr(482910UL, 0UL, true, buf, sizeof(buf)), 0U);
}

// 20. P0-3 / P1-2 / P1-6 Regressions: BLE framed line TX credit admission, single-slot connGen guard, HTTP session invalidation

struct FakeBleFramedTx {
  bool needsSync = false;
  bool linkReady;
  bool creditsKnown;
  uint16_t remainCredits;
  uint32_t clockMs;
  uint32_t refillAtMs;
  uint16_t refillCredits;
  uint32_t dropAfterChunks;
  uint32_t extraDrainOnChunk0;
  size_t chunkCount;
  std::string wireBytes;

  FakeBleFramedTx()
      : linkReady(true),
        creditsKnown(true),
        remainCredits(8U),
        clockMs(1000UL),
        refillAtMs(0UL),
        refillCredits(0U),
        dropAfterChunks(0UL),
        extraDrainOnChunk0(0UL),
        chunkCount(0U) {}
};

static bool fakeBleIsLinkReady(void *ctx) {
  return static_cast<FakeBleFramedTx *>(ctx)->linkReady;
}

static bool fakeBleGetRemainCredits(void *ctx, uint16_t &remainOut) {
  FakeBleFramedTx *f = static_cast<FakeBleFramedTx *>(ctx);
  if (!f->creditsKnown) return false;
  if (f->refillAtMs != 0UL && f->clockMs >= f->refillAtMs) {
    f->remainCredits = static_cast<uint16_t>(f->remainCredits + f->refillCredits);
    f->refillAtMs = 0UL;
  }
  remainOut = f->remainCredits;
  return true;
}

static bool fakeBleSendChunk(void *ctx, const uint8_t *data, size_t len) {
  FakeBleFramedTx *f = static_cast<FakeBleFramedTx *>(ctx);
  f->wireBytes.append(reinterpret_cast<const char *>(data), len);
  f->chunkCount++;
  if (f->remainCredits > 0U) {
    f->remainCredits--;
  }
  if (f->chunkCount == 1U && f->extraDrainOnChunk0 > 0UL) {
    if (f->remainCredits > f->extraDrainOnChunk0) {
      f->remainCredits = static_cast<uint16_t>(f->remainCredits - f->extraDrainOnChunk0);
    } else {
      f->remainCredits = 0U;
    }
  }
  if (f->dropAfterChunks > 0UL && f->chunkCount >= f->dropAfterChunks) {
    f->linkReady = false;
  }
  return true;
}

static uint32_t fakeBleNowMs(void *ctx) {
  return static_cast<FakeBleFramedTx *>(ctx)->clockMs;
}

static void fakeBleOnWaitMs(void *ctx, uint32_t ms) {
  static_cast<FakeBleFramedTx *>(ctx)->clockMs += ms;
}

static BleFramedTxOps makeFakeBleTxOps(FakeBleFramedTx &f) {
  BleFramedTxOps ops = {
      fakeBleIsLinkReady,
      fakeBleGetRemainCredits,
      fakeBleSendChunk,
      fakeBleNowMs,
      fakeBleOnWaitMs,
      &f
  };
  return ops;
}

void test_bleFramedLine_preflightAndAtomicCommit() {
  // 1) Pure credit scaling & pre-flight math
  EXPECT_EQ(computeEffectiveBleMinCredits(4U, 8U), static_cast<uint16_t>(4U));
  EXPECT_EQ(computeEffectiveBleMinCredits(9U, 8U), static_cast<uint16_t>(7U));
  EXPECT_EQ(computeEffectiveBleMinCredits(4U, 3U), static_cast<uint16_t>(2U));
  EXPECT_EQ(computeEffectiveBleMinCredits(4U, 2U), static_cast<uint16_t>(1U));
  EXPECT_EQ(computeBleLinePreflightCredits(4U, 1U, false), static_cast<uint16_t>(4U));
  EXPECT_EQ(computeBleLinePreflightCredits(4U, 2U, false), static_cast<uint16_t>(5U));
  EXPECT_EQ(computeBleLinePreflightCredits(4U, 3U, false), static_cast<uint16_t>(6U));
  EXPECT_EQ(computeBleLinePreflightCredits(1U, 4U, true), static_cast<uint16_t>(1U));

  uint8_t scratch[248];

  // 2) Exact P0-3 regression: 2-chunk routine sniff log with remainCredits==4, minCredits==4, maxSeen==8
  //    MUST fail pre-flight BEFORE chunk 0 so ZERO partial bytes corrupt BLE JSON framing!
  {
    FakeBleFramedTx tx;
    tx.remainCredits = 4U;
    uint16_t maxSeen = 8U;
    const char *line = "{\"t\":\"log\",\"m\":\"[MGMT] Beacon AA:BB\"}";  // 37B + '\n' = 38B -> 2 chunks @ 20B
    bool ok = sendBleFramedLineCstr(line, std::strlen(line), 20U, 4U, false, 0U, 50U,
                                    maxSeen, scratch, sizeof(scratch), makeFakeBleTxOps(tx), tx.needsSync);
    EXPECT_FALSE(ok);
    EXPECT_EQ(tx.chunkCount, static_cast<size_t>(0U));
    EXPECT_EQ(tx.wireBytes.size(), static_cast<size_t>(0U));
  }

  // 3) Sufficient pre-flight headroom (remainCredits==5 >= 5) sends BOTH chunks + trailing '\n'
  {
    FakeBleFramedTx tx;
    tx.remainCredits = 5U;
    uint16_t maxSeen = 8U;
    const char *line = "{\"t\":\"log\",\"m\":\"[MGMT] Beacon AA:BB\"}";
    bool ok = sendBleFramedLineCstr(line, std::strlen(line), 20U, 4U, false, 0U, 50U,
                                    maxSeen, scratch, sizeof(scratch), makeFakeBleTxOps(tx), tx.needsSync);
    EXPECT_TRUE(ok);
    EXPECT_EQ(tx.chunkCount, static_cast<size_t>(2U));
    EXPECT_STREQ(tx.wireBytes.c_str(), "{\"t\":\"log\",\"m\":\"[MGMT] Beacon AA:BB\"}\n");
  }

  // 4) Committed completion: chunk 0 passes pre-flight, then concurrent TX drains credits to 0;
  //    controller replenishes 1 credit at +25ms (< 50ms commit budget) -> line completes through '\n'!
  {
    FakeBleFramedTx tx;
    tx.remainCredits = 5U;
    tx.extraDrainOnChunk0 = 10U;
    tx.refillAtMs = 1025UL;
    tx.refillCredits = 1U;
    uint16_t maxSeen = 8U;
    const char *line = "{\"t\":\"log\",\"m\":\"concurrent-drain-ok\"}";
    bool ok = sendBleFramedLineCstr(line, std::strlen(line), 20U, 4U, false, 0U, 50U,
                                    maxSeen, scratch, sizeof(scratch), makeFakeBleTxOps(tx), tx.needsSync);
    EXPECT_TRUE(ok);
    EXPECT_EQ(tx.chunkCount, static_cast<size_t>(2U));
    EXPECT_STREQ(tx.wireBytes.c_str(), "{\"t\":\"log\",\"m\":\"concurrent-drain-ok\"}\n");
  }

  // 5) Exact chunk boundary (20B payload + 1B '\n' = 21B -> 2 chunks) and >384B long line
  {
    FakeBleFramedTx tx;
    tx.remainCredits = 4U;
    uint16_t maxSeen = 8U;
    const char *exact20 = "01234567890123456789";
    // Non-critical minCredits=4 with 2 chunks needs preflight=5 -> must refuse at remain=4
    EXPECT_FALSE(sendBleFramedLineCstr(exact20, 20U, 20U, 4U, false, 0U, 50U,
                                       maxSeen, scratch, sizeof(scratch), makeFakeBleTxOps(tx), tx.needsSync));
    EXPECT_EQ(tx.wireBytes.size(), static_cast<size_t>(0U));

    // Critical 420B line at maxChunk=200 -> 3 chunks (200 + 200 + 21) ending with '\n'
    FakeBleFramedTx txLong;
    txLong.remainCredits = 8U;
    std::string longLine(420U, 'A');
    EXPECT_TRUE(sendBleFramedLineCstr(longLine.c_str(), longLine.size(), 200U, 1U, true, 8U, 50U,
                                      maxSeen, scratch, sizeof(scratch), makeFakeBleTxOps(txLong), txLong.needsSync));
    EXPECT_EQ(txLong.chunkCount, static_cast<size_t>(3U));
    EXPECT_EQ(txLong.wireBytes.size(), static_cast<size_t>(421U));
    EXPECT_EQ(txLong.wireBytes[420U], '\n');
  }

  // 6) Link disconnect mid-line aborts immediately instead of spinning full commit wait
  {
    FakeBleFramedTx tx;
    tx.remainCredits = 6U;
    tx.dropAfterChunks = 1U;
    uint16_t maxSeen = 8U;
    const char *line = "{\"t\":\"st\",\"ch\":1,\"ok\":12345,\"fail\":0}";
    bool ok = sendBleFramedLineCstr(line, std::strlen(line), 20U, 1U, true, 8U, 50U,
                                    maxSeen, scratch, sizeof(scratch), makeFakeBleTxOps(tx), tx.needsSync);
    EXPECT_FALSE(ok);
    EXPECT_EQ(tx.chunkCount, static_cast<size_t>(1U));
    EXPECT_TRUE(tx.clockMs < 1010UL);
  }
}

void test_bleResyncAndConfigTags() {
  size_t pos = 0, count = 0;
  EXPECT_EQ(bleConfigRid("set ap_pass#42 abcdefgh#7", pos, count), 42U);
  EXPECT_EQ(pos, 11U);
  EXPECT_EQ(count, 3U);
  EXPECT_EQ(bleConfigRid("reset_config#4294967295", pos, count), 0xffffffffU);
  EXPECT_EQ(bleConfigRid("set ble_name#4294967296 X", pos, count), 0U);
  EXPECT_EQ(bleConfigRid("set ap_pass abcdefgh#7", pos, count), 0U);
  EXPECT_EQ(bleConfigRid("reset_config#0", pos, count), 0U);
  EXPECT_EQ(bleConfigRid("reset_config", pos, count), 0U);
  char ack[256];
  EXPECT_TRUE(formatBleIdentityJsonCstr("a", true, 1, false, 0, "b", ack, sizeof(ack)));
  EXPECT_TRUE(std::strstr(ack, "\"cfgRid\":1") != nullptr);
  EXPECT_TRUE(formatBleConfigAckJsonCstr("ap_pass", false, 1, 2, false, "err", ack, sizeof(ack), 42));
  EXPECT_TRUE(std::strstr(ack, "\"rid\":42") != nullptr);
  EXPECT_TRUE(formatBleConfigAckJsonCstr("reset_config", true, 1, 2, false, nullptr, ack, sizeof(ack), 43));
  EXPECT_TRUE(std::strstr(ack, "\"rid\":43") != nullptr);
  FakeBleFramedTx tx;
  uint16_t seen = 8;
  uint8_t scratch[128];
  auto send = [&](const char *s, size_t chunk) {
    return sendBleFramedLineCstr(s, boundedStrLen(s, 256U), chunk, 1, true, 0, 2, seen,
                                 scratch, sizeof(scratch), makeFakeBleTxOps(tx), tx.needsSync);
  };
  tx.extraDrainOnChunk0 = 8;
  EXPECT_FALSE(send(ack, 10));
  EXPECT_TRUE(tx.needsSync);
  EXPECT_FALSE(send(ack, 128));
  EXPECT_TRUE(tx.needsSync);
  tx.remainCredits = 8;
  EXPECT_TRUE(send(ack, 128));
  EXPECT_FALSE(tx.needsSync);
  EXPECT_EQ(tx.chunkCount, 3U);
  EXPECT_TRUE(tx.wireBytes == std::string(ack, 10) + "\n" + ack + "\n");
}

void test_bondRecoveryAndSecurity() {
  EXPECT_EQ(checkBondSync(false, 0), BOND_IN_SYNC);
  EXPECT_EQ(checkBondSync(false, 2), BOND_LOCK_AND_SAVE);
  EXPECT_EQ(checkBondSync(true, 0), BOND_MISSING_KEYS);
  EXPECT_EQ(checkBondSync(true, 2), BOND_IN_SYNC);
  EXPECT_FALSE(bondRetryDue(true, true, 10000, 0));
  EXPECT_FALSE(bondRetryDue(false, false, 10000, 0));
  EXPECT_FALSE(bondRetryDue(true, false, 9999, 0));
  EXPECT_TRUE(bondRetryDue(true, false, 9999, 0xffffffffU));
  EXPECT_TRUE(acceptsBleMitm(5, 5, 8));
  EXPECT_TRUE(acceptsBleMitm(8, 5, 8));
  EXPECT_FALSE(acceptsBleMitm(4, 5, 8));
  EXPECT_FALSE(acceptsBleMitm(7, 5, 8));
}

void test_requestLifetime() {
  char secret[] = "test";
  auto early = [&]() { ScopedSecureZero wipe{secret, sizeof(secret)}; return; };
  early();
  for (char c : secret) EXPECT_EQ(c, 0);
  const uint32_t start = 0xfffffff0U;
  EXPECT_EQ(httpBudgetLeft(start, start + 1000U), 1500U);
  EXPECT_EQ(httpBudgetLeft(start, start + 2499U), 1U);
  EXPECT_EQ(httpBudgetLeft(start, start + 2500U), 0U);
  EXPECT_EQ(httpBudgetLeft(start, start + 3000U), 0U);
}

void test_bleConnGenGuard_singleSlotRace() {
  // Monotonic generation skips 0 sentinel on 32-bit wrap
  EXPECT_EQ(nextBleConnGen(0UL), 1UL);
  EXPECT_EQ(nextBleConnGen(1UL), 2UL);
  EXPECT_EQ(nextBleConnGen(0xFFFFFFFFUL), 1UL);

  // Peer A connects on single slot connId=0 -> gen=1
  uint32_t activeGen = nextBleConnGen(0UL);
  uint8_t activeCid = 0U;
  bool alive = true;
  uint32_t peerAFailGen = activeGen;

  // While Peer A is still connected, auth-fail guard matches and permits disconnect
  EXPECT_TRUE(isBleConnGenCurrent(alive, activeCid, activeGen, 0U, peerAFailGen));

  // Peer A disconnects -> stale auth-fail guard no longer matches
  alive = false;
  EXPECT_FALSE(isBleConnGenCurrent(alive, activeCid, activeGen, 0U, peerAFailGen));

  // Peer B connects on same connId=0 -> gen=2; Peer A's stale evAuthFailed MUST NOT match!
  activeGen = nextBleConnGen(activeGen);
  alive = true;
  EXPECT_EQ(activeGen, 2UL);
  EXPECT_FALSE(isBleConnGenCurrent(alive, activeCid, activeGen, 0U, peerAFailGen));
  EXPECT_TRUE(isBleConnGenCurrent(alive, activeCid, activeGen, 0U, 2UL));

  // Invalid gen=0 or mismatched connId are always rejected
  EXPECT_FALSE(isBleConnGenCurrent(true, 0U, 0UL, 0U, 0UL));
  EXPECT_FALSE(isBleConnGenCurrent(true, 0U, 2UL, 1U, 2UL));

  // CCCD write gating across bonded FTL auto-restore & deferred MITM verification (#31 / #32)
  // 1) Disconnected -> ignore without arming pending notify
  EXPECT_EQ(decideBleCccdNotifyAction(false, true, false, false, false, false, 0UL),
            BLE_CCCD_IGNORE_DISCONNECTED);
  // 2) Already MITM-authenticated -> enable notify immediately
  EXPECT_EQ(decideBleCccdNotifyAction(true, true, true, false, false, false, 1000UL),
            BLE_CCCD_ENABLE_NOW);
  // 3) Bonded reconnect FTL CCCD auto-restore right after connect (<500ms, before GAP_AUTHEN_STATE_STARTED):
  //    MUST defer quietly without firing duplicate le_bond_pair() or spurious evUnauthCccdRejected!
  EXPECT_EQ(decideBleCccdNotifyAction(true, true, false, false, false, false, 0UL),
            BLE_CCCD_DEFER_QUIET);
  EXPECT_EQ(decideBleCccdNotifyAction(true, true, false, false, false, false, 499UL),
            BLE_CCCD_DEFER_QUIET);
  // 4) GAP_AUTHEN_STATE_COMPLETE queued (evAuthVerifyPending=true) or loop() verifying (bleAuthVerifyInFlight=true)
  //    or SMP bonding in progress -> defer quietly even past connect grace window
  EXPECT_EQ(decideBleCccdNotifyAction(true, true, false, true, false, false, 800UL),
            BLE_CCCD_DEFER_QUIET);
  EXPECT_EQ(decideBleCccdNotifyAction(true, true, false, false, true, false, 800UL),
            BLE_CCCD_DEFER_QUIET);
  EXPECT_EQ(decideBleCccdNotifyAction(true, true, false, false, false, true, 800UL),
            BLE_CCCD_DEFER_QUIET);
  // 5) Unauthenticated CCCD subscribe past connect grace window (>=500ms, idle) -> defer fail-closed & log warning
  EXPECT_EQ(decideBleCccdNotifyAction(true, true, false, false, false, false, 500UL),
            BLE_CCCD_DEFER_LOGGED);
  EXPECT_EQ(decideBleCccdNotifyAction(true, false, false, false, false, false, 10UL),
            BLE_CCCD_DEFER_LOGGED);

  // Transient SMP state collision (0x05E6 = SM_ERR_INVALID_STATE) MUST NOT trigger immediate le_disconnect(),
  // while genuine SMP failures (key missing 0x05E8, pairing rejected 0x05EA, etc.) MUST disconnect.
  EXPECT_FALSE(shouldDisconnectOnBleAuthFailure(BLE_SM_ERR_INVALID_STATE));
  EXPECT_TRUE(shouldDisconnectOnBleAuthFailure(0x05E8U));
  EXPECT_TRUE(shouldDisconnectOnBleAuthFailure(0x05EAU));
  EXPECT_TRUE(shouldDisconnectOnBleAuthFailure(0x0505U));
  EXPECT_TRUE(shouldDisconnectOnBleAuthFailure(0x0000U));
}

void test_httpSessionInvalidationOnCredChange() {
  EXPECT_FALSE(shouldInvalidateHttpSessionOnConfigChange(false, false));
  EXPECT_TRUE(shouldInvalidateHttpSessionOnConfigChange(true, false));
  EXPECT_TRUE(shouldInvalidateHttpSessionOnConfigChange(false, true));
  EXPECT_TRUE(shouldInvalidateHttpSessionOnConfigChange(true, true));

  // End-to-end check: active WebUI token logged in via ap_pass (admin=0) is invalidated when ap_pass changes
  HttpAuthManager mgr;
  uint8_t randTok[HTTP_TOKEN_BYTES] = {1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15, 16};
  char tokOut[HTTP_TOKEN_HEX_LEN + 1];
  EXPECT_EQ(mgr.attemptLogin(true, randTok, 1000UL, tokOut, sizeof(tokOut)), HTTP_LOGIN_OK);
  EXPECT_TRUE(mgr.validateToken(tokOut, 2000UL));
  if (shouldInvalidateHttpSessionOnConfigChange(false, true)) {
    mgr.invalidateSession();
  }
  EXPECT_FALSE(mgr.validateToken(tokOut, 3000UL));
}

void test_extractHttpPathWithoutQueryCstr_cases() {
  char pathBuf[16];
  const char *qMark = nullptr;

  // 1) Root path without query
  size_t n = extractHttpPathWithoutQueryCstr("/", pathBuf, sizeof(pathBuf), &qMark);
  EXPECT_EQ(n, static_cast<size_t>(1U));
  EXPECT_STREQ(pathBuf, "/");
  EXPECT_TRUE(qMark == nullptr);

  // 2) Path with query string (also verifies multiple '?' stops at first)
  const char *withQuery = "/api/logs?since=12&epoch=2?extra=1";
  n = extractHttpPathWithoutQueryCstr(withQuery, pathBuf, sizeof(pathBuf), &qMark);
  EXPECT_EQ(n, static_cast<size_t>(9U));
  EXPECT_STREQ(pathBuf, "/api/logs");
  EXPECT_TRUE(qMark == withQuery + 9);
  EXPECT_STREQ(qMark, "?since=12&epoch=2?extra=1");

  // 3) Leading '?' yields empty path and non-null query marker at index 0
  const char *leadingQ = "?token=abc";
  n = extractHttpPathWithoutQueryCstr(leadingQ, pathBuf, sizeof(pathBuf), &qMark);
  EXPECT_EQ(n, static_cast<size_t>(0U));
  EXPECT_STREQ(pathBuf, "");
  EXPECT_TRUE(qMark == leadingQ);

  // 4) Truncation boundary without query (cap=16 -> 15 chars + NUL)
  const char *longNoQuery = "/0123456789abcdef_overflow";
  n = extractHttpPathWithoutQueryCstr(longNoQuery, pathBuf, sizeof(pathBuf), &qMark);
  EXPECT_EQ(n, static_cast<size_t>(15U));
  EXPECT_STREQ(pathBuf, "/0123456789abcd");
  EXPECT_TRUE(qMark == nullptr);

  // 5) Truncation boundary WITH query past pathCap: path truncated AND qMark still detected
  const char *longWithQuery = "/0123456789abcdef_overflow?k=v";
  n = extractHttpPathWithoutQueryCstr(longWithQuery, pathBuf, sizeof(pathBuf), &qMark);
  EXPECT_EQ(n, static_cast<size_t>(15U));
  EXPECT_STREQ(pathBuf, "/0123456789abcd");
  EXPECT_TRUE(qMark == longWithQuery + 26);
  EXPECT_STREQ(qMark, "?k=v");

  // 6) Exact fit (15 chars before '?')
  const char *exactFit = "/api/auth/login?bad=1";
  n = extractHttpPathWithoutQueryCstr(exactFit, pathBuf, sizeof(pathBuf), &qMark);
  EXPECT_EQ(n, static_cast<size_t>(15U));
  EXPECT_STREQ(pathBuf, "/api/auth/login");
  EXPECT_TRUE(qMark == exactFit + 15);

  // 7) Empty string, null input, null/tiny output buffers
  n = extractHttpPathWithoutQueryCstr("", pathBuf, sizeof(pathBuf), &qMark);
  EXPECT_EQ(n, static_cast<size_t>(0U));
  EXPECT_STREQ(pathBuf, "");
  EXPECT_TRUE(qMark == nullptr);

  n = extractHttpPathWithoutQueryCstr(nullptr, pathBuf, sizeof(pathBuf), &qMark);
  EXPECT_EQ(n, static_cast<size_t>(0U));
  EXPECT_STREQ(pathBuf, "");
  EXPECT_TRUE(qMark == nullptr);

  char tinyBuf[1] = {'X'};
  n = extractHttpPathWithoutQueryCstr("/api/status?x=1", tinyBuf, sizeof(tinyBuf), &qMark);
  EXPECT_EQ(n, static_cast<size_t>(0U));
  EXPECT_STREQ(tinyBuf, "");
  EXPECT_TRUE(qMark != nullptr);
  EXPECT_STREQ(qMark, "?x=1");

  n = extractHttpPathWithoutQueryCstr("/api/status?y=2", nullptr, 0U, &qMark);
  EXPECT_EQ(n, static_cast<size_t>(0U));
  EXPECT_TRUE(qMark != nullptr);
  EXPECT_STREQ(qMark, "?y=2");

  // 8) findCharInCstr direct checks (including NUL terminator and nullptr)
  const char *sample = "abc?def";
  EXPECT_TRUE(findCharInCstr(sample, '?') == sample + 3);
  EXPECT_TRUE(findCharInCstr(sample, '\0') == sample + 7);
  EXPECT_TRUE(findCharInCstr(sample, 'z') == nullptr);
  EXPECT_TRUE(findCharInCstr(nullptr, '?') == nullptr);
}

void test_bleScanPushPreemptionGuard() {
  // Only an in-flight active scan push (active=true, isSync=false) should block
  // a concurrent sync/results push (incomingIsSync=true) so scan_end is never dropped.
  EXPECT_FALSE(shouldKeepActiveBleScanPush(false, false, false));
  EXPECT_FALSE(shouldKeepActiveBleScanPush(false, false, true));
  EXPECT_FALSE(shouldKeepActiveBleScanPush(false, true, false));
  EXPECT_FALSE(shouldKeepActiveBleScanPush(false, true, true));
  EXPECT_FALSE(shouldKeepActiveBleScanPush(true, false, false));
  EXPECT_TRUE(shouldKeepActiveBleScanPush(true, false, true));
  EXPECT_FALSE(shouldKeepActiveBleScanPush(true, true, false));
  EXPECT_FALSE(shouldKeepActiveBleScanPush(true, true, true));
}

struct TestCase {
  const char *name;
  void (*fn)();
};

}  // namespace

int main() {
  const TestCase tests[] = {
      {"isEAPOL_standard_data", test_isEAPOL_standard_data},
      {"isEAPOL_four_addr_wds", test_isEAPOL_four_addr_wds},
      {"isEAPOL_qos_and_htc", test_isEAPOL_qos_and_htc},
      {"isEAPOL_non_data_and_malformed", test_isEAPOL_non_data_and_malformed},
      {"extractSsidCstr_basic_and_hidden", test_extractSsidCstr_basic_and_hidden},
      {"extractSsidCstr_malformed_tlv_and_bounds", test_extractSsidCstr_malformed_tlv_and_bounds},
      {"extractSsidCstr_utf8_and_ctrl_filter", test_extractSsidCstr_utf8_and_ctrl_filter},
      {"sanitizeUtf8BytesToCstr_valid_and_ctrl", test_sanitizeUtf8BytesToCstr_valid_and_ctrl},
      {"sanitizeUtf8BytesToCstr_invalid_sequences", test_sanitizeUtf8BytesToCstr_invalid_sequences},
      {"jsonEscape_specials_and_ctrl", test_jsonEscape_specials_and_ctrl},
      {"jsonEscapeTruncated_boundaries", test_jsonEscapeTruncated_boundaries},
      {"parseHttpRequestLineCstr_cases", test_parseHttpRequestLineCstr_cases},
      {"parseContentLengthHeaderCstr_cases", test_parseContentLengthHeaderCstr_cases},
      {"calcCrc32_vectors", test_calcCrc32_vectors},
      {"parseStrictLongCstr_cases", test_parseStrictLongCstr_cases},
      {"bounded_cstr_helpers", test_bounded_cstr_helpers},
      {"parseTargetSpecCstr_cases", test_parseTargetSpecCstr_cases},
      {"parseStopAndUnlockCommands", test_parseStopAndUnlockCommands},
      {"stopLatch_crossChannelQueueInvalidation", test_stopLatch_crossChannelQueueInvalidation},
      {"bleDisconnect_ownerAutoStopAndSessionReuse", test_bleDisconnect_ownerAutoStopAndSessionReuse},
      {"sendBufferBounded_slowClientAndStopPreemption", test_sendBufferBounded_slowClientAndStopPreemption},
      {"flashDualSlot_pingPongAndUnchangedSkip", test_flashDualSlot_pingPongAndUnchangedSkip},
      {"flashDualSlot_powerLossRecovery", test_flashDualSlot_powerLossRecovery},
      {"flashDualSlot_bothSlotsCorruptSafeRecovery", test_flashDualSlot_bothSlotsCorruptSafeRecovery},
      {"v303_uncertainReadbackReconcilesBeforeDedup", test_v303_uncertainReadbackReconcilesBeforeDedup},
      {"v304_faultBlocksAutomaticFirstBootWrites", test_v304_faultBlocksAutomaticFirstBootWrites},
      {"v304_explicitResetOnlyAfterVerifiedRecovery", test_v304_explicitResetOnlyAfterVerifiedRecovery},
      {"v305_stopRetiresOldApUntilUnlock", test_v305_stopRetiresOldApUntilUnlock},
      {"v309_deferredScanCancellationPublishedOnce", test_v309_deferredScanCancellationPublishedOnce},
      {"v310_reprovisionInvalidatesDeferredShutdown", test_v310_reprovisionInvalidatesDeferredShutdown},
      {"flashDualSlot_legacyV3Migration", test_flashDualSlot_legacyV3Migration},
      {"sha256_nistVectorsAndAdminPassHash", test_sha256_nistVectorsAndAdminPassHash},
      {"flashDualSlot_v4ToV5BackwardCompatAndAdminHash", test_flashDualSlot_v4ToV5BackwardCompatAndAdminHash},
      {"blePairingWindow_andPasskeyRange", test_blePairingWindow_andPasskeyRange},
      {"httpAuthManager_lockoutSessionAndTtl", test_httpAuthManager_lockoutSessionAndTtl},
      {"httpCsrfHeaders_originAndSecFetchSite", test_httpCsrfHeaders_originAndSecFetchSite},
      {"wd05_redactionIdentityAndConfigAck", test_wd05_redactionIdentityAndConfigAck},
      {"wd06_scanSeqAndBssidTargetValidation", test_wd06_scanSeqAndBssidTargetValidation},
      {"wd07_fiveStateScanOutcomeAndBatch0Cancel", test_wd07_fiveStateScanOutcomeAndBatch0Cancel},
      {"flashDualSlot_v5ToV6BackwardCompatAndBootPasskeyLifecycle", test_flashDualSlot_v5ToV6BackwardCompatAndBootPasskeyLifecycle},
      {"blePairingWindow_firstBondLocksUnsolicitedPairing", test_blePairingWindow_firstBondLocksUnsolicitedPairing},
      {"formatBlePairCodeJson", test_formatBlePairCodeJson},
      {"bleFramedLine_preflightAndAtomicCommit", test_bleFramedLine_preflightAndAtomicCommit},
      {"bleResyncAndConfigTags", test_bleResyncAndConfigTags},
      {"bondRecoveryAndSecurity", test_bondRecoveryAndSecurity},
      {"requestLifetime", test_requestLifetime},
      {"bleConnGenGuard_singleSlotRace", test_bleConnGenGuard_singleSlotRace},
      {"httpSessionInvalidationOnCredChange", test_httpSessionInvalidationOnCredChange},
      {"extractHttpPathWithoutQueryCstr_cases", test_extractHttpPathWithoutQueryCstr_cases},
      {"bleScanPushPreemptionGuard", test_bleScanPushPreemptionGuard},
  };

  const size_t numTests = sizeof(tests) / sizeof(tests[0]);
  int passedTests = 0;

  for (size_t i = 0; i < numTests; i++) {
    g_currentTest = tests[i].name;
    int failBefore = g_failedAssertions;
    tests[i].fn();
    if (g_failedAssertions == failBefore) {
      passedTests++;
      std::printf("[PASS] %s\n", tests[i].name);
    } else {
      std::printf("[FAIL] %s\n", tests[i].name);
    }
  }

  std::printf("\nSummary: %d/%lu tests passed (%d assertions, %d failed)\n",
              passedTests, static_cast<unsigned long>(numTests),
              g_totalAssertions, g_failedAssertions);
  return (g_failedAssertions == 0) ? 0 : 1;
}
