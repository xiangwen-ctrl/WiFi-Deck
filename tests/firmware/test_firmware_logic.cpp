/*
 * tests/firmware/test_firmware_logic.cpp
 * Zero-dependency C++11 host-side unit tests for WiFi-Deck firmware pure logic (core_logic.cpp).
 *
 * Build & run examples:
 *   Linux/macOS/MinGW:
 *     g++ -std=c++11 -Wall -Wextra -Werror -pedantic -fsanitize=address,undefined \
 *       -I. core_logic.cpp tests/firmware/test_firmware_logic.cpp -o /tmp/test_firmware_logic \
 *       && /tmp/test_firmware_logic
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

  // Path exceeds pathCap -> safely truncated
  char tinyPath[6];
  parseHttpRequestLineCstr(req1, std::strlen(req1), method, sizeof(method), tinyPath, sizeof(tinyPath));
  EXPECT_STREQ(method, "GET");
  EXPECT_STREQ(tinyPath, "/api/");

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
