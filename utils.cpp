#include "utils.h"
#include <ctype.h>

// ── String helpers ──────────────────────────────────────────

bool startsWithIgnoreCase(const String &s, const char *prefix) {
  if (!prefix) return false;
  const char *str = s.c_str();
  size_t sLen = s.length();
  for (size_t i = 0; prefix[i] != '\0'; i++) {
    if (i >= sLen) return false;
    if (tolower((unsigned char)str[i]) != tolower((unsigned char)prefix[i])) {
      return false;
    }
  }
  return true;
}

// ── MAC helpers ─────────────────────────────────────────────

// Generate a random, locally-administered MAC for flood frames
void randomMAC(uint8_t *mac) {
  for (int i = 0; i < 6; i++) {
    mac[i] = random(0, 256);
  }
  mac[0] = (mac[0] & 0xFE) | 0x02;  // locally administered bit
}

// ── UTF-8 helpers ───────────────────────────────────────────

void utf8SafeCopy(char *dst, size_t dstSize, const char *src) {
  if (!dst || dstSize == 0) return;
  if (!src) {
    dst[0] = '\0';
    return;
  }
  size_t maxLen = dstSize - 1;
  size_t len = 0;
  while (len < maxLen && src[len] != '\0') {
    len++;
  }
  if (len > 0 && src[len] != '\0') {
    if (((uint8_t)src[len] & 0xC0) == 0x80) {
      size_t back = len;
      while (back > 0 && (((uint8_t)src[back - 1] & 0xC0) == 0x80)) {
        back--;
      }
      if (back > 0 && ((uint8_t)src[back - 1] & 0x80) != 0) {
        len = back - 1;
      } else {
        len = back;
      }
    }
  }
  if (len > 0) {
    memcpy(dst, src, len);
  }
  dst[len] = '\0';
}

// ── JSON escape (Arduino String wrappers) ───────────────────

String jsonEscapeTruncated(const String &s, size_t maxEscapedBytes, const char *ellipsis) {
  size_t len = s.length();
  if (len == 0 || maxEscapedBytes == 0) return "";
  size_t bufCap = len * 6 + 16;
  if (maxEscapedBytes != (size_t)-1 && bufCap > maxEscapedBytes + 8) {
    bufCap = maxEscapedBytes + 8;
  }
  if (bufCap <= 384) {
    char stackBuf[384];
    jsonEscapeTruncatedToBuf(s.c_str(), stackBuf, sizeof(stackBuf), maxEscapedBytes, ellipsis);
    return String(stackBuf);
  }
  char *dynBuf = (char *)malloc(bufCap);
  if (!dynBuf) {
    char fallbackBuf[384];
    jsonEscapeTruncatedToBuf(s.c_str(), fallbackBuf, sizeof(fallbackBuf),
                             (maxEscapedBytes < 380) ? maxEscapedBytes : 380, ellipsis);
    return String(fallbackBuf);
  }
  jsonEscapeTruncatedToBuf(s.c_str(), dynBuf, bufCap, maxEscapedBytes, ellipsis);
  String out(dynBuf);
  free(dynBuf);
  return out;
}

String jsonEscape(const String &s) {
  return jsonEscapeTruncated(s, (size_t)-1, "");
}

// ── URL / form helpers ──────────────────────────────────────

String urlDecode(const String &s) {
  String out;
  out.reserve(s.length());
  for (size_t i = 0; i < s.length(); i++) {
    char c = s[i];
    if (c == '+') {
      out += ' ';
    } else if (c == '%' && i + 2 < s.length() &&
               isxdigit((unsigned char)s[i + 1]) &&
               isxdigit((unsigned char)s[i + 2])) {
      char hex[3] = {s[i + 1], s[i + 2], '\0'};
      unsigned long val = strtoul(hex, nullptr, 16);
      // 过滤 %00 空字节注入
      if (val != 0) {
        out += (char)val;
      }
      i += 2;
    } else {
      out += c;
    }
  }
  return out;
}

String getQueryParam(const String &path, const String &key) {
  int q = path.indexOf('?');
  if (q < 0) return "";
  String query = path.substring(q + 1);
  String prefix = key + "=";
  int start = -1;
  for (int from = 0; from < (int)query.length(); ) {
    int pos = query.indexOf(prefix, from);
    if (pos < 0) break;
    // Accept the key only at the start or right after a '&', so that e.g.
    // "led" does not match inside "use_led".
    if (pos == 0 || query.charAt(pos - 1) == '&') {
      start = pos;
      break;
    }
    from = pos + 1;
  }
  if (start < 0) return "";
  start += prefix.length();
  int end = query.indexOf('&', start);
  if (end < 0) end = query.length();
  return urlDecode(query.substring(start, end));
}

String getPostValue(const String &body, const String &key) {
  String prefix = key + "=";
  int start = -1;
  for (int from = 0; from < (int)body.length(); ) {
    int pos = body.indexOf(prefix, from);
    if (pos < 0) break;
    if (pos == 0 || body.charAt(pos - 1) == '&') {
      start = pos;
      break;
    }
    from = pos + 1;
  }
  if (start < 0) return "";
  start += prefix.length();
  int end = body.indexOf('&', start);
  if (end < 0) end = body.length();
  return urlDecode(body.substring(start, end));
}

bool hasFormKey(const String &body, const String &key) {
  String prefix = key + "=";
  for (int from = 0; from < (int)body.length(); ) {
    int pos = body.indexOf(prefix, from);
    if (pos < 0) return false;
    if (pos == 0 || body.charAt(pos - 1) == '&') return true;
    from = pos + 1;
  }
  return false;
}
