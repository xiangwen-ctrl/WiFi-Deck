/*
 * web.cpp — Direct lwIP BSD-socket HTTP server, zero-heap JSON streaming & gzipped WebUI
 * Part of WiFi-Deck multi-file refactor (P1 optimized).
 */
#include "web.h"
#include "webui_gz.h"
#include "config.h"
#include "utils.h"
#include "sniff.h"
#include "wifi_scan.h"
#include "ble.h"
#include "wifi_attack.h"
#include "command.h"

#include <ctype.h>
#include <errno.h>
#include <strings.h>
#include "wifi_conf.h"
#include "osdep_service.h"

#include <sys/types.h>
#ifndef _IN_ADDR_T_DECLARED
typedef uint32_t in_addr_t;
#define _IN_ADDR_T_DECLARED
#endif

extern "C" {
#include <lwip/sockets.h>
}

// Strip lwIP BSD/POSIX socket compatibility macros so C++ methods (Serial.read, write, connect, etc.) are untouched
#undef accept
#undef bind
#undef shutdown
#undef getpeername
#undef getsockname
#undef setsockopt
#undef getsockopt
#undef closesocket
#undef connect
#undef listen
#undef recv
#undef recvfrom
#undef send
#undef sendmsg
#undef sendto
#undef socket
#undef select
#undef ioctlsocket
#undef read
#undef write
#undef writev
#undef close
#undef fcntl
#undef ioctl

#ifdef max
#undef max
#endif
#ifdef min
#undef min
#endif

//==========================================================
// Web Server (Direct lwIP BSD Sockets with SO_REUSEADDR)
//==========================================================
// Bypasses AmebaD WiFiServer/ard_socket start_server() which lacks SO_REUSEADDR,
// leaks _sock on bind() failure, and causes UB in get_sock_errno(-1) / Spin on EAGAIN.
static int webListenSock = -1;

bool webServerRunning() {
  return webListenSock >= 0;
}

void stopWebServer() {
  if (webListenSock >= 0) {
    lwip_close(webListenSock);
    webListenSock = -1;
  }
}

bool startWebServer(uint8_t maxRetries) {
  if (maxRetries == 0) maxRetries = 1;
  stopWebServer();

  for (uint8_t attempt = 0; attempt < maxRetries; attempt++) {
    feedWatchdog();
    int fd = lwip_socket(AF_INET, SOCK_STREAM, IPPROTO_TCP);
    if (fd < 0) {
      Serial.println("[ERROR] WebServer lwip_socket() failed");
    } else {
      int reuse = 1;
      int rcvTimeoutMs = 3000;
      lwip_setsockopt(fd, SOL_SOCKET, SO_REUSEADDR, &reuse, sizeof(reuse));
      lwip_setsockopt(fd, SOL_SOCKET, SO_RCVTIMEO, &rcvTimeoutMs, sizeof(rcvTimeoutMs));

      int flags = lwip_fcntl(fd, F_GETFL, 0);
      if (flags >= 0) {
        lwip_fcntl(fd, F_SETFL, flags | O_NONBLOCK);
      }

      struct sockaddr_in localAddr;
      memset(&localAddr, 0, sizeof(localAddr));
      localAddr.sin_family = AF_INET;
      localAddr.sin_port = htons(80);
      localAddr.sin_addr.s_addr = INADDR_ANY;

      if (lwip_bind(fd, (struct sockaddr *)&localAddr, sizeof(localAddr)) < 0) {
        int err = lwip_getsocklasterr(fd);
        lwip_close(fd);
        Serial.print("[ERROR] WebServer bind(80) failed errno=");
        Serial.print(err);
        Serial.print(" attempt=");
        Serial.println((unsigned)(attempt + 1));
      } else if (lwip_listen(fd, 4) < 0) {
        int err = lwip_getsocklasterr(fd);
        lwip_close(fd);
        Serial.print("[ERROR] WebServer listen(80) failed errno=");
        Serial.print(err);
        Serial.print(" attempt=");
        Serial.println((unsigned)(attempt + 1));
      } else {
        webListenSock = fd;
        return true;
      }
    }
    if (attempt + 1 < maxRetries) {
      unsigned long backoffMs = 50UL * (unsigned long)(attempt + 1);
      delay(backoffMs);
      feedWatchdog();
    }
  }
  return false;
}

static int acceptWebClient() {
  if (webListenSock < 0) return -1;
  struct sockaddr_in peerAddr;
  socklen_t peerLen = sizeof(peerAddr);
  int cli = lwip_accept(webListenSock, (struct sockaddr *)&peerAddr, &peerLen);
  if (cli < 0) {
    return -1;
  }
  int flags = lwip_fcntl(cli, F_GETFL, 0);
  if (flags >= 0) {
    lwip_fcntl(cli, F_SETFL, flags & ~O_NONBLOCK);
  }
  int reuse = 1;
  int rcvTimeoutMs = 25;
  // WD-13: keep per-send socket timeout short (250ms) so slow/stalled clients yield promptly for emergency stop
  int sndTimeoutMs = 250;
  int nodelay = 1;
  // Inherit SO_REUSEADDR on client sockets too so lingering FIN_WAIT PCBs never block bind(80) after AP restart
  lwip_setsockopt(cli, SOL_SOCKET, SO_REUSEADDR, &reuse, sizeof(reuse));
  lwip_setsockopt(cli, SOL_SOCKET, SO_RCVTIMEO, &rcvTimeoutMs, sizeof(rcvTimeoutMs));
  lwip_setsockopt(cli, SOL_SOCKET, SO_SNDTIMEO, &sndTimeoutMs, sizeof(sndTimeoutMs));
  lwip_setsockopt(cli, IPPROTO_TCP, TCP_NODELAY, &nodelay, sizeof(nodelay));
  return cli;
}

static int webClientRecv(int sock, uint8_t *buf, size_t len, bool &peerClosedOrErr) {
  peerClosedOrErr = false;
  if (sock < 0 || !buf || len == 0) {
    peerClosedOrErr = true;
    return -1;
  }
  int r = lwip_recv(sock, buf, len, 0);
  if (r > 0) return r;
  if (r == 0) {
    peerClosedOrErr = true;
    return 0;
  }
  int err = lwip_getsocklasterr(sock);
  if (err == EAGAIN || err == EWOULDBLOCK || err == EINTR) {
    return 0;
  }
  peerClosedOrErr = true;
  return -1;
}

static void closeWebClient(int &sock, bool gracefulDrain) {
  if (sock < 0) return;
  if (gracefulDrain) {
    // Drain any buffered RX bytes non-blockingly before lwip_close() so lwIP sends
    // a clean FIN (not RST) while flushing queued TX data.
    // NEVER call lwip_shutdown(sock, SHUT_WR) here: AmebaD's lwIP 2.0.2
    // lwip_netconn_do_close_internal() omits LAST_ACK/TIME_WAIT when shutting down RX,
    // leaving conn->pcb.tcp dangling after tcp_input_delayed_close() frees the PCB,
    // causing lwip_close() to double-free MEMP_TCP_PCB (freelist self-loop -> tcpip_thread hang -> KM4WDG).
    int flags = lwip_fcntl(sock, F_GETFL, 0);
    if (flags >= 0) {
      lwip_fcntl(sock, F_SETFL, flags | O_NONBLOCK);
    }
    uint8_t sink[64];
    for (int i = 0; i < 4; i++) {
      int r = lwip_recv(sock, sink, sizeof(sink), 0);
      if (r <= 0) break;
    }
  }
  lwip_close(sock);
  sock = -1;
}

//==========================================================
// HTTP Helpers
//==========================================================
static const char *httpStatusReason(int code) {
  switch (code) {
    case 200: return "OK";
    case 202: return "Accepted";
    case 304: return "Not Modified";
    case 400: return "Bad Request";
    case 401: return "Unauthorized";
    case 403: return "Forbidden";
    case 404: return "Not Found";
    case 405: return "Method Not Allowed";
    case 408: return "Request Timeout";
    case 409: return "Conflict";
    case 413: return "Payload Too Large";
    case 429: return "Too Many Requests";
    case 500: return "Internal Server Error";
    case 503: return "Service Unavailable";
    default:  return "OK";
  }
}

static HttpAuthManager gHttpAuthManager;

void invalidateHttpAuthSession() {
  gHttpAuthManager.invalidateSession();
}

static bool authorizeHttpWriteRequest(int client,
                                      const char *hdrBuf,
                                      size_t hdrLen,
                                      const char *qMark) {
  if (qMark != nullptr) {
    static const char ERR_QS[] = "{\"status\":\"error\",\"message\":\"Query parameters are forbidden on write endpoints\"}";
    sendHttpResponse(client, 400, "application/json", ERR_QS, sizeof(ERR_QS) - 1);
    return false;
  }
  char csrfErr[96];
  if (!validateHttpCsrfHeadersCstr(hdrBuf, hdrLen, csrfErr, sizeof(csrfErr))) {
    char escErr[144], resp[224];
    jsonEscapeToBuf(csrfErr, escErr, sizeof(escErr));
    int rn = snprintf(resp, sizeof(resp), "{\"status\":\"error\",\"message\":\"%s\"}", escErr);
    sendHttpResponse(client, 403, "application/json", resp, (rn > 0) ? (size_t)rn : 0);
    return false;
  }
  char tokenBuf[HTTP_TOKEN_HEX_LEN + 16];
  bool dupToken = false;
  bool hasToken = extractHttpHeaderValueCstr(hdrBuf, hdrLen, "X-WD-Token",
                                             tokenBuf, sizeof(tokenBuf), &dupToken);
  if (dupToken || !hasToken || !gHttpAuthManager.validateToken(tokenBuf, millis())) {
    static const char ERR_401[] = "{\"status\":\"error\",\"auth_required\":true,\"message\":\"Authentication required\"}";
    sendHttpResponse(client, 401, "application/json", ERR_401, sizeof(ERR_401) - 1);
    return false;
  }
  return true;
}

int formatHttpHeaderBuf(int code, const char *contentType, int contentLength, char *out, size_t outSize) {
  const char *reason = httpStatusReason(code);
  // 决策 C：同源访问，不返回 Access-Control-Allow-Origin: *
  if (contentLength >= 0) {
    return snprintf(out, outSize,
                    "HTTP/1.1 %d %s\r\nContent-Type: %s\r\nCache-Control: no-store\r\nContent-Length: %d\r\nConnection: close\r\n\r\n",
                    code, reason, contentType ? contentType : "text/plain", contentLength);
  }
  return snprintf(out, outSize,
                  "HTTP/1.1 %d %s\r\nContent-Type: %s\r\nCache-Control: no-store\r\nConnection: close\r\n\r\n",
                  code, reason, contentType ? contentType : "text/plain");
}

static bool shouldPreemptHttpForStop() {
  pollSerialInput();
  return (emergencyStopRequested || priorityStopPending || hasQueuedStopInCmdRing());
}

struct LwipBoundedSendCtx {
  int sock;
  bool allowStopPreempt;
};

static int lwipBoundedWriteChunk(void *rawCtx, const uint8_t *buf, size_t len) {
  LwipBoundedSendCtx *ctx = static_cast<LwipBoundedSendCtx *>(rawCtx);
  int r = lwip_send(ctx->sock, buf, len, 0);
  if (r > 0) return r;
  int err = (r < 0) ? lwip_getsocklasterr(ctx->sock) : 0;
  if (r < 0 && (err == EAGAIN || err == EWOULDBLOCK || err == EINTR)) {
    return 0;
  }
  return -1;
}

static uint32_t lwipBoundedNowMs(void * /*ctx*/) {
  return static_cast<uint32_t>(millis());
}

static bool lwipBoundedShouldAbort(void *rawCtx) {
  LwipBoundedSendCtx *ctx = static_cast<LwipBoundedSendCtx *>(rawCtx);
  if (!ctx->allowStopPreempt) return false;
  return shouldPreemptHttpForStop();
}

static void lwipBoundedOnWait(void * /*ctx*/, uint32_t waitMs) {
  feedWatchdog();
  if (waitMs > 0U) {
    delay(waitMs);
  }
}

bool sendLargeText(int clientSock, const char *data, size_t totalLen, bool allowStopPreempt) {
  if (clientSock < 0 || (!data && totalLen > 0)) return false;
  static const size_t CHUNK_SIZE = 1024U;
  static const uint32_t HTTP_SEND_WALL_BUDGET_MS = 2500U;
  static const uint32_t HTTP_SEND_STALL_TIMEOUT_MS = 1000U;

  LwipBoundedSendCtx ctx = {clientSock, allowStopPreempt};
  BoundedSendOps ops = {
    lwipBoundedWriteChunk,
    lwipBoundedNowMs,
    lwipBoundedShouldAbort,
    lwipBoundedOnWait,
    &ctx
  };
  BoundedSendResult res = sendBufferBounded(
      reinterpret_cast<const uint8_t *>(data),
      totalLen,
      CHUNK_SIZE,
      HTTP_SEND_WALL_BUDGET_MS,
      HTTP_SEND_STALL_TIMEOUT_MS,
      ops,
      nullptr);
  if (res == BOUNDED_SEND_ABORTED_BY_STOP) {
    Serial.println("[WEB] Preempted HTTP response streaming for priority emergency stop.");
  } else if (res == BOUNDED_SEND_WALL_TIMEOUT) {
    Serial.println("[WEB] Aborted slow HTTP response (wall-clock budget exceeded).");
  }
  return (res == BOUNDED_SEND_OK);
}

bool sendHttpResponse(int clientSock, int code, const char *contentType, const char *body, size_t bodyLen,
                      bool allowStopPreempt) {
  char hdrBuf[256];
  int hn = formatHttpHeaderBuf(code, contentType, (int)bodyLen, hdrBuf, sizeof(hdrBuf));
  if (hn <= 0 || (size_t)hn >= sizeof(hdrBuf)) return false;
  if (!sendLargeText(clientSock, hdrBuf, (size_t)hn, allowStopPreempt)) {
    return false;
  }
  if (bodyLen > 0 && body != nullptr) {
    return sendLargeText(clientSock, body, bodyLen, allowStopPreempt);
  }
  return true;
}

bool sendHttpResponseGzip(int clientSock, int code, const char *contentType, const uint8_t *gzBody, size_t gzLen) {
  char hdrBuf[280];
  int hn = snprintf(hdrBuf, sizeof(hdrBuf),
                    "HTTP/1.1 %d %s\r\nContent-Type: %s\r\nContent-Encoding: gzip\r\nCache-Control: no-store\r\nContent-Length: %lu\r\nConnection: close\r\n\r\n",
                    code, httpStatusReason(code),
                    contentType ? contentType : "text/html; charset=utf-8",
                    (unsigned long)gzLen);
  if (hn <= 0 || (size_t)hn >= sizeof(hdrBuf)) return false;
  if (!sendLargeText(clientSock, hdrBuf, (size_t)hn)) {
    return false;
  }
  if (gzLen > 0 && gzBody != nullptr) {
    return sendLargeText(clientSock, (const char *)gzBody, gzLen);
  }
  return true;
}

static void parseIfNoneMatchHeaderCstr(const char *hdrBuf, size_t hdrLen, char *etagOut, size_t etagCap) {
  if (!etagOut || etagCap == 0) return;
  etagOut[0] = '\0';
  if (!hdrBuf || hdrLen == 0) return;

  size_t pos = 0;
  while (pos < hdrLen) {
    size_t nl = pos;
    while (nl < hdrLen && hdrBuf[nl] != '\n') nl++;
    size_t lineEnd = nl;
    if (lineEnd > pos && hdrBuf[lineEnd - 1] == '\r') lineEnd--;

    size_t lineLen = lineEnd - pos;
    if (lineLen >= 14 && strncasecmp(hdrBuf + pos, "If-None-Match:", 14) == 0) {
      size_t vStart = pos + 14;
      while (vStart < lineEnd && isspace((unsigned char)hdrBuf[vStart])) vStart++;
      size_t vEnd = lineEnd;
      while (vEnd > vStart && isspace((unsigned char)hdrBuf[vEnd - 1])) vEnd--;
      size_t vLen = vEnd - vStart;
      if (vLen > 0 && vLen < etagCap) {
        memcpy(etagOut, hdrBuf + vStart, vLen);
        etagOut[vLen] = '\0';
      }
      return;
    }
    pos = nl + 1;
  }
}

//==========================================================
// Zero-Heap / Streaming JSON Builders
//==========================================================
static size_t formatScanItemBuf(const WiFiScanResult &ap, size_t idx, char *out, size_t outSize) {
  char escSsid[200];
  jsonEscapeToBuf(ap.ssid, escSsid, sizeof(escSsid));
  int n = snprintf(out, outSize,
                   "%s{\"index\":%lu,\"ssid\":\"%s\",\"bssid\":\"%s\",\"channel\":%u,\"rssi\":%d,\"band\":\"%s\",\"selected\":%s}",
                   (idx > 0) ? "," : "",
                   (unsigned long)idx,
                   escSsid,
                   ap.bssid_str,
                   (unsigned)ap.channel,
                   (int)ap.rssi,
                   (ap.channel >= 36) ? "5GHz" : "2.4GHz",
                   ap.selected ? "true" : "false");
  if (n <= 0) return 0;
  return ((size_t)n < outSize) ? (size_t)n : (outSize - 1);
}

static bool appendStreamChunk(int clientSock, char *chunkBuf, size_t chunkCap, size_t &chunkUsed,
                              const char *piece, size_t pieceLen) {
  if (pieceLen == 0) return true;
  if (chunkUsed + pieceLen > chunkCap) {
    if (chunkUsed > 0) {
      if (!sendLargeText(clientSock, chunkBuf, chunkUsed)) return false;
      chunkUsed = 0;
    }
    if (pieceLen >= chunkCap) {
      return sendLargeText(clientSock, piece, pieceLen);
    }
  }
  memcpy(chunkBuf + chunkUsed, piece, pieceLen);
  chunkUsed += pieceLen;
  return true;
}

static bool sendScanUnavailable(int client) {
  static const char error[] = "{\"status\":\"error\",\"message\":\"Scan table unavailable\"}";
  return sendHttpResponse(client, 503, "application/json", error, sizeof(error) - 1);
}

static void queueWebScanResponse(int client, uint32_t epoch, bool commandRoute) {
  ScanMetaSnapshot meta;
  getScanMetaSnapshotSafe(meta);
  if (!meta.available) {
    sendScanUnavailable(client);
    return;
  }
  const uint32_t now = millis();
  rtw_enter_critical(NULL, NULL);
  const bool accepted = !safetyStopState.stopLatched && safetyStopState.stopEpoch == epoch &&
                        !priorityStopPending && !emergencyStopRequested &&
                        (scan_enabled || pendingWebScan.queue(now, epoch));
  rtw_exit_critical(NULL, NULL);
  if (!accepted) {
    static const char cancelled[] = "{\"status\":\"error\",\"message\":\"Scan cancelled\"}";
    sendHttpResponse(client, 409, "application/json", cancelled, sizeof(cancelled) - 1);
    return;
  }
  char resp[128];
  int rn = snprintf(resp, sizeof(resp),
                    "{\"status\":\"scanning\",%s\"scan_seq\":%lu,\"scan_attempt_seq\":%lu}",
                    commandRoute ? "\"command\":\"scan\"," : "",
                    (unsigned long)meta.scanSeq, (unsigned long)meta.attemptSeq);
  sendHttpResponse(client, 202, "application/json", resp, (rn > 0) ? (size_t)rn : 0);
}

bool sendScanResultsJSON(int clientSock) {
  std::vector<WiFiScanResult> snap;
  ScanMetaSnapshot meta;
  snapshotScanResultsWithMeta(snap, meta);
  if (!meta.available) return sendScanUnavailable(clientSock);
  char headBuf[144];
  int headN = snprintf(headBuf, sizeof(headBuf),
                       "{\"count\":%lu,\"scan_seq\":%lu,\"scan_status\":\"%s\",\"done_batches\":%u,\"total_batches\":%u,\"networks\":[",
                       (unsigned long)snap.size(),
                       (unsigned long)meta.scanSeq,
                       scanOutcomeToWireStr(meta.outcome),
                       (unsigned)meta.doneBatches,
                       (unsigned)meta.totalBatches);
  if (headN <= 0 || (size_t)headN >= sizeof(headBuf)) return false;

  // Pass 1: compute exact Content-Length on stack without allocating a multi-KB String
  size_t totalLen = (size_t)headN + 2; // + "]}"
  char itemBuf[320];
  for (size_t i = 0; i < snap.size(); i++) {
    totalLen += formatScanItemBuf(snap[i], i, itemBuf, sizeof(itemBuf));
  }

  char hdrBuf[256];
  int hn = formatHttpHeaderBuf(200, "application/json", (int)totalLen, hdrBuf, sizeof(hdrBuf));
  if (hn <= 0 || (size_t)hn >= sizeof(hdrBuf)) return false;
  if (!sendLargeText(clientSock, hdrBuf, (size_t)hn)) return false;

  // Pass 2: stream JSON payload through a 1KB stack buffer
  char chunkBuf[1024];
  size_t chunkUsed = 0;
  if (!appendStreamChunk(clientSock, chunkBuf, sizeof(chunkBuf), chunkUsed, headBuf, (size_t)headN)) return false;
  for (size_t i = 0; i < snap.size(); i++) {
    size_t itemLen = formatScanItemBuf(snap[i], i, itemBuf, sizeof(itemBuf));
    if (!appendStreamChunk(clientSock, chunkBuf, sizeof(chunkBuf), chunkUsed, itemBuf, itemLen)) return false;
  }
  if (!appendStreamChunk(clientSock, chunkBuf, sizeof(chunkBuf), chunkUsed, "]}", 2)) return false;
  if (chunkUsed > 0 && !sendLargeText(clientSock, chunkBuf, chunkUsed)) return false;
  return true;
}

size_t buildStatusJSON(char *out, size_t outSize) {
  if (!out || outSize == 0) return 0;
  ScanMetaSnapshot meta;
  getScanMetaSnapshotSafe(meta);

  bool sniffingSnap = false;
  bool deauthSniffSnap = false;
  int chSnap = WIFI_CHANNEL;
  uint32_t stopEpochSnap = 0U;
  bool stopLatchedSnap = false;
  rtw_enter_critical(NULL, NULL);
  sniffingSnap = isSniffing;
  deauthSniffSnap = deauth_sniff_enabled;
  chSnap = currentChannel;
  stopEpochSnap = safetyStopState.stopEpoch;
  stopLatchedSnap = safetyStopState.stopLatched;
  rtw_exit_critical(NULL, NULL);
  bool bleConnectedSnap = isBleConnectedSafe();

  char escSsid[80], escBle[64];
  jsonEscapeToBuf(ap_ssid, escSsid, sizeof(escSsid));
  jsonEscapeToBuf(ble_name, escBle, sizeof(escBle));

  char remField[48] = "";
  unsigned long nowMs = millis();
  if (timedAttackEnabled) {
    unsigned long elapsed = nowMs - attackStartTime;
    unsigned long remaining = (attackDuration > elapsed) ? (attackDuration - elapsed) : 0;
    snprintf(remField, sizeof(remField), "\"timed_remaining\":%lu,", remaining);
  } else if (timedSniffEnabled) {
    unsigned long elapsed = nowMs - sniffStartTime;
    unsigned long remaining = (sniffDuration > elapsed) ? (sniffDuration - elapsed) : 0;
    snprintf(remField, sizeof(remField), "\"timed_remaining\":%lu,", remaining);
  }

  bool scanningSnap = (scan_enabled || webScanQueued());
  int n = snprintf(out, outSize,
                   "{\"attack_enabled\":%s,\"disassoc_enabled\":%s,\"timed_attack\":%s,\"timed_sniff\":%s,"
                   "\"sniffing\":%s,\"hopping\":%s,\"target_mode\":%s,\"scanning\":%s,"
                   "\"scan_seq\":%lu,\"scan_attempt_seq\":%lu,\"scan_status\":\"%s\","
                   "\"scan_done_batches\":%u,\"scan_total_batches\":%u,\"scan_failed\":%s,"
                   "\"scan_count\":%lu,\"target_count\":%lu,"
                   "\"current_channel\":%d,\"beacon_flood\":%s,\"probe_flood\":%s,\"signal_jam\":%s,"
                   "\"deauth_sniff\":%s,\"tx_ok\":%lu,\"tx_fail\":%lu,\"ssid\":\"%s\",\"ble_name\":\"%s\","
                   "\"ap_enabled\":%s,\"ble_connected\":%s,\"stop_epoch\":%lu,\"stop_latched\":%s,%s\"uptime\":%lu}",
                   attack_enabled ? "true" : "false",
                   disassoc_enabled ? "true" : "false",
                   timedAttackEnabled ? "true" : "false",
                   timedSniffEnabled ? "true" : "false",
                   sniffingSnap ? "true" : "false",
                   isHopping ? "true" : "false",
                   meta.targetMode ? "true" : "false",
                   scanningSnap ? "true" : "false",
                   (unsigned long)meta.scanSeq,
                   (unsigned long)meta.attemptSeq,
                   scanOutcomeToWireStr(meta.outcome),
                   (unsigned)meta.doneBatches,
                   (unsigned)meta.totalBatches,
                   meta.failed ? "true" : "false",
                   (unsigned long)meta.scanCount,
                   (unsigned long)meta.targetCount,
                   chSnap,
                   beacon_flood_enabled ? "true" : "false",
                   probe_flood_enabled ? "true" : "false",
                   signal_jam_enabled ? "true" : "false",
                   deauthSniffSnap ? "true" : "false",
                   (unsigned long)tx_success_count,
                   (unsigned long)tx_fail_count,
                   escSsid,
                   escBle,
                   apEnabled ? "true" : "false",
                   bleConnectedSnap ? "true" : "false",
                   (unsigned long)stopEpochSnap,
                   stopLatchedSnap ? "true" : "false",
                   remField,
                   nowMs);
  if (n <= 0) {
    out[0] = '\0';
    return 0;
  }
  return ((size_t)n < outSize) ? (size_t)n : (outSize - 1);
}

static inline void fnv1aMixBytes(uint32_t &h, const void *data, size_t len) {
  const uint8_t *p = (const uint8_t *)data;
  for (size_t i = 0; i < len; i++) {
    h ^= p[i];
    h *= 16777619UL;
  }
}

static inline void fnv1aMixU32(uint32_t &h, uint32_t v) {
  fnv1aMixBytes(h, &v, sizeof(v));
}

static void computeStatusEtag(char *etagOut, size_t etagCap) {
  ScanMetaSnapshot meta;
  getScanMetaSnapshotSafe(meta);

  bool sniffingSnap = false, deauthSniffSnap = false;
  int chSnap = WIFI_CHANNEL;
  uint32_t stopEpochSnap = 0U;
  bool stopLatchedSnap = false;
  rtw_enter_critical(NULL, NULL);
  sniffingSnap = isSniffing;
  deauthSniffSnap = deauth_sniff_enabled;
  chSnap = currentChannel;
  stopEpochSnap = safetyStopState.stopEpoch;
  stopLatchedSnap = safetyStopState.stopLatched;
  rtw_exit_critical(NULL, NULL);
  bool bleConnectedSnap = isBleConnectedSafe();

  uint32_t remSec = 0;
  unsigned long nowMs = millis();
  if (timedAttackEnabled) {
    unsigned long elapsed = nowMs - attackStartTime;
    unsigned long remaining = (attackDuration > elapsed) ? (attackDuration - elapsed) : 0;
    remSec = (uint32_t)((remaining + 999UL) / 1000UL);
  } else if (timedSniffEnabled) {
    unsigned long elapsed = nowMs - sniffStartTime;
    unsigned long remaining = (sniffDuration > elapsed) ? (sniffDuration - elapsed) : 0;
    remSec = (uint32_t)((remaining + 999UL) / 1000UL);
  }

  uint32_t h = 2166136261UL;
  uint32_t flags =
      (attack_enabled ? (1U << 0) : 0U) |
      (disassoc_enabled ? (1U << 1) : 0U) |
      (timedAttackEnabled ? (1U << 2) : 0U) |
      (timedSniffEnabled ? (1U << 3) : 0U) |
      (sniffingSnap ? (1U << 4) : 0U) |
      (isHopping ? (1U << 5) : 0U) |
      (meta.targetMode ? (1U << 6) : 0U) |
      (beacon_flood_enabled ? (1U << 7) : 0U) |
      (probe_flood_enabled ? (1U << 8) : 0U) |
      (signal_jam_enabled ? (1U << 9) : 0U) |
      (deauthSniffSnap ? (1U << 10) : 0U) |
      (apEnabled ? (1U << 11) : 0U) |
      (bleConnectedSnap ? (1U << 12) : 0U) |
      ((scan_enabled || webScanQueued()) ? (1U << 13) : 0U) |
      (meta.failed ? (1U << 14) : 0U) |
      (stopLatchedSnap ? (1U << 15) : 0U);
  fnv1aMixU32(h, flags);
  fnv1aMixU32(h, stopEpochSnap);
  fnv1aMixU32(h, meta.scanSeq);
  fnv1aMixU32(h, meta.attemptSeq);
  fnv1aMixU32(h, (uint32_t)meta.outcome);
  fnv1aMixU32(h, ((uint32_t)meta.doneBatches << 16) | (uint32_t)meta.totalBatches);
  fnv1aMixU32(h, (uint32_t)meta.scanCount);
  fnv1aMixU32(h, (uint32_t)meta.targetCount);
  fnv1aMixU32(h, (uint32_t)chSnap);
  fnv1aMixU32(h, tx_success_count);
  fnv1aMixU32(h, tx_fail_count);
  fnv1aMixU32(h, remSec);
  fnv1aMixBytes(h, ap_ssid, boundedStrLen(ap_ssid, sizeof(ap_ssid) - 1));
  fnv1aMixBytes(h, ble_name, boundedStrLen(ble_name, sizeof(ble_name) - 1));

  snprintf(etagOut, etagCap, "\"wdk-%08lx\"", (unsigned long)h);
}

size_t buildInfoJSON(char *out, size_t outSize) {
  if (!out || outSize == 0) return 0;
  char escSsid[80], escBle[64];
  jsonEscapeToBuf(ap_ssid, escSsid, sizeof(escSsid));
  jsonEscapeToBuf(ble_name, escBle, sizeof(escBle));

  // WD-05 / 决策 C：HTTP /api/info 彻底移除明文 pass 字段，仅暴露只写脱敏元数据
  int n = snprintf(out, outSize,
                   "{\"version\":\"%s\",\"cycle_delay\":%lu,\"scan_time\":%lu,\"num_frames\":%lu,\"start_channel\":%d,"
                   "\"scan_between_cycles\":%s,\"led\":%s,\"ssid\":\"%s\",\"pass_set\":%s,\"pass_ver\":%lu,"
                   "\"admin_set\":%s,\"admin_ver\":%lu,\"ble_name\":\"%s\",\"channel\":%d}",
                   FIRMWARE_VERSION,
                   cycle_delay,
                   scan_time,
                   num_send_frames,
                   start_channel,
                   scan_between_cycles ? "true" : "false",
                   USE_LED ? "true" : "false",
                   escSsid,
                   isDeviceProvisioned() ? "true" : "false",
                   (unsigned long)configPassVer,
                   isAdminPasswordSet() ? "true" : "false",
                   (unsigned long)configAdminVer,
                   escBle,
                   WIFI_CHANNEL);
  if (n <= 0) {
    out[0] = '\0';
    return 0;
  }
  return ((size_t)n < outSize) ? (size_t)n : (outSize - 1);
}

bool sendLogsJSON(int clientSock, bool hasSince, uint32_t sinceSeq, bool hasEpoch, uint32_t reqEpoch) {
  bool sniffingSnap = false;
  SniffMode modeSnap = SNIFF_STOP;
  bool hoppingSnap = false;
  int chSnap = WIFI_CHANNEL;
  uint32_t curSeq = 0;
  uint32_t curEpoch = 1U;
  uint8_t headSnap = 0;
  uint8_t totalCount = 0;

  rtw_enter_critical(NULL, NULL);
  sniffingSnap = isSniffing;
  modeSnap = currentMode;
  hoppingSnap = isHopping;
  chSnap = currentChannel;
  curSeq = webLogTotalSeq;
  curEpoch = webLogEpoch;
  headSnap = webLogHead;
  totalCount = webLogCount;
  rtw_exit_critical(NULL, NULL);

  if (totalCount > WEB_LOG_HISTORY_SIZE) {
    totalCount = WEB_LOG_HISTORY_SIZE;
  }

  uint8_t emitCount = 0;
  bool reset = false;
  bool epochMatches = (!hasEpoch || reqEpoch == curEpoch);
  if (sniffingSnap) {
    // Defensive guard: handleWebClient() runs only when !isSniffing; never race active promiscuous RX writes.
    reset = false;
    emitCount = 0;
  } else if (hasSince && epochMatches && sinceSeq <= curSeq && (curSeq - sinceSeq) <= (uint32_t)totalCount) {
    reset = false;
    emitCount = (uint8_t)(curSeq - sinceSeq);
  } else {
    reset = true;
    emitCount = totalCount;
  }

  // Fast path: no new logs (or empty history / active sniff guard) — single stack buffer response
  if (emitCount == 0) {
    char emptyResp[176];
    int en = snprintf(emptyResp, sizeof(emptyResp),
                      "{\"sniffing\":%s,\"mode\":%d,\"hopping\":%s,\"channel\":%d,\"epoch\":%lu,\"seq\":%lu,\"reset\":%s,\"logs\":[]}",
                      sniffingSnap ? "true" : "false",
                      (int)modeSnap,
                      hoppingSnap ? "true" : "false",
                      chSnap,
                      (unsigned long)curEpoch,
                      (unsigned long)curSeq,
                      reset ? "true" : "false");
    return (en > 0 && (size_t)en < sizeof(emptyResp)) &&
           sendHttpResponse(clientSock, 200, "application/json", emptyResp, (size_t)en);
  }

  char jsonHead[176];
  int headN = snprintf(jsonHead, sizeof(jsonHead),
                       "{\"sniffing\":%s,\"mode\":%d,\"hopping\":%s,\"channel\":%d,\"epoch\":%lu,\"seq\":%lu,\"reset\":%s,\"logs\":[",
                       sniffingSnap ? "true" : "false",
                       (int)modeSnap,
                       hoppingSnap ? "true" : "false",
                       chSnap,
                       (unsigned long)curEpoch,
                       (unsigned long)curSeq,
                       reset ? "true" : "false");
  if (headN <= 0 || (size_t)headN >= sizeof(jsonHead)) {
    return false;
  }

  auto readSlotIfStable = [&](uint8_t slot, char *dst, size_t dstCap) -> bool {
    bool stable = false;
    rtw_enter_critical(NULL, NULL);
    if (!isSniffing && webLogEpoch == curEpoch && webLogTotalSeq == curSeq && webLogHead == headSnap) {
      boundedStrCopy(dst, dstCap, webLogHistory[slot]);
      stable = true;
    }
    rtw_exit_critical(NULL, NULL);
    return stable;
  };

  uint8_t startIdx = (uint8_t)((headSnap + WEB_LOG_HISTORY_SIZE - emitCount) % WEB_LOG_HISTORY_SIZE);
  char lineBuf[LOG_STR_LEN];
  char escLog[256];

  // Pass 1: zero-heap exact Content-Length calculation across ring slots
  size_t totalLen = (size_t)headN + 2; // + "]}"
  for (uint8_t i = 0; i < emitCount; i++) {
    uint8_t slot = (uint8_t)((startIdx + i) % WEB_LOG_HISTORY_SIZE);
    if (!readSlotIfStable(slot, lineBuf, sizeof(lineBuf))) {
      return false;
    }
    size_t escLen = jsonEscapeToBuf(lineBuf, escLog, sizeof(escLog));
    totalLen += (i > 0 ? 1 : 0) + 2 + escLen;
  }

  {
    char httpHdr[256];
    int hn = formatHttpHeaderBuf(200, "application/json", (int)totalLen, httpHdr, sizeof(httpHdr));
    if (hn <= 0 || (size_t)hn >= sizeof(httpHdr) || !sendLargeText(clientSock, httpHdr, (size_t)hn)) {
      return false;
    }
  }

  // Pass 2: stream escaped log items through a 1KB stack buffer (zero heap allocation)
  char chunkBuf[1024];
  size_t chunkUsed = 0;
  bool ok = appendStreamChunk(clientSock, chunkBuf, sizeof(chunkBuf), chunkUsed, jsonHead, (size_t)headN);
  for (uint8_t i = 0; ok && i < emitCount; i++) {
    uint8_t slot = (uint8_t)((startIdx + i) % WEB_LOG_HISTORY_SIZE);
    if (!readSlotIfStable(slot, lineBuf, sizeof(lineBuf))) {
      return false;
    }
    size_t escLen = jsonEscapeToBuf(lineBuf, escLog, sizeof(escLog));
    if (i > 0) ok = appendStreamChunk(clientSock, chunkBuf, sizeof(chunkBuf), chunkUsed, ",", 1);
    if (ok) ok = appendStreamChunk(clientSock, chunkBuf, sizeof(chunkBuf), chunkUsed, "\"", 1);
    if (ok) ok = appendStreamChunk(clientSock, chunkBuf, sizeof(chunkBuf), chunkUsed, escLog, escLen);
    if (ok) ok = appendStreamChunk(clientSock, chunkBuf, sizeof(chunkBuf), chunkUsed, "\"", 1);
  }
  if (ok) ok = appendStreamChunk(clientSock, chunkBuf, sizeof(chunkBuf), chunkUsed, "]}", 2);
  if (ok && chunkUsed > 0) ok = sendLargeText(clientSock, chunkBuf, chunkUsed);
  return ok;
}

//==========================================================
// Web Client Handler
//==========================================================
void handleWebClient() {
  bool sniffingNow = false;
  rtw_enter_critical(NULL, NULL);
  sniffingNow = isSniffing;
  rtw_exit_critical(NULL, NULL);
  if (apCredentials.retirementPending) return;
  if (apCredentials.needsApply() && (softApActive || wifi_is_up(RTW_AP_INTERFACE))) return;
  if (!apEnabled || !isDeviceProvisioned() || sniffingNow) return;  // ap off、安全待配网态或抓包切出 SoftAP 期间不轮询已关闭的 WebServer
  if (!webServerRunning()) {
    // Self-heal WebServer / SoftAP if apEnabled=true outside active attacks/scans
    static unsigned long lastSelfHealMs = 0;
    static unsigned long lastApHealMs = 0;
    unsigned long nowMs = millis();
    if (nowMs - lastSelfHealMs >= 2000) {
      lastSelfHealMs = nowMs;
      if (wifi_is_up(RTW_AP_INTERFACE)) {
        softApActive = true;
        wlanRuntimeMode = WLAN_MODE_AP;
        if (startWebServer(1)) {
          Serial.println("[INFO] WebServer self-healed on port 80.");
        }
      } else if (!pendingApRestart && !scan_enabled && !webScanQueued() &&
                 !attack_enabled && !disassoc_enabled &&
                 !beacon_flood_enabled && !probe_flood_enabled &&
                 !signal_jam_enabled &&
                 (nowMs - lastApHealMs >= 5000)) {
        lastApHealMs = nowMs;
        Serial.println("[WARN] SoftAP interface down while apEnabled=true; recovering...");
        startSoftAP();
      }
    }
    return;
  }

  int client = acceptWebClient();
  if (client < 0) return;

  const size_t MAX_HTTP_REQ_LEN = 4096;
  const unsigned long IDLE_FIRST_BYTE_MS = 250;
  const unsigned long HDR_READ_TIMEOUT_MS = 1000;
  const unsigned long BODY_READ_TIMEOUT_MS = 1200;

  // Direct lwIP non-blocking accept + bounded SO_RCVTIMEO=25ms recv into fixed buffer
  static char httpReqBuf[4098];
  size_t reqLen = 0;
  httpReqBuf[0] = '\0';

  unsigned long startMs = millis();
  int headerEnd = -1;
  int sepLen = 4;
  bool tooLarge = false;
  bool peerDead = false;

  auto findHeaderTerm = [&](size_t scanFrom) -> void {
    const char *crlf = strstr(httpReqBuf + scanFrom, "\r\n\r\n");
    const char *lflf = strstr(httpReqBuf + scanFrom, "\n\n");
    if (crlf && (!lflf || crlf < lflf)) {
      headerEnd = (int)(crlf - httpReqBuf);
      sepLen = 4;
    } else if (lflf) {
      headerEnd = (int)(lflf - httpReqBuf);
      sepLen = 2;
    }
  };

  while (!peerDead && (millis() - startMs < HDR_READ_TIMEOUT_MS)) {
    feedWatchdog();
    if (shouldPreemptHttpForStop()) {
      closeWebClient(client, false);
      return;
    }
    if (reqLen == 0 && (millis() - startMs >= IDLE_FIRST_BYTE_MS)) {
      break;
    }
    size_t remainCap = (MAX_HTTP_REQ_LEN + 1) - reqLen;
    if (remainCap == 0) {
      tooLarge = true;
      break;
    }
    size_t readWant = (remainCap > 512) ? 512 : remainCap;
    int n = webClientRecv(client, (uint8_t *)(httpReqBuf + reqLen), readWant, peerDead);
    if (n > 0) {
      size_t scanFrom = (reqLen > 4) ? (reqLen - 4) : 0;
      reqLen += (size_t)n;
      httpReqBuf[reqLen] = '\0';
      if (reqLen > MAX_HTTP_REQ_LEN) {
        tooLarge = true;
        break;
      }
      findHeaderTerm(scanFrom);
      if (headerEnd >= 0) break;
    }
  }

  if (reqLen == 0 && headerEnd < 0 && !tooLarge) {
    closeWebClient(client, false);
    return;
  }

  if (tooLarge) {
    static const char ERR_413[] = "{\"status\":\"error\",\"message\":\"Request entity too large\"}";
    bool sentOk = sendHttpResponse(client, 413, "application/json", ERR_413, sizeof(ERR_413) - 1);
    closeWebClient(client, sentOk);
    return;
  }

  if (reqLen == 0 || headerEnd < 0) {
    static const char ERR_400_TIMEOUT[] = "{\"status\":\"error\",\"message\":\"Malformed or timed-out HTTP request\"}";
    bool sentOk = sendHttpResponse(client, 400, "application/json", ERR_400_TIMEOUT, sizeof(ERR_400_TIMEOUT) - 1);
    closeWebClient(client, sentOk);
    return;
  }

  char methodBuf[16];
  char fullPathBuf[384];
  bool pathTooLong = false;
  parseHttpRequestLineCstr(httpReqBuf, (size_t)headerEnd, methodBuf, sizeof(methodBuf), fullPathBuf, sizeof(fullPathBuf), &pathTooLong);
  if (methodBuf[0] == '\0') {
    static const char ERR_400_REQ[] = "{\"status\":\"error\",\"message\":\"Invalid HTTP request line\"}";
    bool sentOk = sendHttpResponse(client, 400, "application/json", ERR_400_REQ, sizeof(ERR_400_REQ) - 1);
    closeWebClient(client, sentOk);
    return;
  }
  if (pathTooLong) {
    static const char ERR_414[] = "{\"status\":\"error\",\"message\":\"Request URI too long\"}";
    bool sentOk = sendHttpResponse(client, 414, "application/json", ERR_414, sizeof(ERR_414) - 1);
    closeWebClient(client, sentOk);
    return;
  }

  char inmBuf[40];
  parseIfNoneMatchHeaderCstr(httpReqBuf, (size_t)headerEnd, inmBuf, sizeof(inmBuf));

  long contentLength = 0;
  int clStatus = parseContentLengthHeaderCstr(httpReqBuf, (size_t)headerEnd, contentLength);
  if (clStatus == -2) {
    static const char ERR_501_TE[] = "{\"status\":\"error\",\"message\":\"Unsupported Transfer-Encoding\"}";
    bool sentOk = sendHttpResponse(client, 501, "application/json", ERR_501_TE, sizeof(ERR_501_TE) - 1);
    closeWebClient(client, sentOk);
    return;
  }
  if (clStatus < 0) {
    static const char ERR_400_CL[] = "{\"status\":\"error\",\"message\":\"Invalid or duplicate Content-Length header\"}";
    bool sentOk = sendHttpResponse(client, 400, "application/json", ERR_400_CL, sizeof(ERR_400_CL) - 1);
    closeWebClient(client, sentOk);
    return;
  }
  if ((size_t)contentLength > MAX_HTTP_REQ_LEN ||
      ((size_t)headerEnd + (size_t)sepLen + (size_t)contentLength) > MAX_HTTP_REQ_LEN) {
    static const char ERR_413_LIMIT[] = "{\"status\":\"error\",\"message\":\"Payload exceeds limit\"}";
    bool sentOk = sendHttpResponse(client, 413, "application/json", ERR_413_LIMIT, sizeof(ERR_413_LIMIT) - 1);
    closeWebClient(client, sentOk);
    return;
  }

  size_t bodyStart = (size_t)headerEnd + (size_t)sepLen;
  size_t targetTotalLen = bodyStart + (size_t)contentLength;
  if (contentLength > 0 && reqLen < targetTotalLen) {
    unsigned long bodyWaitStart = millis();
    bool bodyPeerDead = false;
    while (reqLen < targetTotalLen &&
           !bodyPeerDead &&
           (millis() - bodyWaitStart < BODY_READ_TIMEOUT_MS)) {
      feedWatchdog();
      if (shouldPreemptHttpForStop()) {
        closeWebClient(client, false);
        return;
      }
      size_t need = targetTotalLen - reqLen;
      int n = webClientRecv(client, (uint8_t *)(httpReqBuf + reqLen), need, bodyPeerDead);
      if (n > 0) {
        reqLen += (size_t)n;
        httpReqBuf[reqLen] = '\0';
      }
    }
    if (reqLen < targetTotalLen) {
      static const char ERR_408[] = "{\"status\":\"error\",\"message\":\"Incomplete request body\"}";
      bool sentOk = sendHttpResponse(client, 408, "application/json", ERR_408, sizeof(ERR_408) - 1);
      closeWebClient(client, sentOk);
      return;
    }
  }

  String body;
  if (contentLength > 0) {
    char savedEnd = httpReqBuf[targetTotalLen];
    httpReqBuf[targetTotalLen] = '\0';
    body = (httpReqBuf + bodyStart);
    httpReqBuf[targetTotalLen] = savedEnd;
  }

  const char *qMark = nullptr;
  char pathBuf[128];
  extractHttpPathWithoutQueryCstr(fullPathBuf, pathBuf, sizeof(pathBuf), &qMark);

  Serial.print("[WEB] ");
  Serial.print(methodBuf);
  Serial.print(" ");
  Serial.println(pathBuf);

  if (USE_LED) digitalWrite(LED_G, HIGH);
  bool clientClosed = false;
  static const char ERR_405[] = "{\"status\":\"error\",\"message\":\"Method Not Allowed\"}";
  bool isGet = (strcmp(methodBuf, "GET") == 0);
  bool isPost = (strcmp(methodBuf, "POST") == 0);

  if (strcmp(pathBuf, "/api/auth/status") == 0) {
    if (isGet) {
      char tokenBuf[HTTP_TOKEN_HEX_LEN + 16];
      bool dupTok = false;
      bool hasTok = extractHttpHeaderValueCstr(httpReqBuf, (size_t)headerEnd, "X-WD-Token",
                                               tokenBuf, sizeof(tokenBuf), &dupTok);
      uint32_t nowMs = millis();
      bool authed = (!dupTok && hasTok && gHttpAuthManager.validateToken(tokenBuf, nowMs));
      uint32_t lockSec = 0UL;
      gHttpAuthManager.isLockedOut(nowMs, &lockSec);
      char resp[160];
      int rn = snprintf(resp, sizeof(resp),
                        "{\"authenticated\":%s,\"admin_set\":%s,\"provisioned\":%s,\"locked_sec\":%lu}",
                        authed ? "true" : "false",
                        isAdminPasswordSet() ? "true" : "false",
                        isDeviceProvisioned() ? "true" : "false",
                        (unsigned long)lockSec);
      sendHttpResponse(client, 200, "application/json", resp, (rn > 0) ? (size_t)rn : 0);
    } else {
      sendHttpResponse(client, 405, "application/json", ERR_405, sizeof(ERR_405) - 1);
    }
  }
  else if (strcmp(pathBuf, "/api/auth/login") == 0) {
    if (!isPost) {
      sendHttpResponse(client, 405, "application/json", ERR_405, sizeof(ERR_405) - 1);
    } else if (qMark != nullptr) {
      static const char ERR_QS[] = "{\"status\":\"error\",\"message\":\"Query parameters are forbidden on login endpoint\"}";
      sendHttpResponse(client, 400, "application/json", ERR_QS, sizeof(ERR_QS) - 1);
    } else {
      char csrfErr[96];
      if (!validateHttpCsrfHeadersCstr(httpReqBuf, (size_t)headerEnd, csrfErr, sizeof(csrfErr))) {
        char escErr[144], resp[224];
        jsonEscapeToBuf(csrfErr, escErr, sizeof(escErr));
        int rn = snprintf(resp, sizeof(resp), "{\"status\":\"error\",\"message\":\"%s\"}", escErr);
        sendHttpResponse(client, 403, "application/json", resp, (rn > 0) ? (size_t)rn : 0);
      } else if (!hasFormKey(body, "password")) {
        static const char ERR_NO_PW[] = "{\"status\":\"error\",\"message\":\"Missing password\"}";
        sendHttpResponse(client, 400, "application/json", ERR_NO_PW, sizeof(ERR_NO_PW) - 1);
      } else {
        String pw = getPostValue(body, "password");
        pw.trim();
        uint32_t nowMs = millis();
        uint32_t lockSec = 0UL;
        if (gHttpAuthManager.isLockedOut(nowMs, &lockSec)) {
          char resp[160];
          int rn = snprintf(resp, sizeof(resp),
                            "{\"status\":\"error\",\"locked_sec\":%lu,\"message\":\"Too many login failures; retry after %lus\"}",
                            (unsigned long)lockSec, (unsigned long)lockSec);
          sendHttpResponse(client, 429, "application/json", resp, (rn > 0) ? (size_t)rn : 0);
        } else {
          bool ok = verifyWebAdminPassword(pw.c_str());
          uint8_t randTok[HTTP_TOKEN_BYTES];
          memset(randTok, 0, sizeof(randTok));
          if (ok) {
            generateHardwareRandomBytes(randTok, sizeof(randTok));
          }
          char tokOut[HTTP_TOKEN_HEX_LEN + 1];
          HttpLoginResult res = gHttpAuthManager.attemptLogin(
              ok, randTok, nowMs, tokOut, sizeof(tokOut), &lockSec);
          secureZeroMemory(randTok, sizeof(randTok));
          if (res == HTTP_LOGIN_OK) {
            char resp[192];
            int rn = snprintf(resp, sizeof(resp),
                              "{\"status\":\"ok\",\"token\":\"%s\",\"ttl_sec\":%lu,\"admin_set\":%s}",
                              tokOut,
                              (unsigned long)(HTTP_SESSION_IDLE_TTL_MS / 1000UL),
                              isAdminPasswordSet() ? "true" : "false");
            sendHttpResponse(client, 200, "application/json", resp, (rn > 0) ? (size_t)rn : 0);
            secureZeroMemory(resp, sizeof(resp));
          } else if (res == HTTP_LOGIN_LOCKED_OUT) {
            char resp[160];
            int rn = snprintf(resp, sizeof(resp),
                              "{\"status\":\"error\",\"locked_sec\":%lu,\"message\":\"Too many login failures; locked for %lus\"}",
                              (unsigned long)lockSec, (unsigned long)lockSec);
            sendHttpResponse(client, 429, "application/json", resp, (rn > 0) ? (size_t)rn : 0);
          } else {
            static const char ERR_BAD_PW[] = "{\"status\":\"error\",\"message\":\"Invalid password\"}";
            sendHttpResponse(client, 401, "application/json", ERR_BAD_PW, sizeof(ERR_BAD_PW) - 1);
          }
          secureZeroMemory(tokOut, sizeof(tokOut));
        }
      }
    }
  }
  else if (strcmp(pathBuf, "/api/auth/logout") == 0) {
    if (!isPost) {
      sendHttpResponse(client, 405, "application/json", ERR_405, sizeof(ERR_405) - 1);
    } else if (authorizeHttpWriteRequest(client, httpReqBuf, (size_t)headerEnd, qMark)) {
      gHttpAuthManager.invalidateSession();
      static const char OK_LOGOUT[] = "{\"status\":\"ok\"}";
      sendHttpResponse(client, 200, "application/json", OK_LOGOUT, sizeof(OK_LOGOUT) - 1);
    }
  }
  else if (strcmp(pathBuf, "/api/scan") == 0) {
    if (isGet) {
      sendScanResultsJSON(client);
    } else if (isPost) {
      if (authorizeHttpWriteRequest(client, httpReqBuf, (size_t)headerEnd, qMark)) {
        uint32_t stopEpSnap = 0U;
        bool stopLkSnap = false;
        getStopLatchSnapshotSafe(stopEpSnap, stopLkSnap);
        if (stopLkSnap) {
          char resp[192];
          int rn = snprintf(resp, sizeof(resp),
                            "{\"status\":\"error\",\"stop_latched\":true,\"stop_epoch\":%lu,\"message\":\"Emergency stop latched (epoch=%lu). Send 'unlock %lu' to resume.\"}",
                            (unsigned long)stopEpSnap, (unsigned long)stopEpSnap, (unsigned long)stopEpSnap);
          sendHttpResponse(client, 409, "application/json", resp, (rn > 0) ? (size_t)rn : 0);
        } else {
          queueWebScanResponse(client, stopEpSnap, false);
        }
      }
    } else {
      sendHttpResponse(client, 405, "application/json", ERR_405, sizeof(ERR_405) - 1);
    }
  }
  else if (strcmp(pathBuf, "/api/status") == 0) {
    if (isGet) {
      char curEtag[32];
      computeStatusEtag(curEtag, sizeof(curEtag));
      if (inmBuf[0] != '\0' && strcmp(inmBuf, curEtag) == 0) {
        char hdr304[160];
        int hn = snprintf(hdr304, sizeof(hdr304),
                          "HTTP/1.1 304 Not Modified\r\nETag: %s\r\nCache-Control: no-cache\r\nConnection: close\r\n\r\n",
                          curEtag);
        if (hn > 0 && (size_t)hn < sizeof(hdr304)) {
          sendLargeText(client, hdr304, (size_t)hn);
        }
      } else {
        char statusBuf[1024];
        size_t statusLen = buildStatusJSON(statusBuf, sizeof(statusBuf));
        char hdr200[256];
        int hn = snprintf(hdr200, sizeof(hdr200),
                          "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nETag: %s\r\nCache-Control: no-cache\r\nContent-Length: %lu\r\nConnection: close\r\n\r\n",
                          curEtag, (unsigned long)statusLen);
        if (hn > 0 && (size_t)hn < sizeof(hdr200) && sendLargeText(client, hdr200, (size_t)hn)) {
          sendLargeText(client, statusBuf, statusLen);
        }
      }
    } else {
      sendHttpResponse(client, 405, "application/json", ERR_405, sizeof(ERR_405) - 1);
    }
  }
  else if (strcmp(pathBuf, "/api/info") == 0) {
    if (isGet) {
      char infoBuf[480];
      size_t infoLen = buildInfoJSON(infoBuf, sizeof(infoBuf));
      sendHttpResponse(client, 200, "application/json", infoBuf, infoLen);
    } else {
      sendHttpResponse(client, 405, "application/json", ERR_405, sizeof(ERR_405) - 1);
    }
  }
  else if (strcmp(pathBuf, "/api/logs") == 0) {
    if (isGet) {
      bool hasSince = false;
      uint32_t sinceSeq = 0;
      bool hasEpoch = false;
      uint32_t reqEpoch = 0;
      if (qMark != nullptr) {
        String fullPath(fullPathBuf);
        String sinceParam = getQueryParam(fullPath, "since");
        sinceParam.trim();
        long parsedSince = -1;
        if (sinceParam.length() > 0 && parseStrictLong(sinceParam, parsedSince) && parsedSince >= 0) {
          hasSince = true;
          sinceSeq = (uint32_t)parsedSince;
        }
        String epochParam = getQueryParam(fullPath, "epoch");
        epochParam.trim();
        long parsedEpoch = -1;
        if (epochParam.length() > 0 && parseStrictLong(epochParam, parsedEpoch) && parsedEpoch > 0) {
          hasEpoch = true;
          reqEpoch = (uint32_t)parsedEpoch;
        }
      }
      sendLogsJSON(client, hasSince, sinceSeq, hasEpoch, reqEpoch);
    } else {
      sendHttpResponse(client, 405, "application/json", ERR_405, sizeof(ERR_405) - 1);
    }
  }
  else if (strcmp(pathBuf, "/api/logs/clear") == 0) {
    if (!isPost) {
      sendHttpResponse(client, 405, "application/json", ERR_405, sizeof(ERR_405) - 1);
    } else if (authorizeHttpWriteRequest(client, httpReqBuf, (size_t)headerEnd, qMark)) {
      String errMsg;
      executeCommand("clear_logs", &errMsg, true);
      uint32_t epSnap = 1U;
      uint32_t seqSnap = 0U;
      rtw_enter_critical(NULL, NULL);
      epSnap = webLogEpoch;
      seqSnap = webLogTotalSeq;
      rtw_exit_critical(NULL, NULL);
      char okBuf[80];
      int n = snprintf(okBuf, sizeof(okBuf),
                       "{\"status\":\"ok\",\"epoch\":%lu,\"seq\":%lu}",
                       (unsigned long)epSnap, (unsigned long)seqSnap);
      if (n > 0 && (size_t)n < sizeof(okBuf)) {
        sendHttpResponse(client, 200, "application/json", okBuf, (size_t)n);
      } else {
        static const char OK_JSON[] = "{\"status\":\"ok\"}";
        sendHttpResponse(client, 200, "application/json", OK_JSON, sizeof(OK_JSON) - 1);
      }
    }
  }
  else if (strcmp(pathBuf, "/api/command") == 0) {
    if (!isPost) {
      sendHttpResponse(client, 405, "application/json", ERR_405, sizeof(ERR_405) - 1);
    } else if (authorizeHttpWriteRequest(client, httpReqBuf, (size_t)headerEnd, qMark)) {
      String cmd = hasFormKey(body, "cmd") ? getPostValue(body, "cmd") : "";
      cmd.trim();
      if (cmd.length() == 0) {
        static const char ERR_EMPTY_CMD[] = "{\"status\":\"error\",\"message\":\"No command provided\"}";
        sendHttpResponse(client, 400, "application/json", ERR_EMPTY_CMD, sizeof(ERR_EMPTY_CMD) - 1);
      } else if (cmd.equalsIgnoreCase("ap off")) {
        // 决策 B：禁止通过 WebUI/HTTP 永久关闭 SoftAP
        static const char ERR_AP_OFF[] = "{\"status\":\"error\",\"message\":\"'ap off' is disabled over WebUI/HTTP; use BLE or Serial.\"}";
        sendHttpResponse(client, 403, "application/json", ERR_AP_OFF, sizeof(ERR_AP_OFF) - 1);
      } else {
        uint32_t stopRid = 0U;
        bool hasStopRid = false;
        uint32_t unlockEp = 0U;
        bool hasUnlockEp = false;
        if (parseStopCommandCstr(cmd.c_str(), stopRid, hasStopRid)) {
          // WD-03: HTTP 急停原子递增代次、同时清空 BLE+串口双队列、锁存并立即同步停机
          triggerGlobalEmergencyStop(CTRL_CH_HTTP, hasStopRid, stopRid);
          String errMsg;
          executeCommand(cmd, &errMsg, true, CTRL_CH_HTTP);
          uint32_t finalEp = 0U;
          bool finalLk = true;
          getStopLatchSnapshotSafe(finalEp, finalLk);
          bool stillActive = isAnyRfActiveSafe();
          char resp[160];
          int rn = snprintf(resp, sizeof(resp),
                            "{\"status\":\"ok\",\"command\":\"stop\",\"stop_epoch\":%lu,\"stop_latched\":%s,\"active\":%s}",
                            (unsigned long)finalEp, finalLk ? "true" : "false", stillActive ? "true" : "false");
          sendHttpResponse(client, 200, "application/json", resp, (rn > 0) ? (size_t)rn : 0, false);
        } else if (parseUnlockCommandCstr(cmd.c_str(), unlockEp, hasUnlockEp)) {
          String errMsg;
          bool ok = executeCommand(cmd, &errMsg, true, CTRL_CH_HTTP);
          uint32_t finalEp = 0U;
          bool finalLk = false;
          getStopLatchSnapshotSafe(finalEp, finalLk);
          if (ok) {
            char resp[128];
            int rn = snprintf(resp, sizeof(resp),
                              "{\"status\":\"ok\",\"command\":\"unlock\",\"stop_epoch\":%lu,\"stop_latched\":%s}",
                              (unsigned long)finalEp, finalLk ? "true" : "false");
            sendHttpResponse(client, 200, "application/json", resp, (rn > 0) ? (size_t)rn : 0);
          } else {
            char escErr[192], resp[280];
            jsonEscapeToBuf(errMsg.length() ? errMsg.c_str() : "Unlock failed", escErr, sizeof(escErr));
            int rn = snprintf(resp, sizeof(resp),
                              "{\"status\":\"error\",\"stop_latched\":%s,\"stop_epoch\":%lu,\"message\":\"%s\"}",
                              finalLk ? "true" : "false", (unsigned long)finalEp, escErr);
            sendHttpResponse(client, 409, "application/json", resp, (rn > 0) ? (size_t)rn : 0);
          }
        } else {
        bool deauthSniffActiveNow = false;
        rtw_enter_critical(NULL, NULL);
        deauthSniffActiveNow = deauth_sniff_enabled;
        rtw_exit_critical(NULL, NULL);
        bool isDeauthSniffCmd = (cmd.equalsIgnoreCase("deauth_sniff") ||
                                 cmd.equalsIgnoreCase("deauth sniff"));
        bool entersPromisc = (cmd.equalsIgnoreCase("start sniff") ||
                              cmd.equalsIgnoreCase("sniff all") ||
                              cmd.equalsIgnoreCase("sniff beacon") ||
                              cmd.equalsIgnoreCase("sniff probe") ||
                              cmd.equalsIgnoreCase("sniff deauth") ||
                              cmd.equalsIgnoreCase("sniff eapol") ||
                              cmd.equalsIgnoreCase("sniff pwnagotchi") ||
                              startsWithIgnoreCase(cmd, "sniff_time ") ||
                              (isDeauthSniffCmd && !deauthSniffActiveNow));
        uint32_t stopEpSnap = 0U;
        bool stopLkSnap = false;
        getStopLatchSnapshotSafe(stopEpSnap, stopLkSnap);
        if (stopLkSnap && isRfStartCommandWhileLatchedCstr(cmd.c_str())) {
          char resp[192];
          int rn = snprintf(resp, sizeof(resp),
                            "{\"status\":\"error\",\"stop_latched\":true,\"stop_epoch\":%lu,\"message\":\"Emergency stop latched (epoch=%lu). Send 'unlock %lu' to resume.\"}",
                            (unsigned long)stopEpSnap, (unsigned long)stopEpSnap, (unsigned long)stopEpSnap);
          sendHttpResponse(client, 409, "application/json", resp, (rn > 0) ? (size_t)rn : 0);
        } else if (entersPromisc) {
          String errMsg;
          bool preValid = true;
          if (startsWithIgnoreCase(cmd, "sniff_time ")) {
            unsigned long dummyDur = 0;
            SniffMode dummyMode = SNIFF_ALL;
            preValid = parseSniffTimeCmd(cmd, dummyDur, dummyMode, errMsg);
          }
          if (!preValid) {
            char escErr[192], resp[256];
            jsonEscapeToBuf(errMsg.c_str(), escErr, sizeof(escErr));
            int rn = snprintf(resp, sizeof(resp), "{\"status\":\"error\",\"message\":\"%s\"}", escErr);
            sendHttpResponse(client, 400, "application/json", resp, (rn > 0) ? (size_t)rn : 0);
          } else {
            // 先完整发送 HTTP 200 并等待刷出与单次关闭连接，再切入混杂/STA 模式
            char safeCmd[192], escCmd[192], resp[256];
            redactSensitiveCommandCstr(cmd.c_str(), safeCmd, sizeof(safeCmd));
            jsonEscapeToBuf(safeCmd, escCmd, sizeof(escCmd));
            int rn = snprintf(resp, sizeof(resp), "{\"status\":\"ok\",\"command\":\"%s\"}", escCmd);
            bool sentOk = sendHttpResponse(client, 200, "application/json", resp, (rn > 0) ? (size_t)rn : 0);
            closeWebClient(client, sentOk);
            delay(35);
            clientClosed = true;
            if (!executeCommand(cmd, &errMsg, true, CTRL_CH_HTTP)) {
              Serial.print("[ERROR] Web promisc command failed: ");
              Serial.println(errMsg.length() ? errMsg : String("unknown error"));
              bleSendLog("[ERROR] 抓包启动失败: " + (errMsg.length() ? errMsg : String("driver error")));
            }
            // If no BLE client is connected, protect pure-WebUI users with an automatic 15s recovery timer
            bool sniffStarted = false;
            rtw_enter_critical(NULL, NULL);
            sniffStarted = isSniffing;
            rtw_exit_critical(NULL, NULL);
            if (sniffStarted && !isBleConnectedSafe() && !timedSniffEnabled) {
              timedSniffEnabled = true;
              sniffStartTime = millis();
              sniffDuration = 15000;
            }
          }
        } else if (cmd.equalsIgnoreCase("scan")) {
          queueWebScanResponse(client, stopEpSnap, true);
        } else if (cmd.equalsIgnoreCase("pair")) {
          String errMsg;
          if (executeCommand(cmd, &errMsg, true, CTRL_CH_HTTP)) {
            uint32_t pinSnap = 0UL;
            uint32_t remMs = 0UL;
            rtw_enter_critical(NULL, NULL);
            pinSnap = blePairingWindow.passkey;
            remMs = blePairingWindow.remainingMs(millis());
            rtw_exit_critical(NULL, NULL);
            uint32_t ttlSec = (remMs + 999UL) / 1000UL;
            if (ttlSec == 0UL || !isValidSixDigitPasskey(pinSnap)) {
              static const char expired[] = "{\"status\":\"error\",\"message\":\"Pair window unavailable\"}";
              sendHttpResponse(client, 409, "application/json", expired, sizeof(expired) - 1);
            } else {
              char resp[128];
              int rn = snprintf(resp, sizeof(resp),
                                "{\"status\":\"ok\",\"command\":\"pair\",\"pair_open\":true,\"pin\":\"%06lu\",\"ttl_sec\":%lu}",
                                (unsigned long)pinSnap, (unsigned long)ttlSec);
              sendHttpResponse(client, 200, "application/json", resp, (rn > 0) ? (size_t)rn : 0);
              secureZeroMemory(resp, sizeof(resp));
            }
            secureZeroMemory(&pinSnap, sizeof(pinSnap));
          } else {
            char escErr[192], resp[256];
            jsonEscapeToBuf(errMsg.length() ? errMsg.c_str() : "Failed to open pairing window", escErr, sizeof(escErr));
            int rn = snprintf(resp, sizeof(resp), "{\"status\":\"error\",\"message\":\"%s\"}", escErr);
            sendHttpResponse(client, 400, "application/json", resp, (rn > 0) ? (size_t)rn : 0);
          }
        } else if (cmd.equalsIgnoreCase("pair off") || cmd.equalsIgnoreCase("pair cancel")) {
          String errMsg;
          const bool executed = executeCommand(cmd, &errMsg, true, CTRL_CH_HTTP);
          rtw_enter_critical(NULL, NULL);
          const bool closed = !blePairingWindow.windowOpen;
          rtw_exit_critical(NULL, NULL);
          if (executed && closed) {
            static const char ok[] = "{\"status\":\"ok\",\"command\":\"pair off\",\"pair_open\":false,\"ttl_sec\":0}";
            sendHttpResponse(client, 200, "application/json", ok, sizeof(ok) - 1);
          } else {
            static const char unknown[] = "{\"status\":\"error\",\"message\":\"Pair close unconfirmed\"}";
            sendHttpResponse(client, 409, "application/json", unknown, sizeof(unknown) - 1);
          }
        } else {
          String errMsg;
          if (executeCommand(cmd, &errMsg, true, CTRL_CH_HTTP)) {
            char safeCmd[192], escCmd[192], resp[256];
            redactSensitiveCommandCstr(cmd.c_str(), safeCmd, sizeof(safeCmd));
            jsonEscapeToBuf(safeCmd, escCmd, sizeof(escCmd));
            int rn = snprintf(resp, sizeof(resp), "{\"status\":\"ok\",\"command\":\"%s\"}", escCmd);
            sendHttpResponse(client, 200, "application/json", resp, (rn > 0) ? (size_t)rn : 0);
          } else {
            char escErr[192], resp[320];
            jsonEscapeToBuf(errMsg.length() ? errMsg.c_str() : "Command failed", escErr, sizeof(escErr));
            bool staleErr = (errMsg.indexOf("Stale scan_seq") >= 0 ||
                             errMsg.indexOf("BSSID not found") >= 0 ||
                             errMsg.indexOf("Target count mismatch") >= 0 ||
                             errMsg.indexOf("current scan_seq") >= 0);
            if (staleErr) {
              ScanMetaSnapshot meta;
              getScanMetaSnapshotSafe(meta);
              int rn = snprintf(resp, sizeof(resp),
                                "{\"status\":\"error\",\"stale_scan\":true,\"scan_seq\":%lu,\"message\":\"%s\"}",
                                (unsigned long)meta.scanSeq, escErr);
              sendHttpResponse(client, 409, "application/json", resp, (rn > 0) ? (size_t)rn : 0);
            } else {
              int rn = snprintf(resp, sizeof(resp), "{\"status\":\"error\",\"message\":\"%s\"}", escErr);
              sendHttpResponse(client, 400, "application/json", resp, (rn > 0) ? (size_t)rn : 0);
            }
          }
        }
        }
      }
    }
  }
  else if (strcmp(pathBuf, "/api/target") == 0) {
    if (!isPost) {
      sendHttpResponse(client, 405, "application/json", ERR_405, sizeof(ERR_405) - 1);
    } else if (authorizeHttpWriteRequest(client, httpReqBuf, (size_t)headerEnd, qMark)) {
      String spec;
      bool validParams = false;
      String paramErr;
      if (hasFormKey(body, "bssids")) {
        String bssids = getPostValue(body, "bssids");
        bssids.trim();
        if (bssids.length() == 0 || bssids.equalsIgnoreCase("clear")) {
          spec = "";
          validParams = true;
        } else if (!hasFormKey(body, "scan_seq")) {
          paramErr = "Missing 'scan_seq' parameter for BSSID target binding";
        } else {
          String seqStr = getPostValue(body, "scan_seq");
          seqStr.trim();
          spec = "@" + seqStr + " " + bssids;
          validParams = true;
        }
      } else if (hasFormKey(body, "spec")) {
        spec = getPostValue(body, "spec");
        spec.trim();
        validParams = true;
      } else {
        paramErr = "Target selection requires 'scan_seq' and 'bssids' (or 'spec' with '@<seq> <BSSID,...|all>')";
      }

      if (!validParams) {
        char escErr[192], resp[280];
        jsonEscapeToBuf(paramErr.c_str(), escErr, sizeof(escErr));
        int rn = snprintf(resp, sizeof(resp), "{\"status\":\"error\",\"message\":\"%s\"}", escErr);
        sendHttpResponse(client, 400, "application/json", resp, (rn > 0) ? (size_t)rn : 0);
      } else {
        String errMsg;
        TargetResolveStatus st = applyTargetSpec(spec, CTRL_CH_HTTP, true, true, false, errMsg);
        ScanMetaSnapshot meta;
        getScanMetaSnapshotSafe(meta);
        if (st != TARGET_RESOLVE_OK && st != TARGET_RESOLVE_CLEARED) {
          char escErr[192], resp[320];
          jsonEscapeToBuf(errMsg.c_str(), escErr, sizeof(escErr));
          bool staleErr = (st == TARGET_RESOLVE_STALE_SEQ ||
                           st == TARGET_RESOLVE_BSSID_NOT_FOUND ||
                           st == TARGET_RESOLVE_COUNT_MISMATCH);
          int rn = snprintf(resp, sizeof(resp),
                            "{\"status\":\"error\",\"stale_scan\":%s,\"scan_seq\":%lu,\"message\":\"%s\",\"targets\":%lu,\"target_mode\":%s}",
                            staleErr ? "true" : "false",
                            (unsigned long)meta.scanSeq,
                            escErr,
                            (unsigned long)meta.targetCount,
                            meta.targetMode ? "true" : "false");
          sendHttpResponse(client, staleErr ? 409 : 400, "application/json", resp, (rn > 0) ? (size_t)rn : 0);
        } else {
          blePushStatus();
          char resp[128];
          int rn = snprintf(resp, sizeof(resp),
                            "{\"status\":\"ok\",\"scan_seq\":%lu,\"targets\":%lu,\"target_mode\":%s}",
                            (unsigned long)meta.scanSeq,
                            (unsigned long)meta.targetCount,
                            meta.targetMode ? "true" : "false");
          sendHttpResponse(client, 200, "application/json", resp, (rn > 0) ? (size_t)rn : 0);
        }
      }
    }
  }
  else if (strcmp(pathBuf, "/api/config") == 0) {
    if (!isPost) {
      sendHttpResponse(client, 405, "application/json", ERR_405, sizeof(ERR_405) - 1);
    } else if (authorizeHttpWriteRequest(client, httpReqBuf, (size_t)headerEnd, qMark)) {
      static const char* const cfgKeys[] = {
        "ap_ssid", "ap_pass", "admin_pass", "ble_name", "cycle_delay", "scan_time",
        "num_frames", "start_channel", "led", "scan_cycles"
      };
      const size_t numCfgKeys = sizeof(cfgKeys) / sizeof(cfgKeys[0]);
      String errMsg = "";
      bool valid = true;
      bool hasAnyKey = false;
      for (size_t k = 0; k < numCfgKeys; k++) {
        String key = cfgKeys[k];
        if (!hasFormKey(body, key)) continue;
        hasAnyKey = true;
        String val = getPostValue(body, key);
        val.trim();
        if (!validateConfigSetting(key, val, errMsg)) {
          valid = false;
          break;
        }
      }
      if (!hasAnyKey) {
        static const char ERR_NO_CFG[] = "{\"status\":\"error\",\"message\":\"No valid configuration parameters provided\"}";
        sendHttpResponse(client, 400, "application/json", ERR_NO_CFG, sizeof(ERR_NO_CFG) - 1);
      } else if (!valid) {
        char escErr[192], resp[256];
        jsonEscapeToBuf(errMsg.c_str(), escErr, sizeof(escErr));
        int rn = snprintf(resp, sizeof(resp), "{\"status\":\"error\",\"message\":\"%s\"}", escErr);
        sendHttpResponse(client, 400, "application/json", resp, (rn > 0) ? (size_t)rn : 0);
      } else {
        RuntimeConfigSnapshot prev;
        captureRuntimeConfig(prev);
        String result = "";
        bool apChanged = false;
        bool adminChanged = false;
        bool apPassChanged = false;
        bool anyUpdated = false;
        for (size_t k = 0; k < numCfgKeys; k++) {
          String key = cfgKeys[k];
          if (!hasFormKey(body, key)) continue;
          String val = getPostValue(body, key);
          val.trim();
          if (applyConfigSetting(key, val, apChanged)) {
            anyUpdated = true;
            if (key.equalsIgnoreCase("admin_pass")) {
              adminChanged = true;
            } else if (key.equalsIgnoreCase("ap_pass")) {
              apPassChanged = true;
            }
            result += key + " updated ";
          }
        }
        bool reauthRequired = shouldInvalidateHttpSessionOnConfigChange(adminChanged, apPassChanged);
        bool saveOk = true;
        FlashSaveResult saveRes = FLASH_SAVE_OK;
        if (anyUpdated) {
          saveOk = saveConfigToFlash(&saveRes);
          if (!saveOk) {
            restoreRuntimeConfig(prev);
            blePushInfo();
          } else {
            if (strcmp(prev.ble_name, ble_name) != 0) {
              char nextBle[sizeof(ble_name)];
              boundedStrCopy(nextBle, sizeof(nextBle), ble_name);
              boundedStrCopy(ble_name, sizeof(ble_name), prev.ble_name);
              updateBleName(nextBle);
            }
            if (reauthRequired) {
              invalidateHttpAuthSession();
            }
            blePushInfo();
            if (apChanged && isDeviceProvisioned() && apEnabled) {
              scheduleApRestart();
            }
          }
        }
        secureZeroMemory(&prev, sizeof(prev));
        if (!saveOk) {
          char resp[192];
          int rn = snprintf(resp, sizeof(resp),
                            "{\"status\":\"error\",\"flash_result\":\"%s\",\"message\":\"Flash save failed (%s); runtime changes discarded.\"}",
                            flashSaveResultToStr(saveRes), flashSaveResultToStr(saveRes));
          sendHttpResponse(client, 500, "application/json", resp, (rn > 0) ? (size_t)rn : 0);
        } else {
          char escRes[192], resp[336];
          jsonEscapeToBuf(result.c_str(), escRes, sizeof(escRes));
          int rn = snprintf(resp, sizeof(resp),
                            "{\"status\":\"ok\",\"ap_restart_pending\":%s,\"reauth_required\":%s,\"pass_ver\":%lu,\"admin_ver\":%lu,\"message\":\"%s\"}",
                            pendingApRestart ? "true" : "false",
                            reauthRequired ? "true" : "false",
                            (unsigned long)configPassVer,
                            (unsigned long)configAdminVer,
                            escRes);
          sendHttpResponse(client, 200, "application/json", resp, (rn > 0) ? (size_t)rn : 0);
        }
      }
    }
  }
  else if (strcmp(pathBuf, "/") == 0) {
    if (isGet) {
      sendHttpResponseGzip(client, 200, "text/html; charset=utf-8", INDEX_HTML_GZ, INDEX_HTML_GZ_LEN);
    } else {
      sendHttpResponse(client, 405, "application/json", ERR_405, sizeof(ERR_405) - 1);
    }
  }
  else {
    static const char ERR_404[] = "404 Not Found";
    sendHttpResponse(client, 404, "text/plain", ERR_404, sizeof(ERR_404) - 1);
  }

  if (!clientClosed) {
    closeWebClient(client, true);
  }
  if (USE_LED) digitalWrite(LED_G, LOW);
}
