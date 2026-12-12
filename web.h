/*
 * web.h — Direct lwIP BSD-socket HTTP server, zero-heap JSON streaming & gzipped WebUI
 * Part of WiFi-Deck multi-file refactor (P1 optimized).
 */
#pragma once

#include <Arduino.h>
#include <cstddef>
#include <cstdint>
#include "core_logic.h"

// Web server lifecycle & request dispatcher
bool webServerRunning();
bool startWebServer(uint8_t maxRetries = 3);
void stopWebServer();
void handleWebClient();
void invalidateHttpAuthSession();

// Zero-heap stack-buffer & streaming JSON builders (hot-path preferred)
size_t buildStatusJSON(char *out, size_t outSize);
size_t buildInfoJSON(char *out, size_t outSize);
bool sendScanResultsJSON(int clientSock);
bool sendLogsJSON(int clientSock, bool hasSince = false, uint32_t sinceSeq = 0,
                  bool hasEpoch = false, uint32_t reqEpoch = 0);

// HTTP response helpers
int formatHttpHeaderBuf(int code, const char *contentType, int contentLength, char *out, size_t outSize);
bool sendLargeText(int clientSock, const char *data, size_t totalLen, bool allowStopPreempt = true);
bool sendHttpResponse(int clientSock, int code, const char *contentType, const char *body, size_t bodyLen,
                      bool allowStopPreempt = true);
bool sendHttpResponseGzip(int clientSock, int code, const char *contentType, const uint8_t *gzBody, size_t gzLen);
