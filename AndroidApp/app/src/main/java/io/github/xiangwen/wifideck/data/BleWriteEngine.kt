package io.github.xiangwen.wifideck.data

import android.bluetooth.BluetoothGatt
import android.os.SystemClock
import android.util.Log
import kotlinx.coroutines.CompletableDeferred
import kotlinx.coroutines.CoroutineScope
import kotlinx.coroutines.Job
import kotlinx.coroutines.currentCoroutineContext
import kotlinx.coroutines.delay
import kotlinx.coroutines.isActive
import kotlinx.coroutines.launch
import kotlinx.coroutines.withTimeoutOrNull
import java.util.UUID

internal sealed class WriteAttemptResult {
    data object Accepted : WriteAttemptResult()
    data object Busy : WriteAttemptResult()
    data class Failed(val reason: String, val fatal: Boolean) : WriteAttemptResult()
}

/** 可插拔底层 GATT 写端口：生产由 BleManager 桥接 BluetoothGatt，JVM 单测由可编排 Fake GATT 实现 */
internal interface BleWritePort {
    fun isReady(): Boolean
    fun currentMtu(): Int
    fun writeCharacteristic(wireBytes: ByteArray): WriteAttemptResult
}

/**
 * 串行 BLE 指令写出引擎（A-02 / WD-05 / WD-12）：
 * 1) 有界队列 + 急停优先通道 + 写繁忙/错误退避重试；
 * 2) 所有诊断日志与用户错误回调一律经 [BleCommandCodec.redactForDiagnostics] 脱敏；
 * 3) 90 ms 未收到 GATT 写回调（ackStatus == null）时绝不静默视作成功出队：
 *    - 急停指令保留在优先槽位重发，耗尽后显式上报 [CommandWriteOutcome.AckTimeoutUnconfirmed]；
 *    - 普通指令显式上报 [CommandWriteOutcome.AckTimeoutUnconfirmed] 告知结果未知；
 * 4) 记录超时写对应的迟到回调窗口，吸收超时后迟到的 onCharacteristicWrite 回调，避免错配给后续指令。
 */
internal class BleWriteEngine(
    private val scope: CoroutineScope,
    private val port: BleWritePort,
    private val expectedRxUuid: UUID = BleManager.CHAR_RX_UUID,
    private val clockMs: () -> Long = { SystemClock.elapsedRealtime() },
    private val onWarnLog: (String) -> Unit = { msg -> Log.w(TAG, msg) },
    private val onErrorLog: (String) -> Unit = { msg -> Log.e(TAG, msg) },
    private val onUserError: (String) -> Unit = {},
    private val onWriteOutcome: (CommandWriteOutcome) -> Unit = {},
    private val onAuthError: ((Int) -> Unit)? = null,
    private val writeAckTimeoutMs: Long = DEFAULT_WRITE_ACK_TIMEOUT_MS,
    private val minWriteIntervalMs: Long = DEFAULT_MIN_WRITE_INTERVAL_MS,
    private val maxWriteRetries: Int = DEFAULT_MAX_WRITE_RETRIES,
    private val maxUrgentWriteRetries: Int = DEFAULT_MAX_URGENT_WRITE_RETRIES,
    private val maxUrgentTimeoutRetries: Int = DEFAULT_MAX_URGENT_TIMEOUT_RETRIES,
    private val lateCallbackWindowMs: Long = DEFAULT_LATE_CALLBACK_WINDOW_MS
) {
    companion object {
        private const val TAG = "BleManager"
        const val MAX_CMD_QUEUE_SIZE = WriteAckTracker.MAX_CMD_QUEUE_SIZE
        const val DEFAULT_MAX_WRITE_RETRIES = 8
        const val DEFAULT_MAX_URGENT_WRITE_RETRIES = 10
        const val DEFAULT_MAX_URGENT_TIMEOUT_RETRIES = 2
        const val DEFAULT_WRITE_ACK_TIMEOUT_MS = 90L
        const val DEFAULT_MIN_WRITE_INTERVAL_MS = 25L
        const val DEFAULT_LATE_CALLBACK_WINDOW_MS = 2_000L
        private const val GATT_SUCCESS_STATUS = BluetoothGatt.GATT_SUCCESS
    }

    private val writeLock = Any()
    private val cmdQueue = ArrayDeque<String>()
    private val writeAckTracker = WriteAckTracker()
    private val pendingLateCallbackDeadlines = ArrayDeque<Long>()

    private var activeWriteSeq: Long = 0L
    private data class EmergencyWrite(val command: String, val requestId: Long)
    private var pendingEmergencyStop: EmergencyWrite? = null
    private var pendingWriteAck: CompletableDeferred<Int>? = null
    private var urgentWakeSignal: CompletableDeferred<Unit>? = null
    @Volatile
    private var writeSession: Long = 0L
    val sessionId: Long get() = writeSession
    private var writeDrainJob: Job? = null

    private var lateCallbacksAbsorbedCount: Int = 0
    private var timeoutUnconfirmedCount: Int = 0

    fun lateCallbacksAbsorbed(): Int = synchronized(writeLock) { lateCallbacksAbsorbedCount }
    fun timeoutUnconfirmedTotal(): Int = synchronized(writeLock) { timeoutUnconfirmedCount }
    fun hasPendingEmergencyStop(): Boolean = synchronized(writeLock) { pendingEmergencyStop != null }
    fun queuedCommandCount(): Int = synchronized(writeLock) { cmdQueue.size }

    fun reset() {
        synchronized(writeLock) {
            writeSession++
            writeAckTracker.reset()
            activeWriteSeq = 0L
            writeDrainJob?.cancel()
            writeDrainJob = null
            pendingWriteAck?.cancel()
            pendingWriteAck = null
            urgentWakeSignal?.cancel()
            urgentWakeSignal = null
            pendingEmergencyStop = null
            cmdQueue.clear()
            pendingLateCallbackDeadlines.clear()
        }
    }

    fun enqueue(
        cmd: String, urgent: Boolean, requestId: Long = 0L, expectedSession: Long = sessionId
    ): Boolean {
        var disconnected = false
        val enqueued = synchronized(writeLock) {
            if (expectedSession != writeSession || !port.isReady()) {
                disconnected = true
                false
            } else if (urgent) {
                cmdQueue.clear()
                pendingEmergencyStop = EmergencyWrite(cmd, requestId)
                urgentWakeSignal?.complete(Unit)
                urgentWakeSignal = null
                ensureDrainLoopLocked()
                true
            } else if (cmdQueue.size >= MAX_CMD_QUEUE_SIZE) {
                false
            } else {
                cmdQueue.addLast(cmd)
                ensureDrainLoopLocked()
                true
            }
        }
        if (!enqueued) {
            onUserError(
                if (disconnected) "设备未连接，请先连接 WiFi-Deck"
                else "指令队列已满 (${MAX_CMD_QUEUE_SIZE})，请稍后重试"
            )
        }
        return enqueued
    }

    /** 原子入队一组有序指令（用于 WD-06 多分片 BSSID 提交 + 启动）：要么全入队，要么全拒绝 */
    fun enqueueBatch(commands: List<String>): Boolean {
        if (commands.isEmpty()) return false
        var disconnected = false
        val enqueued = synchronized(writeLock) {
            if (!port.isReady()) {
                disconnected = true
                false
            } else if (cmdQueue.size + commands.size > MAX_CMD_QUEUE_SIZE) {
                false
            } else {
                for (cmd in commands) {
                    cmdQueue.addLast(cmd)
                }
                ensureDrainLoopLocked()
                true
            }
        }
        if (!enqueued) {
            onUserError(
                if (disconnected) "设备未连接，请先连接 WiFi-Deck"
                else "指令队列剩余空间不足（需 ${commands.size} 槽 / 上限 $MAX_CMD_QUEUE_SIZE），请稍后重试"
            )
        }
        return enqueued
    }

    fun onCharacteristicWriteCallback(characteristicUuid: UUID?, status: Int) {
        if (status != GATT_SUCCESS_STATUS) {
            onErrorLog("Write callback failed: $status")
        }
        val nowMs = clockMs()
        var absorbedLate = false
        var remainingLate = 0
        val ack = synchronized(writeLock) {
            if (characteristicUuid != expectedRxUuid) {
                null
            } else {
                pruneExpiredLateDeadlinesLocked(nowMs)
                if (pendingLateCallbackDeadlines.isNotEmpty()) {
                    pendingLateCallbackDeadlines.removeFirst()
                    lateCallbacksAbsorbedCount++
                    absorbedLate = true
                    remainingLate = pendingLateCallbackDeadlines.size
                    null
                } else if (writeAckTracker.matches(activeWriteSeq, characteristicUuid, expectedRxUuid)) {
                    writeAckTracker.disarm(activeWriteSeq)
                    activeWriteSeq = 0L
                    pendingWriteAck.also { pendingWriteAck = null }
                } else {
                    null
                }
            }
        }
        if (absorbedLate) {
            onWarnLog("Ignored late GATT write callback (status=$status, remainingLate=$remainingLate)")
            if (characteristicUuid == expectedRxUuid && BleBondHandshakeTracker.isAuthErrorStatus(status)) {
                onAuthError?.invoke(status)
            }
            return
        }
        if (ack == null) {
            if (characteristicUuid == expectedRxUuid && BleBondHandshakeTracker.isAuthErrorStatus(status)) {
                onAuthError?.invoke(status)
            }
            return
        }
        ack.complete(status)
    }

    private fun pruneExpiredLateDeadlinesLocked(nowMs: Long) {
        while (pendingLateCallbackDeadlines.isNotEmpty() && pendingLateCallbackDeadlines.first() < nowMs) {
            pendingLateCallbackDeadlines.removeFirst()
        }
    }

    private fun ensureDrainLoopLocked() {
        if (writeDrainJob?.isActive == true) return
        val expectedSession = writeSession
        writeDrainJob = scope.launch {
            drainWriteQueue(expectedSession)
        }
    }

    private suspend fun delayInterruptibleForUrgent(ms: Long, expectedSession: Long) {
        if (ms <= 0L) return
        val signal = synchronized(writeLock) {
            if (writeSession != expectedSession || pendingEmergencyStop != null) {
                null
            } else {
                CompletableDeferred<Unit>().also { urgentWakeSignal = it }
            }
        } ?: return
        withTimeoutOrNull(ms) {
            signal.await()
        }
        synchronized(writeLock) {
            if (urgentWakeSignal === signal) {
                urgentWakeSignal = null
            }
        }
    }

    private fun dequeueHandledCommandLocked(expectedSession: Long, isUrgent: Boolean, cmd: String) {
        if (writeSession != expectedSession) return
        if (isUrgent) {
            if (pendingEmergencyStop?.command == cmd) {
                pendingEmergencyStop = null
            }
        } else if (cmdQueue.firstOrNull() === cmd) {
            cmdQueue.removeFirstOrNull()
        }
    }

    private suspend fun drainWriteQueue(expectedSession: Long) {
        val myJob = currentCoroutineContext()[Job]
        var retryCount = 0
        var timeoutRetryCount = 0
        var lastAttemptCmd: String? = null
        var lastAttemptWasUrgent = false

        while (currentCoroutineContext().isActive) {
            var cmdToSend: String? = null
            var isUrgent = false
            var requestId = 0L
            var ackDeferred: CompletableDeferred<Int>? = null
            var writeSeq = 0L

            synchronized(writeLock) {
                if (writeSession != expectedSession || !port.isReady()) {
                    if (writeDrainJob === myJob) writeDrainJob = null
                    return
                }
                val urgentCmd = pendingEmergencyStop
                if (urgentCmd != null) {
                    cmdToSend = urgentCmd.command
                    requestId = urgentCmd.requestId
                    isUrgent = true
                } else {
                    val head = cmdQueue.firstOrNull()
                    if (head == null) {
                        if (writeDrainJob === myJob) writeDrainJob = null
                        return
                    }
                    cmdToSend = head
                    isUrgent = false
                }
                if (cmdToSend != lastAttemptCmd || isUrgent != lastAttemptWasUrgent) {
                    retryCount = 0
                    timeoutRetryCount = 0
                    lastAttemptCmd = cmdToSend
                    lastAttemptWasUrgent = isUrgent
                }
                writeSeq = writeAckTracker.nextSeq()
                activeWriteSeq = writeSeq
                ackDeferred = CompletableDeferred()
                pendingWriteAck = ackDeferred
            }

            val cmd = cmdToSend!!
            val redactedCmd = BleCommandCodec.redactForDiagnostics(cmd)
            val ack = ackDeferred!!

            val wireBytes = cmd.toByteArray(Charsets.UTF_8)
            val currentMtu = port.currentMtu()
            val maxAllowed = BleCommandCodec.maxCommandPayloadBytes(currentMtu)
            if (wireBytes.size > maxAllowed) {
                synchronized(writeLock) {
                    writeAckTracker.disarm(writeSeq)
                    if (activeWriteSeq == writeSeq) activeWriteSeq = 0L
                    if (pendingWriteAck === ack) pendingWriteAck = null
                    dequeueHandledCommandLocked(expectedSession, isUrgent, cmd)
                }
                lastAttemptCmd = null
                retryCount = 0
                timeoutRetryCount = 0
                val reason = "当前蓝牙 MTU($currentMtu) 负载上限 ${maxAllowed}B，已拦截超长指令 (${wireBytes.size}B)"
                if (requestId == 0L) onUserError(reason)
                onWriteOutcome(CommandWriteOutcome.Failed(redactedCmd, isUrgent, reason, sessionId = expectedSession, requestId = requestId))
                continue
            }

            val writeStartMs = clockMs()
            when (val result = port.writeCharacteristic(wireBytes)) {
                WriteAttemptResult.Accepted -> {
                    val ackStatus = withTimeoutOrNull(writeAckTimeoutMs) {
                        ack.await()
                    }
                    val sessionValid = synchronized(writeLock) {
                        writeAckTracker.disarm(writeSeq)
                        if (activeWriteSeq == writeSeq) activeWriteSeq = 0L
                        if (pendingWriteAck === ack) {
                            pendingWriteAck = null
                        }
                        if (ackStatus == null && writeSession == expectedSession) {
                            val nowMs = clockMs()
                            pruneExpiredLateDeadlinesLocked(nowMs)
                            pendingLateCallbackDeadlines.addLast(nowMs + lateCallbackWindowMs)
                            timeoutUnconfirmedCount++
                        }
                        writeSession == expectedSession
                    }
                    if (!sessionValid) {
                        return
                    }

                    if (ackStatus == null) {
                        // A-02: 90ms 未收到 GATT 写回调，禁止静默按成功出队
                        if (isUrgent) {
                            timeoutRetryCount++
                            if (timeoutRetryCount <= maxUrgentTimeoutRetries) {
                                val backoffMs = (25L shl (timeoutRetryCount - 1)).coerceAtMost(100L)
                                onWarnLog(
                                    "GATT write ack timeout (${writeAckTimeoutMs}ms) for urgent '$redactedCmd', " +
                                        "retry #$timeoutRetryCount in ${backoffMs}ms"
                                )
                                delay(backoffMs)
                            } else {
                                synchronized(writeLock) {
                                    dequeueHandledCommandLocked(expectedSession, isUrgent = true, cmd = cmd)
                                }
                                lastAttemptCmd = null
                                retryCount = 0
                                timeoutRetryCount = 0
                                onWarnLog(
                                    "GATT write ack timeout (${writeAckTimeoutMs}ms) exhausted for urgent '$redactedCmd'; " +
                                        "device stop result unconfirmed"
                                )
                                if (requestId == 0L) onUserError("BLE 急停写回调超时（${writeAckTimeoutMs}ms），设备执行结果未确认，请核对设备状态或重试")
                                onWriteOutcome(
                                    CommandWriteOutcome.AckTimeoutUnconfirmed(
                                        redactedCmd = redactedCmd,
                                        urgent = true,
                                        sessionId = expectedSession,
                                        requestId = requestId,
                                        timeoutMs = writeAckTimeoutMs
                                    )
                                )
                            }
                        } else {
                            val preemptedByUrgent = synchronized(writeLock) { pendingEmergencyStop != null }
                            synchronized(writeLock) {
                                dequeueHandledCommandLocked(expectedSession, isUrgent = false, cmd = cmd)
                            }
                            lastAttemptCmd = null
                            retryCount = 0
                            timeoutRetryCount = 0
                            onWarnLog(
                                "GATT write ack timeout (${writeAckTimeoutMs}ms) for '$redactedCmd'; result unconfirmed"
                            )
                            onWriteOutcome(
                                CommandWriteOutcome.AckTimeoutUnconfirmed(
                                    redactedCmd = redactedCmd,
                                    urgent = false,
                                    sessionId = expectedSession,
                                    requestId = requestId,
                                    timeoutMs = writeAckTimeoutMs
                                )
                            )
                            if (!preemptedByUrgent) {
                                onUserError("BLE 写回调超时（${writeAckTimeoutMs}ms），结果未确认: $redactedCmd")
                            }
                        }
                    } else if (ackStatus != GATT_SUCCESS_STATUS) {
                        if (BleBondHandshakeTracker.isAuthErrorStatus(ackStatus)) {
                            synchronized(writeLock) {
                                dequeueHandledCommandLocked(expectedSession, isUrgent, cmd)
                                if (writeDrainJob === myJob) writeDrainJob = null
                            }
                            lastAttemptCmd = null
                            retryCount = 0
                            timeoutRetryCount = 0
                            val reason = "BLE 写入未授权/未加密 (code=$ackStatus)，指令未能发出: $redactedCmd"
                            onErrorLog(
                                "GATT write auth error status=$ackStatus for '$redactedCmd'; " +
                                    "aborting retries for auth recovery"
                            )
                            if (onAuthError == null && requestId == 0L) onUserError(reason)
                            onWriteOutcome(
                                CommandWriteOutcome.Failed(
                                    redactedCmd = redactedCmd,
                                    urgent = isUrgent,
                                    sessionId = expectedSession,
                                    requestId = requestId,
                                    reason = reason,
                                    statusCode = ackStatus,
                                    fatal = true
                                )
                            )
                            onAuthError?.invoke(ackStatus)
                            return
                        }
                        val preemptedByUrgent = !isUrgent && synchronized(writeLock) { pendingEmergencyStop != null }
                        if (preemptedByUrgent) {
                            lastAttemptCmd = null
                            retryCount = 0
                            timeoutRetryCount = 0
                            continue
                        }
                        retryCount++
                        val maxRetries = if (isUrgent) maxUrgentWriteRetries else maxWriteRetries
                        if (retryCount > maxRetries) {
                            synchronized(writeLock) {
                                dequeueHandledCommandLocked(expectedSession, isUrgent, cmd)
                            }
                            lastAttemptCmd = null
                            retryCount = 0
                            timeoutRetryCount = 0
                            val reason = "BLE 写入失败 (code=$ackStatus)，指令未能发出: $redactedCmd"
                            if (requestId == 0L) onUserError(reason)
                            onWriteOutcome(
                                CommandWriteOutcome.Failed(
                                    redactedCmd = redactedCmd,
                                    urgent = isUrgent,
                                    sessionId = expectedSession,
                                    requestId = requestId,
                                    reason = reason,
                                    statusCode = ackStatus,
                                    fatal = false
                                )
                            )
                        } else {
                            val baseDelay = if (isUrgent) 25L else 60L
                            val backoffMs = (baseDelay shl (retryCount - 1)).coerceAtMost(240L)
                            onWarnLog("GATT write ack status=$ackStatus for '$redactedCmd', retry #$retryCount in ${backoffMs}ms")
                            if (isUrgent) {
                                delay(backoffMs)
                            } else {
                                delayInterruptibleForUrgent(backoffMs, expectedSession)
                            }
                        }
                    } else {
                        synchronized(writeLock) {
                            dequeueHandledCommandLocked(expectedSession, isUrgent, cmd)
                        }
                        lastAttemptCmd = null
                        retryCount = 0
                        timeoutRetryCount = 0
                        onWriteOutcome(CommandWriteOutcome.AckConfirmed(redactedCmd, isUrgent, expectedSession, requestId))
                        val elapsedMs = clockMs() - writeStartMs
                        val waitMs = (minWriteIntervalMs - elapsedMs).coerceAtLeast(0L)
                        delayInterruptibleForUrgent(waitMs, expectedSession)
                    }
                }

                WriteAttemptResult.Busy -> {
                    synchronized(writeLock) {
                        writeAckTracker.disarm(writeSeq)
                        if (activeWriteSeq == writeSeq) activeWriteSeq = 0L
                        if (pendingWriteAck === ack) {
                            pendingWriteAck = null
                        }
                        if (writeSession != expectedSession) return
                    }
                    val preemptedByUrgent = !isUrgent && synchronized(writeLock) { pendingEmergencyStop != null }
                    if (preemptedByUrgent) {
                        lastAttemptCmd = null
                        retryCount = 0
                        timeoutRetryCount = 0
                        continue
                    }
                    retryCount++
                    val maxRetries = if (isUrgent) maxUrgentWriteRetries else maxWriteRetries
                    if (retryCount > maxRetries) {
                        synchronized(writeLock) {
                            dequeueHandledCommandLocked(expectedSession, isUrgent, cmd)
                        }
                        lastAttemptCmd = null
                        retryCount = 0
                        timeoutRetryCount = 0
                        val reason = "BLE 写入繁忙超时，指令未能发出: $redactedCmd"
                        if (requestId == 0L) onUserError(reason)
                        onWriteOutcome(
                            CommandWriteOutcome.Failed(
                                redactedCmd = redactedCmd,
                                urgent = isUrgent,
                                sessionId = expectedSession,
                                requestId = requestId,
                                reason = reason,
                                statusCode = null,
                                fatal = false
                            )
                        )
                    } else {
                        val baseDelay = if (isUrgent) 15L else 30L
                        val backoffMs = (baseDelay shl (retryCount - 1)).coerceAtMost(250L)
                        onWarnLog("GATT write busy for '$redactedCmd', retry #$retryCount in ${backoffMs}ms")
                        if (isUrgent) {
                            delay(backoffMs)
                        } else {
                            delayInterruptibleForUrgent(backoffMs, expectedSession)
                        }
                    }
                }

                is WriteAttemptResult.Failed -> {
                    synchronized(writeLock) {
                        writeAckTracker.disarm(writeSeq)
                        if (activeWriteSeq == writeSeq) activeWriteSeq = 0L
                        if (pendingWriteAck === ack) {
                            pendingWriteAck = null
                        }
                        dequeueHandledCommandLocked(expectedSession, isUrgent, cmd)
                    }
                    lastAttemptCmd = null
                    retryCount = 0
                    timeoutRetryCount = 0
                    if (requestId == 0L) onUserError(result.reason)
                    onWriteOutcome(
                        CommandWriteOutcome.Failed(
                            redactedCmd = redactedCmd,
                            urgent = isUrgent,
                            sessionId = expectedSession,
                            requestId = requestId,
                            reason = result.reason,
                            statusCode = null,
                            fatal = result.fatal
                        )
                    )
                    if (result.fatal) {
                        synchronized(writeLock) {
                            if (writeDrainJob === myJob) writeDrainJob = null
                        }
                        return
                    }
                }
            }
        }
    }
}
