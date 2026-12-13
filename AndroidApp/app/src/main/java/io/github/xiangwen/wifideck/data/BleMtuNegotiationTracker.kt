package io.github.xiangwen.wifideck.data

import android.bluetooth.BluetoothGatt

/**
 * 纯 Kotlin BLE ATT MTU 协商与 Android 14–16 兜底重试状态机（P1-6）：
 * - 常规握手阶段先等待 400ms 错开固件 slave_init_mtu_req，再发起 requestMtu(247)；
 * - 若首次 requestMtu 返回 false、回调非 SUCCESS / 仍为 23、或回调在 1.5s 内静默丢失，
 *   安全退避重试 1 次，避免因与从机 MTU 交换或配对时序碰撞而永久锁死在 MTU=23 (20B 上限)；
 * - 若握手完成进入 CONNECTED 时仍为 MTU=23，仅在链路稳定后追加 1 次非阻塞 post-connect 重试。
 */
internal sealed class MtuNegotiationAction {
    data object None : MtuNegotiationAction()
    data class ScheduleHandshakeRequest(val delayMs: Long, val attempt: Int) : MtuNegotiationAction()
    data class ArmAttemptTimeout(val delayMs: Long, val attempt: Int) : MtuNegotiationAction()
    data class ProceedToDiscovery(val acceptedMtu: Int? = null) : MtuNegotiationAction()
    data class SchedulePostConnectRetry(val delayMs: Long) : MtuNegotiationAction()
}

internal class BleMtuNegotiationTracker(
    private val maxHandshakeAttempts: Int = MAX_HANDSHAKE_ATTEMPTS,
    private val maxPostConnectRetries: Int = MAX_POST_CONNECT_RETRIES
) {
    companion object {
        const val DEFAULT_MTU = 23
        const val TARGET_MTU = 247
        const val INITIAL_REQUEST_DELAY_MS = 400L
        const val RETRY_REQUEST_DELAY_MS = 600L
        const val ATTEMPT_TIMEOUT_MS = 1_500L
        const val POST_CONNECT_RETRY_DELAY_MS = 800L
        const val MAX_HANDSHAKE_ATTEMPTS = 2
        const val MAX_POST_CONNECT_RETRIES = 1
    }

    private val lock = Any()
    private var handshakeAttempts = 0
    private var activeAttempt = 0
    private var negotiatedLargeMtu = false
    private var postConnectRetries = 0
    private var handshakeFinished = false

    fun reset() = synchronized(lock) {
        handshakeAttempts = 0
        activeAttempt = 0
        negotiatedLargeMtu = false
        postConnectRetries = 0
        handshakeFinished = false
    }

    fun startHandshake(): MtuNegotiationAction = synchronized(lock) {
        handshakeAttempts = 1
        activeAttempt = 1
        handshakeFinished = false
        MtuNegotiationAction.ScheduleHandshakeRequest(
            delayMs = INITIAL_REQUEST_DELAY_MS,
            attempt = 1
        )
    }

    fun onRequestDispatched(attempt: Int): MtuNegotiationAction = synchronized(lock) {
        if (handshakeFinished || attempt != activeAttempt) {
            return@synchronized MtuNegotiationAction.None
        }
        MtuNegotiationAction.ArmAttemptTimeout(
            delayMs = ATTEMPT_TIMEOUT_MS,
            attempt = attempt
        )
    }

    fun onRequestFailedToStart(attempt: Int): MtuNegotiationAction = synchronized(lock) {
        if (handshakeFinished || attempt != activeAttempt) {
            return@synchronized MtuNegotiationAction.None
        }
        if (handshakeAttempts < maxHandshakeAttempts) {
            handshakeAttempts++
            activeAttempt = handshakeAttempts
            MtuNegotiationAction.ScheduleHandshakeRequest(
                delayMs = RETRY_REQUEST_DELAY_MS,
                attempt = activeAttempt
            )
        } else {
            handshakeFinished = true
            MtuNegotiationAction.ProceedToDiscovery(acceptedMtu = null)
        }
    }

    fun onAttemptTimedOut(attempt: Int): MtuNegotiationAction = synchronized(lock) {
        if (handshakeFinished || attempt != activeAttempt) {
            return@synchronized MtuNegotiationAction.None
        }
        if (handshakeAttempts < maxHandshakeAttempts) {
            handshakeAttempts++
            activeAttempt = handshakeAttempts
            MtuNegotiationAction.ScheduleHandshakeRequest(
                delayMs = 0L,
                attempt = activeAttempt
            )
        } else {
            handshakeFinished = true
            MtuNegotiationAction.ProceedToDiscovery(acceptedMtu = null)
        }
    }

    fun onMtuChanged(mtu: Int, status: Int, isConnecting: Boolean): MtuNegotiationAction =
        synchronized(lock) {
            val validSuccess = (status == BluetoothGatt.GATT_SUCCESS && mtu >= DEFAULT_MTU)
            if (validSuccess && mtu > DEFAULT_MTU) {
                negotiatedLargeMtu = true
                handshakeFinished = true
                return@synchronized if (isConnecting) {
                    MtuNegotiationAction.ProceedToDiscovery(acceptedMtu = mtu)
                } else {
                    MtuNegotiationAction.None
                }
            }
            if (!isConnecting) {
                return@synchronized MtuNegotiationAction.None
            }
            if (!handshakeFinished && handshakeAttempts < maxHandshakeAttempts) {
                handshakeAttempts++
                activeAttempt = handshakeAttempts
                return@synchronized MtuNegotiationAction.ScheduleHandshakeRequest(
                    delayMs = RETRY_REQUEST_DELAY_MS,
                    attempt = activeAttempt
                )
            }
            handshakeFinished = true
            MtuNegotiationAction.ProceedToDiscovery(
                acceptedMtu = if (validSuccess) mtu else null
            )
        }

    fun onConnected(currentMtu: Int): MtuNegotiationAction = synchronized(lock) {
        handshakeFinished = true
        if (currentMtu > DEFAULT_MTU || negotiatedLargeMtu) {
            return@synchronized MtuNegotiationAction.None
        }
        if (postConnectRetries >= maxPostConnectRetries) {
            return@synchronized MtuNegotiationAction.None
        }
        postConnectRetries++
        MtuNegotiationAction.SchedulePostConnectRetry(delayMs = POST_CONNECT_RETRY_DELAY_MS)
    }
}
