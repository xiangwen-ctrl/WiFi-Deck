package io.github.xiangwen.wifideck.data

import android.bluetooth.BluetoothGatt
import org.junit.Assert.assertEquals
import org.junit.Test

class BleMtuNegotiationTrackerTest {

    @Test
    fun happyPath_negotiates247OnFirstAttemptAndSkipsPostConnectRetry() {
        val tracker = BleMtuNegotiationTracker()
        assertEquals(
            MtuNegotiationAction.ScheduleHandshakeRequest(
                delayMs = BleMtuNegotiationTracker.INITIAL_REQUEST_DELAY_MS,
                attempt = 1
            ),
            tracker.startHandshake()
        )
        assertEquals(
            MtuNegotiationAction.ArmAttemptTimeout(
                delayMs = BleMtuNegotiationTracker.ATTEMPT_TIMEOUT_MS,
                attempt = 1
            ),
            tracker.onRequestDispatched(1)
        )
        assertEquals(
            MtuNegotiationAction.ProceedToDiscovery(acceptedMtu = 247),
            tracker.onMtuChanged(mtu = 247, status = BluetoothGatt.GATT_SUCCESS, isConnecting = true)
        )
        assertEquals(MtuNegotiationAction.None, tracker.onConnected(currentMtu = 247))
    }

    @Test
    fun p1_6_firstRequestReturningFalse_retriesOnceBeforeFallingBackToDiscovery() {
        val tracker = BleMtuNegotiationTracker()
        tracker.startHandshake()

        // First requestMtu(247) returns false due to slave exchange / SMP collision -> retry once
        assertEquals(
            MtuNegotiationAction.ScheduleHandshakeRequest(
                delayMs = BleMtuNegotiationTracker.RETRY_REQUEST_DELAY_MS,
                attempt = 2
            ),
            tracker.onRequestFailedToStart(1)
        )

        // Second attempt succeeds with MTU 247 -> proceed to discovery
        assertEquals(
            MtuNegotiationAction.ArmAttemptTimeout(
                delayMs = BleMtuNegotiationTracker.ATTEMPT_TIMEOUT_MS,
                attempt = 2
            ),
            tracker.onRequestDispatched(2)
        )
        assertEquals(
            MtuNegotiationAction.ProceedToDiscovery(acceptedMtu = 247),
            tracker.onMtuChanged(mtu = 247, status = BluetoothGatt.GATT_SUCCESS, isConnecting = true)
        )

        // If both attempts return false, falls back cleanly to service discovery
        tracker.reset()
        tracker.startHandshake()
        tracker.onRequestFailedToStart(1)
        assertEquals(
            MtuNegotiationAction.ProceedToDiscovery(acceptedMtu = null),
            tracker.onRequestFailedToStart(2)
        )
    }

    @Test
    fun p1_6_droppedCallbackTimeoutOrMtu23_retriesOnceAndSchedulesSinglePostConnectRecovery() {
        val tracker = BleMtuNegotiationTracker()
        tracker.startHandshake()
        tracker.onRequestDispatched(1)

        // Attempt 1 callback silently dropped by Android 14-16 -> immediate retry attempt 2
        assertEquals(
            MtuNegotiationAction.ScheduleHandshakeRequest(delayMs = 0L, attempt = 2),
            tracker.onAttemptTimedOut(1)
        )
        tracker.onRequestDispatched(2)

        // Attempt 2 also times out -> proceed to discovery so handshake never stalls
        assertEquals(
            MtuNegotiationAction.ProceedToDiscovery(acceptedMtu = null),
            tracker.onAttemptTimedOut(2)
        )

        // Link reaches CONNECTED still stuck at MTU=23 -> schedule exactly one post-connect retry
        assertEquals(
            MtuNegotiationAction.SchedulePostConnectRetry(
                delayMs = BleMtuNegotiationTracker.POST_CONNECT_RETRY_DELAY_MS
            ),
            tracker.onConnected(currentMtu = 23)
        )
        assertEquals(MtuNegotiationAction.None, tracker.onConnected(currentMtu = 23))

        // Post-connect callback upgrades MTU to 247 while CONNECTED -> does not re-trigger discovery
        assertEquals(
            MtuNegotiationAction.None,
            tracker.onMtuChanged(mtu = 247, status = BluetoothGatt.GATT_SUCCESS, isConnecting = false)
        )
    }

    @Test
    fun p1_6_suboptimalCallbackMtu23OrErrorDuringHandshake_retriesOnceBeforeProceeding() {
        val tracker = BleMtuNegotiationTracker()
        tracker.startHandshake()
        tracker.onRequestDispatched(1)

        // Attempt 1 gets status != 0 or MTU=23 -> retries once instead of permanently locking at 23
        assertEquals(
            MtuNegotiationAction.ScheduleHandshakeRequest(
                delayMs = BleMtuNegotiationTracker.RETRY_REQUEST_DELAY_MS,
                attempt = 2
            ),
            tracker.onMtuChanged(mtu = 23, status = BluetoothGatt.GATT_SUCCESS, isConnecting = true)
        )

        // Attempt 2 still returns 23 -> proceeds to discovery
        tracker.onRequestDispatched(2)
        assertEquals(
            MtuNegotiationAction.ProceedToDiscovery(acceptedMtu = 23),
            tracker.onMtuChanged(mtu = 23, status = BluetoothGatt.GATT_SUCCESS, isConnecting = true)
        )
    }
}
