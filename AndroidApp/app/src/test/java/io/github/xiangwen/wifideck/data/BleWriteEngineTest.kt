package io.github.xiangwen.wifideck.data

import android.bluetooth.BluetoothGatt
import kotlinx.coroutines.ExperimentalCoroutinesApi
import kotlinx.coroutines.test.StandardTestDispatcher
import kotlinx.coroutines.test.advanceTimeBy
import kotlinx.coroutines.test.runCurrent
import kotlinx.coroutines.test.runTest
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertTrue
import org.junit.Test

/**
 * 可编排 Fake GATT 写端口：
 * 允许 JVM 单测按写入序号精确控制返回 Accepted / Busy / Failed，并手动注入准点、缺失或迟到的 onCharacteristicWrite 回调。
 */
private class ProgrammableFakeGattPort(
    var ready: Boolean = true,
    var mtu: Int = 247,
    private val attemptHandler: (attemptIndex: Int, cmd: String) -> WriteAttemptResult
) : BleWritePort {
    val writtenCommands = mutableListOf<String>()

    override fun isReady(): Boolean = ready
    override fun currentMtu(): Int = mtu

    override fun writeCharacteristic(wireBytes: ByteArray): WriteAttemptResult {
        val cmd = String(wireBytes, Charsets.UTF_8)
        val attemptIndex = writtenCommands.size
        writtenCommands.add(cmd)
        return attemptHandler(attemptIndex, cmd)
    }
}

@OptIn(ExperimentalCoroutinesApi::class)
class BleWriteEngineTest {

    private companion object {
        const val SYNTH_CRED_ERR = "SYNTH_CRED_SENTINEL_7X9Q"
        const val SYNTH_CRED_BUSY = "SYNTH_CRED_BUSY_K4M2"
        const val SYNTH_CRED_TIMEOUT = "SYNTH_CRED_TOUT_P8R5"
        const val GATT_ERROR_STATUS = 133
    }

    @Test
    fun v306_stopOutcomeUsesEnqueueSessionAndRequest() = runTest {
        val outcomes = mutableListOf<CommandWriteOutcome>()
        val engine = BleWriteEngine(
            scope = backgroundScope,
            port = ProgrammableFakeGattPort { _, _ -> WriteAttemptResult.Accepted },
            clockMs = { testScheduler.currentTime },
            onWarnLog = {}, onErrorLog = {},
            onWriteOutcome = { outcomes.add(it) },
            onUserError = { error("Correlated stop must use the outcome channel only") },
            writeAckTimeoutMs = 50, maxUrgentTimeoutRetries = 0
        )
        engine.reset()
        val session = engine.sessionId
        assertTrue(engine.enqueue("stop #9", true, requestId = 9, expectedSession = session))
        runCurrent()
        advanceTimeBy(51)
        runCurrent()
        val timedOut = outcomes.single() as CommandWriteOutcome.AckTimeoutUnconfirmed
        assertEquals(session, timedOut.sessionId)
        assertEquals(9L, timedOut.requestId)
        engine.reset()
        assertTrue(engine.sessionId != session)
    }

    @Test
    fun wd05_retryableGattErrorAndExhaustion_redactCredentialSentinelFromLogsAndErrors() = runTest {
        val dispatcher = StandardTestDispatcher(testScheduler)
        val warnLogs = mutableListOf<String>()
        val errorLogs = mutableListOf<String>()
        val userErrors = mutableListOf<String>()
        val outcomes = mutableListOf<CommandWriteOutcome>()

        lateinit var engine: BleWriteEngine
        val port = ProgrammableFakeGattPort { _, _ ->
            // Every accepted write immediately receives a retryable GATT error status (133)
            WriteAttemptResult.Accepted
        }
        engine = BleWriteEngine(
            scope = backgroundScope,
            port = port,
            clockMs = { testScheduler.currentTime },
            onWarnLog = { warnLogs.add(it) },
            onErrorLog = { errorLogs.add(it) },
            onUserError = { userErrors.add(it) },
            onWriteOutcome = { outcomes.add(it) },
            maxWriteRetries = 2
        )

        assertTrue(engine.enqueue("set ap_pass $SYNTH_CRED_ERR", urgent = false))
        runCurrent()

        // Attempt 1 -> status 133 (retry #1 after 60ms)
        engine.onCharacteristicWriteCallback(BleManager.CHAR_RX_UUID, GATT_ERROR_STATUS)
        runCurrent()
        assertEquals(1, warnLogs.size)
        assertTrue(warnLogs[0].contains("set ap_pass"))
        assertTrue(warnLogs[0].contains("status=$GATT_ERROR_STATUS"))
        assertFalse(warnLogs[0].contains(SYNTH_CRED_ERR))

        // Attempt 2 -> status 133 (retry #2 after 120ms)
        advanceTimeBy(60L)
        runCurrent()
        engine.onCharacteristicWriteCallback(BleManager.CHAR_RX_UUID, GATT_ERROR_STATUS)
        runCurrent()
        assertEquals(2, warnLogs.size)

        // Attempt 3 -> status 133 (retries exhausted -> user error + Failed outcome)
        advanceTimeBy(120L)
        runCurrent()
        engine.onCharacteristicWriteCallback(BleManager.CHAR_RX_UUID, GATT_ERROR_STATUS)
        runCurrent()

        assertEquals(3, port.writtenCommands.size)
        assertEquals(1, userErrors.size)
        assertTrue(userErrors[0].contains("code=$GATT_ERROR_STATUS"))
        assertTrue(userErrors[0].contains("set ap_pass"))
        assertFalse(userErrors[0].contains(SYNTH_CRED_ERR))

        assertTrue(warnLogs.none { it.contains(SYNTH_CRED_ERR) })
        assertTrue(errorLogs.none { it.contains(SYNTH_CRED_ERR) })

        val outcome = outcomes.single() as CommandWriteOutcome.Failed
        assertEquals("set ap_pass", outcome.redactedCmd)
        assertEquals(GATT_ERROR_STATUS, outcome.statusCode)
        assertFalse(outcome.reason.contains(SYNTH_CRED_ERR))
        // Keep dispatcher referenced cleanly
        assertTrue(dispatcher.scheduler === testScheduler)
    }

    @Test
    fun wd05_writeBusyAndExhaustion_redactCredentialSentinelFromLogsAndErrors() = runTest {
        val warnLogs = mutableListOf<String>()
        val userErrors = mutableListOf<String>()
        val outcomes = mutableListOf<CommandWriteOutcome>()

        val port = ProgrammableFakeGattPort { _, _ -> WriteAttemptResult.Busy }
        val engine = BleWriteEngine(
            scope = backgroundScope,
            port = port,
            clockMs = { testScheduler.currentTime },
            onWarnLog = { warnLogs.add(it) },
            onErrorLog = {},
            onUserError = { userErrors.add(it) },
            onWriteOutcome = { outcomes.add(it) },
            maxWriteRetries = 2
        )

        assertTrue(engine.enqueue("set ap_pass $SYNTH_CRED_BUSY", urgent = false))
        runCurrent()
        advanceTimeBy(30L)
        runCurrent()
        advanceTimeBy(60L)
        runCurrent()

        assertEquals(3, port.writtenCommands.size)
        assertEquals(2, warnLogs.size)
        assertTrue(warnLogs.all { it.contains("set ap_pass") && it.contains("busy") })
        assertTrue(warnLogs.none { it.contains(SYNTH_CRED_BUSY) })

        assertEquals(1, userErrors.size)
        assertTrue(userErrors[0].contains("set ap_pass"))
        assertTrue(userErrors[0].contains("繁忙"))
        assertFalse(userErrors[0].contains(SYNTH_CRED_BUSY))

        val outcome = outcomes.single() as CommandWriteOutcome.Failed
        assertEquals("set ap_pass", outcome.redactedCmd)
        assertFalse(outcome.reason.contains(SYNTH_CRED_BUSY))
    }

    @Test
    fun wd05_writeAckTimeout_redactsCredentialSentinelAndReportsUnconfirmed() = runTest {
        val warnLogs = mutableListOf<String>()
        val userErrors = mutableListOf<String>()
        val outcomes = mutableListOf<CommandWriteOutcome>()

        val port = ProgrammableFakeGattPort { _, _ -> WriteAttemptResult.Accepted }
        val engine = BleWriteEngine(
            scope = backgroundScope,
            port = port,
            clockMs = { testScheduler.currentTime },
            onWarnLog = { warnLogs.add(it) },
            onErrorLog = {},
            onUserError = { userErrors.add(it) },
            onWriteOutcome = { outcomes.add(it) },
            writeAckTimeoutMs = 90L
        )

        assertTrue(engine.enqueue("set ap_pass $SYNTH_CRED_TIMEOUT", urgent = false))
        runCurrent()
        advanceTimeBy(90L)
        runCurrent()

        assertEquals(1, outcomes.size)
        val timeoutOutcome = outcomes.single() as CommandWriteOutcome.AckTimeoutUnconfirmed
        assertEquals("set ap_pass", timeoutOutcome.redactedCmd)
        assertFalse(timeoutOutcome.urgent)
        assertEquals(90L, timeoutOutcome.timeoutMs)

        assertTrue(warnLogs.none { it.contains(SYNTH_CRED_TIMEOUT) })
        assertTrue(userErrors.single().contains("set ap_pass"))
        assertTrue(userErrors.single().contains("未确认"))
        assertFalse(userErrors.single().contains(SYNTH_CRED_TIMEOUT))
    }

    @Test
    fun a02_urgentStopWithoutCallback_retriesInsteadOfSilentDequeue_andReportsUnconfirmedOnExhaustion() = runTest {
        val warnLogs = mutableListOf<String>()
        val userErrors = mutableListOf<String>()
        val outcomes = mutableListOf<CommandWriteOutcome>()

        // Fake GATT accepts every write but NEVER fires onCharacteristicWrite
        val port = ProgrammableFakeGattPort { _, _ -> WriteAttemptResult.Accepted }
        val engine = BleWriteEngine(
            scope = backgroundScope,
            port = port,
            clockMs = { testScheduler.currentTime },
            onWarnLog = { warnLogs.add(it) },
            onErrorLog = {},
            onUserError = { userErrors.add(it) },
            onWriteOutcome = { outcomes.add(it) },
            writeAckTimeoutMs = 90L,
            maxUrgentTimeoutRetries = 2
        )

        assertTrue(engine.enqueue("stop", urgent = true))
        runCurrent()
        assertEquals(listOf("stop"), port.writtenCommands)

        // First 90ms timeout: MUST NOT silently dequeue stop as succeeded
        advanceTimeBy(90L)
        runCurrent()
        assertTrue(engine.hasPendingEmergencyStop())
        assertTrue(outcomes.isEmpty())

        // Retry #1 after 25ms backoff -> times out at +90ms
        advanceTimeBy(25L)
        runCurrent()
        assertEquals(2, port.writtenCommands.size)
        advanceTimeBy(90L)
        runCurrent()
        assertTrue(engine.hasPendingEmergencyStop())
        assertTrue(outcomes.isEmpty())

        // Retry #2 after 50ms backoff -> times out at +90ms -> retries exhausted -> explicit unconfirmed outcome
        advanceTimeBy(50L)
        runCurrent()
        assertEquals(3, port.writtenCommands.size)
        advanceTimeBy(90L)
        runCurrent()

        assertFalse(engine.hasPendingEmergencyStop())
        assertEquals(3, engine.timeoutUnconfirmedTotal())
        assertTrue(outcomes.none { it is CommandWriteOutcome.AckConfirmed })
        val finalOutcome = outcomes.single() as CommandWriteOutcome.AckTimeoutUnconfirmed
        assertEquals("stop", finalOutcome.redactedCmd)
        assertTrue(finalOutcome.urgent)
        assertEquals(90L, finalOutcome.timeoutMs)
        assertTrue(userErrors.single().contains("急停"))
        assertTrue(userErrors.single().contains("未确认"))
    }

    @Test
    fun timeoutFreezesSameGattUntilReconnectAndLeavesEmergencySlotOpen() = runTest {
        val errors = mutableListOf<String>()
        val port = ProgrammableFakeGattPort { _, _ -> WriteAttemptResult.Accepted }
        val engine = BleWriteEngine(
            backgroundScope, port, clockMs = { testScheduler.currentTime },
            onWarnLog = {}, onErrorLog = {}, onUserError = { errors.add(it) },
            maxUrgentTimeoutRetries = 0
        )
        assertTrue(engine.enqueue("stop", urgent = true))
        advanceTimeBy(100)
        engine.reset(newConnection = false)
        assertFalse(engine.enqueue("info", urgent = false))
        assertTrue(errors.last().contains("重连"))
        assertTrue(engine.enqueue("stop", urgent = true))
        runCurrent()
        assertEquals(listOf("stop", "stop"), port.writtenCommands)
        engine.reset()
        assertTrue(engine.enqueue("info", urgent = false))
    }

    @Test
    fun a02_lateCallbackFromTimedOutWrite_isAbsorbedAndDoesNotFalselyConfirmNextCommand() = runTest {
        val warnLogs = mutableListOf<String>()
        val outcomes = mutableListOf<CommandWriteOutcome>()

        val port = ProgrammableFakeGattPort { _, _ -> WriteAttemptResult.Accepted }
        val engine = BleWriteEngine(
            scope = backgroundScope,
            port = port,
            clockMs = { testScheduler.currentTime },
            onWarnLog = { warnLogs.add(it) },
            onErrorLog = {},
            onUserError = {},
            onWriteOutcome = { outcomes.add(it) },
            writeAckTimeoutMs = 90L,
            maxWriteRetries = 2
        )

        assertTrue(engine.enqueue("scan", urgent = false))
        assertTrue(engine.enqueue("info", urgent = false))
        runCurrent()
        assertEquals(listOf("scan"), port.writtenCommands)

        advanceTimeBy(3000L)
        assertTrue(outcomes.single() is CommandWriteOutcome.AckTimeoutUnconfirmed)
        assertEquals(listOf("scan"), port.writtenCommands)
        assertEquals(0, engine.queuedCommandCount())
        assertFalse(engine.enqueue("info", urgent = false))
        assertFalse(engine.enqueueBatch(listOf("info")))
        assertTrue(engine.enqueue("stop", urgent = true))
        runCurrent()
        assertEquals(listOf("scan", "stop"), port.writtenCommands)
        engine.onCharacteristicWriteCallback(BleManager.CHAR_RX_UUID, BluetoothGatt.GATT_SUCCESS)
        runCurrent()
        assertEquals(1, engine.lateCallbacksAbsorbed())
        assertEquals(1, outcomes.size)
        engine.onCharacteristicWriteCallback(BleManager.CHAR_RX_UUID, BluetoothGatt.GATT_SUCCESS)
        runCurrent()
        assertFalse(engine.enqueue("info", urgent = false))
        val old = engine.sessionId
        engine.reset()
        assertTrue(engine.enqueue("info", urgent = false))
        runCurrent()
        engine.onCharacteristicWriteCallback(BleManager.CHAR_RX_UUID, BluetoothGatt.GATT_SUCCESS, old)
        runCurrent()
        assertEquals(2, outcomes.size)
        engine.onCharacteristicWriteCallback(BleManager.CHAR_RX_UUID, BluetoothGatt.GATT_SUCCESS)
        runCurrent()
        assertEquals("info", (outcomes.last() as CommandWriteOutcome.AckConfirmed).redactedCmd)
    }

    @Test
    fun a02_lateCallbackDuringUrgentStopRetry_isAbsorbedAndRequiresRealCallbackToConfirm() = runTest {
        val outcomes = mutableListOf<CommandWriteOutcome>()

        val port = ProgrammableFakeGattPort { _, _ -> WriteAttemptResult.Accepted }
        val engine = BleWriteEngine(
            scope = backgroundScope,
            port = port,
            clockMs = { testScheduler.currentTime },
            onWarnLog = {},
            onErrorLog = {},
            onUserError = {},
            onWriteOutcome = { outcomes.add(it) },
            writeAckTimeoutMs = 90L,
            maxUrgentTimeoutRetries = 2
        )

        assertTrue(engine.enqueue("stop", urgent = true))
        runCurrent()

        // Attempt 1 times out at 90ms
        advanceTimeBy(90L)
        runCurrent()
        assertTrue(engine.hasPendingEmergencyStop())

        // Attempt 2 starts after 25ms backoff
        advanceTimeBy(25L)
        runCurrent()
        assertEquals(2, port.writtenCommands.size)

        // Late GATT_SUCCESS from attempt 1 arrives during attempt 2 -> MUST be absorbed
        advanceTimeBy(10L)
        engine.onCharacteristicWriteCallback(BleManager.CHAR_RX_UUID, BluetoothGatt.GATT_SUCCESS)
        runCurrent()
        assertEquals(1, engine.lateCallbacksAbsorbed())
        assertTrue(outcomes.isEmpty())
        assertTrue(engine.hasPendingEmergencyStop())

        // Real GATT_SUCCESS for attempt 2 arrives -> now AckConfirmed("stop", urgent = true) is emitted
        advanceTimeBy(10L)
        engine.onCharacteristicWriteCallback(BleManager.CHAR_RX_UUID, BluetoothGatt.GATT_SUCCESS)
        runCurrent()
        assertFalse(engine.hasPendingEmergencyStop())
        val confirmed = outcomes.single() as CommandWriteOutcome.AckConfirmed
        assertEquals("stop", confirmed.redactedCmd)
        assertTrue(confirmed.urgent)
    }

    @Test
    fun wd06_enqueueBatch_enqueuesAtomicallyInOrderAndRejectsWhenQueueLacksSlots() = runTest {
        val userErrors = mutableListOf<String>()
        val port = ProgrammableFakeGattPort { _, _ -> WriteAttemptResult.Accepted }
        val engine = BleWriteEngine(
            scope = backgroundScope,
            port = port,
            clockMs = { testScheduler.currentTime },
            onWarnLog = {},
            onErrorLog = {},
            onUserError = { userErrors.add(it) },
            onWriteOutcome = {},
            minWriteIntervalMs = 0L
        )

        val batch = listOf(
            "set target @5 AA:BB:CC:DD:EE:01",
            "set target +@5 AA:BB:CC:DD:EE:02",
            "start deauther @5#2"
        )
        assertTrue(engine.enqueueBatch(batch))
        runCurrent()
        assertEquals(listOf(batch[0]), port.writtenCommands)

        engine.onCharacteristicWriteCallback(BleManager.CHAR_RX_UUID, BluetoothGatt.GATT_SUCCESS)
        runCurrent()
        assertEquals(listOf(batch[0], batch[1]), port.writtenCommands)

        engine.onCharacteristicWriteCallback(BleManager.CHAR_RX_UUID, BluetoothGatt.GATT_SUCCESS)
        runCurrent()
        assertEquals(batch, port.writtenCommands)

        engine.onCharacteristicWriteCallback(BleManager.CHAR_RX_UUID, BluetoothGatt.GATT_SUCCESS)
        runCurrent()
        assertEquals(0, engine.queuedCommandCount())

        // Fill queue to MAX_CMD_QUEUE_SIZE - 1, then verify a 2-command batch fails atomically without partial enqueue
        repeat(BleWriteEngine.MAX_CMD_QUEUE_SIZE - 1) { idx ->
            assertTrue(engine.enqueue("info $idx", urgent = false))
        }
        assertEquals(BleWriteEngine.MAX_CMD_QUEUE_SIZE - 1, engine.queuedCommandCount())
        assertFalse(engine.enqueueBatch(listOf("set target @6 AA:BB:CC:DD:EE:01", "start deauther @6#1")))
        assertEquals(BleWriteEngine.MAX_CMD_QUEUE_SIZE - 1, engine.queuedCommandCount())
        assertTrue(userErrors.single().contains("剩余空间不足"))
    }

    @Test
    fun p0_4_characteristicWriteAuthError_abortsWithoutRetryingAndTriggersAuthRecovery() = runTest {
        val authStatuses = mutableListOf<Int>()
        val userErrors = mutableListOf<String>()
        val outcomes = mutableListOf<CommandWriteOutcome>()

        val port = ProgrammableFakeGattPort { _, _ -> WriteAttemptResult.Accepted }
        val engine = BleWriteEngine(
            scope = backgroundScope,
            port = port,
            clockMs = { testScheduler.currentTime },
            onWarnLog = {},
            onErrorLog = {},
            onUserError = { userErrors.add(it) },
            onWriteOutcome = { outcomes.add(it) },
            onAuthError = { authStatuses.add(it) },
            maxWriteRetries = 8
        )

        // Test all three BLE auth failure codes: 5 (INSUFFICIENT_AUTH), 15 (INSUFFICIENT_ENCRYPTION), 137 (AUTH_FAIL)
        for (status in listOf(
            BleBondHandshakeTracker.GATT_INSUFFICIENT_AUTH,
            BleBondHandshakeTracker.GATT_INSUFFICIENT_ENCRYPTION,
            BleBondHandshakeTracker.GATT_AUTH_FAIL
        )) {
            port.writtenCommands.clear()
            authStatuses.clear()
            userErrors.clear()
            outcomes.clear()

            assertTrue(engine.enqueue("set ap_pass $SYNTH_CRED_ERR", urgent = false))
            runCurrent()
            assertEquals(1, port.writtenCommands.size)

            engine.onCharacteristicWriteCallback(BleManager.CHAR_RX_UUID, status)
            runCurrent()
            advanceTimeBy(2_000L)
            runCurrent()

            // Must NOT retry 8 times; must emit single fatal Failed outcome and invoke onAuthError once
            assertEquals(1, port.writtenCommands.size)
            assertEquals(listOf(status), authStatuses)
            assertTrue(userErrors.isEmpty())
            val failed = outcomes.single() as CommandWriteOutcome.Failed
            assertEquals("set ap_pass", failed.redactedCmd)
            assertEquals(status, failed.statusCode)
            assertTrue(failed.fatal)
            assertFalse(failed.reason.contains(SYNTH_CRED_ERR))
        }
    }

    @Test
    fun p0_4_lateAuthErrorCallbackAfterTimeout_stillTriggersAuthRecovery() = runTest {
        val authStatuses = mutableListOf<Int>()
        val port = ProgrammableFakeGattPort { _, _ -> WriteAttemptResult.Accepted }
        val engine = BleWriteEngine(
            scope = backgroundScope,
            port = port,
            clockMs = { testScheduler.currentTime },
            onWarnLog = {},
            onErrorLog = {},
            onUserError = {},
            onWriteOutcome = {},
            onAuthError = { authStatuses.add(it) },
            writeAckTimeoutMs = 90L
        )

        assertTrue(engine.enqueue("info", urgent = false))
        runCurrent()
        advanceTimeBy(90L)
        runCurrent()

        // Late callback arrives after 90ms timeout with GATT_AUTH_FAIL (137) -> absorbed AND triggers onAuthError
        engine.onCharacteristicWriteCallback(BleManager.CHAR_RX_UUID, BleBondHandshakeTracker.GATT_AUTH_FAIL)
        runCurrent()

        assertEquals(1, engine.lateCallbacksAbsorbed())
        assertEquals(listOf(BleBondHandshakeTracker.GATT_AUTH_FAIL), authStatuses)
    }
}
