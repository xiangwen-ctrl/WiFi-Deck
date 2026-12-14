package io.github.xiangwen.wifideck.ui

import androidx.lifecycle.ViewModel
import androidx.lifecycle.ViewModelProvider
import androidx.lifecycle.ViewModelStore
import io.github.xiangwen.wifideck.data.BleGatePrompt
import io.github.xiangwen.wifideck.data.BleManager
import io.github.xiangwen.wifideck.data.BleTransport
import io.github.xiangwen.wifideck.data.CommandWriteOutcome
import io.github.xiangwen.wifideck.data.ReconnectPhase
import io.github.xiangwen.wifideck.data.ReconnectUiState
import io.github.xiangwen.wifideck.data.ScanOutcome
import io.github.xiangwen.wifideck.data.StopConfirmationStatus
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.ExperimentalCoroutinesApi
import kotlinx.coroutines.flow.MutableStateFlow
import kotlinx.coroutines.flow.StateFlow
import kotlinx.coroutines.launch
import kotlinx.coroutines.test.StandardTestDispatcher
import kotlinx.coroutines.test.TestScope
import kotlinx.coroutines.test.advanceTimeBy
import kotlinx.coroutines.test.resetMain
import kotlinx.coroutines.test.runCurrent
import kotlinx.coroutines.test.runTest
import kotlinx.coroutines.test.setMain
import org.junit.After
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertNotNull
import org.junit.Assert.assertNull
import org.junit.Assert.assertTrue
import org.junit.Before
import org.junit.Test

private class FakeBleTransport : BleTransport {
    private val _connectionState = MutableStateFlow(BleManager.ConnectionState.DISCONNECTED)
    override val connectionState: StateFlow<BleManager.ConnectionState> = _connectionState

    private val _reconnectState = MutableStateFlow(ReconnectUiState())
    override val reconnectState: StateFlow<ReconnectUiState> = _reconnectState

    private val _mtu = MutableStateFlow(247)
    override val mtu: StateFlow<Int> = _mtu

    override var sessionId = 1L
    override var onLine: ((Long, String) -> Unit)? = null
    override var onScanError: ((String) -> Unit)? = null
    override var onWriteOutcome: ((CommandWriteOutcome) -> Unit)? = null

    data class TargetedBssidCall(
        val baseCmd: String,
        val scanSeq: Long,
        val bssids: List<String>,
        val selectAll: Boolean
    )

    val sentCommands = mutableListOf<String>()
    val sentTargetedBssidCommands = mutableListOf<TargetedBssidCall>()
    var emergencyStopCount = 0
    var disconnectCalls = 0
    var retryReconnectCalls = 0
    var retryReconnectResult = false

    fun setState(state: BleManager.ConnectionState) {
        _connectionState.value = state
    }

    fun setReconnectUiState(state: ReconnectUiState) {
        _reconnectState.value = state
    }

    fun emitLine(json: String, session: Long = sessionId) {
        onLine?.invoke(session, json)
    }

    fun emitError(msg: String) {
        onScanError?.invoke(msg)
    }

    fun emitWriteOutcome(outcome: CommandWriteOutcome) {
        onWriteOutcome?.invoke(outcome)
    }

    override fun retryReconnect(): Boolean {
        retryReconnectCalls++
        return retryReconnectResult
    }

    override fun sendCommand(cmd: String): Boolean {
        if (_connectionState.value != BleManager.ConnectionState.CONNECTED) return false
        sentCommands.add(cmd)
        return true
    }

    override fun sendEmergencyStop(requestId: Long, expectedSession: Long): Boolean {
        if (expectedSession != sessionId || _connectionState.value != BleManager.ConnectionState.CONNECTED) return false
        emergencyStopCount++
        sentCommands.add(if (requestId > 0L) "stop #$requestId" else "stop")
        return true
    }

    override fun sendTargetedBssidCommand(
        baseCmd: String,
        scanSeq: Long,
        bssids: Collection<String>,
        selectAll: Boolean
    ): Boolean {
        if (_connectionState.value != BleManager.ConnectionState.CONNECTED) return false
        sentTargetedBssidCommands.add(
            TargetedBssidCall(
                baseCmd = baseCmd,
                scanSeq = scanSeq,
                bssids = bssids.toList(),
                selectAll = selectAll
            )
        )
        return true
    }

    override fun disconnect(userInitiated: Boolean) {
        disconnectCalls++
        _connectionState.value = BleManager.ConnectionState.DISCONNECTED
    }

    override fun onBluetoothAdapterOff(): Boolean {
        val wasActive = _connectionState.value != BleManager.ConnectionState.DISCONNECTED
        _connectionState.value = BleManager.ConnectionState.DISCONNECTED
        return wasActive
    }

    override fun onBluetoothAdapterOn() = Unit
}

@OptIn(ExperimentalCoroutinesApi::class)
class MainViewModelTest {

    private val testDispatcher = StandardTestDispatcher()
    private var sleepMs = 0L
    private lateinit var fakeBle: FakeBleTransport
    private lateinit var store: ViewModelStore
    private lateinit var viewModel: MainViewModel

    @Before
    fun setUp() {
        Dispatchers.setMain(testDispatcher)
        fakeBle = FakeBleTransport()
        viewModel = MainViewModel(fakeBle) { testDispatcher.scheduler.currentTime + sleepMs }
        store = ViewModelStore().also { it.put("vm", viewModel) }
    }

    @After
    fun tearDown() {
        store.clear()
        Dispatchers.resetMain()
    }

    private fun TestScope.connectAndPushAps(vararg aps: Pair<Int, String>, seq: Long = 1L) {
        fakeBle.setState(BleManager.ConnectionState.CONNECTED)
        runCurrent()
        fakeBle.emitLine("""{"t":"scan_begin","seq":$seq}""")
        aps.forEach { (idx, ssid) ->
            val macSuffix = "%02X".format(idx)
            fakeBle.emitLine("""{"t":"ap","seq":$seq,"i":$idx,"s":"$ssid","b":"AA:BB:CC:DD:EE:$macSuffix","c":6,"r":-${50 + idx}}""")
        }
        fakeBle.emitLine("""{"t":"scan_end","n":${aps.size},"seq":$seq,"st":"completed","done":1,"tot":1}""")
        runCurrent()
        viewModel.clearToast()
    }

    @Test
    fun decisionA_blocksZeroTargetAttacks_andUsesTargetedOrExplicitAllCommands() = runTest(testDispatcher) {
        connectAndPushAps(0 to "Alpha", 1 to "Beta", 2 to "Gamma", seq = 5L)
        assertEquals(5L, viewModel.scanSeq.value)

        // 0 targets -> blocked for start deauther, disassoc, timed attack
        viewModel.sendStartDeauth()
        assertEquals("请先在扫描页选择至少一个目标", viewModel.toast.value)
        viewModel.clearToast()

        viewModel.sendDisassoc()
        assertEquals("请先在扫描页选择至少一个目标", viewModel.toast.value)
        viewModel.clearToast()

        viewModel.sendTimedAttack(10_000L)
        assertEquals("请先在扫描页选择至少一个目标", viewModel.toast.value)
        assertTrue(fakeBle.sentCommands.isEmpty())
        assertTrue(fakeBle.sentTargetedBssidCommands.isEmpty())

        // Partial selection (2 of 3) -> targeted BSSID command bound to scanSeq=5
        viewModel.toggleSelect(2)
        viewModel.toggleSelect(0)
        viewModel.sendStartDeauth()
        viewModel.sendDisassoc()
        viewModel.sendTimedAttack(30_000L)
        val expectedPartialBssids = listOf("AA:BB:CC:DD:EE:00", "AA:BB:CC:DD:EE:02")
        assertEquals(
            listOf(
                FakeBleTransport.TargetedBssidCall("start deauther", 5L, expectedPartialBssids, false),
                FakeBleTransport.TargetedBssidCall("disassoc", 5L, expectedPartialBssids, false),
                FakeBleTransport.TargetedBssidCall("attack_time 30000", 5L, expectedPartialBssids, false)
            ),
            fakeBle.sentTargetedBssidCommands
        )
        assertTrue(fakeBle.sentCommands.isEmpty())

        // Full selection (>1 AP) -> explicit selectAll=true bound to scanSeq=5
        fakeBle.sentTargetedBssidCommands.clear()
        viewModel.toggleSelect(1)
        viewModel.sendStartDeauth()
        viewModel.sendDisassoc()
        viewModel.sendTimedAttack(60_000L)
        val expectedAllBssids = listOf("AA:BB:CC:DD:EE:00", "AA:BB:CC:DD:EE:01", "AA:BB:CC:DD:EE:02")
        assertEquals(
            listOf(
                FakeBleTransport.TargetedBssidCall("start deauther", 5L, expectedAllBssids, true),
                FakeBleTransport.TargetedBssidCall("disassoc", 5L, expectedAllBssids, true),
                FakeBleTransport.TargetedBssidCall("attack_time 60000", 5L, expectedAllBssids, true)
            ),
            fakeBle.sentTargetedBssidCommands
        )
        assertTrue(fakeBle.sentCommands.isEmpty())
    }

    @Test
    fun decisionA_singleApSelectedSendsBssidCommandNotAll() = runTest(testDispatcher) {
        connectAndPushAps(0 to "SoloAP", seq = 3L)

        viewModel.toggleSelect(0)
        viewModel.sendStartDeauth()

        assertEquals(
            listOf(FakeBleTransport.TargetedBssidCall("start deauther", 3L, listOf("AA:BB:CC:DD:EE:00"), false)),
            fakeBle.sentTargetedBssidCommands
        )
        assertTrue(fakeBle.sentCommands.isEmpty())
    }

    @Test
    fun syncBeginAndSyncEnd_doNotMutateScanningStateOrTriggerScanToastsAndPreserveSelectedBssid() = runTest(testDispatcher) {
        connectAndPushAps(0 to "First", 1 to "TargetAP")
        viewModel.toggleSelect(1) // AA:BB:CC:DD:EE:01

        assertFalse(viewModel.scanning.value)
        assertNull(viewModel.toast.value)

        // Attack-cycle rescan / results sync uses sync_begin..sync_end
        fakeBle.emitLine("""{"t":"sync_begin"}""")
        runCurrent()
        assertFalse(viewModel.scanning.value)

        // TargetAP shifts from index 1 to index 0 without sel=1 in JSON; sync mode preserves it by BSSID
        fakeBle.emitLine("""{"t":"ap","i":0,"s":"TargetAP","b":"AA:BB:CC:DD:EE:01","c":6,"r":-52}""")
        fakeBle.emitLine("""{"t":"sync_end","n":1}""")
        runCurrent()

        assertFalse(viewModel.scanning.value)
        assertNull(viewModel.toast.value)
        assertEquals(1, viewModel.apList.value.size)
        assertEquals(setOf(0), viewModel.selected.value)

        // Advance well beyond scan watchdog timeout; no watchdog toast fires
        advanceTimeBy(45_000L)
        runCurrent()
        assertFalse(viewModel.scanning.value)
        assertNull(viewModel.toast.value)
    }

    @Test
    fun apBackingMap_deduplicatesByIndexAndReconcilesSelectionFlag() = runTest(testDispatcher) {
        fakeBle.setState(BleManager.ConnectionState.CONNECTED)
        runCurrent()

        fakeBle.emitLine("""{"t":"scan_begin"}""")
        fakeBle.emitLine("""{"t":"ap","i":1,"s":"OldName","b":"AA:BB:CC:DD:EE:01","c":1,"r":-70,"sel":1}""")
        // Duplicate index 1 arrives with updated signal and sel cleared
        fakeBle.emitLine("""{"t":"ap","i":1,"s":"NewName","b":"AA:BB:CC:DD:EE:01","c":1,"r":-48}""")
        fakeBle.emitLine("""{"t":"ap","i":2,"s":"Other","b":"AA:BB:CC:DD:EE:02","c":36,"r":-60,"sel":1}""")
        runCurrent()

        // Flush batch (75ms)
        advanceTimeBy(100L)
        runCurrent()

        assertEquals(2, viewModel.apList.value.size)
        val ap1 = viewModel.apList.value.first { it.index == 1 }
        assertEquals("NewName", ap1.ssid)
        assertEquals(-48, ap1.rssi)
        assertFalse(ap1.selected)
        assertEquals(setOf(2), viewModel.selected.value)
    }

    @Test
    fun clearLogs_clearsLocalCacheAndSyncsClearLogsOnlyWhenConnected() = runTest(testDispatcher) {
        fakeBle.setState(BleManager.ConnectionState.CONNECTED)
        runCurrent()

        fakeBle.emitLine("""{"t":"log","m":"[MGMT] Beacon A"}""")
        fakeBle.emitLine("""{"t":"log","m":"[DATA] EAPOL M1"}""")
        runCurrent()
        advanceTimeBy(100L)
        runCurrent()

        assertEquals(2, viewModel.logs.value.size)
        assertEquals(1L, viewModel.logs.value[0].seq)
        assertEquals(2L, viewModel.logs.value[1].seq)

        // Connected: clears local cache, resets seq counter, and sends clear_logs
        viewModel.clearLogs()
        assertTrue(viewModel.logs.value.isEmpty())
        assertTrue(fakeBle.sentCommands.contains("clear_logs"))
        assertEquals("已清空抓包日志并同步至开发板", viewModel.toast.value)

        // Next incoming frame starts at seq = 1 again
        fakeBle.emitLine("""{"t":"log","m":"[MGMT] Probe B"}""")
        runCurrent()
        advanceTimeBy(100L)
        runCurrent()
        assertEquals(1, viewModel.logs.value.size)
        assertEquals("001", viewModel.logs.value.single().formattedSeq)

        // Disconnected: clears local cache without sending BLE command
        fakeBle.sentCommands.clear()
        fakeBle.setState(BleManager.ConnectionState.DISCONNECTED)
        runCurrent()
        viewModel.clearLogs()
        assertTrue(viewModel.logs.value.isEmpty())
        assertTrue(fakeBle.sentCommands.isEmpty())
        assertEquals("已清空本地抓包日志", viewModel.toast.value)
    }

    @Test
    fun disconnect_preservesConfigResetSeq_whileResetConfigIncrementsIt() = runTest(testDispatcher) {
        fakeBle.setState(BleManager.ConnectionState.CONNECTED)
        runCurrent()

        // Partial cfg alone is not synced
        fakeBle.emitLine("""{"t":"cfg","delay":1500,"scan":4000,"frames":5,"ch":1,"sc":0,"led":1,"ap":1}""")
        runCurrent()
        assertFalse(viewModel.configSynced.value)
        assertFalse(viewModel.canWriteSettings.value)

        // Completing plaintext-free id frame finishes handshake sync
        fakeBle.emitLine("""{"t":"id","ssid":"LabAP","passSet":1,"passVer":2,"adminSet":0,"adminVer":0,"ble":"Deck-01"}""")
        runCurrent()
        assertTrue(viewModel.configSynced.value)
        assertTrue(viewModel.canWriteSettings.value)
        assertEquals(0L, viewModel.configResetSeq.value)

        // Unexpected disconnect clears synced flag & remote config snapshot, but does NOT bump configResetSeq
        fakeBle.setState(BleManager.ConnectionState.DISCONNECTED)
        runCurrent()
        assertFalse(viewModel.configSynced.value)
        assertFalse(viewModel.canWriteSettings.value)
        assertEquals(0L, viewModel.configResetSeq.value)

        // Explicit reset_config confirmed by cfg_ack increments configResetSeq to clear drafts
        fakeBle.setState(BleManager.ConnectionState.CONNECTED)
        runCurrent()
        viewModel.sendResetConfig()
        assertTrue(fakeBle.sentCommands.contains("reset_config"))
        fakeBle.emitLine("""{"t":"cfg_ack","key":"reset_config","ok":1,"passVer":3,"adminVer":0,"apPending":0}""")
        runCurrent()
        assertEquals(1L, viewModel.configResetSeq.value)
    }

    @Test
    fun btOffRace_disconnectBeforeAdapterOffBroadcast_latchesPendingReconnectAndTriggersOnBtOn() = runTest(testDispatcher) {
        val gateActions = mutableListOf<BleGateAction>()
        val collectJob = launch {
            viewModel.gateActions.collect { gateActions.add(it) }
        }
        try {
            fakeBle.setState(BleManager.ConnectionState.CONNECTED)
            runCurrent()

            // STATE_DISCONNECTED arrives before ACTION_STATE_CHANGED(OFF) broadcast
            fakeBle.setState(BleManager.ConnectionState.DISCONNECTED)
            runCurrent()

            viewModel.onBluetoothStateChanged(false)
            runCurrent()
            assertEquals("系统蓝牙已关闭，BLE 连接已断开", viewModel.toast.value)
            viewModel.clearToast()

            viewModel.onBluetoothStateChanged(true)
            runCurrent()
            assertEquals("系统蓝牙已开启，正在重新连接 WiFi-Deck...", viewModel.toast.value)
            assertEquals(listOf(BleGateAction.CheckAndConnect(autoTriggered = false)), gateActions)

            // Latched flag is consumed once: a second BT-ON event does not re-trigger
            viewModel.clearToast()
            viewModel.onBluetoothStateChanged(true)
            runCurrent()
            assertNull(viewModel.toast.value)
            assertEquals(1, gateActions.size)
        } finally {
            collectJob.cancel()
        }
    }

    @Test
    fun disconnectBle_clearsPendingReconnectOnBtOn_andSuppressesAutoReconnect() = runTest(testDispatcher) {
        val gateActions = mutableListOf<BleGateAction>()
        val collectJob = launch {
            viewModel.gateActions.collect { gateActions.add(it) }
        }
        try {
            // Case 1: BT off latched pendingReconnectOnBtOn, then user calls disconnectBle()
            fakeBle.setState(BleManager.ConnectionState.CONNECTED)
            runCurrent()
            fakeBle.setState(BleManager.ConnectionState.DISCONNECTED)
            runCurrent()

            viewModel.onBluetoothStateChanged(false)
            runCurrent()
            assertEquals("系统蓝牙已关闭，BLE 连接已断开", viewModel.toast.value)
            viewModel.clearToast()

            viewModel.disconnectBle()
            runCurrent()

            viewModel.onBluetoothStateChanged(true)
            runCurrent()
            assertNull(viewModel.toast.value)
            assertTrue(gateActions.isEmpty())

            // Case 2: User calls disconnectBle() before BT turns off -> no latch set
            fakeBle.setState(BleManager.ConnectionState.CONNECTED)
            runCurrent()
            viewModel.disconnectBle()
            runCurrent()
            viewModel.onBluetoothStateChanged(false)
            runCurrent()
            assertNull(viewModel.toast.value)
            viewModel.onBluetoothStateChanged(true)
            runCurrent()
            assertNull(viewModel.toast.value)
            assertTrue(gateActions.isEmpty())
        } finally {
            collectJob.cancel()
        }
    }

    @Test
    fun scanWatchdog_usesScanTimePlus10sHeadroom_andResetsOnScanBeginAndApFrames() = runTest(testDispatcher) {
        fakeBle.setState(BleManager.ConnectionState.CONNECTED)
        runCurrent()

        // Configure scanTimeMs = 16_000ms -> watchdog timeout = max(24_000, 16_000 + 10_000) = 26_000ms
        fakeBle.emitLine("""{"t":"cfg","delay":1000,"scan":16000,"frames":4,"ch":1,"sc":0,"led":1,"ap":1}""")
        runCurrent()

        viewModel.sendScan()
        runCurrent()
        assertTrue(viewModel.scanning.value)

        // At 24_000ms (at floor, within 26s headroom), scan is still active; SCAN_BEGIN resets watchdog
        advanceTimeBy(24_000L)
        runCurrent()
        assertTrue(viewModel.scanning.value)
        assertNull(viewModel.toast.value)

        fakeBle.emitLine("""{"t":"scan_begin"}""")
        runCurrent()

        // Advance 25_000ms (total 49_000ms, well past initial 26s deadline): still active, then AP frame resets again
        advanceTimeBy(25_000L)
        runCurrent()
        assertTrue(viewModel.scanning.value)
        assertNull(viewModel.toast.value)

        fakeBle.emitLine("""{"t":"ap","i":0,"s":"StreamAP1","b":"AA:BB:CC:DD:EE:01","c":6,"r":-50}""")
        runCurrent()

        // Advance 25_000ms after first AP: still active, second AP resets watchdog again
        advanceTimeBy(25_000L)
        runCurrent()
        assertTrue(viewModel.scanning.value)
        assertNull(viewModel.toast.value)

        fakeBle.emitLine("""{"t":"ap","i":1,"s":"StreamAP2","b":"AA:BB:CC:DD:EE:02","c":36,"r":-60}""")
        runCurrent()

        // Just before 26_000ms headroom expires: still scanning
        advanceTimeBy(25_999L)
        runCurrent()
        assertTrue(viewModel.scanning.value)
        assertNull(viewModel.toast.value)

        // Crossing 26_000ms without scan_end triggers timeout and flushes buffered APs
        advanceTimeBy(2L)
        runCurrent()
        assertFalse(viewModel.scanning.value)
        assertEquals("扫描超时，未收到开发板返回", viewModel.toast.value)
        assertEquals(2, viewModel.apList.value.size)
    }

    @Test
    fun missingStatusHeartbeat_doesNotDropConnection() = runTest(testDispatcher) {
        fakeBle.setState(BleManager.ConnectionState.CONNECTED)
        runCurrent()
        fakeBle.emitLine("""{"t":"cfg","delay":1500,"scan":4000,"frames":5,"ch":1,"sc":0,"led":1,"ap":1}""")
        fakeBle.emitLine("""{"t":"id","ssid":"LabAP","passSet":1,"passVer":1,"adminSet":0,"adminVer":0,"ble":"Deck-01"}""")
        runCurrent()
        assertTrue(viewModel.configSynced.value)

        // Advance 2 minutes with zero {"t":"st",...} heartbeat frames
        advanceTimeBy(120_000L)
        runCurrent()

        assertEquals(BleManager.ConnectionState.CONNECTED, viewModel.connectionState.value)
        assertEquals(0, fakeBle.disconnectCalls)
        assertNull(viewModel.toast.value)
        assertTrue(viewModel.configSynced.value)
    }

    private class DummyOtherViewModel : ViewModel()

    @Test
    fun factory_injectsCustomBleTransportAndPropagatesReconnectState() = runTest(testDispatcher) {
        val customTransport = FakeBleTransport()
        val factory: ViewModelProvider.Factory = MainViewModel.Factory(customTransport)
        val localStore = ViewModelStore()
        try {
            val vm = ViewModelProvider(localStore, factory)[MainViewModel::class.java]
            val reconnecting = ReconnectUiState(phase = ReconnectPhase.RECONNECTING_SCAN, attempt = 2, maxAttempts = 5)
            customTransport.setReconnectUiState(reconnecting)
            runCurrent()
            assertEquals(reconnecting, vm.reconnectState.value)

            var threw = false
            try {
                factory.create(DummyOtherViewModel::class.java)
            } catch (_: IllegalArgumentException) {
                threw = true
            }
            assertTrue(threw)
        } finally {
            localStore.clear()
        }
    }

    @Test
    fun retryOrConnectBle_prefersTransportRetryReconnectBeforeGateCheck() = runTest(testDispatcher) {
        val gateActions = mutableListOf<BleGateAction>()
        val collectJob = launch {
            viewModel.gateActions.collect { gateActions.add(it) }
        }
        try {
            viewModel.showBleGatePrompt(BleGatePrompt.BluetoothDisabled)
            fakeBle.retryReconnectResult = true
            viewModel.retryOrConnectBle()
            runCurrent()

            assertEquals(1, fakeBle.retryReconnectCalls)
            assertNull(viewModel.bleGatePrompt.value)
            assertTrue(gateActions.isEmpty())

            fakeBle.retryReconnectResult = false
            viewModel.retryOrConnectBle()
            runCurrent()

            assertEquals(2, fakeBle.retryReconnectCalls)
            assertEquals(listOf(BleGateAction.CheckAndConnect(autoTriggered = false)), gateActions)
        } finally {
            collectJob.cancel()
        }
    }

    @Test
    fun statusMessage_parsesAllFieldsAndUpdatesDerivedFlows() = runTest(testDispatcher) {
        fakeBle.setState(BleManager.ConnectionState.CONNECTED)
        runCurrent()

        fakeBle.emitLine(
            """{"t":"st","atk":1,"dis":0,"bcn":1,"prb":0,"jam":0,"snf":0,"snfOn":1,"sMode":4,"hop":1,"ch":149,"ok":128,"fail":3,"rem":12}"""
        )
        runCurrent()

        val st = viewModel.status.value
        assertTrue(st.attackEnabled)
        assertFalse(st.disassocEnabled)
        assertTrue(st.beaconFlood)
        assertTrue(st.sniffing)
        assertEquals(4, st.sniffMode)
        assertTrue(st.hopping)
        assertEquals(149, st.channel)
        assertEquals(128L, st.txOk)
        assertEquals(3L, st.txFail)
        assertEquals(12, st.timedRemainingSec)
        assertTrue(viewModel.isAttacking.value)
        assertTrue(viewModel.isSniffing.value)
    }

    @Test
    fun scanListState_filtersByBandAndSanitizedQueryAndSortsCorrectly() = runTest(testDispatcher) {
        fakeBle.setState(BleManager.ConnectionState.CONNECTED)
        runCurrent()
        fakeBle.emitLine("""{"t":"scan_begin"}""")
        fakeBle.emitLine("""{"t":"ap","i":0,"s":"Home24","b":"AA:BB:CC:00:00:01","c":11,"r":-70}""")
        fakeBle.emitLine("""{"t":"ap","i":1,"s":"Office5G","b":"AA:BB:CC:00:00:02","c":36,"r":-55}""")
        fakeBle.emitLine("""{"t":"ap","i":2,"s":"Cafe24","b":"AA:BB:CC:00:00:03","c":1,"r":-45}""")
        fakeBle.emitLine("""{"t":"scan_end","n":3}""")
        runCurrent()

        assertEquals(3, viewModel.scanListState.value.totalCount)
        assertEquals(2, viewModel.scanListState.value.count24G)
        assertEquals(1, viewModel.scanListState.value.count5G)
        // Default sort RSSI descending: Cafe24(-45), Office5G(-55), Home24(-70)
        assertEquals(listOf(2, 1, 0), viewModel.scanListState.value.filteredAps.map { it.index })

        viewModel.setSortMode(SortMode.CHANNEL)
        runCurrent()
        assertEquals(listOf(2, 0, 1), viewModel.scanListState.value.filteredAps.map { it.index })

        viewModel.setBandFilter(BandFilter.G5)
        runCurrent()
        assertEquals(listOf(1), viewModel.scanListState.value.filteredAps.map { it.index })

        viewModel.selectAll()
        assertEquals(setOf(1), viewModel.selected.value)

        viewModel.setBandFilter(BandFilter.ALL)
        viewModel.setSearchQuery("cafe\r\n")
        runCurrent()
        assertEquals("cafe", viewModel.searchQuery.value)
        assertEquals(listOf(2), viewModel.scanListState.value.filteredAps.map { it.index })
    }

    @Test
    fun logRingBuffer_capsAt500EntriesAndErrorLogAbortsPendingConfigSave() = runTest(testDispatcher) {
        fakeBle.setState(BleManager.ConnectionState.CONNECTED)
        runCurrent()

        for (i in 1..505) {
            fakeBle.emitLine("""{"t":"log","m":"[MGMT] Beacon #$i"}""")
            if (i % 64 == 0) runCurrent()
        }
        runCurrent()
        advanceTimeBy(100L)
        runCurrent()

        assertEquals(500, viewModel.logs.value.size)
        assertEquals("Beacon #6", viewModel.logs.value.first().displayText)
        assertEquals("Beacon #505", viewModel.logs.value.last().displayText)

        // Start an identity save, then simulate firmware [ERROR] log aborting savingConfig
        viewModel.sendSetBleName("DeckPro")
        assertTrue(viewModel.savingConfig.value)

        fakeBle.emitLine("""{"t":"log","m":"[ERROR] Invalid setting"}""")
        runCurrent()
        assertFalse(viewModel.savingConfig.value)
        assertEquals("[ERROR] Invalid setting", viewModel.toast.value)
    }

    @Test
    fun identityConfigSave_validatesUtf8BoundsProbesInfoAt1500msAndTimesOutAt3300ms() = runTest(testDispatcher) {
        fakeBle.setState(BleManager.ConnectionState.CONNECTED)
        runCurrent()

        // 9 Chinese chars = 27 UTF-8 bytes (> 26B limit) -> rejected locally
        viewModel.sendSetBleName("一二三四五六七八九")
        assertEquals("BLE 蓝牙名称长度需为 1~26 字节", viewModel.toast.value)
        assertTrue(fakeBle.sentCommands.isEmpty())

        // Short WPA2 password (< 8B) -> rejected locally
        viewModel.sendSetApPass("1234567")
        assertEquals("WPA2 热点密码长度需为 8~63 字符/字节", viewModel.toast.value)
        assertTrue(fakeBle.sentCommands.isEmpty())

        // Valid SSID update triggers auto "info" probe at 1500ms and times out cleanly at 3300ms if unconfirmed
        viewModel.clearToast()
        viewModel.sendSetApSsid("LabDeck")
        assertTrue(viewModel.savingConfig.value)
        assertEquals(listOf("set ap_ssid LabDeck"), fakeBle.sentCommands)

        advanceTimeBy(1_500L)
        runCurrent()
        assertTrue(fakeBle.sentCommands.contains("info"))
        assertTrue(viewModel.savingConfig.value)

        advanceTimeBy(1_800L)
        runCurrent()
        assertFalse(viewModel.savingConfig.value)
        assertEquals("热点名称保存超时，请刷新核对", viewModel.toast.value)
    }

    @Test
    fun debouncedSettings_gateOnConfigSyncAndEnforcePerKey350msDebounce() = runTest(testDispatcher) {
        fakeBle.setState(BleManager.ConnectionState.CONNECTED)
        runCurrent()

        // Blocked before cfg + id sync completes
        viewModel.sendLedToggle(false)
        assertEquals("正在同步设备配置，请稍候", viewModel.toast.value)
        assertTrue(fakeBle.sentCommands.isEmpty())

        fakeBle.emitLine("""{"t":"cfg","delay":2000,"scan":5000,"frames":3,"ch":1,"sc":0,"led":1,"ap":1}""")
        fakeBle.emitLine("""{"t":"id","ssid":"WiFi-Deck","passSet":1,"passVer":1,"adminSet":0,"adminVer":0,"ble":"WiFi-Deck"}""")
        runCurrent()
        assertTrue(viewModel.canWriteSettings.value)

        viewModel.sendLedToggle(false)
        // Immediate duplicate key within 350ms is debounced; different key goes through
        viewModel.sendLedToggle(true)
        viewModel.sendSetFrames(5)
        assertEquals(listOf("set led off", "set num_frames 5"), fakeBle.sentCommands)
    }

    @Test
    fun confirmBleGatePrompt_dispatchesExpectedActionsAndSetChannelGuardsActiveSoftAp() = runTest(testDispatcher) {
        val gateActions = mutableListOf<BleGateAction>()
        val collectJob = launch {
            viewModel.gateActions.collect { gateActions.add(it) }
        }
        try {
            viewModel.showBleGatePrompt(BleGatePrompt.PermissionRationale(isAndroid12Plus = true))
            viewModel.confirmBleGatePrompt()
            viewModel.showBleGatePrompt(BleGatePrompt.PermissionPermanentlyDenied(isAndroid12Plus = true))
            viewModel.confirmBleGatePrompt()
            viewModel.showBleGatePrompt(BleGatePrompt.BluetoothDisabled)
            viewModel.confirmBleGatePrompt()
            viewModel.showBleGatePrompt(BleGatePrompt.LocationDisabled)
            viewModel.confirmBleGatePrompt()
            runCurrent()

            assertEquals(
                listOf(
                    BleGateAction.LaunchPermissionRequest,
                    BleGateAction.LaunchAppSettings,
                    BleGateAction.LaunchEnableBluetooth,
                    BleGateAction.LaunchLocationSettings
                ),
                gateActions
            )

            // SoftAP active + not sniffing blocks channel lock; sniffing=true allows channel lock
            fakeBle.setState(BleManager.ConnectionState.CONNECTED)
            fakeBle.emitLine("""{"t":"cfg","delay":2000,"scan":5000,"frames":3,"ch":1,"sc":0,"led":1,"ap":1}""")
            fakeBle.emitLine("""{"t":"st","atk":0,"dis":0,"bcn":0,"prb":0,"jam":0,"snf":0,"snfOn":0,"sMode":6,"hop":0,"ch":1,"ok":0,"fail":0,"rem":0}""")
            runCurrent()

            viewModel.sendSetChannel(36)
            assertEquals("热点开启中不可直接锁频，请先开启抓包或关闭热点", viewModel.toast.value)
            assertFalse(fakeBle.sentCommands.contains("set ch 36"))

            viewModel.clearToast()
            fakeBle.emitLine("""{"t":"st","atk":0,"dis":0,"bcn":0,"prb":0,"jam":0,"snf":0,"snfOn":1,"sMode":0,"hop":0,"ch":1,"ok":0,"fail":0,"rem":0}""")
            runCurrent()
            viewModel.sendSetChannel(36)
            assertTrue(fakeBle.sentCommands.contains("set ch 36"))
            // A-06: must not claim channel locked prematurely on local enqueue before firmware st confirms
            assertNull(viewModel.toast.value)
        } finally {
            collectJob.cancel()
        }
    }

    @Test
    fun configMessage_parsesFirmwareVersionAndResetsOnDisconnect() = runTest(testDispatcher) {
        fakeBle.setState(BleManager.ConnectionState.CONNECTED)
        runCurrent()

        assertEquals("", viewModel.config.value.firmwareVersion)

        fakeBle.emitLine(
            """{"t":"cfg","delay":2000,"scan":5000,"frames":3,"ch":1,"sc":0,"led":1,"ap":1,"ver":"2.2.0"}"""
        )
        runCurrent()
        assertEquals("2.2.0", viewModel.config.value.firmwareVersion)

        // Legacy cfg frame without "ver" preserves already known firmwareVersion during active session
        fakeBle.emitLine(
            """{"t":"cfg","delay":1000,"scan":5000,"frames":5,"ch":1,"sc":0,"led":1,"ap":1}"""
        )
        runCurrent()
        assertEquals("2.2.0", viewModel.config.value.firmwareVersion)
        assertEquals(5, viewModel.config.value.numSendFrames)

        // Disconnect resets remote DeviceConfig snapshot cleanly
        fakeBle.setState(BleManager.ConnectionState.DISCONNECTED)
        runCurrent()
        assertEquals("", viewModel.config.value.firmwareVersion)
    }

    @Test
    fun apToggle_optimisticallyUpdatesSwitchAndReconcilesFromStatusHeartbeat() = runTest(testDispatcher) {
        fakeBle.setState(BleManager.ConnectionState.CONNECTED)
        fakeBle.emitLine("""{"t":"cfg","delay":2000,"scan":5000,"frames":3,"ch":1,"sc":0,"led":1,"ap":1,"ver":"2.2.0"}""")
        fakeBle.emitLine("""{"t":"id","ssid":"WiFi-Deck","passSet":1,"passVer":1,"adminSet":0,"adminVer":0,"ble":"WiFi-Deck"}""")
        runCurrent()
        assertTrue(viewModel.config.value.apEnabled)

        // Optimistic toggle off sends "ap off" and flips apEnabled immediately
        viewModel.sendApToggle(false)
        assertEquals(listOf("ap off"), fakeBle.sentCommands)
        assertFalse(viewModel.config.value.apEnabled)

        // Even if cfg frame was missed during RF switch, 1s st frame with "ap":0/1 reconciles apEnabled
        fakeBle.emitLine(
            """{"t":"st","atk":0,"dis":0,"bcn":0,"prb":0,"jam":0,"snf":0,"snfOn":0,"sMode":6,"hop":0,"ch":1,"ok":0,"fail":0,"rem":0,"ap":1}"""
        )
        runCurrent()
        assertTrue(viewModel.config.value.apEnabled)

        fakeBle.emitLine(
            """{"t":"st","atk":0,"dis":0,"bcn":0,"prb":0,"jam":0,"snf":0,"snfOn":1,"sMode":0,"hop":1,"ch":6,"ok":0,"fail":0,"rem":0,"ap":0}"""
        )
        runCurrent()
        assertFalse(viewModel.config.value.apEnabled)
    }

    @Test
    fun initialSyncProbe_reRequestsMissingInfoAndResultsAt1200ms_unlessAlreadySyncedOrScanning() = runTest(testDispatcher) {
        // Case 1: Neither cfg/id nor sync_begin/sync_end arrived within 1200ms -> probes both "info" and "results"
        fakeBle.setState(BleManager.ConnectionState.CONNECTED)
        runCurrent()
        advanceTimeBy(1_200L)
        runCurrent()
        assertEquals(listOf("info", "results"), fakeBle.sentCommands)

        // Case 2: Reconnect where cfg+id+sync_end arrive before 1200ms -> zero redundant probes
        fakeBle.sentCommands.clear()
        fakeBle.setState(BleManager.ConnectionState.DISCONNECTED)
        runCurrent()
        fakeBle.setState(BleManager.ConnectionState.CONNECTED)
        runCurrent()
        fakeBle.emitLine("""{"t":"cfg","delay":2000,"scan":5000,"frames":3,"ch":1,"sc":0,"led":1,"ap":0,"ver":"2.2.0"}""")
        fakeBle.emitLine("""{"t":"id","ssid":"WiFi-Deck","passSet":1,"passVer":1,"adminSet":0,"adminVer":0,"ble":"WiFi-Deck"}""")
        fakeBle.emitLine("""{"t":"sync_begin","seq":1}""")
        fakeBle.emitLine("""{"t":"sync_end","n":0,"seq":1,"st":"completed"}""")
        runCurrent()
        advanceTimeBy(1_500L)
        runCurrent()
        assertTrue(fakeBle.sentCommands.isEmpty())

        // Case 3: User starts active scan right after connect -> 1200ms probe must NOT inject "results" mid-scan
        fakeBle.sentCommands.clear()
        fakeBle.setState(BleManager.ConnectionState.DISCONNECTED)
        runCurrent()
        fakeBle.setState(BleManager.ConnectionState.CONNECTED)
        runCurrent()
        fakeBle.emitLine("""{"t":"cfg","delay":2000,"scan":5000,"frames":3,"ch":1,"sc":0,"led":1,"ap":0,"ver":"2.2.0"}""")
        fakeBle.emitLine("""{"t":"id","ssid":"WiFi-Deck","passSet":1,"passVer":1,"adminSet":0,"adminVer":0,"ble":"WiFi-Deck"}""")
        runCurrent()
        viewModel.sendScan()
        runCurrent()
        assertEquals(listOf("scan"), fakeBle.sentCommands)
        advanceTimeBy(1_500L)
        runCurrent()
        assertEquals(listOf("scan"), fakeBle.sentCommands)
    }

    @Test
    fun segmentedDualBandScan_streamsAcross12SecondsWithLowScanTimeConfigWithoutWatchdogFalsePositive() = runTest(testDispatcher) {
        fakeBle.setState(BleManager.ConnectionState.CONNECTED)
        runCurrent()
        // Even with user-configured minimum scanTimeMs = 500ms, 15s floor covers ~10-12s segmented 2.4G/5G scan
        fakeBle.emitLine("""{"t":"cfg","delay":2000,"scan":500,"frames":3,"ch":1,"sc":0,"led":1,"ap":0,"ver":"2.2.0"}""")
        fakeBle.emitLine("""{"t":"id","ssid":"WiFi-Deck","passSet":1,"passVer":1,"adminSet":0,"adminVer":0,"ble":"WiFi-Deck"}""")
        runCurrent()

        viewModel.sendScan()
        runCurrent()
        fakeBle.emitLine("""{"t":"scan_begin"}""")
        runCurrent()
        assertTrue(viewModel.scanning.value)

        // Simulate 16 segmented 2.4G + 5G batches taking 11.5 seconds before first AP result push
        advanceTimeBy(11_500L)
        runCurrent()
        assertTrue(viewModel.scanning.value)
        assertNull(viewModel.toast.value)

        fakeBle.emitLine("""{"t":"ap","i":0,"s":"Stealth2G","b":"AA:BB:CC:00:00:01","c":6,"r":-48}""")
        fakeBle.emitLine("""{"t":"ap","i":1,"s":"Stealth5G","b":"AA:BB:CC:00:00:02","c":149,"r":-54}""")
        fakeBle.emitLine("""{"t":"scan_end","n":2}""")
        runCurrent()

        assertFalse(viewModel.scanning.value)
        assertEquals("扫描完成: 2 个网络", viewModel.toast.value)
        assertEquals(1, viewModel.scanListState.value.count24G)
        assertEquals(1, viewModel.scanListState.value.count5G)
    }

    @Test
    fun reconnectDuring5GHzSniffing_restoresSniffingHoppingChannelAndStealthApStateImmediately() = runTest(testDispatcher) {
        fakeBle.setState(BleManager.ConnectionState.CONNECTED)
        runCurrent()

        // Simulate immediate 'info' response pushing cfg + id + critical st on reconnect during 5GHz hopping sniff
        fakeBle.emitLine("""{"t":"cfg","delay":2000,"scan":5000,"frames":3,"ch":1,"sc":0,"led":1,"ap":0,"ver":"2.2.0"}""")
        fakeBle.emitLine("""{"t":"id","ssid":"WiFi-Deck","passSet":1,"passVer":1,"adminSet":0,"adminVer":0,"ble":"WiFi-Deck"}""")
        fakeBle.emitLine(
            """{"t":"st","atk":0,"dis":0,"bcn":0,"prb":0,"jam":0,"snf":1,"snfOn":1,"sMode":3,"hop":1,"ch":157,"ok":9,"fail":0,"rem":0,"ap":0}"""
        )
        runCurrent()

        assertTrue(viewModel.configSynced.value)
        assertFalse(viewModel.config.value.apEnabled)
        assertTrue(viewModel.isSniffing.value)
        assertTrue(viewModel.isAttacking.value)
        assertTrue(viewModel.status.value.deauthSniff)
        assertTrue(viewModel.status.value.hopping)
        assertEquals(157, viewModel.status.value.channel)
        assertEquals(3, viewModel.status.value.sniffMode)
    }

    @Test
    fun a02_sendStopAll_preservesUnconfirmedStateUntilExplicitDeviceStopReceipt() = runTest(testDispatcher) {
        fakeBle.setState(BleManager.ConnectionState.CONNECTED)
        runCurrent()

        // 1) Local enqueue MUST NOT claim stop completed
        viewModel.sendStopAll()
        runCurrent()
        assertEquals(1, fakeBle.emergencyStopCount)
        assertEquals(StopConfirmationStatus.PENDING_UNCONFIRMED, viewModel.stopConfirmationState.value.status)
        assertTrue(viewModel.stopConfirmationState.value.isUnconfirmed)
        assertEquals("停止指令已提交，结果未确认", viewModel.toast.value)

        // 2) GATT write callback alone confirms transport write, NOT device-side RF stop
        fakeBle.emitWriteOutcome(CommandWriteOutcome.AckConfirmed("stop", urgent = true, sessionId = fakeBle.sessionId, requestId = 1))
        runCurrent()
        assertEquals(StopConfirmationStatus.PENDING_UNCONFIRMED, viewModel.stopConfirmationState.value.status)
        assertTrue(viewModel.stopConfirmationState.value.isUnconfirmed)

        // 3) GATT 90ms timeout moves stop confirmation state to UNCONFIRMED_UNKNOWN
        fakeBle.emitWriteOutcome(CommandWriteOutcome.AckTimeoutUnconfirmed("stop", urgent = true, timeoutMs = 90L, sessionId = fakeBle.sessionId, requestId = 1))
        runCurrent()
        assertEquals(StopConfirmationStatus.UNCONFIRMED_UNKNOWN, viewModel.stopConfirmationState.value.status)
        assertTrue(viewModel.stopConfirmationState.value.isUnconfirmed)

        // 4) Reserved device-side stop receipt hook confirms stop explicitly
        fakeBle.emitLine("""{"t":"stop_ack","rid":1,"epoch":7,"locked":1,"active":0}""")
        runCurrent()
        assertEquals(StopConfirmationStatus.CONFIRMED_BY_DEVICE, viewModel.stopConfirmationState.value.status)
        assertFalse(viewModel.stopConfirmationState.value.isUnconfirmed)
        assertEquals(7L, viewModel.stopConfirmationState.value.deviceStopEpoch)
        assertEquals("设备已确认停止", viewModel.toast.value)

        // 5) Disconnect while pending unconfirmed marks result unknown
        viewModel.sendStopAll()
        runCurrent()
        assertEquals(StopConfirmationStatus.PENDING_UNCONFIRMED, viewModel.stopConfirmationState.value.status)
        fakeBle.setState(BleManager.ConnectionState.DISCONNECTED)
        runCurrent()
        assertEquals(StopConfirmationStatus.UNCONFIRMED_UNKNOWN, viewModel.stopConfirmationState.value.status)
    }

    @Test
    fun wd05_redactedErrorForwardedToToast_neverExposesCredentialSentinel() = runTest(testDispatcher) {
        val sentinel = "SYNTH_CRED_VM_Q2W8"
        fakeBle.setState(BleManager.ConnectionState.CONNECTED)
        runCurrent()

        val redacted = io.github.xiangwen.wifideck.data.BleCommandCodec.redactForDiagnostics("set ap_pass $sentinel")
        fakeBle.emitError("BLE 写入失败 (code=133)，指令未能发出: $redacted")
        runCurrent()

        val toastMsg = viewModel.toast.value ?: ""
        assertTrue(toastMsg.contains("set ap_pass"))
        assertTrue(toastMsg.contains("code=133"))
        assertFalse(toastMsg.contains(sentinel))
    }

    @Test
    fun a02_phase2_stopAckReceiptConfirmsStopAndUnlockClearsLatch() = runTest(testDispatcher) {
        fakeBle.setState(BleManager.ConnectionState.CONNECTED)
        runCurrent()

        // Device is actively running Deauth at stopEpoch = 2
        fakeBle.emitLine(
            """{"t":"st","atk":1,"dis":0,"bcn":0,"prb":0,"jam":0,"snf":0,"snfOn":0,"sMode":6,"hop":0,"ch":6,"ok":12,"fail":0,"rem":0,"ap":1,"se":2,"lk":0}"""
        )
        runCurrent()
        assertTrue(viewModel.isAttacking.value)
        assertEquals(2L, viewModel.status.value.stopEpoch)
        assertFalse(viewModel.status.value.stopLatched)

        // User triggers emergency stop -> sends "stop #1" and stays unconfirmed until device stop_ack arrives
        viewModel.sendStopAll()
        runCurrent()
        assertEquals(listOf("stop #1"), fakeBle.sentCommands)
        assertEquals(StopConfirmationStatus.PENDING_UNCONFIRMED, viewModel.stopConfirmationState.value.status)

        // Device emits matching stop_ack frame -> confirms stop, updates stopEpoch=3 & stopLatched=true
        fakeBle.emitLine("""{"t":"stop_ack","rid":1,"epoch":3,"locked":1,"active":0}""")
        runCurrent()
        assertEquals(StopConfirmationStatus.CONFIRMED_BY_DEVICE, viewModel.stopConfirmationState.value.status)
        assertEquals(3L, viewModel.stopConfirmationState.value.deviceStopEpoch)
        assertFalse(viewModel.isAttacking.value)
        assertTrue(viewModel.status.value.stopLatched)
        assertEquals(3L, viewModel.status.value.stopEpoch)

        // Advancing past 2s watchdog must NOT overwrite confirmed status
        advanceTimeBy(3_000L)
        runCurrent()
        assertEquals(StopConfirmationStatus.CONFIRMED_BY_DEVICE, viewModel.stopConfirmationState.value.status)

        // Explicit unlock sends "unlock 3"; subsequent heartbeat with lk=0 clears latch and banner
        fakeBle.sentCommands.clear()
        viewModel.sendUnlockStop()
        runCurrent()
        assertEquals(listOf("unlock 3"), fakeBle.sentCommands)

        fakeBle.emitLine(
            """{"t":"st","atk":0,"dis":0,"bcn":0,"prb":0,"jam":0,"snf":0,"snfOn":0,"sMode":6,"hop":0,"ch":1,"ok":12,"fail":0,"rem":0,"ap":1,"se":3,"lk":0}"""
        )
        runCurrent()
        assertFalse(viewModel.status.value.stopLatched)
        assertEquals(StopConfirmationStatus.IDLE, viewModel.stopConfirmationState.value.status)
    }

    @Test
    fun v301_k1_rejectsIncompleteContradictoryAndForeignStopAcks() = runTest(testDispatcher) {
        fakeBle.setState(BleManager.ConnectionState.CONNECTED)
        runCurrent()
        viewModel.sendStopAll()
        val valid = """{"t":"stop_ack","rid":1,"epoch":2,"locked":1,"active":0}"""
        val invalid = listOf(
            """{"t":"stop_ack","rid":1}""",
            """{"t":"stop_ack","rid":1,"epoch":2,"active":0}""",
            """{"t":"stop_ack","rid":1,"epoch":2,"locked":1}""",
            """{"t":"stop_ack","rid":1,"epoch":2,"locked":1,"active":"0"}""",
            """{"t":"stop_ack","rid":1,"epoch":2,"locked":0,"active":0}""",
            """{"t":"stop_ack","rid":1,"epoch":2,"locked":1,"active":1}""",
            """{"t":"stop_ack","rid":1,"epoch":0,"locked":1,"active":0}""",
            """{"t":"stop_ack","rid":1,"epoch":4294967296,"locked":1,"active":0}""",
            """{"t":"stop_ack","rid":0,"epoch":2,"locked":1,"active":0}""",
            """{"t":"stop_ack","rid":1,"epoch":2,"locked":1,"active":0,"command":"other"}"""
        )
        fakeBle.emitLine(valid, session = 0L)
        for (line in invalid) {
            fakeBle.emitLine(line)
            runCurrent()
            assertTrue(viewModel.stopConfirmationState.value.isUnconfirmed)
            assertEquals(0L, viewModel.status.value.stopEpoch)
            assertFalse(viewModel.status.value.stopLatched)
        }
        fakeBle.emitLine(valid)
        runCurrent()
        assertEquals(StopConfirmationStatus.CONFIRMED_BY_DEVICE, viewModel.status.value.stopConfirmation.status)
        assertTrue(viewModel.status.value.stopLatched)
    }

    @Test
    fun v301_k3_oldAckCannotClearNewBusyHeartbeat() = runTest(testDispatcher) {
        fakeBle.setState(BleManager.ConnectionState.CONNECTED)
        runCurrent()
        viewModel.sendStopAll()
        fakeBle.emitLine("""{"t":"st","atk":1,"dis":0,"bcn":0,"prb":0,"jam":0,"snf":0,"snfOn":0,"sMode":6,"hop":0,"ch":6,"ok":12,"fail":0,"rem":0,"ap":1,"se":3,"lk":0}""")
        runCurrent()
        val busy = viewModel.status.value
        assertTrue(busy.isBusy)
        fakeBle.emitLine("""{"t":"stop_ack","rid":2,"epoch":2,"locked":1,"active":0}""")
        fakeBle.emitLine("""{"t":"stop_ack","rid":1,"epoch":2,"locked":1,"active":0}""")
        fakeBle.emitLine("""{"t":"stop_ack","rid":1,"epoch":3,"locked":1,"active":0}""")
        fakeBle.emitLine("""{"t":"st","atk":0,"dis":0,"bcn":0,"prb":0,"jam":0,"snf":0,"snfOn":0,"sMode":6,"hop":0,"ch":6,"ok":12,"fail":0,"rem":0,"ap":1,"se":1,"lk":1}""")
        runCurrent()
        assertTrue(viewModel.status.value.isBusy)
        assertFalse(viewModel.status.value.stopLatched)
        assertEquals(3L, viewModel.status.value.stopEpoch)
        assertTrue(viewModel.stopConfirmationState.value.isUnconfirmed)
    }

    @Test
    fun v306_k2_lateWriteResultsNeverOverrideDeviceReceipt() = runTest(testDispatcher) {
        fakeBle.setState(BleManager.ConnectionState.CONNECTED)
        runCurrent()
        viewModel.sendStopAll()
        fakeBle.emitWriteOutcome(CommandWriteOutcome.Failed("stop", true, "stale", sessionId = 0, requestId = 1))
        fakeBle.emitWriteOutcome(CommandWriteOutcome.Failed("stop", true, "other", sessionId = 1, requestId = 2))
        runCurrent()
        assertEquals(StopConfirmationStatus.PENDING_UNCONFIRMED, viewModel.stopConfirmationState.value.status)
        fakeBle.emitLine("""{"t":"stop_ack","rid":1,"epoch":7,"locked":1,"active":0}""")
        runCurrent()
        val confirmed = viewModel.stopConfirmationState.value
        assertEquals(StopConfirmationStatus.CONFIRMED_BY_DEVICE, confirmed.status)
        fakeBle.emitWriteOutcome(CommandWriteOutcome.AckTimeoutUnconfirmed("stop", true, 1200, 1, 1))
        fakeBle.emitWriteOutcome(CommandWriteOutcome.Failed("stop", true, "late", sessionId = 1, requestId = 1))
        runCurrent()
        assertEquals(confirmed, viewModel.stopConfirmationState.value)
        assertEquals(4L, viewModel.ignoredStopWriteOutcomes)
    }

    @Test
    fun v301_queuedOldSessionRejectedAndLegacyHeartbeatAllowsAck() = runTest(testDispatcher) {
        fakeBle.setState(BleManager.ConnectionState.CONNECTED)
        runCurrent()
        viewModel.sendStopAll()
        val ack = """{"t":"stop_ack","rid":1,"epoch":4,"locked":1,"active":0}"""
        fakeBle.emitLine(ack)
        fakeBle.sessionId++
        runCurrent()
        assertTrue(viewModel.stopConfirmationState.value.isUnconfirmed)
        fakeBle.emitLine(ack)
        runCurrent()
        assertTrue(viewModel.stopConfirmationState.value.isUnconfirmed)
        viewModel.sendStopAll()
        val heartbeat = """{"t":"st","atk":0,"dis":0,"bcn":0,"prb":0,"jam":0,"snf":0,"snfOn":0,"sMode":6,"hop":0,"ch":1,"ok":5,"fail":0,"rem":0,"ap":1,"se":4,"lk":1}"""
        fakeBle.emitLine(heartbeat)
        runCurrent()
        assertTrue(viewModel.stopConfirmationState.value.isUnconfirmed)
        fakeBle.emitLine("""{"t":"stop_ack","rid":2,"epoch":4,"locked":1,"active":0}""")
        runCurrent()
        assertEquals(StopConfirmationStatus.CONFIRMED_BY_DEVICE, viewModel.stopConfirmationState.value.status)
    }

    @Test
    fun v301_scanHeartbeatBeforeAckDoesNotVetoReceipt() = runTest(testDispatcher) {
        fakeBle.setState(BleManager.ConnectionState.CONNECTED)
        runCurrent()
        fakeBle.emitLine("""{"t":"scan_begin","seq":1}""")
        runCurrent()
        assertTrue(viewModel.scanning.value)
        viewModel.sendStopAll()
        fakeBle.emitLine("""{"t":"st","atk":0,"dis":0,"bcn":0,"prb":0,"jam":0,"snf":0,"snfOn":0,"sMode":6,"hop":0,"ch":1,"ok":0,"fail":0,"rem":0,"se":1,"lk":1,"active":0}""")
        runCurrent()
        assertTrue(viewModel.stopConfirmationState.value.isUnconfirmed)
        fakeBle.emitLine("""{"t":"stop_ack","rid":1,"epoch":1,"locked":1,"active":0}""")
        runCurrent()
        assertEquals(StopConfirmationStatus.CONFIRMED_BY_DEVICE, viewModel.stopConfirmationState.value.status)
        assertFalse(viewModel.scanning.value)
    }

    @Test
    fun v301_sameEpochBusyConflictSurvivesLaterIdle() = runTest(testDispatcher) {
        fakeBle.setState(BleManager.ConnectionState.CONNECTED)
        runCurrent()
        viewModel.sendStopAll()
        for (active in listOf(1, 0)) {
            fakeBle.emitLine("""{"t":"st","atk":0,"dis":0,"bcn":0,"prb":0,"jam":0,"snf":0,"snfOn":0,"sMode":6,"hop":0,"ch":1,"ok":0,"fail":0,"rem":0,"se":1,"lk":1,"active":$active}""")
            runCurrent()
            fakeBle.emitLine("""{"t":"stop_ack","rid":1,"epoch":1,"locked":1,"active":0}""")
            runCurrent()
            assertTrue(viewModel.stopConfirmationState.value.isUnconfirmed)
        }
    }

    @Test
    fun v301_latchedIdleHeartbeatIsObservationOnly() = runTest(testDispatcher) {
        fakeBle.setState(BleManager.ConnectionState.CONNECTED)
        runCurrent()

        fakeBle.emitLine(
            """{"t":"st","atk":1,"dis":0,"bcn":0,"prb":0,"jam":0,"snf":0,"snfOn":0,"sMode":6,"hop":0,"ch":1,"ok":5,"fail":0,"rem":0,"ap":1,"se":4,"lk":0}"""
        )
        runCurrent()

        viewModel.sendStopAll()
        runCurrent()
        assertEquals(StopConfirmationStatus.PENDING_UNCONFIRMED, viewModel.stopConfirmationState.value.status)

        // stop_ack lost, but next st heartbeat advances stopEpoch to 5 with all RF inactive
        fakeBle.emitLine(
            """{"t":"st","atk":0,"dis":0,"bcn":0,"prb":0,"jam":0,"snf":0,"snfOn":0,"sMode":6,"hop":0,"ch":1,"ok":5,"fail":0,"rem":0,"ap":1,"se":5,"lk":1,"active":0}"""
        )
        runCurrent()

        assertEquals(StopConfirmationStatus.UNCONFIRMED_UNKNOWN, viewModel.stopConfirmationState.value.status)
        assertNull(viewModel.stopConfirmationState.value.deviceStopEpoch)
        assertTrue(viewModel.status.value.stopLatched)
        assertTrue(viewModel.stopConfirmationState.value.detail.orEmpty().contains("心跳"))
        fakeBle.emitLine("""{"t":"stop_ack","rid":1,"epoch":5,"locked":1,"active":0}""")
        runCurrent()
        assertEquals(StopConfirmationStatus.CONFIRMED_BY_DEVICE, viewModel.status.value.stopConfirmation.status)
    }

    @Test
    fun a02_phase2_stopReceiptWatchdogMarksUnknownAfterTwoSeconds() = runTest(testDispatcher) {
        fakeBle.setState(BleManager.ConnectionState.CONNECTED)
        runCurrent()

        viewModel.sendStopAll()
        runCurrent()
        fakeBle.emitWriteOutcome(CommandWriteOutcome.AckConfirmed("stop #1", urgent = true, sessionId = fakeBle.sessionId, requestId = 1))
        runCurrent()
        assertEquals(StopConfirmationStatus.PENDING_UNCONFIRMED, viewModel.stopConfirmationState.value.status)

        // No stop_ack and no epoch advance within 2000ms -> transitions to UNCONFIRMED_UNKNOWN
        advanceTimeBy(2_050L)
        runCurrent()
        assertEquals(StopConfirmationStatus.UNCONFIRMED_UNKNOWN, viewModel.stopConfirmationState.value.status)
        assertTrue(viewModel.stopConfirmationState.value.isUnconfirmed)
        assertTrue((viewModel.stopConfirmationState.value.detail ?: "").contains("未收到设备停止回执"))
    }

    @Test
    fun wd03_deauthToggleOffSendsPauseDeauthWithoutEmergencyStopLatch() = runTest(testDispatcher) {
        fakeBle.setState(BleManager.ConnectionState.CONNECTED)
        runCurrent()
        fakeBle.emitLine(
            """{"t":"st","atk":1,"dis":0,"bcn":0,"prb":0,"jam":0,"snf":0,"snfOn":0,"sMode":6,"hop":0,"ch":1,"ok":3,"fail":0,"rem":0,"ap":1,"se":0,"lk":0}"""
        )
        runCurrent()

        viewModel.sendStartDeauth()
        runCurrent()
        assertEquals(listOf("pause deauth"), fakeBle.sentCommands)
        assertEquals(0, fakeBle.emergencyStopCount)
        assertEquals(StopConfirmationStatus.IDLE, viewModel.stopConfirmationState.value.status)
    }

    @Test
    fun wd01_wd02_provisioningAndAdminPassRejectWeakDefaultAndNeverLeakPlaintext() = runTest(testDispatcher) {
        fakeBle.setState(BleManager.ConnectionState.CONNECTED)
        runCurrent()

        // Unprovisioned board reports prov=0, adminSet=0, ap=0 and plaintext-free id frame
        fakeBle.emitLine("""{"t":"cfg","delay":2000,"scan":5000,"frames":3,"ch":1,"sc":0,"led":1,"ap":0,"prov":0,"adminSet":0,"ver":"2.3.0"}""")
        fakeBle.emitLine("""{"t":"id","ssid":"WiFi-Deck","passSet":0,"passVer":0,"adminSet":0,"adminVer":0,"ble":"WiFi-Deck"}""")
        runCurrent()

        assertTrue(viewModel.configSynced.value)
        assertFalse(viewModel.config.value.provisioned)
        assertFalse(viewModel.config.value.passSet)
        assertFalse(viewModel.config.value.adminPassSet)

        // Reject public default "12345678" for both AP password and WebUI admin password
        viewModel.sendSetApPass("12345678")
        assertTrue(fakeBle.sentCommands.isEmpty())
        assertTrue((viewModel.toast.value ?: "").contains("弱口令"))

        viewModel.clearToast()
        viewModel.sendSetAdminPass("12345678")
        assertTrue(fakeBle.sentCommands.isEmpty())
        assertTrue((viewModel.toast.value ?: "").contains("弱口令"))

        // Set independent WebUI admin password -> confirmed via cfg_ack, clears input and NEVER leaks plaintext
        viewModel.clearToast()
        val secretAdmin = "UltraSecretAdmin#99"
        viewModel.sendSetAdminPass(secretAdmin)
        runCurrent()
        assertEquals(listOf("set admin_pass $secretAdmin"), fakeBle.sentCommands)
        assertTrue(viewModel.savingConfig.value)
        assertEquals(0L, viewModel.adminPassClearSeq.value)

        fakeBle.emitLine("""{"t":"cfg_ack","key":"admin_pass","ok":1,"passVer":0,"adminVer":1,"apPending":0}""")
        runCurrent()
        assertFalse(viewModel.savingConfig.value)
        assertTrue(viewModel.config.value.adminPassSet)
        assertEquals(1L, viewModel.config.value.adminVer)
        assertEquals(1L, viewModel.adminPassClearSeq.value)
        val confirmToast = viewModel.toast.value ?: ""
        assertFalse("Toast must not leak admin password plaintext", confirmToast.contains(secretAdmin))
        assertTrue(confirmToast.contains("加盐哈希"))

        // Pair window command
        fakeBle.sentCommands.clear()
        viewModel.sendOpenBlePairingWindow()
        runCurrent()
        assertEquals(listOf("pair"), fakeBle.sentCommands)
    }

    @Test
    fun configAckBindsSessionKeyAndRidEvenAfterTimeout() = runTest(testDispatcher) {
        fakeBle.setState(BleManager.ConnectionState.CONNECTED)
        runCurrent()
        fakeBle.emitLine("""{"t":"id","cfgRid":1,"passVer":2,"adminVer":0}""")
        runCurrent()
        viewModel.sendSetApPass("firstTest#42")
        assertEquals("set ap_pass#1 firstTest#42", fakeBle.sentCommands.last())
        advanceTimeBy(3301)
        viewModel.sendSetApPass("secondTest#42")
        assertEquals("set ap_pass#2 secondTest#42", fakeBle.sentCommands.last())
        advanceTimeBy(1501)
        val ack = """{"t":"cfg_ack","key":"ap_pass","ok":1,"passVer":3,"adminVer":0,"rid":2}"""
        fakeBle.emitLine(ack, session = 0L)
        fakeBle.emitLine(ack.replace("ap_pass", "admin_pass"))
        fakeBle.emitLine(ack.replace(":2}", ":1}"))
        fakeBle.emitLine(ack.replace(":2}", ":0}"))
        fakeBle.emitLine("""{"t":"cfg_ack","key":"ap_pass","ok":1,"passVer":3,"adminVer":0}""")
        runCurrent()
        assertEquals(2L, viewModel.config.value.passVer)
        fakeBle.emitLine("""{"t":"id","passSet":1,"passVer":3}""")
        runCurrent()
        assertTrue(viewModel.savingConfig.value)
        assertEquals(0L, viewModel.apPassClearSeq.value)
        fakeBle.emitLine(ack)
        runCurrent()
        assertFalse(viewModel.savingConfig.value)
        assertEquals(1L, viewModel.apPassClearSeq.value)
        viewModel.sendResetConfig()
        assertEquals("reset_config#3", fakeBle.sentCommands.last())
        fakeBle.emitLine("""{"t":"cfg_ack","key":"reset_config","ok":1,"rid":3}""")
        runCurrent()
        assertEquals(1L, viewModel.configResetSeq.value)
    }

    @Test
    fun taggedSettingRejectsMismatchedReceiptAndTagsAdminSave() = runTest(testDispatcher) {
        fakeBle.setState(BleManager.ConnectionState.CONNECTED)
        runCurrent()
        fakeBle.emitLine("""{"t":"cfg","delay":2000,"scan":5000,"frames":3,"ch":1,"sc":0,"led":1,"ap":1}""")
        fakeBle.emitLine("""{"t":"id","cfgRid":1,"ssid":"Deck","ble":"Deck","passVer":1}""")
        runCurrent()
        viewModel.clearToast()
        viewModel.sendSetFrames(4)
        assertEquals("set num_frames#1 4", fakeBle.sentCommands.last())
        fakeBle.emitLine("""{"t":"cfg_ack","key":"num_frames","ok":0,"rid":2,"err":"old"}""")
        runCurrent()
        assertNull(viewModel.toast.value)
        fakeBle.emitLine("""{"t":"cfg_ack","key":"num_frames","ok":0,"rid":1,"err":"rejected"}""")
        runCurrent()
        assertEquals("保存失败: rejected", viewModel.toast.value)
        viewModel.sendSetAdminPass("testDraft#123")
        assertEquals("set admin_pass#2 testDraft#123", fakeBle.sentCommands.last())
        fakeBle.emitLine("""{"t":"cfg_ack","key":"admin_pass","ok":0,"rid":2,"err":"rejected"}""")
        runCurrent()
        assertFalse(viewModel.savingConfig.value)
        assertEquals(0L, viewModel.adminPassClearSeq.value)
    }

    @Test
    fun legacyTimeoutRequiresReconnectAndStaleVersionCannotConfirm() = runTest(testDispatcher) {
        fakeBle.setState(BleManager.ConnectionState.CONNECTED)
        runCurrent()
        viewModel.sendSetAdminPass("firstTest#42")
        fakeBle.emitLine("""{"t":"cfg_ack","key":"admin_pass","ok":1,"passVer":0,"adminVer":0}""")
        runCurrent()
        assertTrue(viewModel.savingConfig.value)
        advanceTimeBy(3301)
        viewModel.sendSetAdminPass("secondTest#42")
        fakeBle.emitLine("""{"t":"cfg_ack","key":"admin_pass","ok":1,"passVer":0,"adminVer":1}""")
        runCurrent()
        assertEquals(1, fakeBle.sentCommands.count { it.startsWith("set admin_pass") })
        assertEquals(0L, viewModel.adminPassClearSeq.value)
    }

    @Test
    fun wd05_cfgAckConfirmsApPassClearsInputAndHandlesFailureWithoutLeakingSecret() = runTest(testDispatcher) {
        fakeBle.setState(BleManager.ConnectionState.CONNECTED)
        runCurrent()
        fakeBle.emitLine("""{"t":"cfg","delay":2000,"scan":5000,"frames":3,"ch":1,"sc":0,"led":1,"ap":1,"prov":0,"adminSet":0,"ver":"2.3.0"}""")
        fakeBle.emitLine("""{"t":"id","ssid":"WiFi-Deck","passSet":0,"passVer":0,"adminSet":0,"adminVer":0,"ble":"WiFi-Deck"}""")
        runCurrent()

        val secretPass = "LabWifiPass#2026"
        viewModel.sendSetApPass(secretPass)
        runCurrent()
        assertTrue(viewModel.savingConfig.value)
        assertEquals(0L, viewModel.apPassClearSeq.value)

        // Success cfg_ack with apPending=1 activates provisioned state, bumps passVer & clears password field
        fakeBle.emitLine("""{"t":"cfg_ack","key":"ap_pass","ok":1,"passVer":1,"adminVer":0,"apPending":1}""")
        runCurrent()
        assertFalse(viewModel.savingConfig.value)
        assertTrue(viewModel.config.value.passSet)
        assertTrue(viewModel.config.value.provisioned)
        assertEquals(1L, viewModel.config.value.passVer)
        assertEquals(1L, viewModel.apPassClearSeq.value)
        val okToast = viewModel.toast.value ?: ""
        assertFalse(okToast.contains(secretPass))
        assertTrue(okToast.contains("Flash"))

        // Failure cfg_ack must NOT clear input and must report safe error without secret
        val secondSecret = "AnotherSecret#99"
        viewModel.clearToast()
        viewModel.sendSetApPass(secondSecret)
        runCurrent()
        assertTrue(viewModel.savingConfig.value)

        fakeBle.emitLine("""{"t":"cfg_ack","key":"ap_pass","ok":0,"passVer":1,"adminVer":0,"apPending":0,"err":"Flash verify failed"}""")
        runCurrent()
        assertFalse(viewModel.savingConfig.value)
        assertEquals(1L, viewModel.apPassClearSeq.value)
        val failToast = viewModel.toast.value ?: ""
        assertTrue(failToast.contains("Flash verify failed"))
        assertFalse(failToast.contains(secondSecret))
    }

    @Test
    fun wd06_singleApAndMissingScanSeq_enforceImmutableBssidAndSeqGuard() = runTest(testDispatcher) {
        // Legacy/no-seq AP stream -> scanSeq remains 0 -> both targeted attack and single_ap are blocked
        fakeBle.setState(BleManager.ConnectionState.CONNECTED)
        runCurrent()
        fakeBle.emitLine("""{"t":"scan_begin"}""")
        fakeBle.emitLine("""{"t":"ap","i":0,"s":"NoSeqAP","b":"AA:BB:CC:DD:EE:09","c":6,"r":-55}""")
        fakeBle.emitLine("""{"t":"scan_end","n":1}""")
        runCurrent()
        assertEquals(0L, viewModel.scanSeq.value)
        viewModel.toggleSelect(0)
        viewModel.clearToast()

        viewModel.sendStartDeauth()
        assertEquals("扫描代次无效，请先重新扫描", viewModel.toast.value)
        assertTrue(fakeBle.sentTargetedBssidCommands.isEmpty())

        viewModel.clearToast()
        viewModel.sendSingleAp()
        assertEquals("扫描代次无效，请先重新扫描", viewModel.toast.value)
        assertTrue(fakeBle.sentCommands.isEmpty())

        // Valid scan with seq=8 -> sendSingleAp sends immutable @8 <BSSID> for lowest selected AP
        connectAndPushAps(0 to "Alpha", 1 to "Beta", seq = 8L)
        viewModel.toggleSelect(1)
        viewModel.sendSingleAp()
        assertEquals(listOf("single_ap @8 AA:BB:CC:DD:EE:01"), fakeBle.sentCommands)
        assertTrue((viewModel.toast.value ?: "").contains("AA:BB:CC:DD:EE:01"))
    }

    @Test
    fun wd07_fiveStateScanOutcomes_preserveOldTableOnAbortAndWarnOnPartial() = runTest(testDispatcher) {
        connectAndPushAps(0 to "KeepA", 1 to "KeepB", seq = 2L)
        viewModel.toggleSelect(1)
        assertEquals(2, viewModel.apList.value.size)
        assertEquals(setOf(1), viewModel.selected.value)
        assertEquals(2L, viewModel.scanSeq.value)

        // Starting a new scan MUST NOT wipe existing list or selection prematurely
        viewModel.sendScan()
        runCurrent()
        assertTrue(viewModel.scanning.value)
        assertEquals(2, viewModel.apList.value.size)
        assertEquals(setOf(1), viewModel.selected.value)

        // CANCELLED (kept=1) preserves old list, old selection, and old scanSeq
        fakeBle.emitLine("""{"t":"scan_begin","seq":2}""")
        fakeBle.emitLine("""{"t":"scan_end","n":2,"seq":2,"st":"cancelled","done":0,"tot":12,"kept":1}""")
        runCurrent()
        assertFalse(viewModel.scanning.value)
        assertEquals(listOf("KeepA", "KeepB"), viewModel.apList.value.map { it.ssid })
        assertEquals(setOf(1), viewModel.selected.value)
        assertEquals(2L, viewModel.scanSeq.value)
        assertEquals("扫描已取消，已保留原有热点列表", viewModel.toast.value)

        // TIMEOUT (kept=1) preserves old list & selection
        viewModel.sendScan()
        runCurrent()
        fakeBle.emitLine("""{"t":"scan_begin","seq":2}""")
        fakeBle.emitLine("""{"t":"scan_end","n":2,"seq":2,"st":"timeout","done":0,"tot":12,"kept":1}""")
        runCurrent()
        assertEquals(2, viewModel.apList.value.size)
        assertEquals(setOf(1), viewModel.selected.value)
        assertEquals(2L, viewModel.scanSeq.value)
        assertEquals("扫描超时，已保留原有热点列表", viewModel.toast.value)

        // FAILED (kept=1) preserves old list & selection
        viewModel.sendScan()
        runCurrent()
        fakeBle.emitLine("""{"t":"scan_begin","seq":2}""")
        fakeBle.emitLine("""{"t":"scan_end","n":2,"seq":2,"st":"failed","done":0,"tot":12,"kept":1}""")
        runCurrent()
        assertEquals(2, viewModel.apList.value.size)
        assertEquals(setOf(1), viewModel.selected.value)
        assertEquals(2L, viewModel.scanSeq.value)
        assertEquals("扫描失败，已保留原有热点列表", viewModel.toast.value)

        // PARTIAL replaces list, advances scanSeq, updates scanMeta, and warns with batch counts
        viewModel.sendScan()
        runCurrent()
        fakeBle.emitLine("""{"t":"scan_begin","seq":3}""")
        fakeBle.emitLine("""{"t":"ap","seq":3,"i":0,"s":"PartialNet","b":"11:22:33:44:55:66","c":36,"r":-58}""")
        fakeBle.emitLine("""{"t":"scan_end","n":1,"seq":3,"st":"partial","done":4,"tot":12}""")
        runCurrent()
        assertEquals(listOf("PartialNet"), viewModel.apList.value.map { it.ssid })
        assertEquals(emptySet<Int>(), viewModel.selected.value)
        assertEquals(3L, viewModel.scanSeq.value)
        assertEquals(ScanOutcome.PARTIAL, viewModel.scanMeta.value.outcome)
        assertEquals(4, viewModel.scanMeta.value.doneBatches)
        assertEquals(12, viewModel.scanMeta.value.totalBatches)
        assertTrue((viewModel.toast.value ?: "").contains("4/12 批"))

        // COMPLETED with 0 APs replaces previous list cleanly and clears PARTIAL banner
        viewModel.sendScan()
        runCurrent()
        fakeBle.emitLine("""{"t":"scan_begin","seq":4}""")
        fakeBle.emitLine("""{"t":"scan_end","n":0,"seq":4,"st":"completed","done":12,"tot":12}""")
        runCurrent()
        assertTrue(viewModel.apList.value.isEmpty())
        assertEquals(4L, viewModel.scanSeq.value)
        assertEquals(ScanOutcome.COMPLETED, viewModel.scanMeta.value.outcome)
        assertEquals("扫描完成: 0 个网络", viewModel.toast.value)
    }

    @Test
    fun wd19_incompleteOrMalformedStatusAndConfigFrames_areRejectedWithoutOverwritingState() = runTest(testDispatcher) {
        fakeBle.setState(BleManager.ConnectionState.CONNECTED)
        runCurrent()

        // 1) Incomplete cfg frame (missing required fields) must NOT mark configSynced or overwrite defaults
        fakeBle.emitLine("""{"t":"cfg"}""")
        fakeBle.emitLine("""{"t":"cfg","delay":1500,"scan":"bad"}""")
        fakeBle.emitLine("""{"t":"id","ssid":"WiFi-Deck","passSet":1,"passVer":1,"adminSet":0,"adminVer":0,"ble":"WiFi-Deck"}""")
        runCurrent()
        assertFalse(viewModel.configSynced.value)
        assertEquals(0L, viewModel.config.value.cycleDelayMs)

        // Complete valid cfg unlocks configSynced
        fakeBle.emitLine("""{"t":"cfg","delay":2000,"scan":5000,"frames":4,"ch":1,"sc":0,"led":1,"ap":1}""")
        runCurrent()
        assertTrue(viewModel.configSynced.value)
        assertEquals(2000L, viewModel.config.value.cycleDelayMs)
        assertEquals(4, viewModel.config.value.numSendFrames)

        // Subsequent malformed cfg must NOT overwrite valid config snapshot
        fakeBle.emitLine("""{"t":"cfg","delay":100}""")
        runCurrent()
        assertEquals(2000L, viewModel.config.value.cycleDelayMs)
        assertEquals(4, viewModel.config.value.numSendFrames)

        // 2) Valid active st snapshot
        fakeBle.emitLine(
            """{"t":"st","atk":1,"dis":0,"bcn":0,"prb":0,"jam":0,"snf":0,"snfOn":0,"sMode":6,"hop":0,"ch":36,"ok":50,"fail":1,"rem":0,"se":2,"lk":0}"""
        )
        runCurrent()
        assertTrue(viewModel.isAttacking.value)
        assertEquals(36, viewModel.status.value.channel)

        // Trigger emergency stop, then inject truncated/malformed st frame with advanced se=3 -> must NOT confirm stop or clear attack state
        viewModel.sendStopAll()
        runCurrent()
        assertEquals(StopConfirmationStatus.PENDING_UNCONFIRMED, viewModel.stopConfirmationState.value.status)

        fakeBle.emitLine("""{"t":"st","se":3,"lk":1}""")
        fakeBle.emitLine("""{"t":"st","atk":"0","dis":0,"bcn":0,"prb":0,"jam":0,"snf":0,"snfOn":0,"sMode":6,"hop":0,"ch":1,"ok":50,"fail":1,"se":3,"lk":1}""")
        runCurrent()
        assertTrue(viewModel.isAttacking.value)
        assertEquals(36, viewModel.status.value.channel)
        assertEquals(StopConfirmationStatus.PENDING_UNCONFIRMED, viewModel.stopConfirmationState.value.status)
    }

    @Test
    fun v316_disconnectAndDeviceChangeInvalidateSensitiveSession() = runTest(testDispatcher) {
        fakeBle.setState(BleManager.ConnectionState.CONNECTED)
        runCurrent()
        assertEquals(1L, viewModel.credentialSession.value)
        viewModel.sendOpenBlePairingWindow()
        fakeBle.emitLine("""{"t":"pair_code","open":1,"pin":"482910","ttl":60}""")
        runCurrent()
        assertNotNull(viewModel.pairingCodeState.value)
        fakeBle.setState(BleManager.ConnectionState.DISCONNECTED)
        runCurrent()
        assertNull(viewModel.credentialSession.value)
        assertNull(viewModel.pairingCodeState.value)
        fakeBle.sessionId++
        fakeBle.setState(BleManager.ConnectionState.CONNECTED)
        runCurrent()
        assertEquals(2L, viewModel.credentialSession.value)
    }

    @Test
    fun v317_pairTimeoutAndMismatchedReceiptsStayUnknown() = runTest(testDispatcher) {
        fakeBle.setState(BleManager.ConnectionState.CONNECTED)
        runCurrent()
        val open = """{"t":"pair_code","open":1,"pin":"482910","ttl":60}"""
        fakeBle.emitLine(open)
        runCurrent()
        assertNull(viewModel.pairingCodeState.value)
        viewModel.sendOpenBlePairingWindow()
        fakeBle.emitLine(open, session = 0)
        fakeBle.emitLine("""{"t":"pair_code","open":0,"pin":"","ttl":0}""")
        fakeBle.emitLine("""{"t":"pair_code","open":1,"pin":"482910","ttl":"60"}""")
        advanceTimeBy(2501)
        runCurrent()
        assertTrue(viewModel.toast.value.orEmpty().contains("未知"))
        fakeBle.emitLine(open)
        runCurrent()
        assertNull(viewModel.pairingCodeState.value)
        viewModel.cancelBlePairingWindow()
        fakeBle.emitLine(open)
        fakeBle.emitLine("""{"t":"pair_code","open":0,"ttl":10,"pin":"482910"}""")
        advanceTimeBy(2501)
        runCurrent()
        assertTrue(viewModel.toast.value.orEmpty().contains("未知"))
        assertNull(viewModel.pairingCodeState.value)
    }

    @Test
    fun v317_resumePastDeadlineErasesPin() = runTest(testDispatcher) {
        fakeBle.setState(BleManager.ConnectionState.CONNECTED)
        runCurrent()
        viewModel.sendOpenBlePairingWindow()
        fakeBle.emitLine("""{"t":"pair_code","open":1,"pin":"482910","ttl":60}""")
        runCurrent()
        assertNotNull(viewModel.pairingCodeState.value)
        sleepMs = 61000L
        viewModel.refreshPairingExpiry()
        assertNull(viewModel.pairingCodeState.value)
    }

    @Test
    fun blePairCode_displaysCountdownSurvivesHandoffDisconnectAndSupportsCancelOrClose() = runTest(testDispatcher) {
        fakeBle.setState(BleManager.ConnectionState.CONNECTED)
        runCurrent()
        fakeBle.emitLine("""{"t":"id","ssid":"LabAP","passSet":1,"passVer":1,"adminSet":0,"adminVer":0,"ble":"大文"}""")
        runCurrent()

        // 1) Request 60s pairing window over encrypted BLE
        viewModel.sendOpenBlePairingWindow()
        runCurrent()
        assertEquals(listOf("pair"), fakeBle.sentCommands)

        // 2) Device pushes pair_code JSON -> ViewModel opens dialog with snapshot of targetDeviceName and ticks countdown
        fakeBle.emitLine("""{"t":"pair_code","open":1,"pin":"482910","ttl":60}""")
        runCurrent()
        val initial = viewModel.pairingCodeState.value
        assertNotNull(initial)
        assertEquals("482910", initial!!.pin)
        assertEquals("482 910", initial.formattedPin)
        assertEquals(60, initial.remainingSec)
        assertEquals("大文", initial.targetDeviceName)
        assertFalse(initial.disconnectedForHandoff)

        // Countdown ticks down every second
        advanceTimeBy(2_000L)
        runCurrent()
        assertEquals(58, viewModel.pairingCodeState.value?.remainingSec)

        // 3) User taps "断开本机让位给新手机": calls user-initiated disconnect, preserves PIN + targetDeviceName + countdown!
        val prevDisc = fakeBle.disconnectCalls
        viewModel.disconnectForNewDevicePairing()
        runCurrent()
        assertEquals(prevDisc + 1, fakeBle.disconnectCalls)
        assertEquals(BleManager.ConnectionState.DISCONNECTED, viewModel.connectionState.value)
        val afterHandoff = viewModel.pairingCodeState.value
        assertNotNull(afterHandoff)
        assertEquals("482910", afterHandoff!!.pin)
        assertEquals("大文", afterHandoff.targetDeviceName)
        assertTrue(afterHandoff.disconnectedForHandoff)

        // Countdown continues while disconnected for handoff until expiry
        advanceTimeBy(58_000L)
        runCurrent()
        assertNull(viewModel.pairingCodeState.value)

        // 4) Reconnecting clears handed-off expired dialog
        fakeBle.setState(BleManager.ConnectionState.CONNECTED)
        runCurrent()
        assertNull(viewModel.pairingCodeState.value)

        // 5) Malformed pair_code frames are ignored safely
        fakeBle.emitLine("""{"t":"pair_code","open":1,"pin":"12345","ttl":60}""")
        fakeBle.emitLine("""{"t":"pair_code","open":1,"pin":"abcdef","ttl":60}""")
        fakeBle.emitLine("""{"t":"pair_code","open":1,"pin":"482910","ttl":0}""")
        runCurrent()
        assertNull(viewModel.pairingCodeState.value)

        // 6) Cancel while connected sends "pair off" and clears state
        fakeBle.sentCommands.clear()
        viewModel.sendOpenBlePairingWindow()
        fakeBle.emitLine("""{"t":"pair_code","open":1,"pin":"905321","ttl":60}""")
        runCurrent()
        assertEquals("905321", viewModel.pairingCodeState.value?.pin)

        viewModel.cancelBlePairingWindow()
        runCurrent()
        assertNull(viewModel.pairingCodeState.value)
        assertEquals(listOf("pair", "pair off"), fakeBle.sentCommands)
        assertFalse(viewModel.toast.value.orEmpty().contains("已关闭"))
        fakeBle.emitLine("""{"t":"pair_code","open":0,"pin":"","ttl":0}""")
        runCurrent()
        assertTrue(viewModel.toast.value.orEmpty().contains("已确认关闭"))

        // 7) Device-pushed close frame (open=0) clears active dialog
        viewModel.sendOpenBlePairingWindow()
        fakeBle.emitLine("""{"t":"pair_code","open":1,"pin":"778899","ttl":60}""")
        runCurrent()
        assertEquals("778899", viewModel.pairingCodeState.value?.pin)
        fakeBle.emitLine("""{"t":"pair_code","open":0,"pin":"","ttl":0}""")
        runCurrent()
        assertNull(viewModel.pairingCodeState.value)
    }

    @Test
    fun p0_2_sendScan_blocksLatchedAndUnprovisionedUpfront_andClearsOnWriteFailureOrErrorLog() = runTest(testDispatcher) {
        fakeBle.setState(BleManager.ConnectionState.CONNECTED)
        runCurrent()

        // 1) Emergency stop latched -> upfront block without setting scanning=true or sending "scan"
        fakeBle.emitLine("""{"t":"cfg","delay":2000,"scan":5000,"frames":3,"ch":1,"sc":0,"led":1,"ap":1,"prov":1,"ver":"2.3.0"}""")
        fakeBle.emitLine("""{"t":"id","ssid":"LabAP","passSet":1,"passVer":1,"adminSet":0,"adminVer":0,"ble":"WiFi-Deck"}""")
        fakeBle.emitLine("""{"t":"st","atk":0,"dis":0,"bcn":0,"prb":0,"jam":0,"snf":0,"snfOn":0,"sMode":6,"hop":0,"ch":1,"ok":0,"fail":0,"rem":0,"se":2,"lk":1}""")
        runCurrent()

        viewModel.sendScan()
        runCurrent()
        assertFalse(viewModel.scanning.value)
        assertTrue(fakeBle.sentCommands.isEmpty())
        assertTrue((viewModel.toast.value ?: "").contains("急停安全锁"))

        // 2) Unprovisioned safe recovery mode -> upfront block without setting scanning=true
        fakeBle.emitLine("""{"t":"st","atk":0,"dis":0,"bcn":0,"prb":0,"jam":0,"snf":0,"snfOn":0,"sMode":6,"hop":0,"ch":1,"ok":0,"fail":0,"rem":0,"se":2,"lk":0}""")
        fakeBle.emitLine("""{"t":"cfg","delay":2000,"scan":5000,"frames":3,"ch":1,"sc":0,"led":1,"ap":0,"prov":0,"ver":"2.3.0"}""")
        fakeBle.emitLine("""{"t":"id","ssid":"WiFi-Deck","passSet":0,"passVer":0,"adminSet":0,"adminVer":0,"ble":"WiFi-Deck"}""")
        runCurrent()
        viewModel.clearToast()

        viewModel.sendScan()
        runCurrent()
        assertFalse(viewModel.scanning.value)
        assertTrue(fakeBle.sentCommands.isEmpty())
        assertTrue((viewModel.toast.value ?: "").contains("安全待激活态"))

        // 3) Provisioned + unlocked -> sendScan enters scanning, then BLE write fails -> clears scanning & watchdog immediately
        fakeBle.emitLine("""{"t":"cfg","delay":2000,"scan":5000,"frames":3,"ch":1,"sc":0,"led":1,"ap":1,"prov":1,"ver":"2.3.0"}""")
        fakeBle.emitLine("""{"t":"id","ssid":"LabAP","passSet":1,"passVer":1,"adminSet":0,"adminVer":0,"ble":"WiFi-Deck"}""")
        runCurrent()
        viewModel.clearToast()

        viewModel.sendScan()
        runCurrent()
        assertTrue(viewModel.scanning.value)
        assertEquals(listOf("scan"), fakeBle.sentCommands)

        fakeBle.emitWriteOutcome(
            CommandWriteOutcome.Failed(
                redactedCmd = "scan",
                urgent = false,
                reason = "BLE 写入失败",
                statusCode = 133,
                fatal = false
            )
        )
        runCurrent()
        assertFalse(viewModel.scanning.value)

        // Watchdog must be cancelled so advancing 30s does NOT show a timeout toast
        advanceTimeBy(30_000L)
        runCurrent()
        assertNull(viewModel.toast.value)

        // 4) Firmware rejects scan with LOG [ERROR] before scan_begin -> clears scanning & watchdog immediately
        fakeBle.sentCommands.clear()
        viewModel.sendScan()
        runCurrent()
        assertTrue(viewModel.scanning.value)

        fakeBle.emitLine("""{"t":"log","m":"[ERROR] Emergency stop latched (epoch=2). Send 'unlock 2' to resume."}""")
        runCurrent()
        assertFalse(viewModel.scanning.value)
        assertTrue((viewModel.toast.value ?: "").contains("Emergency stop latched"))
        viewModel.clearToast()

        advanceTimeBy(30_000L)
        runCurrent()
        assertNull(viewModel.toast.value)
    }

    @Test
    fun p1_1_scanWatchdogCoversDualBandBudget_andStaleOrPostWatchdogSeqPreventsGhostAps() = runTest(testDispatcher) {
        fakeBle.setState(BleManager.ConnectionState.CONNECTED)
        runCurrent()
        fakeBle.emitLine("""{"t":"cfg","delay":2000,"scan":5000,"frames":3,"ch":1,"sc":0,"led":1,"ap":1,"prov":1,"ver":"2.3.0"}""")
        fakeBle.emitLine("""{"t":"id","ssid":"LabAP","passSet":1,"passVer":1,"adminSet":0,"adminVer":0,"ble":"WiFi-Deck"}""")
        runCurrent()

        // Default scanTimeMs=5000ms must have watchdog floor >= 22s (24s) to cover 18.7s firmware dual-band budget
        assertTrue(MainViewModel.MIN_SCAN_WATCHDOG_MS >= 22_000L)
        viewModel.sendScan()
        runCurrent()
        fakeBle.emitLine("""{"t":"scan_begin","seq":0}""")
        runCurrent()

        advanceTimeBy(20_000L)
        runCurrent()
        assertTrue(viewModel.scanning.value)
        assertNull(viewModel.toast.value)

        // First scan commits seq=1 with 3 APs (indices 0, 1, 2)
        fakeBle.emitLine("""{"t":"ap","seq":1,"i":0,"s":"Old0","b":"AA:BB:CC:DD:EE:00","c":1,"r":-50}""")
        fakeBle.emitLine("""{"t":"ap","seq":1,"i":1,"s":"Old1","b":"AA:BB:CC:DD:EE:01","c":6,"r":-55}""")
        fakeBle.emitLine("""{"t":"ap","seq":1,"i":2,"s":"Old2","b":"AA:BB:CC:DD:EE:02","c":11,"r":-60}""")
        fakeBle.emitLine("""{"t":"scan_end","n":3,"seq":1,"st":"completed","done":16,"tot":16}""")
        runCurrent()
        assertFalse(viewModel.scanning.value)
        assertEquals(1L, viewModel.scanSeq.value)
        assertEquals(3, viewModel.apList.value.size)
        viewModel.toggleSelect(2)

        // Second scan hits watchdog timeout BEFORE seq=2 results arrive
        viewModel.clearToast()
        viewModel.sendScan()
        runCurrent()
        fakeBle.emitLine("""{"t":"scan_begin","seq":1}""")
        runCurrent()
        advanceTimeBy(MainViewModel.MIN_SCAN_WATCHDOG_MS + 100L)
        runCurrent()
        assertFalse(viewModel.scanning.value)
        assertEquals("扫描超时，未收到开发板返回", viewModel.toast.value)
        // Old seq=1 APs remain intact until newer seq arrives
        assertEquals(3, viewModel.apList.value.size)

        // Late seq=2 AP arrives with only 1 AP (index 0) -> MUST replace old map cleanly (zero ghost APs Old1/Old2!)
        fakeBle.emitLine("""{"t":"ap","seq":2,"i":0,"s":"Fresh0","b":"11:22:33:44:55:00","c":36,"r":-45}""")
        fakeBle.emitLine("""{"t":"scan_end","n":1,"seq":2,"st":"completed","done":16,"tot":16}""")
        runCurrent()
        assertEquals(2L, viewModel.scanSeq.value)
        assertEquals(listOf("Fresh0"), viewModel.apList.value.map { it.ssid })
        assertEquals(emptySet<Int>(), viewModel.selected.value)

        // Stale seq=1 late AP frame arriving after seq=2 MUST be dropped (never creates ghost AP or rolls back scanSeq)
        fakeBle.emitLine("""{"t":"ap","seq":1,"i":5,"s":"GhostAP","b":"AA:BB:CC:DD:EE:05","c":1,"r":-40}""")
        fakeBle.emitLine("""{"t":"scan_end","n":5,"seq":1,"st":"completed","done":16,"tot":16}""")
        advanceTimeBy(100L)
        runCurrent()
        assertEquals(2L, viewModel.scanSeq.value)
        assertEquals(listOf("Fresh0"), viewModel.apList.value.map { it.ssid })
    }

    @Test
    fun p1_4_identityFrameDoesNotPreemptConfigAck_andDelayedFallbackNeverGuessesApPending() = runTest(testDispatcher) {
        fakeBle.setState(BleManager.ConnectionState.CONNECTED)
        runCurrent()
        fakeBle.emitLine("""{"t":"cfg","delay":2000,"scan":5000,"frames":3,"ch":1,"sc":0,"led":1,"ap":1,"prov":1,"ver":"2.3.0"}""")
        fakeBle.emitLine("""{"t":"id","ssid":"SameAP","passSet":1,"passVer":1,"adminSet":0,"adminVer":0,"ble":"WiFi-Deck"}""")
        runCurrent()
        viewModel.clearToast()

        // 1) Save unchanged SSID: firmware sends "id" BEFORE "cfg_ack(apPending=0)"
        viewModel.sendSetApSsid("SameAP")
        runCurrent()
        assertTrue(viewModel.savingConfig.value)

        // Immediate "id" frame must NOT preempt pending cfg_ack
        fakeBle.emitLine("""{"t":"id","ssid":"SameAP","passSet":1,"passVer":1,"adminSet":0,"adminVer":0,"ble":"WiFi-Deck"}""")
        runCurrent()
        assertTrue(viewModel.savingConfig.value)
        assertNull(viewModel.toast.value)

        // Authoritative cfg_ack arrives with apPending=0 -> confirms WITHOUT falsely claiming AP restart
        fakeBle.emitLine("""{"t":"cfg_ack","key":"ap_ssid","ok":1,"passVer":1,"adminVer":0,"apPending":0}""")
        runCurrent()
        assertFalse(viewModel.savingConfig.value)
        assertEquals("热点名称已确认写入: SameAP", viewModel.toast.value)

        // 2) Save changed SSID: "id" precedes "cfg_ack(apPending=1)" -> authoritative cfg_ack reports AP restart
        viewModel.clearToast()
        viewModel.sendSetApSsid("ChangedAP")
        runCurrent()
        fakeBle.emitLine("""{"t":"id","ssid":"ChangedAP","passSet":1,"passVer":1,"adminSet":0,"adminVer":0,"ble":"WiFi-Deck"}""")
        runCurrent()
        assertTrue(viewModel.savingConfig.value)
        fakeBle.emitLine("""{"t":"cfg_ack","key":"ap_ssid","ok":1,"passVer":1,"adminVer":0,"apPending":1}""")
        runCurrent()
        assertFalse(viewModel.savingConfig.value)
        assertEquals("热点名称已确认写入: ChangedAP，正重启热点", viewModel.toast.value)

        // 3) Legacy firmware without cfg_ack: waits until 1500ms fallback probe, confirms with apPending=false
        viewModel.clearToast()
        fakeBle.sentCommands.clear()
        viewModel.sendSetApSsid("LegacyAP")
        runCurrent()
        // Pre-1500ms id does not confirm early
        fakeBle.emitLine("""{"t":"id","ssid":"LegacyAP","passSet":1,"passVer":1,"adminSet":0,"adminVer":0,"ble":"WiFi-Deck"}""")
        runCurrent()
        assertTrue(viewModel.savingConfig.value)

        // At 1500ms, info probe enables delayed id fallback
        advanceTimeBy(1_500L)
        runCurrent()
        assertTrue(fakeBle.sentCommands.contains("info"))
        fakeBle.emitLine("""{"t":"id","ssid":"LegacyAP","passSet":1,"passVer":1,"adminSet":0,"adminVer":0,"ble":"WiFi-Deck"}""")
        runCurrent()
        assertFalse(viewModel.savingConfig.value)
        assertEquals("热点名称已确认写入: LegacyAP", viewModel.toast.value)
    }

    @Test
    fun p2_4_unlockAndReconnectClearStopErrorState_unprovisionedBlocksApOn_andNoDuplicateConfigErrorToast() = runTest(testDispatcher) {
        fakeBle.setState(BleManager.ConnectionState.CONNECTED)
        runCurrent()

        // 1) Unprovisioned device blocks sendApToggle(true)
        fakeBle.emitLine("""{"t":"cfg","delay":2000,"scan":5000,"frames":3,"ch":1,"sc":0,"led":1,"ap":0,"prov":0,"ver":"2.3.0"}""")
        fakeBle.emitLine("""{"t":"id","ssid":"WiFi-Deck","passSet":0,"passVer":0,"adminSet":0,"adminVer":0,"ble":"WiFi-Deck"}""")
        runCurrent()
        viewModel.clearToast()

        viewModel.sendApToggle(true)
        runCurrent()
        assertTrue(fakeBle.sentCommands.isEmpty())
        assertFalse(viewModel.config.value.apEnabled)
        assertTrue((viewModel.toast.value ?: "").contains("安全待激活态"))

        // 2) Unlock clears lingering UNCONFIRMED_UNKNOWN stop-confirmation warning
        fakeBle.emitLine("""{"t":"st","atk":0,"dis":0,"bcn":0,"prb":0,"jam":0,"snf":0,"snfOn":0,"sMode":6,"hop":0,"ch":1,"ok":0,"fail":0,"rem":0,"se":1,"lk":1}""")
        runCurrent()
        viewModel.sendStopAll()
        runCurrent()
        fakeBle.emitWriteOutcome(CommandWriteOutcome.AckTimeoutUnconfirmed("stop #1", urgent = true, timeoutMs = 1200L, sessionId = fakeBle.sessionId, requestId = 1))
        runCurrent()
        assertEquals(StopConfirmationStatus.UNCONFIRMED_UNKNOWN, viewModel.stopConfirmationState.value.status)

        viewModel.sendUnlockStop()
        runCurrent()
        fakeBle.emitLine("""{"t":"st","atk":0,"dis":0,"bcn":0,"prb":0,"jam":0,"snf":0,"snfOn":0,"sMode":6,"hop":0,"ch":1,"ok":0,"fail":0,"rem":0,"se":1,"lk":0}""")
        runCurrent()
        assertEquals(StopConfirmationStatus.IDLE, viewModel.stopConfirmationState.value.status)

        // 3) Unlock clears lingering WRITE_FAILED stop-confirmation warning as well
        fakeBle.emitLine("""{"t":"st","atk":0,"dis":0,"bcn":0,"prb":0,"jam":0,"snf":0,"snfOn":0,"sMode":6,"hop":0,"ch":1,"ok":0,"fail":0,"rem":0,"se":2,"lk":1}""")
        runCurrent()
        viewModel.sendStopAll()
        runCurrent()
        fakeBle.emitWriteOutcome(CommandWriteOutcome.Failed("stop #2", urgent = true, reason = "BLE 写入失败", statusCode = 133, sessionId = fakeBle.sessionId, requestId = 2))
        runCurrent()
        assertEquals(StopConfirmationStatus.WRITE_FAILED, viewModel.stopConfirmationState.value.status)

        viewModel.sendUnlockStop()
        runCurrent()
        fakeBle.emitLine("""{"t":"st","atk":0,"dis":0,"bcn":0,"prb":0,"jam":0,"snf":0,"snfOn":0,"sMode":6,"hop":0,"ch":1,"ok":0,"fail":0,"rem":0,"se":2,"lk":0}""")
        runCurrent()
        assertEquals(StopConfirmationStatus.IDLE, viewModel.stopConfirmationState.value.status)

        // 4) Reconnecting clears stale WRITE_FAILED / UNCONFIRMED_UNKNOWN warning from a disconnected session
        fakeBle.setState(BleManager.ConnectionState.DISCONNECTED)
        runCurrent()
        viewModel.sendStopAll()
        runCurrent()
        assertEquals(StopConfirmationStatus.WRITE_FAILED, viewModel.stopConfirmationState.value.status)
        fakeBle.setState(BleManager.ConnectionState.CONNECTED)
        runCurrent()
        assertEquals(StopConfirmationStatus.IDLE, viewModel.stopConfirmationState.value.status)

        // 5) CONFIG_ACK(ok=false) surfaces error cleanly once without duplicating an identical LOG [ERROR]
        viewModel.clearToast()
        fakeBle.emitLine("""{"t":"cfg_ack","key":"cycle_delay","ok":0,"err":"cycle_delay must be 100..60000 ms"}""")
        runCurrent()
        assertEquals("保存失败: cycle_delay must be 100..60000 ms", viewModel.toast.value)
        viewModel.clearToast()
        // If legacy firmware also sends an immediate duplicate [ERROR] with the exact same text, suppress duplicate toast
        fakeBle.emitLine("""{"t":"log","m":"[ERROR] cycle_delay must be 100..60000 ms"}""")
        runCurrent()
        assertNull(viewModel.toast.value)
    }
}
