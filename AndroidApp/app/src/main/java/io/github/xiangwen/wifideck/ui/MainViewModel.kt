package io.github.xiangwen.wifideck.ui

import androidx.lifecycle.ViewModel
import androidx.lifecycle.ViewModelProvider
import androidx.lifecycle.viewModelScope
import androidx.lifecycle.viewmodel.CreationExtras
import io.github.xiangwen.wifideck.data.ApItem
import io.github.xiangwen.wifideck.data.BleCommandCodec
import io.github.xiangwen.wifideck.data.CommandWriteOutcome
import io.github.xiangwen.wifideck.data.StopConfirmationState
import io.github.xiangwen.wifideck.data.StopConfirmationStatus
import io.github.xiangwen.wifideck.data.BleGatePrompt
import io.github.xiangwen.wifideck.data.BleManager
import io.github.xiangwen.wifideck.data.BleMessageType
import io.github.xiangwen.wifideck.data.BlePairingCodeState
import io.github.xiangwen.wifideck.data.BleTransport
import io.github.xiangwen.wifideck.data.ConfigSyncState
import io.github.xiangwen.wifideck.data.DeviceConfig
import io.github.xiangwen.wifideck.data.DeviceStatus
import io.github.xiangwen.wifideck.data.ReconnectUiState
import io.github.xiangwen.wifideck.data.ScanListState
import io.github.xiangwen.wifideck.data.ScanOutcome
import io.github.xiangwen.wifideck.data.ScanResultMeta
import io.github.xiangwen.wifideck.data.SniffLogEntry
import io.github.xiangwen.wifideck.data.SniffMode
import kotlinx.coroutines.Job
import kotlinx.coroutines.channels.Channel
import kotlinx.coroutines.delay
import kotlinx.coroutines.flow.Flow
import kotlinx.coroutines.flow.MutableStateFlow
import kotlinx.coroutines.flow.SharingStarted
import kotlinx.coroutines.flow.StateFlow
import kotlinx.coroutines.flow.combine
import kotlinx.coroutines.flow.distinctUntilChanged
import kotlinx.coroutines.flow.map
import kotlinx.coroutines.flow.receiveAsFlow
import kotlinx.coroutines.flow.stateIn
import kotlinx.coroutines.flow.update
import kotlinx.coroutines.launch
import kotlinx.coroutines.yield
import org.json.JSONObject
import java.util.concurrent.atomic.AtomicLong

enum class BandFilter { ALL, G24, G5 }
enum class SortMode { RSSI, CHANNEL }

/** ViewModel 向 MainActivity 派发的系统门禁动作（权限请求 / 跳转设置 / 拉起蓝牙开启） */
sealed interface BleGateAction {
    data class CheckAndConnect(val autoTriggered: Boolean) : BleGateAction
    data object LaunchPermissionRequest : BleGateAction
    data object LaunchAppSettings : BleGateAction
    data object LaunchEnableBluetooth : BleGateAction
    data object LaunchLocationSettings : BleGateAction
}

class MainViewModel(
    private val ble: BleTransport,
    private val pairClockMs: () -> Long = { android.os.SystemClock.elapsedRealtime() }
) : ViewModel() {

    constructor() : this(BleManager)

    class Factory(
        private val ble: BleTransport = BleManager
    ) : ViewModelProvider.Factory {
        @Suppress("UNCHECKED_CAST")
        override fun <T : ViewModel> create(modelClass: Class<T>): T {
            require(modelClass.isAssignableFrom(MainViewModel::class.java)) {
                "Unknown ViewModel class: ${modelClass.name}"
            }
            return MainViewModel(ble) as T
        }

        @Suppress("UNCHECKED_CAST")
        override fun <T : ViewModel> create(modelClass: Class<T>, extras: CreationExtras): T {
            return create(modelClass)
        }
    }

    companion object {
        private const val MAX_SNIFF_LOGS = 500
        private const val AP_BATCH_INTERVAL_MS = 75L
        private const val LOG_BATCH_INTERVAL_MS = 75L
        private const val MAX_LINES_PER_TURN = 64
        private const val SETTING_DEBOUNCE_MS = 350L
        private const val MAX_FIRMWARE_SCAN_TIME_MS = 30_000L
        internal const val MIN_SCAN_WATCHDOG_MS = 24_000L
        private const val CONFIG_ACK_ERROR_DEDUP_WINDOW_MS = 1_000L
        private const val BT_OFF_RACE_WINDOW_MS = 5_000L
        private const val STOP_RECEIPT_TIMEOUT_MS = 2_000L
        private const val PAIR_CODE_FALLBACK_TIMEOUT_MS = 2_500L
        private val SIX_DIGIT_PIN_REGEX = Regex("^\\d{6}$")
    }

    val connectionState: StateFlow<BleManager.ConnectionState> = ble.connectionState
    val reconnectState: StateFlow<ReconnectUiState> = ble.reconnectState
    val mtu: StateFlow<Int> = ble.mtu

    private val _apList = MutableStateFlow<List<ApItem>>(emptyList())
    val apList: StateFlow<List<ApItem>> = _apList

    private val _status = MutableStateFlow(DeviceStatus())
    val status: StateFlow<DeviceStatus> = _status

    private val _config = MutableStateFlow(DeviceConfig())
    val config: StateFlow<DeviceConfig> = _config

    private val _configSynced = MutableStateFlow(false)
    val configSynced: StateFlow<Boolean> = _configSynced

    private val _savingConfig = MutableStateFlow(false)
    val savingConfig: StateFlow<Boolean> = _savingConfig

    private val _configResetSeq = MutableStateFlow(0L)
    val configResetSeq: StateFlow<Long> = _configResetSeq

    private val _apPassClearSeq = MutableStateFlow(0L)
    val apPassClearSeq: StateFlow<Long> = _apPassClearSeq

    private val _adminPassClearSeq = MutableStateFlow(0L)
    val adminPassClearSeq: StateFlow<Long> = _adminPassClearSeq

    private val _logs = MutableStateFlow<List<SniffLogEntry>>(emptyList())
    val logs: StateFlow<List<SniffLogEntry>> = _logs

    private val _scanning = MutableStateFlow(false)
    val scanning: StateFlow<Boolean> = _scanning

    private val _scanSeq = MutableStateFlow(0L)
    val scanSeq: StateFlow<Long> = _scanSeq

    private val _scanMeta = MutableStateFlow(ScanResultMeta())
    val scanMeta: StateFlow<ScanResultMeta> = _scanMeta

    private val _selected = MutableStateFlow<Set<Int>>(emptySet())
    val selected: StateFlow<Set<Int>> = _selected

    private val _bandFilter = MutableStateFlow(BandFilter.ALL)
    val bandFilter: StateFlow<BandFilter> = _bandFilter

    private val _sortMode = MutableStateFlow(SortMode.RSSI)
    val sortMode: StateFlow<SortMode> = _sortMode

    private val _searchQuery = MutableStateFlow("")
    val searchQuery: StateFlow<String> = _searchQuery

    private val _autoScroll = MutableStateFlow(true)
    val autoScroll: StateFlow<Boolean> = _autoScroll

    private val _toast = MutableStateFlow<String?>(null)
    val toast: StateFlow<String?> = _toast

    private val _bleGatePrompt = MutableStateFlow<BleGatePrompt?>(null)
    val bleGatePrompt: StateFlow<BleGatePrompt?> = _bleGatePrompt

    private val _pairingCodeState = MutableStateFlow<BlePairingCodeState?>(null)
    val pairingCodeState: StateFlow<BlePairingCodeState?> = _pairingCodeState
    private var pairCodeCountdownJob: Job? = null
    private var pairCodeWaitJob: Job? = null
    private data class PairRequest(val session: Long, val opening: Boolean, val startedMs: Long)
    private var pendingPair: PairRequest? = null
    private var pairDeadlineMs = 0L
    private val _credentialSession = MutableStateFlow<Long?>(null)
    val credentialSession: StateFlow<Long?> = _credentialSession

    val stopConfirmationState = status.map { it.stopConfirmation }
        .stateIn(viewModelScope, SharingStarted.Eagerly, StopConfirmationState())
    private data class StopRequest(val session: Long, val rid: Long, val baseline: Long)
    private var pendingStop: StopRequest? = null
    private var observedConflictEpoch: Long? = null
    private var stopRequestCounter = 0L
    internal var ignoredStopWriteOutcomes = 0L
        private set
    private var pendingUnlockResetStopConfirmation = false
    private var stopReceiptWatchdogJob: Job? = null

    private val _gateActions = Channel<BleGateAction>(Channel.BUFFERED)
    val gateActions: Flow<BleGateAction> = _gateActions.receiveAsFlow()

    // ---- 供 UI 下沉收集的细粒度派生 StateFlow ----

    val apCount: StateFlow<Int> = _apList
        .map { it.size }
        .distinctUntilChanged()
        .stateIn(viewModelScope, SharingStarted.Eagerly, 0)

    val selectedCount: StateFlow<Int> = _selected
        .map { it.size }
        .distinctUntilChanged()
        .stateIn(viewModelScope, SharingStarted.Eagerly, 0)

    val isAttacking: StateFlow<Boolean> = _status
        .map { it.attacking }
        .distinctUntilChanged()
        .stateIn(viewModelScope, SharingStarted.Eagerly, false)

    val isSniffing: StateFlow<Boolean> = _status
        .map { it.sniffing }
        .distinctUntilChanged()
        .stateIn(viewModelScope, SharingStarted.Eagerly, false)

    val canWriteSettings: StateFlow<Boolean> = combine(
        connectionState,
        _configSynced,
        _savingConfig
    ) { state, synced, saving ->
        state == BleManager.ConnectionState.CONNECTED && synced && !saving
    }.distinctUntilChanged()
        .stateIn(viewModelScope, SharingStarted.Eagerly, false)

    val selectedAps: StateFlow<List<ApItem>> = combine(_apList, _selected) { aps, sel ->
        if (sel.isEmpty()) emptyList() else aps.filter { it.index in sel }
    }.stateIn(viewModelScope, SharingStarted.Eagerly, emptyList())

    val scanListState: StateFlow<ScanListState> = combine(
        _apList,
        _bandFilter,
        _sortMode,
        _searchQuery
    ) { aps, filter, sort, query ->
        computeScanListState(aps, filter, sort, query)
    }.stateIn(viewModelScope, SharingStarted.Eagerly, ScanListState())

    // ---- 主线程独占状态（由单线程 Channel 消费者与主线程方法统一读写，消除 Binder 竞态） ----

    private val nextSniffLogId = AtomicLong(1L)
    private var nextSniffLogSeq = 1L

    private data class ReceivedLine(val session: Long, val text: String)
    private val incomingLineChannel = Channel<ReceivedLine>(Channel.UNLIMITED)
    private var lineConsumerJob: Job? = null

    private val apBackingMap = LinkedHashMap<Int, ApItem>()
    private val pendingSelectedIndices = LinkedHashSet<Int>()
    private var apBatchDirty = false
    private var apFlushJob: Job? = null

    private val logRingBuffer = ArrayDeque<SniffLogEntry>(MAX_SNIFF_LOGS)
    private var logBatchDirty = false
    private var logFlushJob: Job? = null
    private var lastLogFlushMs = monotonicMs() - LOG_BATCH_INTERVAL_MS

    private var inSyncMode = false
    private var syncResultsReceived = false
    private var pendingListReplaceOnFirstAp = false
    private var scanBeginReceivedForActiveScan = false
    private var syncPreservedBssids: Set<String> = emptySet()
    private var configSyncState = ConfigSyncState()
    private var provisionedKnown = false
    private var idSsidReceived = false
    private var idPassMetaReceived = false
    private var idBleReceived = false

    private var scanWatchdogJob: Job? = null
    private var initialSyncProbeJob: Job? = null
    private var configConfirmJob: Job? = null
    private data class ConfigRequest(
        val session: Long, val key: String, val rid: Long, val pass: Long, val admin: Long
    ) {
        fun wire(cmd: String) = if (rid == 0L) cmd else cmd.replaceFirst(key, "$key#$rid")
    }

    private var configCounter = 0L
    private var ridSession: Long? = null
    private var legacyUncertainSession: Long? = null
    private var pendingConfig: ConfigRequest? = null
    private val settingRequests = mutableMapOf<String, ConfigRequest>()

    private fun configRequest(key: String): ConfigRequest {
        val session = ble.sessionId
        configCounter = configCounter % 0xffff_ffffL + 1L
        return ConfigRequest(session, key, if (ridSession == session) configCounter else 0L,
            _config.value.passVer, _config.value.adminVer)
    }

    private fun ConfigRequest.matches(frame: JSONObject, sessionId: Long, ok: Boolean): Boolean {
        if (session != sessionId) return false
        if (rid != 0L) return frame.uint("rid") == rid
        if (frame.has("rid") || ridSession == session || legacyUncertainSession == session) return false
        val pv = frame.uint("passVer") ?: return false
        val av = frame.uint("adminVer") ?: return false
        return when {
            !ok -> pv == pass && av == admin
            key == "ap_pass" -> pv > pass && av == admin
            key == "admin_pass" -> av > admin && pv == pass
            key == "reset_config" -> pv > pass && av >= admin
            else -> pv == pass && av == admin
        }
    }
    private var pendingConfigMatcher: ((JSONObject, DeviceConfig) -> Boolean)? = null
    private var pendingConfigToastProvider: ((Boolean, DeviceConfig, DeviceStatus) -> String)? = null
    private var pendingClearDraftsOnConfirm: Boolean = false
    private var allowIdentityFallbackForPendingConfig: Boolean = false
    private var lastConfigAckErrorText: String? = null
    private var lastConfigAckErrorMs: Long = 0L

    private var pendingReconnectOnBtOn = false
    private var _connectionStateSnapshot: BleManager.ConnectionState = ble.connectionState.value
    private var lastActiveDisconnectMs: Long = 0L
    private var userDisconnectedExplicitly: Boolean = false
    @Volatile
    private var onClearedCleanup: (() -> Unit)? = null
    private val settingWriteTimestamps = HashMap<String, Long>()

    private val lineListener: (Long, String) -> Unit = { session, line ->
        incomingLineChannel.trySend(ReceivedLine(session, line))
    }

    private val errorListener: (String) -> Unit = { msg ->
        viewModelScope.launch {
            showToast(msg)
        }
    }

    private val writeOutcomeListener: (CommandWriteOutcome) -> Unit = { outcome ->
        viewModelScope.launch {
            handleWriteOutcomeOnMain(outcome)
        }
    }

    init {
        ble.onLine = lineListener
        ble.onScanError = errorListener
        ble.onWriteOutcome = writeOutcomeListener

        lineConsumerJob = viewModelScope.launch {
            for (firstLine in incomingLineChannel) {
                handleLineOnMain(firstLine)
                var drained = 1
                while (drained < MAX_LINES_PER_TURN) {
                    val next = incomingLineChannel.tryReceive().getOrNull() ?: break
                    handleLineOnMain(next)
                    drained++
                }
                if (drained >= MAX_LINES_PER_TURN) {
                    yield()
                }
            }
        }

        viewModelScope.launch {
            ble.connectionState.collect { state ->
                _credentialSession.value = if (state == BleManager.ConnectionState.CONNECTED) ble.sessionId else null
                if (state != BleManager.ConnectionState.CONNECTED) {
                    pendingPair = null
                    pairCodeWaitJob?.cancel()
                    pairCodeWaitJob = null
                    if (state != BleManager.ConnectionState.DISCONNECTED ||
                        _pairingCodeState.value?.disconnectedForHandoff != true
                    ) clearPairingCodeState()
                }
                when (state) {
                    BleManager.ConnectionState.DISCONNECTED -> {
                        if (!userDisconnectedExplicitly &&
                            _connectionStateSnapshot != BleManager.ConnectionState.DISCONNECTED
                        ) {
                            lastActiveDisconnectMs = monotonicMs()
                        } else {
                            _connectionStateSnapshot = BleManager.ConnectionState.DISCONNECTED
                            lastActiveDisconnectMs = 0L
                        }
                        scanWatchdogJob?.cancel()
                        scanWatchdogJob = null
                        stopReceiptWatchdogJob?.cancel()
                        stopReceiptWatchdogJob = null
                        initialSyncProbeJob?.cancel()
                        initialSyncProbeJob = null
                        flushApBatchNow()
                        cancelActiveScanUi()
                        clearPendingConfigSave()
                        settingRequests.clear()
                        ridSession = null
                        resetSyncProgress()
                        pendingUnlockResetStopConfirmation = false
                        lastConfigAckErrorText = null
                        lastConfigAckErrorMs = 0L
                        _scanSeq.value = 0L
                        _scanMeta.value = ScanResultMeta()
                        observedConflictEpoch = null
                        val last = status.value.stopConfirmation
                        pendingStop = null
                        _status.value = DeviceStatus(stopConfirmation = if (last.isUnconfirmed) {
                            last.copy(
                                status = StopConfirmationStatus.UNCONFIRMED_UNKNOWN,
                                detail = "BLE 连接已断开，停止指令执行结果未知"
                            )
                        } else StopConfirmationState())
                        _config.value = DeviceConfig()
                        _configSynced.value = false
                    }
                    BleManager.ConnectionState.CONNECTING -> {
                        userDisconnectedExplicitly = false
                        _connectionStateSnapshot = state
                        lastActiveDisconnectMs = 0L
                        cancelActiveScanUi()
                        resetSyncProgress()
                        _configSynced.value = false
                    }
                    BleManager.ConnectionState.CONNECTED -> {
                        userDisconnectedExplicitly = false
                        _connectionStateSnapshot = state
                        lastActiveDisconnectMs = 0L
                        pendingReconnectOnBtOn = false
                        pendingUnlockResetStopConfirmation = false
                        _bleGatePrompt.value = null
                        if (pendingStop?.session != ble.sessionId) {
                            observedConflictEpoch = null
                            pendingStop = null
                            _status.update { it.copy(stopConfirmation = StopConfirmationState()) }
                        }
                        if (_pairingCodeState.value?.disconnectedForHandoff == true) {
                            clearPairingCodeState()
                        }
                        initialSyncProbeJob?.cancel()
                        initialSyncProbeJob = viewModelScope.launch {
                            delay(1200)
                            if (connectionState.value == BleManager.ConnectionState.CONNECTED) {
                                if (!_configSynced.value) {
                                    ble.sendCommand("info")
                                }
                                if (!syncResultsReceived && !_scanning.value) {
                                    ble.sendCommand("results")
                                }
                            }
                        }
                    }
                    BleManager.ConnectionState.SCANNING -> {
                        userDisconnectedExplicitly = false
                        _connectionStateSnapshot = state
                        lastActiveDisconnectMs = 0L
                        _bleGatePrompt.value = null
                    }
                }
            }
        }
    }

    fun setOnClearedCleanup(cleanup: (() -> Unit)?) {
        onClearedCleanup = cleanup
    }

    override fun onCleared() {
        if (ble.onLine === lineListener) {
            ble.onLine = null
        }
        if (ble.onScanError === errorListener) {
            ble.onScanError = null
        }
        if (ble.onWriteOutcome === writeOutcomeListener) {
            ble.onWriteOutcome = null
        }
        lineConsumerJob?.cancel()
        lineConsumerJob = null
        incomingLineChannel.close()
        _gateActions.close()
        apFlushJob?.cancel()
        apFlushJob = null
        logFlushJob?.cancel()
        logFlushJob = null
        scanWatchdogJob?.cancel()
        scanWatchdogJob = null
        stopReceiptWatchdogJob?.cancel()
        stopReceiptWatchdogJob = null
        initialSyncProbeJob?.cancel()
        initialSyncProbeJob = null
        configConfirmJob?.cancel()
        configConfirmJob = null
        pairCodeWaitJob?.cancel()
        pairCodeWaitJob = null
        pairCodeCountdownJob?.cancel()
        pairCodeCountdownJob = null
        ble.disconnect(userInitiated = true)
        onClearedCleanup?.invoke()
        onClearedCleanup = null
        super.onCleared()
    }

    // ---- 3.1 统一前置门禁与系统蓝牙状态联动 ----

    fun requestBleConnect(autoTriggered: Boolean = false) {
        if (connectionState.value != BleManager.ConnectionState.DISCONNECTED) {
            return
        }
        _gateActions.trySend(BleGateAction.CheckAndConnect(autoTriggered))
    }

    fun retryOrConnectBle() {
        if (connectionState.value != BleManager.ConnectionState.DISCONNECTED) {
            return
        }
        if (ble.retryReconnect()) {
            _bleGatePrompt.value = null
            return
        }
        requestBleConnect(autoTriggered = false)
    }

    fun disconnectBle() {
        userDisconnectedExplicitly = true
        pendingReconnectOnBtOn = false
        _connectionStateSnapshot = BleManager.ConnectionState.DISCONNECTED
        lastActiveDisconnectMs = 0L
        _bleGatePrompt.value = null
        ble.disconnect(userInitiated = true)
    }

    fun showBleGatePrompt(prompt: BleGatePrompt) {
        _bleGatePrompt.value = prompt
    }

    fun dismissBleGatePrompt() {
        _bleGatePrompt.value = null
    }

    fun confirmBleGatePrompt() {
        val prompt = _bleGatePrompt.value ?: return
        _bleGatePrompt.value = null
        when (prompt) {
            is BleGatePrompt.PermissionRationale ->
                _gateActions.trySend(BleGateAction.LaunchPermissionRequest)
            is BleGatePrompt.PermissionPermanentlyDenied ->
                _gateActions.trySend(BleGateAction.LaunchAppSettings)
            BleGatePrompt.BluetoothDisabled ->
                _gateActions.trySend(BleGateAction.LaunchEnableBluetooth)
            BleGatePrompt.LocationDisabled ->
                _gateActions.trySend(BleGateAction.LaunchLocationSettings)
        }
    }

    fun onBluetoothStateChanged(enabled: Boolean) {
        if (!enabled) {
            val stateBeforeOff = ble.connectionState.value
            val wasReconnecting = reconnectState.value.isReconnecting
            val wasBleActive = ble.onBluetoothAdapterOff()
            val wasSnapshotActive = !userDisconnectedExplicitly && (
                stateBeforeOff != BleManager.ConnectionState.DISCONNECTED ||
                    (_connectionStateSnapshot != BleManager.ConnectionState.DISCONNECTED &&
                        lastActiveDisconnectMs > 0L &&
                        monotonicMs() - lastActiveDisconnectMs <= BT_OFF_RACE_WINDOW_MS)
                )
            if (wasBleActive || wasReconnecting || wasSnapshotActive) {
                val newlyLatched = !pendingReconnectOnBtOn
                pendingReconnectOnBtOn = true
                _connectionStateSnapshot = BleManager.ConnectionState.DISCONNECTED
                lastActiveDisconnectMs = 0L
                if (newlyLatched) {
                    showToast("系统蓝牙已关闭，BLE 连接已断开")
                }
            }
        } else {
            ble.onBluetoothAdapterOn()
            val wasWaitingBtPrompt = (_bleGatePrompt.value == BleGatePrompt.BluetoothDisabled)
            if (wasWaitingBtPrompt) {
                _bleGatePrompt.value = null
            }
            if (pendingReconnectOnBtOn) {
                pendingReconnectOnBtOn = false
                showToast("系统蓝牙已开启，正在重新连接 WiFi-Deck...")
                retryOrConnectBle()
            } else if (wasWaitingBtPrompt) {
                requestBleConnect(autoTriggered = false)
            }
        }
    }

    // ---- 内部同步与合批辅助 ----

    private fun monotonicMs(): Long = System.nanoTime() / 1_000_000L

    private fun resetSyncProgress() {
        inSyncMode = false
        syncResultsReceived = false
        pendingListReplaceOnFirstAp = false
        syncPreservedBssids = emptySet()
        configSyncState = ConfigSyncState()
        provisionedKnown = false
        idSsidReceived = false
        idPassMetaReceived = false
        idBleReceived = false
    }

    private fun cancelActiveScanUi() {
        scanWatchdogJob?.cancel()
        scanWatchdogJob = null
        pendingListReplaceOnFirstAp = false
        scanBeginReceivedForActiveScan = false
        _scanning.value = false
    }

    private fun isScanBlockingErrorLog(msg: String): Boolean {
        return msg.contains("Emergency stop latched", ignoreCase = true) ||
            msg.contains("unprovisioned", ignoreCase = true) ||
            msg.contains("safe recovery", ignoreCase = true) ||
            msg.contains("Wi-Fi scan", ignoreCase = true) ||
            msg.contains("scan failed", ignoreCase = true)
    }

    private fun startScanWatchdog() {
        scanWatchdogJob?.cancel()
        scanWatchdogJob = viewModelScope.launch {
            val rawScanMs = _config.value.scanTimeMs
            val maxScanMs = if (rawScanMs >= 500L) {
                rawScanMs.coerceAtMost(MAX_FIRMWARE_SCAN_TIME_MS)
            } else {
                MAX_FIRMWARE_SCAN_TIME_MS
            }
            delay(maxOf(MIN_SCAN_WATCHDOG_MS, maxScanMs + 10_000L))
            if (_scanning.value) {
                pendingListReplaceOnFirstAp = false
                scanBeginReceivedForActiveScan = false
                flushApBatchNow()
                _scanning.value = false
                showToast("扫描超时，未收到开发板返回")
            }
        }
    }

    private fun scheduleApBatchFlush() {
        if (apFlushJob?.isActive == true) return
        apFlushJob = viewModelScope.launch {
            delay(AP_BATCH_INTERVAL_MS)
            apFlushJob = null
            flushApBatchNow()
        }
    }

    private fun flushApBatchNow() {
        apFlushJob?.cancel()
        apFlushJob = null
        if (apBatchDirty) {
            apBatchDirty = false
            _apList.value = apBackingMap.values.toList()
        }
        if (pendingSelectedIndices.isNotEmpty()) {
            val toAdd = pendingSelectedIndices.toSet()
            pendingSelectedIndices.clear()
            _selected.update { it + toAdd }
        }
    }

    private fun scheduleOrFlushLogBatch() {
        val now = monotonicMs()
        val elapsed = now - lastLogFlushMs
        if (elapsed >= LOG_BATCH_INTERVAL_MS && logFlushJob?.isActive != true) {
            flushLogBatchNow(now)
        } else if (logFlushJob?.isActive != true) {
            val waitMs = (LOG_BATCH_INTERVAL_MS - elapsed).coerceIn(10L, LOG_BATCH_INTERVAL_MS)
            logFlushJob = viewModelScope.launch {
                delay(waitMs)
                logFlushJob = null
                flushLogBatchNow(monotonicMs())
            }
        }
    }

    private fun flushLogBatchNow(nowMs: Long = monotonicMs()) {
        logFlushJob?.cancel()
        logFlushJob = null
        if (!logBatchDirty) return
        logBatchDirty = false
        lastLogFlushMs = nowMs
        _logs.value = logRingBuffer.toList()
    }

    private fun hasRequiredNumbers(obj: JSONObject, vararg keys: String): Boolean {
        for (key in keys) {
            val raw = obj.opt(key) ?: return false
            if (raw === JSONObject.NULL || raw !is Number) return false
            val d = raw.toDouble()
            if (!d.isFinite()) return false
        }
        return true
    }

    // Wire counters and flags are JSON integers. optInt/optLong would also accept strings.
    private fun JSONObject.uint(key: String): Long? = when (val raw = opt(key)) {
        is Int -> raw.toLong().takeIf { it >= 0 }
        is Long -> raw.takeIf { it in 0..0xffff_ffffL }
        else -> null
    }

    private fun handleLineOnMain(line: ReceivedLine) {
        if (line.session != ble.sessionId) return
        if (connectionState.value == BleManager.ConnectionState.CONNECTED && _credentialSession.value != line.session) {
            _credentialSession.value = line.session
            if (pendingPair?.session != line.session) clearPairingCodeState()
        }
        try {
            val obj = JSONObject(line.text)
            when (BleMessageType.fromWireType(obj.optString("t"))) {
                BleMessageType.SCAN_BEGIN -> {
                    inSyncMode = false
                    syncResultsReceived = true
                    syncPreservedBssids = emptySet()
                    // WD-07: 不在 scan_begin 提前清空旧列表；等待首个已提交的 ap 或 scan_end(completed/partial) 时再替换
                    pendingListReplaceOnFirstAp = true
                    scanBeginReceivedForActiveScan = true
                    _scanning.value = true
                    startScanWatchdog()
                }
                BleMessageType.SYNC_BEGIN -> {
                    // 攻击间隙同步 (scan_between_cycles) 与 results 回读均走 sync_begin/sync_end，绝不干扰主动扫描态
                    inSyncMode = true
                    syncResultsReceived = true
                    val curSelected = _selected.value + pendingSelectedIndices
                    syncPreservedBssids = apBackingMap.values
                        .filter { it.index in curSelected }
                        .map { it.bssid }
                        .toSet()
                    pendingListReplaceOnFirstAp = true
                }
                BleMessageType.AP -> {
                    val itemIndex = obj.optInt("i", -1)
                    if (itemIndex < 0) return
                    val frameSeq = if (obj.has("seq")) obj.optLong("seq", -1L) else -1L
                    val currentSeq = _scanSeq.value
                    // P1-1: 拒绝过期扫描代次的迟到 ap 帧，防止混入新列表形成幽灵热点或倒退 scanSeq
                    if (frameSeq > 0L && currentSeq > 0L && frameSeq < currentSeq) {
                        return
                    }
                    val forceReplaceOnNewerSeq = (frameSeq > 0L && currentSeq > 0L && frameSeq > currentSeq)
                    if (pendingListReplaceOnFirstAp || forceReplaceOnNewerSeq) {
                        pendingListReplaceOnFirstAp = false
                        apFlushJob?.cancel()
                        apFlushJob = null
                        apBackingMap.clear()
                        pendingSelectedIndices.clear()
                        _apList.value = emptyList()
                        _selected.value = emptySet()
                        apBatchDirty = true
                    }
                    if (frameSeq > 0L) {
                        _scanSeq.value = frameSeq
                    }
                    val itemBssid = obj.optString("b", "")
                    val isSelectedFlag = obj.optInt("sel", 0) != 0
                    val shouldSelect = isSelectedFlag ||
                        (inSyncMode && itemBssid.isNotEmpty() && itemBssid in syncPreservedBssids)
                    val item = ApItem(
                        index = itemIndex,
                        ssid = obj.optString("s", "(隐藏)"),
                        bssid = itemBssid,
                        channel = obj.optInt("c"),
                        rssi = obj.optInt("r"),
                        selected = shouldSelect
                    )
                    val prev = apBackingMap[item.index]
                    apBackingMap[item.index] = item
                    apBatchDirty = true
                    if (shouldSelect) {
                        pendingSelectedIndices.add(item.index)
                    } else {
                        pendingSelectedIndices.remove(item.index)
                        if (prev?.selected == true) {
                            _selected.update { it - item.index }
                        }
                    }
                    if (_scanning.value && !inSyncMode) {
                        startScanWatchdog()
                    }
                    scheduleApBatchFlush()
                }
                BleMessageType.SCAN_END -> {
                    val respSeq = if (obj.has("seq")) obj.optLong("seq", -1L) else -1L
                    if (respSeq > 0L && _scanSeq.value > 0L && respSeq < _scanSeq.value) {
                        return
                    }
                    inSyncMode = false
                    syncResultsReceived = true
                    syncPreservedBssids = emptySet()
                    scanWatchdogJob?.cancel()
                    scanWatchdogJob = null
                    scanBeginReceivedForActiveScan = false
                    _scanning.value = false

                    val parsedOutcome = ScanOutcome.fromWireValue(obj.optString("st", ""))
                    val keptOld = obj.optInt("kept", 0) != 0
                    val errFlag = obj.optInt("err", 0) != 0
                    val effectiveOutcome = parsedOutcome
                        ?: if (errFlag || keptOld) ScanOutcome.FAILED else ScanOutcome.COMPLETED
                    val doneBatches = obj.optInt("done", 0)
                    val totalBatches = obj.optInt("tot", 0)
                    val count = obj.optInt("n", 0)

                    val aborted = keptOld ||
                        effectiveOutcome == ScanOutcome.CANCELLED ||
                        effectiveOutcome == ScanOutcome.TIMEOUT ||
                        effectiveOutcome == ScanOutcome.FAILED
                    if (aborted) {
                        pendingListReplaceOnFirstAp = false
                        if (_scanSeq.value == 0L && respSeq > 0L) {
                            _scanSeq.value = respSeq
                        }
                        val toastText = when (effectiveOutcome) {
                            ScanOutcome.CANCELLED -> "扫描已取消，已保留原有热点列表"
                            ScanOutcome.TIMEOUT -> "扫描超时，已保留原有热点列表"
                            else -> "扫描失败，已保留原有热点列表"
                        }
                        showToast(toastText)
                    } else {
                        val replaceEmptyNewerSeq =
                            respSeq > 0L && _scanSeq.value > 0L && respSeq > _scanSeq.value && count == 0
                        if (pendingListReplaceOnFirstAp || replaceEmptyNewerSeq) {
                            pendingListReplaceOnFirstAp = false
                            apFlushJob?.cancel()
                            apFlushJob = null
                            apBackingMap.clear()
                            pendingSelectedIndices.clear()
                            _apList.value = emptyList()
                            _selected.value = emptySet()
                            apBatchDirty = false
                        }
                        flushApBatchNow()
                        if (respSeq >= 0L) {
                            _scanSeq.value = respSeq
                        }
                        _scanMeta.value = ScanResultMeta(
                            scanSeq = _scanSeq.value,
                            outcome = effectiveOutcome,
                            doneBatches = doneBatches,
                            totalBatches = totalBatches
                        )
                        if (effectiveOutcome == ScanOutcome.PARTIAL) {
                            val batchInfo = if (totalBatches > 0) " ($doneBatches/$totalBatches 批)" else ""
                            showToast("部分扫描完成$batchInfo：发现 $count 个网络，部分信道可能遗漏")
                        } else {
                            showToast("扫描完成: $count 个网络")
                        }
                    }
                }
                BleMessageType.SYNC_END -> {
                    val respSeq = if (obj.has("seq")) obj.optLong("seq", -1L) else -1L
                    if (respSeq > 0L && _scanSeq.value > 0L && respSeq < _scanSeq.value) {
                        inSyncMode = false
                        syncPreservedBssids = emptySet()
                        return
                    }
                    val parsedOutcome = ScanOutcome.fromWireValue(obj.optString("st", ""))
                    val keptOld = obj.optInt("kept", 0) != 0
                    val errFlag = obj.optInt("err", 0) != 0
                    val count = obj.optInt("n", -1)
                    val doneBatches = obj.optInt("done", 0)
                    val totalBatches = obj.optInt("tot", 0)
                    val aborted = keptOld ||
                        errFlag ||
                        parsedOutcome == ScanOutcome.CANCELLED ||
                        parsedOutcome == ScanOutcome.TIMEOUT ||
                        parsedOutcome == ScanOutcome.FAILED
                    if (aborted) {
                        pendingListReplaceOnFirstAp = false
                    } else {
                        val replaceEmptyNewerSeq =
                            respSeq > 0L && _scanSeq.value > 0L && respSeq > _scanSeq.value && count == 0
                        if (pendingListReplaceOnFirstAp || replaceEmptyNewerSeq) {
                            pendingListReplaceOnFirstAp = false
                            apFlushJob?.cancel()
                            apFlushJob = null
                            apBackingMap.clear()
                            pendingSelectedIndices.clear()
                            _apList.value = emptyList()
                            _selected.value = emptySet()
                            apBatchDirty = false
                        }
                        flushApBatchNow()
                        if (respSeq >= 0L) {
                            _scanSeq.value = respSeq
                        }
                        if (parsedOutcome != null) {
                            _scanMeta.value = ScanResultMeta(
                                scanSeq = _scanSeq.value,
                                outcome = parsedOutcome,
                                doneBatches = doneBatches,
                                totalBatches = totalBatches
                            )
                        }
                    }
                    inSyncMode = false
                    syncResultsReceived = true
                    syncPreservedBssids = emptySet()
                }
                BleMessageType.STATUS -> {
                    if (connectionState.value != BleManager.ConnectionState.CONNECTED) return
                    val prev = status.value
                    val scoped = obj.has("se") || obj.has("lk")
                    if (!scoped && (prev.stopEpoch != 0L || pendingStop != null)) return
                    val parsedEpoch = if (scoped) obj.uint("se") ?: return else 0L
                    val lock = if (scoped) obj.uint("lk") ?: return else 0L
                    if (parsedEpoch < prev.stopEpoch || lock > 1L || (lock == 1L && parsedEpoch == 0L)) return
                    val parsedLatched = lock == 1L
                    if (listOf("atk", "dis", "bcn", "prb", "jam", "snf", "snfOn", "hop")
                            .any { (obj.uint(it) ?: 2L) > 1L } ||
                        obj.uint("sMode") !in 0L..6L || obj.uint("ch") !in 0L..255L ||
                        obj.uint("ok") == null || obj.uint("fail") == null ||
                        (obj.has("rem") && obj.uint("rem") !in 0L..Int.MAX_VALUE.toLong()) ||
                        (obj.has("active") && obj.uint("active") !in 0L..1L) ||
                        (obj.has("ap") && obj.uint("ap") !in 0L..1L)
                    ) return
                    val nextStatus = DeviceStatus(
                        attackEnabled = obj.optInt("atk") != 0,
                        disassocEnabled = obj.optInt("dis") != 0,
                        beaconFlood = obj.optInt("bcn") != 0,
                        probeFlood = obj.optInt("prb") != 0,
                        signalJam = obj.optInt("jam") != 0,
                        deauthSniff = obj.optInt("snf") != 0,
                        sniffing = obj.optInt("snfOn") != 0,
                        sniffMode = obj.optInt("sMode", SniffMode.STOP.code),
                        hopping = obj.optInt("hop") != 0,
                        channel = obj.optInt("ch"),
                        txOk = obj.optLong("ok"),
                        txFail = obj.optLong("fail"),
                        timedRemainingSec = obj.optInt("rem", 0),
                        stopEpoch = parsedEpoch,
                        stopLatched = parsedLatched
                    )
                    val current = prev.stopConfirmation
                    // Older firmware lacks the aggregate (scan, timers and AP retirement included).
                    // No heartbeat, including a fully idle one, acknowledges a particular rid.
                    val busy = nextStatus.isBusy || nextStatus.timedRemainingSec != 0 || obj.uint("active") == 1L
                    val idle = parsedLatched && !busy && obj.uint("active") == 0L && obj.uint("rem") == 0L &&
                        nextStatus.sniffMode == SniffMode.STOP.code && !_scanning.value
                    // A missing aggregate or local scan completion is not contrary device evidence.
                    // Remember a conflict for the whole epoch even if a later heartbeat is idle.
                    if (busy || !parsedLatched) observedConflictEpoch = parsedEpoch
                    val request = pendingStop
                    val observation = when {
                        !parsedLatched && (prev.stopLatched || pendingUnlockResetStopConfirmation) -> {
                            pendingUnlockResetStopConfirmation = false
                            pendingStop = null
                            StopConfirmationState()
                        }
                        current.status == StopConfirmationStatus.CONFIRMED_BY_DEVICE &&
                            (busy || !parsedLatched || parsedEpoch != current.deviceStopEpoch) -> StopConfirmationState()
                        request != null && current.isUnconfirmed && parsedEpoch > request.baseline -> current.copy(
                            status = StopConfirmationStatus.UNCONFIRMED_UNKNOWN,
                            detail = if (idle) "心跳显示已锁存且空闲，本次急停仍未确认" else "尚无有效急停回执，结果未知"
                        )
                        else -> current
                    }
                    _status.value = nextStatus.copy(stopConfirmation = observation)
                    if (obj.has("ap")) {
                        val apOn = obj.optInt("ap", 1) != 0
                        if (_config.value.apEnabled != apOn) {
                            _config.update { it.copy(apEnabled = apOn) }
                        }
                    }
                }
                BleMessageType.STOP_ACK -> handleStopAck(obj, line.session)
                BleMessageType.CONFIG -> {
                    // WD-19: 校验必需数值配置字段，避免残缺 cfg 帧以默认值 0 覆盖并误解锁设置写入
                    if (!hasRequiredNumbers(obj, "delay", "scan", "frames", "ch", "sc", "led")) {
                        return
                    }
                    if (obj.has("prov")) {
                        provisionedKnown = true
                    }
                    _config.update {
                        it.copy(
                            cycleDelayMs = obj.optLong("delay"),
                            scanTimeMs = obj.optLong("scan"),
                            numSendFrames = obj.optInt("frames"),
                            startChannel = obj.optInt("ch"),
                            scanBetweenCycles = obj.optInt("sc") != 0,
                            ledEnabled = obj.optInt("led") != 0,
                            apEnabled = obj.optInt("ap", 1) != 0,
                            provisioned = if (obj.has("prov")) obj.optInt("prov", 1) != 0 else it.provisioned,
                            adminPassSet = if (obj.has("adminSet")) obj.optInt("adminSet", 0) != 0 else it.adminPassSet,
                            firmwareVersion = if (obj.has("ver")) {
                                obj.optString("ver", it.firmwareVersion)
                            } else {
                                it.firmwareVersion
                            }
                        )
                    }
                    configSyncState = configSyncState.copy(cfgReceived = true)
                    _configSynced.value = configSyncState.isSynced
                }
                BleMessageType.IDENTITY -> {
                    if (obj.uint("cfgRid") == 1L) ridSession = line.session
                    // WD-05: 绝不读取或保存任何明文 "pass" 字段，仅同步只写脱敏元数据
                    val cur = _config.value
                    val nextPassSet = if (obj.has("passSet")) obj.optInt("passSet", 0) != 0 else cur.passSet
                    val nextPassVer = if (obj.has("passVer")) obj.optLong("passVer", cur.passVer) else cur.passVer
                    val nextAdminSet = if (obj.has("adminSet")) obj.optInt("adminSet", 0) != 0 else cur.adminPassSet
                    val nextAdminVer = if (obj.has("adminVer")) obj.optLong("adminVer", cur.adminVer) else cur.adminVer
                    val nextProvisioned = when {
                        obj.has("passSet") -> {
                            provisionedKnown = true
                            nextPassSet
                        }
                        !provisionedKnown && obj.has("pass") -> {
                            provisionedKnown = true
                            true
                        }
                        else -> cur.provisioned
                    }
                    val updated = cur.copy(
                        apSsid = if (obj.has("ssid")) obj.optString("ssid", cur.apSsid) else cur.apSsid,
                        bleName = if (obj.has("ble")) obj.optString("ble", cur.bleName) else cur.bleName,
                        passSet = nextPassSet,
                        passVer = nextPassVer,
                        provisioned = nextProvisioned,
                        adminPassSet = nextAdminSet,
                        adminVer = nextAdminVer
                    )
                    _config.value = updated
                    if (obj.has("ssid")) idSsidReceived = true
                    if (obj.has("passSet") || obj.has("passVer") || obj.has("pass")) idPassMetaReceived = true
                    if (obj.has("ble")) idBleReceived = true
                    if (idSsidReceived && idPassMetaReceived && idBleReceived) {
                        configSyncState = configSyncState.copy(idReceived = true)
                    }
                    _configSynced.value = configSyncState.isSynced

                    // P1-4: v2.3+ 固件会在 cfg_ack 前先发 id，仅在 1500ms 延迟兜底阶段启用 id 确认且绝不猜测 apPending=true
                    val matcher = pendingConfigMatcher
                    if (_savingConfig.value &&
                        ridSession != line.session && pendingConfig?.session == line.session &&
                        pendingConfig?.rid == 0L &&
                        legacyUncertainSession != line.session && allowIdentityFallbackForPendingConfig &&
                        matcher != null &&
                        matcher(obj, updated)
                    ) {
                        val pendingKey = pendingConfig?.key
                        val confirmToast = pendingConfigToastProvider?.invoke(
                            false,
                            updated,
                            _status.value
                        )
                        val clearAll = pendingClearDraftsOnConfirm
                        clearPendingConfigSave()
                        if (pendingKey.equals("ap_pass", ignoreCase = true)) {
                            _apPassClearSeq.update { it + 1 }
                        } else if (pendingKey.equals("admin_pass", ignoreCase = true)) {
                            _adminPassClearSeq.update { it + 1 }
                        }
                        if (clearAll) {
                            _configResetSeq.update { it + 1 }
                        }
                        if (confirmToast != null) {
                            showToast(confirmToast)
                        }
                    }
                }
                BleMessageType.CONFIG_ACK -> {
                    val ackKey = obj.optString("key", "").lowercase()
                    val ok = when (obj.uint("ok")) {
                        1L -> true
                        0L -> false
                        else -> return
                    }
                    val request = pendingConfig?.takeIf { it.key == ackKey } ?: settingRequests[ackKey]
                    if (request != null) {
                        if (!request.matches(obj, line.session, ok)) return
                        settingRequests.remove(ackKey)
                    } else if (ok || obj.has("rid") || ridSession == line.session ||
                        ackKey in listOf("ap_pass", "admin_pass", "reset_config", "ble_name", "ap_ssid")
                    ) return
                    val apPending = obj.optInt("apPending", 0) != 0
                    val errText = obj.optString("err", "")
                    val updated = if (request == null) _config.value else _config.value.let { cur ->
                        val nextPassVer = if (obj.has("passVer")) obj.optLong("passVer", cur.passVer) else cur.passVer
                        val nextAdminVer = if (obj.has("adminVer")) obj.optLong("adminVer", cur.adminVer) else cur.adminVer
                        var next = cur.copy(passVer = nextPassVer, adminVer = nextAdminVer)
                        if (ok) {
                            when {
                                ackKey.equals("ap_pass", ignoreCase = true) -> {
                                    provisionedKnown = true
                                    next = next.copy(passSet = true, provisioned = true)
                                }
                                ackKey.equals("admin_pass", ignoreCase = true) -> {
                                    next = next.copy(adminPassSet = true)
                                }
                                ackKey.equals("reset_config", ignoreCase = true) -> {
                                    provisionedKnown = true
                                    next = next.copy(passSet = false, provisioned = false, adminPassSet = false)
                                }
                            }
                        }
                        next
                    }
                    _config.value = updated

                    if (request != null && request === pendingConfig) {
                        val confirmToast = pendingConfigToastProvider?.invoke(apPending, updated, _status.value)
                        val clearAll = pendingClearDraftsOnConfirm
                        clearPendingConfigSave()
                        if (ok) {
                            if (ackKey.equals("ap_pass", ignoreCase = true)) {
                                _apPassClearSeq.update { it + 1 }
                            } else if (ackKey.equals("admin_pass", ignoreCase = true)) {
                                _adminPassClearSeq.update { it + 1 }
                            }
                            if (clearAll || ackKey.equals("reset_config", ignoreCase = true)) {
                                _configResetSeq.update { it + 1 }
                            }
                            if (confirmToast != null) {
                                showToast(confirmToast)
                            }
                        } else {
                            val safeErr = errText.ifBlank { "配置写入失败" }
                            lastConfigAckErrorText = errText.trim().ifBlank { null }
                            lastConfigAckErrorMs = monotonicMs()
                            showToast("保存失败: $safeErr")
                        }
                    } else if (!ok) {
                        val safeErr = errText.ifBlank { "配置写入失败" }
                        lastConfigAckErrorText = errText.trim().ifBlank { null }
                        lastConfigAckErrorMs = monotonicMs()
                        showToast("保存失败: $safeErr")
                    }
                }
                BleMessageType.PAIR_CODE -> handlePairReceipt(obj, line.session)
                BleMessageType.LOG -> {
                    val msg = obj.optString("m")
                    val isPacketFrame = msg.startsWith("[MGMT]") ||
                        msg.startsWith("[CTRL]") ||
                        msg.startsWith("[DATA]") ||
                        msg.startsWith("[EXT]")
                    if (isPacketFrame) {
                        val entry = SniffLogEntry.fromRaw(
                            id = nextSniffLogId.getAndIncrement(),
                            seq = nextSniffLogSeq++,
                            rawLog = msg
                        )
                        while (logRingBuffer.size >= MAX_SNIFF_LOGS) {
                            logRingBuffer.removeFirst()
                        }
                        logRingBuffer.addLast(entry)
                        logBatchDirty = true
                        scheduleOrFlushLogBatch()
                    } else if (msg.startsWith("[ERROR]") || msg.startsWith("[WARN]") || msg.startsWith("TX Stats:")) {
                        if (msg.startsWith("[ERROR]")) {
                            if (pendingConfig?.rid == 0L) {
                                legacyUncertainSession = line.session
                                clearPendingConfigSave()
                            }
                            if (_scanning.value && (!scanBeginReceivedForActiveScan || isScanBlockingErrorLog(msg))) {
                                cancelActiveScanUi()
                            }
                            val errPayload = msg.removePrefix("[ERROR]").trim()
                            val isDupOfConfigAck = lastConfigAckErrorText != null &&
                                errPayload.isNotEmpty() &&
                                errPayload == lastConfigAckErrorText &&
                                monotonicMs() - lastConfigAckErrorMs <= CONFIG_ACK_ERROR_DEDUP_WINDOW_MS
                            if (!isDupOfConfigAck) {
                                showToast(msg)
                            }
                        } else {
                            showToast(msg)
                        }
                    }
                }
                null -> Unit
            }
        } catch (_: Exception) {
            // 忽略无法解析的行
        }
    }

    private fun computeScanListState(
        aps: List<ApItem>,
        filter: BandFilter,
        sort: SortMode,
        query: String
    ): ScanListState {
        var count24 = 0
        var count5 = 0
        for (ap in aps) {
            if (ap.channel < 36) count24++ else count5++
        }
        val q = query.trim().lowercase()
        val filtered = aps.filter { ap ->
            val bandMatch = when (filter) {
                BandFilter.ALL -> true
                BandFilter.G24 -> ap.channel < 36
                BandFilter.G5 -> ap.channel >= 36
            }
            val queryMatch = q.isEmpty() ||
                ap.ssid.lowercase().contains(q) ||
                ap.bssid.lowercase().contains(q)
            bandMatch && queryMatch
        }.sortedWith(
            when (sort) {
                SortMode.RSSI -> compareByDescending<ApItem> { it.rssi }.thenBy { it.index }
                SortMode.CHANNEL -> compareBy<ApItem> { it.channel }.thenByDescending { it.rssi }
            }
        )
        return ScanListState(
            totalCount = aps.size,
            count24G = count24,
            count5G = count5,
            filteredAps = filtered
        )
    }

    fun showToast(msg: String) {
        _toast.value = msg
    }

    fun clearToast() {
        _toast.value = null
    }

    fun toggleSelect(index: Int) {
        val cur = _selected.value
        _selected.value = if (cur.contains(index)) cur - index else cur + index
    }

    fun setBandFilter(f: BandFilter) {
        _bandFilter.value = f
    }

    fun setSortMode(s: SortMode) {
        _sortMode.value = s
    }

    fun setSearchQuery(q: String) {
        _searchQuery.value = q.replace("\r", "").replace("\n", "")
    }

    fun toggleAutoScroll() {
        _autoScroll.value = !_autoScroll.value
    }

    fun clearSelection() {
        pendingSelectedIndices.clear()
        _selected.value = emptySet()
    }

    fun selectAll() {
        flushApBatchNow()
        val filter = _bandFilter.value
        val query = _searchQuery.value.trim().lowercase()
        _selected.value = _apList.value
            .filter { ap ->
                val bandMatch = when (filter) {
                    BandFilter.ALL -> true
                    BandFilter.G24 -> ap.channel < 36
                    BandFilter.G5 -> ap.channel >= 36
                }
                val queryMatch = query.isEmpty() ||
                    ap.ssid.lowercase().contains(query) ||
                    ap.bssid.lowercase().contains(query)
                bandMatch && queryMatch
            }
            .map { it.index }
            .toSet()
    }

    fun clearLogs() {
        logFlushJob?.cancel()
        logFlushJob = null
        logBatchDirty = false
        logRingBuffer.clear()
        nextSniffLogSeq = 1L
        _logs.value = emptyList()
        if (ble.connectionState.value == BleManager.ConnectionState.CONNECTED) {
            if (ble.sendCommand("clear_logs")) {
                showToast("已清空抓包日志并同步至开发板")
            }
        } else {
            showToast("已清空本地抓包日志")
        }
    }

    // ---- 命令发送（复用固件 executeCommand 指令集）----

    fun sendScan() {
        if (ble.connectionState.value != BleManager.ConnectionState.CONNECTED) {
            ble.sendCommand("scan")
            return
        }
        if (_scanning.value) {
            return
        }
        if (_status.value.stopLatched) {
            val epoch = _status.value.stopEpoch
            showToast(
                if (epoch > 0L) {
                    "急停安全锁已启用 (代次 #$epoch)，请先解除锁定后再扫描"
                } else {
                    "急停安全锁已启用，请先解除锁定后再扫描"
                }
            )
            return
        }
        if (provisionedKnown && !_config.value.provisioned) {
            showToast("设备处于安全待激活态，请先在「设备参数」设置自定义热点密码")
            return
        }
        if (!ble.sendCommand("scan")) {
            return
        }
        // WD-07: 扫描未提交前保留原有热点列表与勾选状态，防止取消/失败/超时清空旧表
        scanBeginReceivedForActiveScan = false
        _scanning.value = true
        startScanWatchdog()
    }

    fun sendStartDeauth() {
        if (_status.value.attackEnabled) {
            if (ble.sendCommand("pause deauth")) {
                showToast("已关闭 Deauth 压制")
            }
            return
        }
        sendTargetedAttackCommand("start deauther")
    }

    fun sendDisassoc() {
        if (_status.value.disassocEnabled) {
            if (ble.sendCommand("disassoc")) {
                showToast("已关闭 Disassoc 剥离")
            }
            return
        }
        sendTargetedAttackCommand("disassoc")
    }

    fun sendRandomAttack() {
        flushApBatchNow()
        if (_apList.value.isEmpty()) {
            showToast("请先扫描周围 Wi-Fi 网络")
            return
        }
        if (ble.sendCommand("random_attack")) {
            showToast("已触发随机信道抽样测试")
        }
    }

    fun sendStopAll() {
        stopRequestCounter = if (stopRequestCounter >= 0xffff_ffffL) 1L else stopRequestCounter + 1L
        val request = StopRequest(ble.sessionId, stopRequestCounter, status.value.stopEpoch)
        stopReceiptWatchdogJob?.cancel()
        pendingStop = null
        pendingUnlockResetStopConfirmation = false
        if (!ble.sendEmergencyStop(request.rid, request.session)) {
            setStopConfirmation(StopConfirmationState(
                status = StopConfirmationStatus.WRITE_FAILED,
                requestId = request.rid,
                detail = "停止指令未能提交，设备状态未确认"
            ))
            return
        }
        pendingStop = request
        setStopConfirmation(StopConfirmationState(
            status = StopConfirmationStatus.PENDING_UNCONFIRMED,
            requestId = request.rid,
            detail = "停止指令已提交，结果未确认（等待设备回执）"
        ))
        showToast("停止指令已提交，结果未确认")
        stopReceiptWatchdogJob = viewModelScope.launch {
            delay(STOP_RECEIPT_TIMEOUT_MS)
            val cur = status.value.stopConfirmation
            if (pendingStop == request && cur.status == StopConfirmationStatus.PENDING_UNCONFIRMED) {
                setStopConfirmation(cur.copy(
                    status = StopConfirmationStatus.UNCONFIRMED_UNKNOWN,
                    detail = "2 秒内未收到设备停止回执，请核对板子状态或重试"
                ))
                showToast("未收到有效急停回执，停止状态未知")
            }
        }
    }

    fun sendUnlockStop() {
        val epoch = _status.value.stopEpoch
        val cmd = if (epoch > 0L) "unlock $epoch" else "unlock"
        if (ble.sendCommand(cmd)) {
            pendingUnlockResetStopConfirmation = true
            showToast("已发送解除急停锁指令")
        }
    }

    private fun setStopConfirmation(next: StopConfirmationState) {
        _status.update { it.copy(stopConfirmation = next) }
    }

    private fun handleStopAck(obj: JSONObject, session: Long) {
        val request = pendingStop ?: return
        if (request.session != session || session != ble.sessionId ||
            connectionState.value != BleManager.ConnectionState.CONNECTED ||
            obj.uint("rid") != request.rid
        ) return
        val cur = status.value
        val epoch = obj.uint("epoch")
        if (epoch == null || epoch <= request.baseline || epoch < cur.stopEpoch ||
            (epoch == cur.stopEpoch && observedConflictEpoch == epoch) ||
            obj.uint("locked") != 1L || obj.uint("active") != 0L ||
            (obj.has("command") && obj.opt("command") != "stop")
        ) {
            setStopConfirmation(cur.stopConfirmation.copy(
                status = StopConfirmationStatus.UNCONFIRMED_UNKNOWN,
                detail = "急停回执不完整、过期或仍有活动，停止状态未知"
            ))
            showToast("未收到有效急停回执，停止状态未知")
            return
        }
        pendingStop = null
        stopReceiptWatchdogJob?.cancel()
        stopReceiptWatchdogJob = null
        cancelActiveScanUi()
        // Publish task flags, latch and confirmation in one immutable snapshot.
        _status.value = cur.copy(
            attackEnabled = false, disassocEnabled = false, beaconFlood = false,
            probeFlood = false, signalJam = false, deauthSniff = false, sniffing = false,
            sniffMode = SniffMode.STOP.code, timedRemainingSec = 0,
            stopEpoch = epoch, stopLatched = true,
            stopConfirmation = cur.stopConfirmation.copy(
                status = StopConfirmationStatus.CONFIRMED_BY_DEVICE,
                deviceStopEpoch = epoch, detail = "设备已确认停止 (代次 #$epoch)"
            )
        )
        showToast("设备已确认停止")
    }

    private fun handleWriteOutcomeOnMain(outcome: CommandWriteOutcome) {
        if (!outcome.urgent) {
            if ((outcome is CommandWriteOutcome.Failed || outcome is CommandWriteOutcome.AckTimeoutUnconfirmed) &&
                outcome.redactedCmd.equals("scan", ignoreCase = true) &&
                _scanning.value &&
                !scanBeginReceivedForActiveScan
            ) {
                cancelActiveScanUi()
            }
            return
        }
        val request = pendingStop
        if (request == null || outcome.sessionId != request.session || request.session != ble.sessionId ||
            outcome.requestId != request.rid || connectionState.value != BleManager.ConnectionState.CONNECTED
        ) {
            ignoredStopWriteOutcomes++
            return
        }
        val current = status.value.stopConfirmation
        if (outcome !is CommandWriteOutcome.AckConfirmed) {
            showToast("急停写入未确认，请核对设备状态")
        }
        when (outcome) {
            is CommandWriteOutcome.AckConfirmed -> {
                if (current.status == StopConfirmationStatus.PENDING_UNCONFIRMED) {
                    setStopConfirmation(current.copy(detail = "急停已获 GATT 写回调，结果待设备端停止回执确认"))
                }
            }
            is CommandWriteOutcome.AckTimeoutUnconfirmed -> setStopConfirmation(current.copy(
                status = StopConfirmationStatus.UNCONFIRMED_UNKNOWN,
                detail = "急停写回调超时（${outcome.timeoutMs}ms），设备执行结果未知，普通写暂停至重连"
            ))
            is CommandWriteOutcome.Failed -> setStopConfirmation(current.copy(
                status = StopConfirmationStatus.WRITE_FAILED,
                detail = outcome.reason
            ))
        }
    }

    fun sendTimedAttack(durationMs: Long) {
        if (durationMs <= 0L) {
            showToast("无效的定时攻击时长")
            return
        }
        sendTargetedAttackCommand(
            baseCmd = "attack_time $durationMs",
            successToast = "已启动 ${durationMs / 1000} 秒定时测试"
        )
    }

    fun sendBeaconFlood() {
        ble.sendCommand("beacon_flood")
    }

    fun sendProbeFlood() {
        ble.sendCommand("probe_flood")
    }

    fun sendSignalJam() {
        ble.sendCommand("signal_jam")
    }

    fun sendDeauthSniff() {
        ble.sendCommand("deauth_sniff")
    }

    fun sendSingleAp() {
        flushApBatchNow()
        val selectedIndices = _selected.value
        val apSnapshot = _apList.value
        val targetAp = apSnapshot
            .filter { it.index in selectedIndices }
            .minByOrNull { it.index }
        if (targetAp == null) {
            showToast("请先在扫描页选择一个目标")
            return
        }
        val seq = _scanSeq.value
        when (val prepared = BleCommandCodec.prepareSingleApBssidCommand(seq, targetAp.bssid, mtu.value)) {
            BleCommandCodec.PreparedCommand.Empty -> return
            is BleCommandCodec.PreparedCommand.Rejected -> {
                showToast(prepared.reason)
                return
            }
            is BleCommandCodec.PreparedCommand.Ready -> {
                if (ble.sendCommand(prepared.command)) {
                    val label = targetAp.ssid.ifBlank { targetAp.bssid }
                    showToast("已对目标 $label (${targetAp.bssid}) 突发测试帧")
                }
            }
        }
    }

    fun sendResetTxStats() {
        if (ble.sendCommand("reset_txstats")) {
            showToast("TX 统计计数已清零")
        }
    }

    fun sendStartSniff() {
        if (_status.value.sniffing) {
            sendStopSniff()
            return
        }
        ble.sendCommand("start sniff")
    }

    fun sendStopSniff() {
        ble.sendCommand("stop sniff")
    }

    fun sendSniffMode(mode: String) {
        ble.sendCommand("sniff $mode")
    }

    fun sendHopToggle(on: Boolean) {
        ble.sendCommand(if (on) "hop on" else "hop off")
    }

    fun sendSetChannel(ch: Int) {
        if (ble.connectionState.value != BleManager.ConnectionState.CONNECTED) {
            ble.sendCommand("set ch $ch")
            return
        }
        if (!_status.value.sniffing && _config.value.apEnabled) {
            showToast("热点开启中不可直接锁频，请先开启抓包或关闭热点")
            return
        }
        ble.sendCommand("set ch $ch")
    }

    private fun sendDebouncedSettingCommand(settingKey: String, cmd: String): Boolean {
        if (ble.connectionState.value != BleManager.ConnectionState.CONNECTED) {
            ble.sendCommand(cmd)
            return false
        }
        if (!_configSynced.value) {
            showToast("正在同步设备配置，请稍候")
            return false
        }
        if (_savingConfig.value) {
            showToast("正在写入配置，请稍候")
            return false
        }
        val now = monotonicMs()
        val last = settingWriteTimestamps[settingKey] ?: 0L
        if (now - last < SETTING_DEBOUNCE_MS) {
            return false
        }
        settingWriteTimestamps[settingKey] = now
        if (!cmd.startsWith("set ")) return ble.sendCommand(cmd)
        val request = configRequest(settingKey)
        settingRequests[settingKey] = request
        if (ble.sendCommand(request.wire(cmd), request.session)) return true
        settingRequests.remove(settingKey)
        return false
    }

    fun sendLedToggle(on: Boolean) {
        sendDebouncedSettingCommand("led", if (on) "set led on" else "set led off")
    }

    fun sendApToggle(on: Boolean) {
        if (on && provisionedKnown && !_config.value.provisioned) {
            showToast("设备处于安全待激活态，请先设置自定义热点密码")
            return
        }
        if (sendDebouncedSettingCommand("ap", if (on) "ap on" else "ap off")) {
            _config.update { it.copy(apEnabled = on) }
        }
    }

    fun sendSetFrames(n: Int) {
        sendDebouncedSettingCommand("num_frames", "set num_frames $n")
    }

    fun sendSetCycleDelay(ms: Long) {
        sendDebouncedSettingCommand("cycle_delay", "set cycle_delay $ms")
    }

    fun sendSetScanTime(ms: Long) {
        sendDebouncedSettingCommand("scan_time", "set scan_time $ms")
    }

    fun sendSetStartChannel(ch: Int) {
        sendDebouncedSettingCommand("start_channel", "set start_channel $ch")
    }

    fun sendSetScanCycles(on: Boolean) {
        sendDebouncedSettingCommand("scan_cycles", if (on) "set scan_cycles on" else "set scan_cycles off")
    }

    private fun clearPendingConfigSave() {
        val jobToCancel = configConfirmJob
        configConfirmJob = null
        pendingConfig = null
        pendingConfigMatcher = null
        pendingConfigToastProvider = null
        pendingClearDraftsOnConfirm = false
        allowIdentityFallbackForPendingConfig = false
        _savingConfig.value = false
        jobToCancel?.cancel()
    }

    private fun submitIdentityUpdate(
        configKey: String,
        cmd: String,
        timeoutToast: String,
        clearAllDraftsOnConfirm: Boolean = false,
        confirmToastProvider: (apPending: Boolean, DeviceConfig, DeviceStatus) -> String,
        fallbackIdMatcher: (JSONObject, DeviceConfig) -> Boolean
    ) {
        if (ble.connectionState.value != BleManager.ConnectionState.CONNECTED) {
            ble.sendCommand(cmd)
            return
        }
        if (_savingConfig.value) {
            showToast("正在写入配置，请稍候")
            return
        }
        configConfirmJob?.cancel()
        configConfirmJob = null
        val request = configRequest(configKey)
        if (request.rid == 0L && legacyUncertainSession == request.session) {
            showToast("旧固件上次保存结果未知，请重连核对后再保存")
            return
        }
        pendingConfig = request
        pendingConfigMatcher = fallbackIdMatcher
        pendingConfigToastProvider = confirmToastProvider
        pendingClearDraftsOnConfirm = clearAllDraftsOnConfirm
        allowIdentityFallbackForPendingConfig = false
        _savingConfig.value = true

        if (!ble.sendCommand(request.wire(cmd), request.session)) {
            clearPendingConfigSave()
            return
        }

        val newJob = viewModelScope.launch {
            delay(1500)
            if (_savingConfig.value && connectionState.value == BleManager.ConnectionState.CONNECTED) {
                allowIdentityFallbackForPendingConfig = request.rid == 0L
                ble.sendCommand("info", request.session)
            }
            delay(1800)
            if (pendingConfig == request) {
                if (request.rid == 0L) legacyUncertainSession = request.session
                clearPendingConfigSave()
                showToast(timeoutToast)
            }
        }
        if (_savingConfig.value) {
            configConfirmJob = newJob
        } else {
            newJob.cancel()
        }
    }

    fun refreshDeviceInfo(userTriggered: Boolean = false) {
        if (ble.connectionState.value != BleManager.ConnectionState.CONNECTED) {
            if (userTriggered) {
                showToast("设备未连接，请先连接 WiFi-Deck")
            }
            return
        }
        if (ble.sendCommand("info") && userTriggered) {
            showToast("正在从开发板同步最新配置...")
        }
    }

    fun sendSetBleName(name: String) {
        val trimmed = name.replace("\r", "").replace("\n", "").trim()
        val byteLen = trimmed.toByteArray(Charsets.UTF_8).size
        if (byteLen !in 1..26) {
            showToast("BLE 蓝牙名称长度需为 1~26 字节")
            return
        }
        submitIdentityUpdate(
            configKey = "ble_name",
            cmd = "set ble_name $trimmed",
            timeoutToast = "BLE 名称保存超时，请刷新核对",
            confirmToastProvider = { _, _, _ -> "BLE 名称已确认写入: $trimmed (重连后广播生效)" }
        ) { obj, cfg -> obj.has("ble") && cfg.bleName == trimmed }
    }

    fun sendSetApSsid(ssid: String) {
        val trimmed = ssid.replace("\r", "").replace("\n", "").trim()
        val byteLen = trimmed.toByteArray(Charsets.UTF_8).size
        if (byteLen !in 1..32) {
            showToast("Wi-Fi 热点名称长度需为 1~32 字节")
            return
        }
        submitIdentityUpdate(
            configKey = "ap_ssid",
            cmd = "set ap_ssid $trimmed",
            timeoutToast = "热点名称保存超时，请刷新核对",
            confirmToastProvider = { apPending, cfg, st ->
                when {
                    apPending -> "热点名称已确认写入: $trimmed，正重启热点"
                    !cfg.apEnabled -> "热点名称已确认写入: $trimmed（隐身模式已保存，开启热点后生效）"
                    st.isSniffing || st.deauthSniff -> "热点名称已确认写入: $trimmed（抓包中已保存，停止抓包恢复热点后生效）"
                    else -> "热点名称已确认写入: $trimmed"
                }
            }
        ) { obj, cfg -> obj.has("ssid") && cfg.apSsid == trimmed }
    }

    fun sendSetApPass(pass: String) {
        val trimmed = pass.replace("\r", "").replace("\n", "").trim()
        val byteLen = trimmed.toByteArray(Charsets.UTF_8).size
        if (byteLen !in 8..63) {
            showToast("WPA2 热点密码长度需为 8~63 字符/字节")
            return
        }
        if (trimmed == "12345678") {
            showToast("不能使用公开默认弱口令，请设置自定义热点密码")
            return
        }
        val wasUnprovisioned = !_config.value.provisioned
        val baselinePassVer = _config.value.passVer
        submitIdentityUpdate(
            configKey = "ap_pass",
            cmd = "set ap_pass $trimmed",
            timeoutToast = "热点密码保存超时，请刷新核对",
            confirmToastProvider = { apPending, cfg, st ->
                when {
                    wasUnprovisioned && cfg.provisioned -> "设备已激活：自定义热点密码已写入 Flash，热点正启动"
                    apPending -> "热点密码已确认写入并重启热点"
                    !cfg.apEnabled -> "热点密码已确认写入（隐身模式已保存，开启热点后生效）"
                    st.isSniffing || st.deauthSniff -> "热点密码已确认写入（抓包中已保存，停止抓包恢复热点后生效）"
                    else -> "热点密码已确认写入 Flash"
                }
            }
        ) { obj, cfg ->
            // WD-05: 兜底 id 回包仅比对无秘密版本号 passVer，绝不比对明文口令
            obj.has("passVer") && cfg.passSet && cfg.passVer > baselinePassVer
        }
    }

    fun sendSetAdminPass(pass: String) {
        val trimmed = pass.replace("\r", "").replace("\n", "").trim()
        val byteLen = trimmed.toByteArray(Charsets.UTF_8).size
        if (byteLen !in 8..63) {
            showToast("WebUI 管理口令长度需为 8~63 字符/字节")
            return
        }
        if (trimmed == "12345678") {
            showToast("WebUI 管理口令不能使用公开默认弱口令")
            return
        }
        val baselineAdminVer = _config.value.adminVer
        submitIdentityUpdate(
            configKey = "admin_pass",
            cmd = "set admin_pass $trimmed",
            timeoutToast = "WebUI 管理口令保存超时，请刷新核对",
            confirmToastProvider = { _, _, _ -> "WebUI 管理口令已加盐哈希保存至 Flash（现有网页会话已失效）" }
        ) { obj, cfg ->
            obj.has("adminVer") && cfg.adminPassSet && cfg.adminVer > baselineAdminVer
        }
    }

    private fun handlePairReceipt(obj: JSONObject, session: Long) {
        if (connectionState.value != BleManager.ConnectionState.CONNECTED) return
        val opening = when (obj.uint("open")) {
            0L -> false
            1L -> true
            else -> return
        }
        val pin = obj.opt("pin") as? String ?: return
        val ttl = obj.uint("ttl") ?: return
        if (opening && (!SIX_DIGIT_PIN_REGEX.matches(pin) || pin[0] == '0' || ttl !in 1L..60L)) return
        if (!opening && (pin.isNotEmpty() || ttl != 0L)) return
        val request = pendingPair
        if (request == null || session != request.session || request.opening != opening ||
            pairClockMs() - request.startedMs >= PAIR_CODE_FALLBACK_TIMEOUT_MS
        ) {
            // A spontaneous close can revoke a displayed PIN, but cannot confirm a user request.
            if (!opening && request == null) clearPairingCodeState()
            return
        }
        clearPairingCodeState()
        if (!opening) {
            showToast("设备已确认关闭蓝牙配对窗")
            return
        }
        // Charge transit and scheduling time to the display lifetime, never extend the device TTL.
        pairDeadlineMs = request.startedMs + ttl * 1000L
        val remaining = pairDeadlineMs - pairClockMs()
        if (remaining <= 0L) {
            showToast("配对码已过期，请重新申请")
            return
        }
        _pairingCodeState.value = BlePairingCodeState(
            pin = pin,
            remainingSec = ((remaining + 999L) / 1000L).toInt(),
            totalSec = ttl.toInt(),
            targetDeviceName = _config.value.bleName.ifBlank { "WiFi-Deck" },
            disconnectedForHandoff = false
        )
        pairCodeCountdownJob = viewModelScope.launch {
            while (_pairingCodeState.value != null) {
                delay((pairDeadlineMs - pairClockMs()).coerceIn(1L, 1000L))
                refreshPairingExpiry()
            }
        }
    }

    fun refreshPairingExpiry() {
        val current = _pairingCodeState.value ?: return
        val left = pairDeadlineMs - pairClockMs()
        if (left <= 0L) clearPairingCodeState()
        else _pairingCodeState.value = current.copy(remainingSec = ((left + 999L) / 1000L).toInt())
    }

    private fun clearPairingCodeState() {
        pendingPair = null
        pairDeadlineMs = 0L
        pairCodeWaitJob?.cancel()
        pairCodeWaitJob = null
        pairCodeCountdownJob?.cancel()
        pairCodeCountdownJob = null
        _pairingCodeState.value = null
    }

    private fun requestPairWindow(opening: Boolean) {
        if (pendingPair?.opening == opening) return
        clearPairingCodeState()
        if (connectionState.value != BleManager.ConnectionState.CONNECTED) {
            showToast("设备未连接，配对窗状态未知")
            return
        }
        val request = PairRequest(ble.sessionId, opening, pairClockMs())
        pendingPair = request
        if (!ble.sendCommand(if (opening) "pair" else "pair off")) {
            pendingPair = null
            showToast("未能提交请求，配对窗状态未知")
            return
        }
        showToast("等待设备确认配对窗状态")
        pairCodeWaitJob = viewModelScope.launch {
            delay(PAIR_CODE_FALLBACK_TIMEOUT_MS)
            if (pendingPair === request) {
                pendingPair = null
                showToast("未收到设备确认，配对窗状态未知")
            }
        }
    }

    fun sendOpenBlePairingWindow() = requestPairWindow(opening = true)

    fun disconnectForNewDevicePairing() {
        val cur = _pairingCodeState.value
        if (cur != null) {
            _pairingCodeState.value = cur.copy(disconnectedForHandoff = true)
        }
        if (ble.connectionState.value != BleManager.ConnectionState.DISCONNECTED) {
            disconnectBle()
        }
        showToast("已断开本机让出连接槽，请用新手机连接并输入 6 位配对码")
    }

    fun cancelBlePairingWindow() = requestPairWindow(opening = false)

    fun dismissPairingCodeAndReconnect() {
        clearPairingCodeState()
        if (ble.connectionState.value == BleManager.ConnectionState.DISCONNECTED) {
            requestBleConnect(autoTriggered = false)
        }
    }

    fun sendResetConfig() {
        val baselinePassVer = _config.value.passVer
        submitIdentityUpdate(
            configKey = "reset_config",
            cmd = "reset_config",
            timeoutToast = "恢复默认超时，请刷新核对",
            clearAllDraftsOnConfirm = true,
            confirmToastProvider = { _, cfg, _ ->
                if (!cfg.provisioned) {
                    "已恢复默认参数并进入安全待激活态，请重新设置自定义热点密码"
                } else {
                    "已确认恢复出厂默认名称与参数"
                }
            }
        ) { obj, cfg ->
            obj.has("passSet") &&
                !cfg.passSet &&
                !cfg.provisioned &&
                cfg.apSsid == "WiFi-Deck" &&
                cfg.bleName == "WiFi-Deck" &&
                cfg.passVer > baselinePassVer
        }
    }

    /** WD-06：原子下发绑定扫描代次与不可变 BSSID（或显式 @<seq> all）的攻击指令，超单包上限自动分批提交 */
    private fun sendTargetedAttackCommand(
        baseCmd: String,
        successToast: String? = null
    ): Boolean {
        flushApBatchNow()
        val selectedIndices = _selected.value
        if (selectedIndices.isEmpty()) {
            showToast("请先在扫描页选择至少一个目标")
            return false
        }
        if (ble.connectionState.value != BleManager.ConnectionState.CONNECTED) {
            ble.sendCommand(baseCmd)
            return false
        }
        val apSnapshot = _apList.value
        val selectedApsSnapshot = apSnapshot
            .filter { it.index in selectedIndices }
            .sortedBy { it.index }
        if (selectedApsSnapshot.isEmpty()) {
            showToast("请先在扫描页选择至少一个目标")
            return false
        }
        val seq = _scanSeq.value
        if (seq <= 0L) {
            showToast("扫描代次无效，请先重新扫描")
            return false
        }
        val allExplicitlySelected = apSnapshot.size > 1 && selectedApsSnapshot.size == apSnapshot.size
        val bssids = selectedApsSnapshot.map { it.bssid }
        val ok = ble.sendTargetedBssidCommand(
            baseCmd = baseCmd,
            scanSeq = seq,
            bssids = bssids,
            selectAll = allExplicitlySelected
        )
        if (ok && successToast != null) {
            showToast(successToast)
        }
        return ok
    }
}
