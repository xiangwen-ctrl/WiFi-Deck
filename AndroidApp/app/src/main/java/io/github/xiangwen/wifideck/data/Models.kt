package io.github.xiangwen.wifideck.data

import androidx.compose.runtime.Immutable

/** 固件 BLE JSON 上行消息类型（对应字段 "t"） */
enum class BleMessageType(val wireType: String) {
    SCAN_BEGIN("scan_begin"),
    SCAN_END("scan_end"),
    SYNC_BEGIN("sync_begin"),
    SYNC_END("sync_end"),
    AP("ap"),
    STATUS("st"),
    STOP_ACK("stop_ack"),
    CONFIG("cfg"),
    CONFIG_ACK("cfg_ack"),
    IDENTITY("id"),
    PAIR_CODE("pair_code"),
    LOG("log");

    companion object {
        private val BY_WIRE_TYPE: Map<String, BleMessageType> =
            entries.associateBy { it.wireType }

        fun fromWireType(type: String): BleMessageType? = BY_WIRE_TYPE[type]
    }
}

/** 802.11 混杂抓包过滤模式（与固件 enum SniffMode 0..6 严格对齐） */
enum class SniffMode(val code: Int, val commandArg: String, val label: String) {
    ALL(0, "all", "ALL 全量帧"),
    BEACON(1, "beacon", "Beacon 信标"),
    PROBE(2, "probe", "Probe 探测"),
    DEAUTH(3, "deauth", "Deauth 解认证"),
    EAPOL(4, "eapol", "EAPOL 握手包"),
    PWNAGOTCHI(5, "pwnagotchi", "Pwnagotchi"),
    STOP(6, "stop", "混杂模式");

    companion object {
        private val BY_CODE: Map<Int, SniffMode> =
            entries.associateBy { it.code }

        fun fromCode(code: Int): SniffMode = BY_CODE[code] ?: STOP
    }
}

/** 单个 Wi-Fi 热点（对应固件 JSON Lines 里的 "ap" 消息） */
@Immutable
data class ApItem(
    val index: Int,
    val ssid: String,
    val bssid: String,
    val channel: Int,
    val rssi: Int,
    val selected: Boolean = false
) {
    val band: String get() = if (channel >= 36) "5G" else "2.4G"
}

/** 设备状态（对应固件 "st" 状态心跳） */
@Immutable
data class DeviceStatus(
    val attackEnabled: Boolean = false,
    val disassocEnabled: Boolean = false,
    val beaconFlood: Boolean = false,
    val probeFlood: Boolean = false,
    val signalJam: Boolean = false,
    val deauthSniff: Boolean = false,
    val sniffing: Boolean = false,
    val sniffMode: Int = SniffMode.STOP.code,
    val hopping: Boolean = false,
    val channel: Int = 0,
    val txOk: Long = 0,
    val txFail: Long = 0,
    val timedRemainingSec: Int = 0,
    val stopEpoch: Long = 0L,
    val stopLatched: Boolean = false,
    val stopConfirmation: StopConfirmationState = StopConfirmationState()
) {
    val attacking: Boolean
        get() = attackEnabled || disassocEnabled || beaconFlood || probeFlood || signalJam || deauthSniff

    val isSniffing: Boolean
        get() = sniffing

    val isBusy: Boolean
        get() = attacking || sniffing

    val sniffModeEnum: SniffMode
        get() = SniffMode.fromCode(sniffMode)
}

/** 固件五态扫描结果枚举（WD-07，与固件 ScanOutcome 严格对齐） */
enum class ScanOutcome(val wireValue: String) {
    COMPLETED("completed"),
    PARTIAL("partial"),
    TIMEOUT("timeout"),
    CANCELLED("cancelled"),
    FAILED("failed");

    companion object {
        private val BY_WIRE: Map<String, ScanOutcome> = entries.associateBy { it.wireValue }

        fun fromWireValue(raw: String?): ScanOutcome? =
            if (raw.isNullOrBlank()) null else BY_WIRE[raw.lowercase()]
    }
}

/** 当前扫描结果的代次与完成度元数据（WD-06 / WD-07） */
@Immutable
data class ScanResultMeta(
    val scanSeq: Long = 0L,
    val outcome: ScanOutcome = ScanOutcome.COMPLETED,
    val doneBatches: Int = 0,
    val totalBatches: Int = 0
)

/** 设备配置（对应固件 "cfg"、"id" 与 "cfg_ack" 消息；WD-05：绝不保存口令明文） */
@Immutable
data class DeviceConfig(
    val cycleDelayMs: Long = 0,
    val scanTimeMs: Long = 0,
    val numSendFrames: Int = 0,
    val startChannel: Int = 0,
    val scanBetweenCycles: Boolean = false,
    val ledEnabled: Boolean = true,
    val apEnabled: Boolean = true,
    val provisioned: Boolean = false,
    val passSet: Boolean = false,
    val passVer: Long = 0L,
    val adminPassSet: Boolean = false,
    val adminVer: Long = 0L,
    val apSsid: String = "WiFi-Deck",
    val bleName: String = "WiFi-Deck",
    val firmwareVersion: String = ""
)

/** 配置握手双帧同步状态（需同时收到完整 "cfg" 与 "id" 才视为已同步） */
data class ConfigSyncState(
    val cfgReceived: Boolean = false,
    val idReceived: Boolean = false
) {
    val isSynced: Boolean get() = cfgReceived && idReceived
}

/** BLE 扫描/连接前置门禁引导弹窗状态（权限解释、永久拒绝跳转、蓝牙开关、Android 8~11 定位开关） */
sealed interface BleGatePrompt {
    data class PermissionRationale(val isAndroid12Plus: Boolean) : BleGatePrompt
    data class PermissionPermanentlyDenied(val isAndroid12Plus: Boolean) : BleGatePrompt
    data object BluetoothDisabled : BleGatePrompt
    data object LocationDisabled : BleGatePrompt
}

/** 已配对手机开启 60s BLE 配对窗后收到的一次性 6 位配对码展示状态（跨主动断开让位保持可见） */
@Immutable
data class BlePairingCodeState(
    val pin: String,
    val remainingSec: Int,
    val totalSec: Int,
    val targetDeviceName: String,
    val disconnectedForHandoff: Boolean = false
) {
    val isExpired: Boolean get() = remainingSec <= 0
    val formattedPin: String
        get() = if (pin.length == 6) "${pin.substring(0, 3)} ${pin.substring(3)}" else pin
}

/** 抓包日志预解析分类（避免 Compose 列表行内重复字符串匹配） */
enum class SniffLogCategory(val tagLabel: String, val isHighlight: Boolean) {
    EAPOL("EAPOL ", true),
    DEAUTH("DEAUTH", true),
    BEACON("BEACON", false),
    PROBE("PROBE ", false),
    FRAME("FRAME ", false);

    companion object {
        fun parse(rawLog: String): SniffLogCategory = when {
            rawLog.contains("EAPOL", ignoreCase = true) -> EAPOL
            rawLog.contains("Deauth", ignoreCase = true) ||
                rawLog.contains("Disassoc", ignoreCase = true) -> DEAUTH
            rawLog.contains("Beacon", ignoreCase = true) -> BEACON
            rawLog.contains("Probe", ignoreCase = true) -> PROBE
            else -> FRAME
        }
    }
}

/** 抓包终端日志条目：id 全局单调递增供 LazyColumn 稳定 key，seq 与预解析展示字段消除滑窗重绘 */
@Immutable
data class SniffLogEntry(
    val id: Long,
    val seq: Long,
    val formattedSeq: String,
    val category: SniffLogCategory,
    val displayText: String,
    val text: String
) {
    companion object {
        fun fromRaw(id: Long, seq: Long, rawLog: String): SniffLogEntry {
            val category = SniffLogCategory.parse(rawLog)
            val displayText = rawLog
                .removePrefix("[MGMT] ")
                .removePrefix("[DATA] ")
                .removePrefix("[CTRL] ")
                .removePrefix("[EXT] ")
            return SniffLogEntry(
                id = id,
                seq = seq,
                formattedSeq = "%03d".format(seq),
                category = category,
                displayText = displayText,
                text = rawLog
            )
        }
    }
}

/** 扫描页列表与频段计数派生状态（在 ViewModel 内合批计算，减少 Compose 重组与过滤排序开销） */
@Immutable
data class ScanListState(
    val totalCount: Int = 0,
    val count24G: Int = 0,
    val count5G: Int = 0,
    val filteredAps: List<ApItem> = emptyList()
)

/** 急停指令确认状态（A-02 阶段一：严格区分本地提交、回调超时未知与设备端回执确认） */
enum class StopConfirmationStatus {
    IDLE,
    PENDING_UNCONFIRMED,
    UNCONFIRMED_UNKNOWN,
    WRITE_FAILED,
    CONFIRMED_BY_DEVICE
}

@Immutable
data class StopConfirmationState(
    val status: StopConfirmationStatus = StopConfirmationStatus.IDLE,
    val requestId: Long = 0L,
    val detail: String? = null,
    val deviceStopEpoch: Long? = null
) {
    val isUnconfirmed: Boolean
        get() = status == StopConfirmationStatus.PENDING_UNCONFIRMED ||
            status == StopConfirmationStatus.UNCONFIRMED_UNKNOWN
}
