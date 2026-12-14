package io.github.xiangwen.wifideck.data

import kotlinx.coroutines.flow.StateFlow
import java.io.ByteArrayOutputStream

/** 单次 GATT 下行指令写出结果（用于区分 GATT 写回调成功、写超时未知与写入失败；cmd 均已脱敏） */
sealed class CommandWriteOutcome {
    abstract val redactedCmd: String
    abstract val urgent: Boolean
    abstract val sessionId: Long
    abstract val requestId: Long

    data class AckConfirmed(
        override val redactedCmd: String,
        override val urgent: Boolean,
        override val sessionId: Long = 0L,
        override val requestId: Long = 0L
    ) : CommandWriteOutcome()

    data class AckTimeoutUnconfirmed(
        override val redactedCmd: String,
        override val urgent: Boolean,
        val timeoutMs: Long,
        override val sessionId: Long = 0L,
        override val requestId: Long = 0L
    ) : CommandWriteOutcome()

    data class Failed(
        override val redactedCmd: String,
        override val urgent: Boolean,
        val reason: String,
        val statusCode: Int? = null,
        val fatal: Boolean = false,
        override val sessionId: Long = 0L,
        override val requestId: Long = 0L
    ) : CommandWriteOutcome()
}

/** BLE 传输层抽象：生产环境由 [BleManager] 实现，通过 [io.github.xiangwen.wifideck.ui.MainViewModel.Factory] 注入，JVM 单测可注入替身 */
interface BleTransport {
    val connectionState: StateFlow<BleManager.ConnectionState>
    val reconnectState: StateFlow<ReconnectUiState>
    val mtu: StateFlow<Int>
    val sessionId: Long
    var onLine: ((Long, String) -> Unit)?
    var onScanError: ((String) -> Unit)?
    var onWriteOutcome: ((CommandWriteOutcome) -> Unit)?
        get() = null
        set(_) {}

    fun sendCommand(cmd: String): Boolean
    fun sendCommand(cmd: String, expectedSession: Long): Boolean =
        expectedSession == sessionId && sendCommand(cmd)
    fun sendEmergencyStop(requestId: Long, expectedSession: Long): Boolean
    fun sendTargetedBssidCommand(
        baseCmd: String,
        scanSeq: Long,
        bssids: Collection<String>,
        selectAll: Boolean = false
    ): Boolean
    fun retryReconnect(): Boolean = false
    fun disconnect(userInitiated: Boolean = true)
    fun onBluetoothAdapterOff(): Boolean
    fun onBluetoothAdapterOn()
}

/**
 * 纯 Kotlin BLE 上行字节流分帧器：
 * 按字节边界累积直到遇见 `0x0A` (`\n`)，剥离末尾 `0x0D` (`\r`) 后再整行 UTF-8 解码，
 * 避免跨 Notify 分片的多字节中文乱码，并在单行超出 [maxLineBytes] 后丢弃至下一个 `\n` 再恢复解析。
 */
internal class BleLineFramer(
    private val maxLineBytes: Int = DEFAULT_MAX_LINE_BYTES
) {
    companion object {
        const val DEFAULT_MAX_LINE_BYTES = 4096
    }

    private val buffer = ByteArrayOutputStream(512)
    private var oversizeDrop = false
    var droppedFrames = 0L
        private set

    fun reset() {
        droppedFrames = 0
        buffer.reset()
        oversizeDrop = false
    }

    fun feed(chunk: ByteArray, onDropWarning: ((String) -> Unit)? = null): List<String> {
        if (chunk.isEmpty()) return emptyList()
        val completedLines = mutableListOf<String>()
        var cursor = 0
        while (cursor < chunk.size) {
            var nlPos = -1
            for (i in cursor until chunk.size) {
                if (chunk[i] == 0x0A.toByte()) {
                    nlPos = i
                    break
                }
            }
            if (oversizeDrop) {
                if (nlPos == -1) {
                    break
                }
                oversizeDrop = false
                buffer.reset()
                cursor = nlPos + 1
                continue
            }

            if (nlPos != -1) {
                val sliceLen = nlPos - cursor
                if (buffer.size() + sliceLen > maxLineBytes) {
                    droppedFrames++
                    onDropWarning?.invoke("RX line exceeded ${maxLineBytes}B, dropping oversized frame")
                    buffer.reset()
                } else {
                    if (sliceLen > 0) {
                        buffer.write(chunk, cursor, sliceLen)
                    }
                    val rawBytes = buffer.toByteArray()
                    buffer.reset()
                    var validEnd = rawBytes.size
                    while (validEnd > 0 && rawBytes[validEnd - 1] == 0x0D.toByte()) {
                        validEnd--
                    }
                    val decoded = String(rawBytes, 0, validEnd, Charsets.UTF_8).trim()
                    if (decoded.startsWith("{") && decoded.endsWith("}")) {
                        completedLines.add(decoded)
                    } else {
                        droppedFrames++
                        if (decoded.isNotEmpty()) onDropWarning?.invoke("Incomplete RX frame")
                    }
                }
                cursor = nlPos + 1
            } else {
                val remaining = chunk.size - cursor
                if (buffer.size() + remaining > maxLineBytes) {
                    droppedFrames++
                    onDropWarning?.invoke("RX buffer exceeded ${maxLineBytes}B without newline, dropping until next LF")
                    buffer.reset()
                    oversizeDrop = true
                } else {
                    buffer.write(chunk, cursor, remaining)
                }
                break
            }
        }
        return completedLines
    }
}

/** 纯 Kotlin 下行指令校验、换行注入清洗与 ATT MTU 负载边界计算 */
internal object BleCommandCodec {
    const val MAX_CMD_BYTES = 219
    const val MIN_MTU_PAYLOAD_BYTES = 20

    sealed class PreparedCommand {
        data object Empty : PreparedCommand()
        data class Ready(
            val command: String,
            val urgent: Boolean,
            val wireBytesLength: Int
        ) : PreparedCommand()

        data class Rejected(val reason: String) : PreparedCommand()
    }

    sealed class PreparedCommandBatch {
        data object Empty : PreparedCommandBatch()
        data class Ready(val commands: List<String>) : PreparedCommandBatch()
        data class Rejected(val reason: String) : PreparedCommandBatch()
    }

    private val STRICT_BSSID_REGEX = Regex("^([0-9A-Fa-f]{2}:){5}[0-9A-Fa-f]{2}$")

    /** 返回指定 ATT MTU 下单次写入允许的最大指令 UTF-8 字节数（始终受 (MTU - 3) 约束且介于 20..219B） */
    fun maxCommandPayloadBytes(mtu: Int): Int {
        return (mtu - 3)
            .coerceAtLeast(MIN_MTU_PAYLOAD_BYTES)
            .coerceAtMost(MAX_CMD_BYTES)
    }

    fun sanitizeCommand(raw: String): String {
        return raw.replace("\r", "").replace("\n", "").trim()
    }

    /**
     * 对写入失败提示与重试日志中的指令做凭据脱敏（WD-05）：
     * 敏感命令仅保留操作名（如 "set ap_pass"），绝不拼接明文凭据参数。
     */
    fun redactForDiagnostics(rawCmd: String): String {
        val normalized = sanitizeCommand(rawCmd)
        if (normalized.isEmpty()) return ""
        val tokens = normalized.split(Regex("\\s+"))
        if (tokens.isEmpty()) return ""
        val op = tokens[0].lowercase()
        if (op == "set" && tokens.size >= 2) {
            val key = tokens[1].lowercase()
            if (key == "ap_pass" ||
                key.contains("pass") ||
                key.contains("secret") ||
                key.contains("token") ||
                key.contains("auth") ||
                key.contains("key")
            ) {
                return "set ${tokens[1]}"
            }
        }
        if (op == "ap_pass" ||
            op == "admin_pass" ||
            op == "set_ap_pass" ||
            op == "set_admin_pass" ||
            op == "pass" ||
            op == "password" ||
            op == "auth" ||
            op == "login" ||
            op == "token" ||
            op == "secret"
        ) {
            return tokens[0]
        }
        return normalized
    }

    private val EMERGENCY_STOP_WITH_RID_REGEX =
        Regex("^stop(?:\\s+all)?\\s+#([1-9]\\d*)$", RegexOption.IGNORE_CASE)

    fun isEmergencyStopCommand(trimmedCmd: String): Boolean {
        return trimmedCmd.equals("stop", ignoreCase = true) ||
            trimmedCmd.equals("stop all", ignoreCase = true) ||
            trimmedCmd.equals("stop deauther", ignoreCase = true) ||
            EMERGENCY_STOP_WITH_RID_REGEX.matches(trimmedCmd)
    }

    fun prepareCommand(rawCmd: String, mtu: Int): PreparedCommand {
        val normalized = sanitizeCommand(rawCmd)
        if (normalized.isEmpty()) return PreparedCommand.Empty
        val wireBytesLen = normalized.toByteArray(Charsets.UTF_8).size
        if (isEmergencyStopCommand(normalized)) {
            return PreparedCommand.Ready(
                command = normalized,
                urgent = true,
                wireBytesLength = wireBytesLen
            )
        }
        val maxBytes = maxCommandPayloadBytes(mtu)
        if (wireBytesLen > MAX_CMD_BYTES) {
            return PreparedCommand.Rejected("指令过长 (${wireBytesLen}B > ${MAX_CMD_BYTES}B)，已拦截")
        }
        if (wireBytesLen > maxBytes) {
            return PreparedCommand.Rejected(
                "当前蓝牙 MTU($mtu) 负载上限 ${maxBytes}B，无法完整发送 ${wireBytesLen}B 指令"
            )
        }
        return PreparedCommand.Ready(
            command = normalized,
            urgent = false,
            wireBytesLength = wireBytesLen
        )
    }

    fun normalizeStrictBssid(raw: String): String? {
        val trimmed = sanitizeCommand(raw).uppercase()
        return if (STRICT_BSSID_REGEX.matches(trimmed)) trimmed else null
    }

    fun prepareSingleApBssidCommand(
        scanSeq: Long,
        bssid: String,
        mtu: Int
    ): PreparedCommand {
        if (scanSeq <= 0L) {
            return PreparedCommand.Rejected("扫描代次无效，请先重新扫描")
        }
        val normalized = normalizeStrictBssid(bssid)
            ?: return PreparedCommand.Rejected("目标 BSSID 格式非法，已拦截")
        return prepareCommand("single_ap @$scanSeq $normalized", mtu)
    }

    /**
     * WD-06：生成绑定扫描代次与不可变 BSSID 的定向命令序列。
     * - 全选时优先使用单包 `<baseCmd> @<seq> all`；
     * - 勾选较少目标时单包原子发送 `<baseCmd> @<seq> <BSSID,...>`；
     * - 勾选较多目标超过单包上限（min(MTU-3, 219B)）时，自动拆分为同一 `@<seq>` 的
     *   `set target @<seq> ...` + `set target +@<seq> ...` 分批提交，最后以 `<baseCmd> @<seq>#<count>` 启动。
     */
    fun prepareTargetedBssidCommands(
        baseCmd: String,
        scanSeq: Long,
        bssids: Collection<String>,
        selectAll: Boolean,
        mtu: Int
    ): PreparedCommandBatch {
        val prefix = sanitizeCommand(baseCmd)
        if (prefix.isEmpty()) return PreparedCommandBatch.Empty
        if (scanSeq <= 0L) {
            return PreparedCommandBatch.Rejected("扫描代次无效，请先重新扫描")
        }
        val maxBytes = maxCommandPayloadBytes(mtu)

        if (selectAll) {
            val singleAll = "$prefix @$scanSeq all"
            if (singleAll.toByteArray(Charsets.UTF_8).size <= maxBytes) {
                return PreparedCommandBatch.Ready(listOf(singleAll))
            }
            val setAll = "set target @$scanSeq all"
            val launch = "$prefix @$scanSeq"
            if (setAll.toByteArray(Charsets.UTF_8).size <= maxBytes &&
                launch.toByteArray(Charsets.UTF_8).size <= maxBytes
            ) {
                return PreparedCommandBatch.Ready(listOf(setAll, launch))
            }
            return PreparedCommandBatch.Rejected(
                "当前蓝牙 MTU($mtu) 负载上限 ${maxBytes}B，无法发送目标指令（请等待 MTU 协商）"
            )
        }

        if (bssids.isEmpty()) {
            return PreparedCommandBatch.Rejected("请先在扫描页选择至少一个目标")
        }
        val uniqueBssids = LinkedHashSet<String>()
        for (raw in bssids) {
            val normalized = normalizeStrictBssid(raw)
                ?: return PreparedCommandBatch.Rejected("存在非法 BSSID 目标，已拦截")
            uniqueBssids.add(normalized)
        }
        val bssidList = uniqueBssids.toList()

        // Fast path: fits in a single atomic BLE packet
        val singleAtomic = "$prefix @$scanSeq ${bssidList.joinToString(",")}"
        if (singleAtomic.toByteArray(Charsets.UTF_8).size <= maxBytes) {
            return PreparedCommandBatch.Ready(listOf(singleAtomic))
        }

        // Multi-chunk path: submit same @<seq> list via set target @<seq> / +@<seq>, then launch with count guard
        val launchCmd = "$prefix @$scanSeq#${bssidList.size}"
        if (launchCmd.toByteArray(Charsets.UTF_8).size > maxBytes) {
            return PreparedCommandBatch.Rejected(
                "当前蓝牙 MTU($mtu) 负载上限 ${maxBytes}B，无法发送目标启动指令"
            )
        }

        val commands = mutableListOf<String>()
        var cursor = 0
        while (cursor < bssidList.size) {
            val chunkPrefix = if (commands.isEmpty()) {
                "set target @$scanSeq "
            } else {
                "set target +@$scanSeq "
            }
            val prefixBytes = chunkPrefix.toByteArray(Charsets.UTF_8).size
            val chunkItems = mutableListOf<String>()
            var usedBytes = prefixBytes
            while (cursor < bssidList.size) {
                val item = bssidList[cursor]
                val addBytes = (if (chunkItems.isEmpty()) 0 else 1) + item.length
                if (usedBytes + addBytes > maxBytes) {
                    break
                }
                chunkItems.add(item)
                usedBytes += addBytes
                cursor++
            }
            if (chunkItems.isEmpty()) {
                return PreparedCommandBatch.Rejected(
                    "当前蓝牙 MTU($mtu) 负载上限 ${maxBytes}B，单包无法容纳 BSSID 目标（请等待 MTU 协商完成）"
                )
            }
            commands.add(chunkPrefix + chunkItems.joinToString(","))
        }
        commands.add(launchCmd)
        if (commands.size > WriteAckTracker.MAX_CMD_QUEUE_SIZE) {
            return PreparedCommandBatch.Rejected(
                "所选目标过多（需拆分 ${commands.size} 条指令，超过队列上限 ${WriteAckTracker.MAX_CMD_QUEUE_SIZE}），请使用全选或减少数量"
            )
        }
        return PreparedCommandBatch.Ready(commands)
    }
}
