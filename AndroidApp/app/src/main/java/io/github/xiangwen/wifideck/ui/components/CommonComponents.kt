package io.github.xiangwen.wifideck.ui.components

import androidx.compose.foundation.BorderStroke
import androidx.compose.foundation.background
import androidx.compose.foundation.border
import androidx.compose.foundation.clickable
import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Box
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.PaddingValues
import androidx.compose.foundation.layout.Row
import androidx.compose.foundation.layout.Spacer
import androidx.compose.foundation.layout.WindowInsets
import androidx.compose.foundation.layout.WindowInsetsSides
import androidx.compose.foundation.layout.displayCutout
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.height
import androidx.compose.foundation.layout.only
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.layout.size
import androidx.compose.foundation.layout.statusBars
import androidx.compose.foundation.layout.union
import androidx.compose.foundation.layout.width
import androidx.compose.foundation.layout.windowInsetsPadding
import androidx.compose.foundation.shape.CircleShape
import androidx.compose.foundation.shape.RoundedCornerShape
import androidx.compose.material.icons.Icons
import androidx.compose.material.icons.automirrored.filled.BluetoothSearching
import androidx.compose.material.icons.filled.LockOpen
import androidx.compose.material.icons.filled.StopCircle
import androidx.compose.material3.AlertDialog
import androidx.compose.material3.Button
import androidx.compose.material3.ButtonDefaults
import androidx.compose.material3.Card
import androidx.compose.material3.CardDefaults
import androidx.compose.material3.Icon
import androidx.compose.material3.LinearProgressIndicator
import androidx.compose.material3.Surface
import androidx.compose.material3.Text
import androidx.compose.material3.TextButton
import androidx.compose.runtime.Composable
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.draw.clip
import androidx.compose.ui.graphics.Color
import androidx.compose.ui.graphics.vector.ImageVector
import androidx.compose.ui.res.stringResource
import androidx.compose.ui.text.font.FontFamily
import androidx.compose.ui.text.font.FontWeight
import androidx.compose.ui.text.style.TextAlign
import androidx.compose.ui.text.style.TextOverflow
import androidx.compose.ui.unit.dp
import androidx.compose.ui.unit.sp
import io.github.xiangwen.wifideck.R
import io.github.xiangwen.wifideck.data.BleGatePrompt
import io.github.xiangwen.wifideck.data.BleManager
import io.github.xiangwen.wifideck.data.BlePairingCodeState
import io.github.xiangwen.wifideck.data.DeviceConfig
import io.github.xiangwen.wifideck.data.DeviceStatus
import io.github.xiangwen.wifideck.data.ReconnectUiState
import io.github.xiangwen.wifideck.ui.theme.DeckColors

@Composable
fun TopStatusHeader(
    state: BleManager.ConnectionState,
    reconnectState: ReconnectUiState = ReconnectUiState(),
    status: DeviceStatus,
    config: DeviceConfig,
    apCount: Int,
    selectedCount: Int,
    onConnect: () -> Unit,
    onRetryReconnect: () -> Unit = onConnect,
    onCancelConnect: () -> Unit = {},
    onStopAll: () -> Unit,
    onUnlockStop: () -> Unit = {}
) {
    val isBusy = status.attacking || status.sniffing
    val (ledColor, statusText) = when (state) {
        BleManager.ConnectionState.CONNECTED -> {
            val c = when {
                status.attacking -> DeckColors.Crimson
                status.sniffing -> DeckColors.Purple
                status.stopLatched -> DeckColors.Amber
                else -> DeckColors.BrightGreen
            }
            val sub = when {
                status.attacking -> "射频注入运行中"
                status.sniffing -> if (status.hopping) "混杂抓包 · 跳频中" else "混杂抓包 · 锁定 CH ${status.channel}"
                status.stopLatched -> "急停安全锁已启用 (代次 #${status.stopEpoch})"
                else -> "BLE 链路就绪"
            }
            c to sub
        }
        BleManager.ConnectionState.CONNECTING -> {
            val sub = if (reconnectState.isReconnecting) {
                stringResource(
                    R.string.ble_status_reconnecting,
                    reconnectState.attempt.coerceAtLeast(1),
                    reconnectState.maxAttempts
                )
            } else {
                "正在建立 GATT 握手..."
            }
            DeckColors.Amber to sub
        }
        BleManager.ConnectionState.SCANNING -> {
            val sub = if (reconnectState.isReconnecting) {
                stringResource(
                    R.string.ble_status_reconnecting_scan,
                    reconnectState.attempt.coerceAtLeast(1),
                    reconnectState.maxAttempts
                )
            } else {
                "正在搜索附近设备..."
            }
            DeckColors.Blue to sub
        }
        BleManager.ConnectionState.DISCONNECTED -> when {
            reconnectState.isReconnecting -> DeckColors.Amber to stringResource(
                R.string.ble_status_reconnecting,
                reconnectState.attempt.coerceAtLeast(1),
                reconnectState.maxAttempts
            )
            reconnectState.isExhausted -> DeckColors.Crimson to stringResource(R.string.ble_status_reconnect_exhausted)
            else -> DeckColors.TextMuted to "未连接开发板"
        }
    }

    Column(
        modifier = Modifier
            .fillMaxWidth()
            .background(DeckColors.BgSurface)
            .windowInsetsPadding(
                WindowInsets.statusBars
                    .union(WindowInsets.displayCutout)
                    .only(WindowInsetsSides.Top + WindowInsetsSides.Horizontal)
            ) // 自动避让系统状态栏与横屏/异形屏挖孔区域
    ) {
        // 第一行：硬件状态指示灯 + 设备名 + 动作胶囊
        Row(
            modifier = Modifier
                .fillMaxWidth()
                .padding(horizontal = 16.dp, vertical = 12.dp),
            verticalAlignment = Alignment.CenterVertically
        ) {
            // 双层呼吸感指示灯
            Box(
                modifier = Modifier
                    .size(28.dp)
                    .background(ledColor.copy(alpha = 0.14f), CircleShape),
                contentAlignment = Alignment.Center
            ) {
                Box(
                    modifier = Modifier
                        .size(10.dp)
                        .background(ledColor, CircleShape)
                )
            }

            Spacer(modifier = Modifier.width(12.dp))

            Column(modifier = Modifier.weight(1f)) {
                Row(verticalAlignment = Alignment.CenterVertically) {
                    Text(
                        text = config.bleName.ifBlank { "WiFi-Deck" },
                        color = DeckColors.TextPrimary,
                        fontSize = 17.sp,
                        fontWeight = FontWeight.Bold,
                        maxLines = 1,
                        overflow = TextOverflow.Ellipsis,
                        modifier = Modifier.weight(1f, fill = false)
                    )
                    Spacer(modifier = Modifier.width(8.dp))
                    Box(
                        modifier = Modifier
                            .background(
                                if (config.apEnabled) DeckColors.BgElevated else DeckColors.PurpleDim,
                                RoundedCornerShape(5.dp)
                            )
                            .padding(horizontal = 6.dp, vertical = 2.dp)
                    ) {
                        Text(
                            text = if (config.apEnabled) "2.4G / 5G" else "STEALTH",
                            color = if (config.apEnabled) DeckColors.TextSecondary else DeckColors.Purple,
                            fontSize = 10.sp,
                            fontFamily = FontFamily.Monospace,
                            fontWeight = FontWeight.SemiBold
                        )
                    }
                }
                Spacer(modifier = Modifier.height(2.dp))
                Text(
                    text = statusText,
                    color = DeckColors.TextSecondary,
                    fontSize = 12.sp,
                    maxLines = 1,
                    overflow = TextOverflow.Ellipsis
                )
            }

            if (isBusy) {
                Button(
                    onClick = onStopAll,
                    colors = ButtonDefaults.buttonColors(containerColor = DeckColors.Crimson),
                    contentPadding = PaddingValues(horizontal = 12.dp, vertical = 0.dp),
                    shape = RoundedCornerShape(8.dp),
                    modifier = Modifier.height(34.dp)
                ) {
                    Icon(
                        imageVector = Icons.Default.StopCircle,
                        contentDescription = null,
                        modifier = Modifier.size(15.dp),
                        tint = Color.White
                    )
                    Spacer(modifier = Modifier.width(5.dp))
                    Text("急停", fontSize = 12.sp, fontWeight = FontWeight.Bold, color = Color.White)
                }
            } else if (state == BleManager.ConnectionState.CONNECTED && status.stopLatched) {
                Button(
                    onClick = onUnlockStop,
                    colors = ButtonDefaults.buttonColors(containerColor = DeckColors.Amber),
                    contentPadding = PaddingValues(horizontal = 12.dp, vertical = 0.dp),
                    shape = RoundedCornerShape(8.dp),
                    modifier = Modifier.height(34.dp)
                ) {
                    Icon(
                        imageVector = Icons.Default.LockOpen,
                        contentDescription = null,
                        modifier = Modifier.size(15.dp),
                        tint = DeckColors.BgPrimary
                    )
                    Spacer(modifier = Modifier.width(5.dp))
                    Text("解除锁", fontSize = 12.sp, fontWeight = FontWeight.Bold, color = DeckColors.BgPrimary)
                }
            } else if (state == BleManager.ConnectionState.SCANNING ||
                state == BleManager.ConnectionState.CONNECTING ||
                reconnectState.isReconnecting
            ) {
                Button(
                    onClick = onCancelConnect,
                    colors = ButtonDefaults.buttonColors(containerColor = DeckColors.BgElevated),
                    contentPadding = PaddingValues(horizontal = 12.dp, vertical = 0.dp),
                    shape = RoundedCornerShape(8.dp),
                    modifier = Modifier
                        .height(34.dp)
                        .border(1.dp, DeckColors.BorderStrong, RoundedCornerShape(8.dp))
                ) {
                    Text(
                        text = when {
                            reconnectState.isReconnecting -> "取消重连"
                            state == BleManager.ConnectionState.SCANNING -> "取消搜索"
                            else -> "取消连接"
                        },
                        fontSize = 12.sp,
                        color = DeckColors.Amber,
                        fontWeight = FontWeight.Medium
                    )
                }
            } else if (state == BleManager.ConnectionState.DISCONNECTED) {
                Button(
                    onClick = if (reconnectState.isExhausted) onRetryReconnect else onConnect,
                    colors = ButtonDefaults.buttonColors(containerColor = DeckColors.BgElevated),
                    contentPadding = PaddingValues(horizontal = 12.dp, vertical = 0.dp),
                    shape = RoundedCornerShape(8.dp),
                    modifier = Modifier
                        .height(34.dp)
                        .border(1.dp, DeckColors.BorderStrong, RoundedCornerShape(8.dp))
                ) {
                    Icon(
                        imageVector = Icons.AutoMirrored.Filled.BluetoothSearching,
                        contentDescription = null,
                        modifier = Modifier.size(15.dp),
                        tint = if (reconnectState.isExhausted) DeckColors.Amber else DeckColors.Blue
                    )
                    Spacer(modifier = Modifier.width(5.dp))
                    Text(
                        text = if (reconnectState.isExhausted) stringResource(R.string.ble_retry_action) else "连接设备",
                        fontSize = 12.sp,
                        color = DeckColors.TextPrimary,
                        fontWeight = FontWeight.Medium
                    )
                }
            }
        }

        // 第二行：四格仪器遥测读数条
        Row(
            modifier = Modifier
                .fillMaxWidth()
                .padding(horizontal = 16.dp)
                .padding(bottom = 10.dp)
                .clip(RoundedCornerShape(10.dp))
                .background(DeckColors.BgPrimary)
                .border(1.dp, DeckColors.BorderSubtle, RoundedCornerShape(10.dp))
                .padding(vertical = 8.dp),
            verticalAlignment = Alignment.CenterVertically
        ) {
            TelemetryCell(
                label = "当前信道",
                value = if (status.channel > 0) "CH ${status.channel}" else "--",
                valueColor = if (status.hopping) DeckColors.Purple else DeckColors.Cyan,
                modifier = Modifier.weight(1f)
            )
            VerticalDividerLine()
            TelemetryCell(
                label = "发现热点",
                value = "$apCount",
                valueColor = DeckColors.TextPrimary,
                modifier = Modifier.weight(1f)
            )
            VerticalDividerLine()
            TelemetryCell(
                label = "锁定目标",
                value = "$selectedCount",
                valueColor = if (selectedCount > 0) DeckColors.Crimson else DeckColors.TextSecondary,
                modifier = Modifier.weight(1f)
            )
            VerticalDividerLine()
            TelemetryCell(
                label = "TX 成功/失败",
                value = "${status.txOk}/${status.txFail}",
                valueColor = if (status.txOk > 0) DeckColors.BrightGreen else DeckColors.TextSecondary,
                modifier = Modifier.weight(1.25f)
            )
        }

        // 第三行：当前激活任务横幅（仅在攻击或嗅探进行中展示）
        val activeTaskLabel = activeTaskDescription(status)
        if (activeTaskLabel != null) {
            Row(
                modifier = Modifier
                    .fillMaxWidth()
                    .background(if (status.attacking) DeckColors.CrimsonDim else DeckColors.PurpleDim)
                    .padding(horizontal = 16.dp, vertical = 6.dp),
                verticalAlignment = Alignment.CenterVertically
            ) {
                Box(
                    modifier = Modifier
                        .size(7.dp)
                        .background(
                            if (status.attacking) DeckColors.Crimson else DeckColors.Purple,
                            CircleShape
                        )
                )
                Spacer(modifier = Modifier.width(8.dp))
                Text(
                    text = activeTaskLabel,
                    color = DeckColors.TextPrimary,
                    fontSize = 12.sp,
                    fontWeight = FontWeight.Medium,
                    maxLines = 1,
                    overflow = TextOverflow.Ellipsis
                )
            }
        }

        // 第四行：3A 自动重连耗尽后的非阻塞重试提示条
        if (state == BleManager.ConnectionState.DISCONNECTED && reconnectState.isExhausted) {
            val detail = reconnectState.lastError?.takeIf { it.isNotBlank() }
            Row(
                modifier = Modifier
                    .fillMaxWidth()
                    .background(DeckColors.CrimsonDim)
                    .clickable { onRetryReconnect() }
                    .padding(horizontal = 16.dp, vertical = 7.dp),
                verticalAlignment = Alignment.CenterVertically
            ) {
                Box(
                    modifier = Modifier
                        .size(7.dp)
                        .background(DeckColors.Crimson, CircleShape)
                )
                Spacer(modifier = Modifier.width(8.dp))
                Text(
                    text = if (detail != null) {
                        "${stringResource(R.string.ble_status_reconnect_exhausted)} · $detail"
                    } else {
                        stringResource(R.string.ble_status_reconnect_exhausted)
                    },
                    color = DeckColors.TextPrimary,
                    fontSize = 12.sp,
                    fontWeight = FontWeight.Medium,
                    maxLines = 1,
                    overflow = TextOverflow.Ellipsis,
                    modifier = Modifier.weight(1f)
                )
                Spacer(modifier = Modifier.width(8.dp))
                Text(
                    text = stringResource(R.string.ble_retry_action),
                    color = DeckColors.Amber,
                    fontSize = 12.sp,
                    fontWeight = FontWeight.Bold
                )
            }
        }

        Box(
            modifier = Modifier
                .fillMaxWidth()
                .height(1.dp)
                .background(DeckColors.BorderSubtle)
        )
    }
}

@Composable
private fun TelemetryCell(
    label: String,
    value: String,
    valueColor: Color,
    modifier: Modifier = Modifier
) {
    Column(
        modifier = modifier,
        horizontalAlignment = Alignment.CenterHorizontally
    ) {
        Text(
            text = value,
            color = valueColor,
            fontSize = 13.sp,
            fontWeight = FontWeight.Bold,
            fontFamily = FontFamily.Monospace,
            maxLines = 1
        )
        Spacer(modifier = Modifier.height(1.dp))
        Text(
            text = label,
            color = DeckColors.TextMuted,
            fontSize = 10.sp,
            maxLines = 1
        )
    }
}

@Composable
private fun VerticalDividerLine() {
    Box(
        modifier = Modifier
            .width(1.dp)
            .height(22.dp)
            .background(DeckColors.BorderSubtle)
    )
}

private fun activeTaskDescription(status: DeviceStatus): String? {
    val active = mutableListOf<String>()
    if (status.attackEnabled) active.add("Deauth 压制")
    if (status.disassocEnabled) active.add("Disassoc 剥离")
    if (status.beaconFlood) active.add("Beacon 伪热点泛洪")
    if (status.probeFlood) active.add("Probe 探测泛洪")
    if (status.signalJam) active.add("双频全信道阻塞")
    if (status.deauthSniff) active.add("Deauth 嗅探克隆")
    if (status.sniffing && !status.deauthSniff) {
        val modeName = when (status.sniffMode) {
            0 -> "ALL 全量帧"
            1 -> "Beacon 信标"
            2 -> "Probe 探测"
            3 -> "Deauth 解认证"
            4 -> "EAPOL 握手包"
            5 -> "Pwnagotchi"
            else -> "混杂模式"
        }
        active.add("抓包监听 ($modeName)")
    }
    if (active.isEmpty()) return null
    val suffix = if (status.timedRemainingSec > 0) " · 倒计时 ${status.timedRemainingSec}s" else ""
    return "运行中: ${active.joinToString(" + ")}$suffix"
}

@Composable
fun SectionHeader(title: String, subtitle: String? = null) {
    Row(
        modifier = Modifier
            .fillMaxWidth()
            .padding(top = 6.dp, bottom = 4.dp),
        verticalAlignment = Alignment.CenterVertically,
        horizontalArrangement = Arrangement.SpaceBetween
    ) {
        Text(
            text = title,
            color = DeckColors.TextPrimary,
            fontSize = 14.sp,
            fontWeight = FontWeight.SemiBold
        )
        if (subtitle != null) {
            Text(
                text = subtitle,
                color = DeckColors.TextMuted,
                fontSize = 11.sp
            )
        }
    }
}

@Composable
fun DeckFilterChip(
    label: String,
    selected: Boolean = false,
    accentColor: Color = DeckColors.Crimson,
    onClick: () -> Unit
) {
    val bgColor = if (selected) accentColor.copy(alpha = 0.16f) else DeckColors.BgSurface
    val borderColor = if (selected) accentColor.copy(alpha = 0.65f) else DeckColors.BorderSubtle
    val textColor = if (selected) DeckColors.TextPrimary else DeckColors.TextSecondary
    Box(
        modifier = Modifier
            .height(32.dp)
            .clip(RoundedCornerShape(8.dp))
            .background(bgColor)
            .border(1.dp, borderColor, RoundedCornerShape(8.dp))
            .clickable { onClick() }
            .padding(horizontal = 11.dp),
        contentAlignment = Alignment.Center
    ) {
        Text(
            text = label,
            fontSize = 12.sp,
            fontWeight = if (selected) FontWeight.SemiBold else FontWeight.Normal,
            color = textColor
        )
    }
}

@Composable
fun SignalStrengthBars(rssi: Int, modifier: Modifier = Modifier) {
    val activeBars = DeckColors.rssiBars(rssi)
    val barColor = DeckColors.rssiColor(rssi)
    Row(
        modifier = modifier.height(14.dp),
        verticalAlignment = Alignment.Bottom,
        horizontalArrangement = Arrangement.spacedBy(2.dp)
    ) {
        for (i in 1..4) {
            val h = (4 + i * 2.5f).dp
            Box(
                modifier = Modifier
                    .width(3.dp)
                    .height(h)
                    .background(
                        if (i <= activeBars) barColor else DeckColors.BorderStrong,
                        RoundedCornerShape(1.dp)
                    )
            )
        }
    }
}

@Composable
fun TacticalActionCard(
    title: String,
    subtitle: String,
    icon: ImageVector,
    accentColor: Color,
    modifier: Modifier = Modifier,
    active: Boolean = false,
    onClick: () -> Unit
) {
    val containerColor = if (active) DeckColors.GreenDim else DeckColors.BgSurface
    val strokeColor = if (active) DeckColors.BrightGreen else DeckColors.BorderSubtle
    val iconTint = if (active) DeckColors.BrightGreen else accentColor

    Card(
        modifier = modifier
            .clip(RoundedCornerShape(12.dp))
            .clickable { onClick() },
        colors = CardDefaults.cardColors(containerColor = containerColor),
        shape = RoundedCornerShape(12.dp),
        border = BorderStroke(1.dp, strokeColor)
    ) {
        Column(modifier = Modifier.padding(14.dp)) {
            Row(verticalAlignment = Alignment.CenterVertically) {
                Surface(
                    modifier = Modifier.size(34.dp),
                    shape = RoundedCornerShape(9.dp),
                    color = iconTint.copy(alpha = 0.14f)
                ) {
                    Box(contentAlignment = Alignment.Center) {
                        Icon(
                            imageVector = icon,
                            contentDescription = null,
                            tint = iconTint,
                            modifier = Modifier.size(18.dp)
                        )
                    }
                }
                Spacer(modifier = Modifier.weight(1f))
                if (active) {
                    Row(
                        verticalAlignment = Alignment.CenterVertically,
                        modifier = Modifier
                            .background(DeckColors.BrightGreen.copy(alpha = 0.18f), RoundedCornerShape(6.dp))
                            .padding(horizontal = 7.dp, vertical = 3.dp)
                    ) {
                        Box(
                            modifier = Modifier
                                .size(6.dp)
                                .background(DeckColors.BrightGreen, CircleShape)
                        )
                        Spacer(modifier = Modifier.width(4.dp))
                        Text(
                            text = "运行中",
                            color = DeckColors.BrightGreen,
                            fontSize = 10.sp,
                            fontWeight = FontWeight.Bold
                        )
                    }
                }
            }
            Spacer(modifier = Modifier.height(10.dp))
            Text(
                text = title,
                color = DeckColors.TextPrimary,
                fontSize = 14.sp,
                fontWeight = FontWeight.SemiBold,
                maxLines = 1,
                overflow = TextOverflow.Ellipsis
            )
            Spacer(modifier = Modifier.height(3.dp))
            Text(
                text = if (active) "点击立即停止" else subtitle,
                color = if (active) DeckColors.BrightGreen else DeckColors.TextSecondary,
                fontSize = 11.sp,
                maxLines = 1,
                overflow = TextOverflow.Ellipsis
            )
        }
    }
}

@Composable
fun BleGatePromptDialog(
    prompt: BleGatePrompt,
    onConfirm: () -> Unit,
    onDismiss: () -> Unit
) {
    val (title, message, confirmLabel) = when (prompt) {
        is BleGatePrompt.PermissionRationale -> Triple(
            if (prompt.isAndroid12Plus) "需要蓝牙连接权限" else "需要蓝牙与定位权限",
            if (prompt.isAndroid12Plus) {
                "WiFi-Deck 需要「附近设备（蓝牙扫描与连接）」权限以发现并连接 BW16 (RTL8720DN) 开发板，仅用于 BLE 串口通信。"
            } else {
                "Android 8–11 系统要求授予「位置信息」权限才能执行 BLE 扫描。WiFi-Deck 仅用于搜索开发板，不会采集或上传位置。"
            },
            "继续授权"
        )
        is BleGatePrompt.PermissionPermanentlyDenied -> Triple(
            "权限已被拒绝",
            if (prompt.isAndroid12Plus) {
                "缺少「附近设备」权限，无法扫描或连接开发板。请前往应用设置中手动开启蓝牙相关权限。"
            } else {
                "缺少「位置信息」权限，Android 8–11 无法执行 BLE 扫描。请前往应用设置中开启位置权限。"
            },
            "前往设置"
        )
        BleGatePrompt.BluetoothDisabled -> Triple(
            "系统蓝牙未开启",
            "检测到蓝牙开关处于关闭状态，请开启蓝牙以扫描并连接 WiFi-Deck 开发板。",
            "开启蓝牙"
        )
        BleGatePrompt.LocationDisabled -> Triple(
            "系统定位开关未开启",
            "Android 8–11 需要开启系统「位置信息」总开关才能返回 BLE 扫描结果，请前往系统设置开启后返回。",
            "开启定位"
        )
    }

    AlertDialog(
        onDismissRequest = onDismiss,
        containerColor = DeckColors.BgSurface,
        titleContentColor = DeckColors.TextPrimary,
        textContentColor = DeckColors.TextSecondary,
        shape = RoundedCornerShape(14.dp),
        title = {
            Text(
                text = title,
                fontSize = 16.sp,
                fontWeight = FontWeight.Bold
            )
        },
        text = {
            Text(
                text = message,
                fontSize = 13.sp,
                lineHeight = 19.sp
            )
        },
        confirmButton = {
            Button(
                onClick = onConfirm,
                colors = ButtonDefaults.buttonColors(containerColor = DeckColors.Blue),
                shape = RoundedCornerShape(8.dp)
            ) {
                Text(
                    text = confirmLabel,
                    fontSize = 13.sp,
                    fontWeight = FontWeight.SemiBold,
                    color = Color.White
                )
            }
        },
        dismissButton = {
            TextButton(onClick = onDismiss) {
                Text(
                    text = "暂不",
                    fontSize = 13.sp,
                    color = DeckColors.TextSecondary
                )
            }
        }
    )
}

@Composable
fun BlePairingCodeDialog(
    state: BlePairingCodeState,
    isConnected: Boolean,
    isBusy: Boolean,
    onDisconnectForHandoff: () -> Unit,
    onReconnect: () -> Unit,
    onCancelOrDismiss: () -> Unit
) {
    val progress = if (state.totalSec > 0) {
        (state.remainingSec.toFloat() / state.totalSec.toFloat()).coerceIn(0f, 1f)
    } else {
        0f
    }
    val accentColor = when {
        state.isExpired -> DeckColors.TextMuted
        state.remainingSec <= 10 -> DeckColors.Amber
        else -> DeckColors.Cyan
    }

    AlertDialog(
        onDismissRequest = {
            // 仅在已过期或已主动让位时允许点击外部关闭，防止误触把正在对照输入的 6 位码关掉
            if (state.isExpired) onCancelOrDismiss()
        },
        containerColor = DeckColors.BgSurface,
        titleContentColor = DeckColors.TextPrimary,
        textContentColor = DeckColors.TextSecondary,
        shape = RoundedCornerShape(14.dp),
        title = {
            Row(
                modifier = Modifier.fillMaxWidth(),
                horizontalArrangement = Arrangement.SpaceBetween,
                verticalAlignment = Alignment.CenterVertically
            ) {
                Text(
                    text = "授权新手机配对",
                    fontSize = 16.sp,
                    fontWeight = FontWeight.Bold
                )
                Box(
                    modifier = Modifier
                        .background(accentColor.copy(alpha = 0.16f), RoundedCornerShape(6.dp))
                        .padding(horizontal = 8.dp, vertical = 3.dp)
                ) {
                    Text(
                        text = if (state.isExpired) "已过期" else "剩余 ${state.remainingSec}s",
                        color = accentColor,
                        fontSize = 11.sp,
                        fontWeight = FontWeight.Bold,
                        fontFamily = FontFamily.Monospace
                    )
                }
            }
        },
        text = {
            Column(
                modifier = Modifier.fillMaxWidth(),
                verticalArrangement = Arrangement.spacedBy(10.dp)
            ) {
                Box(
                    modifier = Modifier
                        .fillMaxWidth()
                        .clip(RoundedCornerShape(10.dp))
                        .background(DeckColors.BgPrimary)
                        .border(1.dp, accentColor.copy(alpha = 0.45f), RoundedCornerShape(10.dp))
                        .padding(vertical = 14.dp, horizontal = 12.dp),
                    contentAlignment = Alignment.Center
                ) {
                    Text(
                        text = state.formattedPin,
                        color = if (state.isExpired) DeckColors.TextMuted else DeckColors.Cyan,
                        fontSize = 30.sp,
                        fontWeight = FontWeight.Bold,
                        fontFamily = FontFamily.Monospace,
                        letterSpacing = 4.sp,
                        textAlign = TextAlign.Center
                    )
                }

                LinearProgressIndicator(
                    progress = { progress },
                    modifier = Modifier
                        .fillMaxWidth()
                        .height(4.dp)
                        .clip(RoundedCornerShape(2.dp)),
                    color = accentColor,
                    trackColor = DeckColors.BgElevated
                )

                Text(
                    text = when {
                        state.isExpired ->
                            "60 秒一次性配对窗已结束。如新手机仍未完成绑定，请重新连接后再次开启。"
                        state.disconnectedForHandoff || !isConnected ->
                            "已让出 BLE 连接槽。请立即在新手机上打开 WiFi-Deck 连接「${state.targetDeviceName}」，在系统蓝牙弹窗中输入上方 6 位配对码即可完成加密绑定。"
                        else ->
                            "BW16 同一时刻仅支持 1 台手机在线。请先点击下方按钮断开本机让位（弹窗与倒计时会继续保留），再用新手机连接「${state.targetDeviceName}」输入上方 6 位码。"
                    },
                    fontSize = 12.sp,
                    lineHeight = 18.sp,
                    color = DeckColors.TextSecondary
                )

                if (!state.isExpired && isConnected && isBusy) {
                    Text(
                        text = "提示：当前开发板有射频/抓包任务运行中，断开让位时固件将自动触发安全停机保护。",
                        fontSize = 11.sp,
                        lineHeight = 16.sp,
                        color = DeckColors.Amber
                    )
                }
            }
        },
        confirmButton = {
            when {
                state.isExpired -> {
                    Button(
                        onClick = onReconnect,
                        colors = ButtonDefaults.buttonColors(containerColor = DeckColors.Blue),
                        shape = RoundedCornerShape(8.dp)
                    ) {
                        Text("重新连接设备", fontSize = 12.sp, fontWeight = FontWeight.SemiBold, color = Color.White)
                    }
                }
                isConnected && !state.disconnectedForHandoff -> {
                    Button(
                        onClick = onDisconnectForHandoff,
                        colors = ButtonDefaults.buttonColors(containerColor = DeckColors.Blue),
                        shape = RoundedCornerShape(8.dp)
                    ) {
                        Text("断开本机让位给新手机", fontSize = 12.sp, fontWeight = FontWeight.SemiBold, color = Color.White)
                    }
                }
                else -> {
                    Button(
                        onClick = onReconnect,
                        colors = ButtonDefaults.buttonColors(containerColor = DeckColors.BrightGreen),
                        shape = RoundedCornerShape(8.dp)
                    ) {
                        Text("新手机已配好，重连本机", fontSize = 12.sp, fontWeight = FontWeight.SemiBold, color = DeckColors.BgPrimary)
                    }
                }
            }
        },
        dismissButton = {
            TextButton(onClick = onCancelOrDismiss) {
                Text(
                    text = if (isConnected && !state.isExpired) "关闭配对窗" else "关闭",
                    fontSize = 12.sp,
                    color = DeckColors.TextSecondary
                )
            }
        }
    )
}
