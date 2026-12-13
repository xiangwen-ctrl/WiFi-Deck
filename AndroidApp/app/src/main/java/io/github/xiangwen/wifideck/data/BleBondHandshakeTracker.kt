package io.github.xiangwen.wifideck.data

import android.bluetooth.BluetoothDevice

/**
 * 纯 Kotlin BLE 安全配对/绑定握手协调状态机（WD-01 / PR 2b）：
 * - 已绑定设备（BOND_BONDED）直接走常规 10 秒 GATT 握手；
 * - 未绑定设备（BOND_NONE）主动触发 createBond() 并在 BOND_BONDING 期间暂停 10 秒握手超时、
 *   切换为 90 秒配对等待窗口，避免用户在系统弹窗输入串口 6 位配对码中途被超时掐断；
 * - 收到 BOND_BONDED 后立即恢复 10 秒握手继续 MTU/服务发现/CCCD 订阅；
 * - 配对被取消或拒绝（BOND_BONDING -> BOND_NONE）时显式失败并阻止无意义自动重连风暴。
 */
internal enum class BondHandshakeAction {
    PROCEED_HANDSHAKE,
    START_BOND_AND_PAUSE,
    PAUSE_FOR_BONDING,
    RESUME_AFTER_BONDED,
    FAIL_BOND_REJECTED,
    IGNORE
}

internal class BleBondHandshakeTracker {
    companion object {
        const val BONDING_TIMEOUT_MS = 90_000L
        const val GATT_INSUFFICIENT_AUTH = 5
        const val GATT_INSUFFICIENT_ENCRYPTION = 15
        const val GATT_AUTH_FAIL = 137

        fun isAuthErrorStatus(status: Int): Boolean {
            return status == GATT_INSUFFICIENT_AUTH ||
                status == GATT_INSUFFICIENT_ENCRYPTION ||
                status == GATT_AUTH_FAIL
        }
    }

    private val lock = Any()
    private var activeDeviceAddress: String? = null
    private var bondingPaused: Boolean = false
    private var waitingResumeAfterBond: Boolean = false
    private var bondWasInitiated: Boolean = false

    val isBondingPaused: Boolean
        get() = synchronized(lock) { bondingPaused }

    fun reset() = synchronized(lock) {
        activeDeviceAddress = null
        bondingPaused = false
        waitingResumeAfterBond = false
        bondWasInitiated = false
    }

    fun onConnected(deviceAddress: String?, bondState: Int): BondHandshakeAction = synchronized(lock) {
        activeDeviceAddress = deviceAddress
        when (bondState) {
            BluetoothDevice.BOND_BONDED -> {
                bondingPaused = false
                waitingResumeAfterBond = false
                bondWasInitiated = false
                BondHandshakeAction.PROCEED_HANDSHAKE
            }
            BluetoothDevice.BOND_BONDING -> {
                bondingPaused = true
                waitingResumeAfterBond = true
                bondWasInitiated = true
                BondHandshakeAction.PAUSE_FOR_BONDING
            }
            else -> {
                bondingPaused = true
                waitingResumeAfterBond = true
                bondWasInitiated = true
                BondHandshakeAction.START_BOND_AND_PAUSE
            }
        }
    }

    fun onCreateBondFailed() = synchronized(lock) {
        bondingPaused = false
        waitingResumeAfterBond = false
        bondWasInitiated = false
    }

    fun onInsufficientAuthError(deviceAddress: String?, currentBondState: Int): BondHandshakeAction =
        synchronized(lock) {
            if (activeDeviceAddress != null &&
                deviceAddress != null &&
                !activeDeviceAddress.equals(deviceAddress, ignoreCase = true)
            ) {
                return@synchronized BondHandshakeAction.IGNORE
            }
            activeDeviceAddress = deviceAddress ?: activeDeviceAddress
            when (currentBondState) {
                BluetoothDevice.BOND_BONDING -> {
                    bondingPaused = true
                    waitingResumeAfterBond = true
                    bondWasInitiated = true
                    BondHandshakeAction.PAUSE_FOR_BONDING
                }
                BluetoothDevice.BOND_NONE -> {
                    bondingPaused = true
                    waitingResumeAfterBond = true
                    bondWasInitiated = true
                    BondHandshakeAction.START_BOND_AND_PAUSE
                }
                else -> BondHandshakeAction.IGNORE
            }
        }

    fun onBondStateChanged(
        deviceAddress: String?,
        previousState: Int,
        newState: Int
    ): BondHandshakeAction = synchronized(lock) {
        val expected = activeDeviceAddress ?: return@synchronized BondHandshakeAction.IGNORE
        if (deviceAddress == null || !expected.equals(deviceAddress, ignoreCase = true)) {
            return@synchronized BondHandshakeAction.IGNORE
        }
        when (newState) {
            BluetoothDevice.BOND_BONDING -> {
                bondingPaused = true
                waitingResumeAfterBond = true
                bondWasInitiated = true
                BondHandshakeAction.PAUSE_FOR_BONDING
            }
            BluetoothDevice.BOND_BONDED -> {
                val shouldResume = waitingResumeAfterBond || bondingPaused
                bondingPaused = false
                waitingResumeAfterBond = false
                bondWasInitiated = false
                if (shouldResume) BondHandshakeAction.RESUME_AFTER_BONDED else BondHandshakeAction.IGNORE
            }
            BluetoothDevice.BOND_NONE -> {
                val wasBonding = previousState == BluetoothDevice.BOND_BONDING || bondingPaused || bondWasInitiated
                bondingPaused = false
                waitingResumeAfterBond = false
                bondWasInitiated = false
                if (wasBonding) BondHandshakeAction.FAIL_BOND_REJECTED else BondHandshakeAction.IGNORE
            }
            else -> BondHandshakeAction.IGNORE
        }
    }
}
