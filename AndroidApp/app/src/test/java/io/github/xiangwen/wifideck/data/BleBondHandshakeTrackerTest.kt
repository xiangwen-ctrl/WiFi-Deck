package io.github.xiangwen.wifideck.data

import android.bluetooth.BluetoothDevice
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertTrue
import org.junit.Test

class BleBondHandshakeTrackerTest {

    @Test
    fun alreadyBondedDevice_proceedsWithNormalHandshake() {
        val tracker = BleBondHandshakeTracker()
        val action = tracker.onConnected("AA:BB:CC:DD:EE:FF", BluetoothDevice.BOND_BONDED)
        assertEquals(BondHandshakeAction.PROCEED_HANDSHAKE, action)
        assertFalse(tracker.isBondingPaused)
    }

    @Test
    fun unbondedDevice_pausesHandshakeDuringBondingAndResumesOnBonded() {
        val tracker = BleBondHandshakeTracker()
        assertEquals(
            BondHandshakeAction.START_BOND_AND_PAUSE,
            tracker.onConnected("AA:BB:CC:DD:EE:FF", BluetoothDevice.BOND_NONE)
        )
        assertTrue(tracker.isBondingPaused)

        // System enters BOND_BONDING while user types 6-digit PIN -> stay paused
        assertEquals(
            BondHandshakeAction.PAUSE_FOR_BONDING,
            tracker.onBondStateChanged(
                deviceAddress = "AA:BB:CC:DD:EE:FF",
                previousState = BluetoothDevice.BOND_NONE,
                newState = BluetoothDevice.BOND_BONDING
            )
        )
        assertTrue(tracker.isBondingPaused)

        // Unrelated Bluetooth device bond broadcast must be ignored
        assertEquals(
            BondHandshakeAction.IGNORE,
            tracker.onBondStateChanged(
                deviceAddress = "11:22:33:44:55:66",
                previousState = BluetoothDevice.BOND_BONDING,
                newState = BluetoothDevice.BOND_NONE
            )
        )
        assertTrue(tracker.isBondingPaused)

        // Target device finishes bonding -> resume normal GATT handshake
        assertEquals(
            BondHandshakeAction.RESUME_AFTER_BONDED,
            tracker.onBondStateChanged(
                deviceAddress = "aa:bb:cc:dd:ee:ff",
                previousState = BluetoothDevice.BOND_BONDING,
                newState = BluetoothDevice.BOND_BONDED
            )
        )
        assertFalse(tracker.isBondingPaused)
    }

    @Test
    fun rejectedOrCancelledBonding_reportsExplicitFailure() {
        val tracker = BleBondHandshakeTracker()
        assertEquals(
            BondHandshakeAction.START_BOND_AND_PAUSE,
            tracker.onConnected("AA:BB:CC:DD:EE:FF", BluetoothDevice.BOND_NONE)
        )
        assertEquals(
            BondHandshakeAction.FAIL_BOND_REJECTED,
            tracker.onBondStateChanged(
                deviceAddress = "AA:BB:CC:DD:EE:FF",
                previousState = BluetoothDevice.BOND_BONDING,
                newState = BluetoothDevice.BOND_NONE
            )
        )
        assertFalse(tracker.isBondingPaused)
    }

    @Test
    fun insufficientAuthOnCccd_pausesAndResumesAfterBonded() {
        val tracker = BleBondHandshakeTracker()
        assertTrue(BleBondHandshakeTracker.isAuthErrorStatus(BleBondHandshakeTracker.GATT_INSUFFICIENT_AUTH))
        assertTrue(BleBondHandshakeTracker.isAuthErrorStatus(BleBondHandshakeTracker.GATT_INSUFFICIENT_ENCRYPTION))
        assertTrue(BleBondHandshakeTracker.isAuthErrorStatus(BleBondHandshakeTracker.GATT_AUTH_FAIL))
        assertFalse(BleBondHandshakeTracker.isAuthErrorStatus(0))

        assertEquals(
            BondHandshakeAction.PROCEED_HANDSHAKE,
            tracker.onConnected("AA:BB:CC:DD:EE:FF", BluetoothDevice.BOND_BONDED)
        )
        assertEquals(
            BondHandshakeAction.START_BOND_AND_PAUSE,
            tracker.onInsufficientAuthError("AA:BB:CC:DD:EE:FF", BluetoothDevice.BOND_NONE)
        )
        assertTrue(tracker.isBondingPaused)
        assertEquals(
            BondHandshakeAction.RESUME_AFTER_BONDED,
            tracker.onBondStateChanged(
                deviceAddress = "AA:BB:CC:DD:EE:FF",
                previousState = BluetoothDevice.BOND_BONDING,
                newState = BluetoothDevice.BOND_BONDED
            )
        )
        assertFalse(tracker.isBondingPaused)
    }
}
