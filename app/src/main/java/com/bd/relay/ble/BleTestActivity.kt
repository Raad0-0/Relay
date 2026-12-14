package com.bd.relay.ble

import android.Manifest
import android.annotation.SuppressLint
import android.bluetooth.BluetoothAdapter
import android.bluetooth.BluetoothManager
import android.bluetooth.le.AdvertiseCallback
import android.bluetooth.le.AdvertiseData
import android.bluetooth.le.AdvertiseSettings
import android.bluetooth.le.ScanCallback
import android.bluetooth.le.ScanFilter
import android.bluetooth.le.ScanResult
import android.bluetooth.le.ScanSettings
import android.content.pm.PackageManager
import android.os.Build
import android.os.Bundle
import android.os.ParcelUuid
import android.widget.LinearLayout
import android.widget.ScrollView
import android.widget.TextView
import androidx.activity.result.contract.ActivityResultContracts
import androidx.appcompat.app.AppCompatActivity
import androidx.core.content.ContextCompat
import android.os.Handler
import android.os.Looper
import android.location.LocationManager
import androidx.core.location.LocationManagerCompat

class BleTestActivity : AppCompatActivity() {

    private lateinit var statusView: TextView
    private lateinit var peersView: TextView
    private val peers = linkedMapOf<String, Pair<Int, Long>>() // address -> (rssi, lastSeenMs)
    private var running = false
    private val handler = Handler(Looper.getMainLooper())
    private val pruneTick = object : Runnable {
        override fun run() { renderPeers(); handler.postDelayed(this, 2_000) }
    }

    private var askedPermissions = false

    private val adapter: BluetoothAdapter? by lazy {
        (getSystemService(BLUETOOTH_SERVICE) as BluetoothManager).adapter
    }

    private val permissionLauncher =
        registerForActivityResult(ActivityResultContracts.RequestMultiplePermissions()) {
            if (hasPermissions()) startBle() else setStatus("Permissions denied")
        }

    private val advertiseCallback = object : AdvertiseCallback() {
        override fun onStartSuccess(settingsInEffect: AdvertiseSettings) {
            setStatus(
                if (scanBlockedByLocationOff()) "Advertising — Location is OFF, scan will see nothing"
                else "Advertising + scanning…"
            )
        }
        override fun onStartFailure(errorCode: Int) {
            setStatus("Advertise failed: $errorCode")
        }
    }

    private val scanCallback = object : ScanCallback() {
        override fun onScanResult(callbackType: Int, result: ScanResult) {
            peers[result.device.address] = result.rssi to System.currentTimeMillis()
            renderPeers()
        }
        override fun onScanFailed(errorCode: Int) {
            setStatus("Scan failed: $errorCode")
        }
    }

    override fun onCreate(savedInstanceState: Bundle?) {
        super.onCreate(savedInstanceState)
        statusView = TextView(this).apply { textSize = 18f; setPadding(32, 32, 32, 16) }
        peersView = TextView(this).apply { textSize = 16f; setPadding(32, 16, 32, 32) }
        val column = LinearLayout(this).apply {
            orientation = LinearLayout.VERTICAL
            addView(statusView)
            addView(peersView)
        }
        setContentView(ScrollView(this).apply { addView(column) })
        setStatus("Starting…")
        peersView.text = "No Relay peers yet"
    }

    override fun onResume() {
        super.onResume()
        handler.removeCallbacks(pruneTick)
        handler.post(pruneTick)
        when {
            hasPermissions() -> startBle()
            !askedPermissions -> {
                askedPermissions = true
                permissionLauncher.launch(requiredPermissions())
            }
            else -> setStatus("Permissions denied — grant in Settings, then reopen")
        }
    }

    override fun onPause() {
        handler.removeCallbacks(pruneTick)
        stopBle()
        super.onPause()
    }

    private fun requiredPermissions(): Array<String> =
        if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.S) arrayOf(
            Manifest.permission.BLUETOOTH_SCAN,
            Manifest.permission.BLUETOOTH_CONNECT,
            Manifest.permission.BLUETOOTH_ADVERTISE
        ) else arrayOf(Manifest.permission.ACCESS_FINE_LOCATION)

    private fun hasPermissions(): Boolean = requiredPermissions().all {
        ContextCompat.checkSelfPermission(this, it) == PackageManager.PERMISSION_GRANTED
    }

    @SuppressLint("MissingPermission") // checked in hasPermissions()
    private fun startBle() {
        if (running) return
        val bt = adapter
        if (bt == null || !bt.isEnabled) { setStatus("Bluetooth is off"); return }
        val advertiser = bt.bluetoothLeAdvertiser
        if (advertiser == null) { setStatus("This phone cannot advertise BLE"); return }

        val settings = AdvertiseSettings.Builder()
            .setAdvertiseMode(AdvertiseSettings.ADVERTISE_MODE_LOW_LATENCY)
            .setConnectable(true)
            .setTimeout(0)
            .build()
        val data = AdvertiseData.Builder()
            .setIncludeDeviceName(false)
            .addServiceUuid(ParcelUuid(BleConstants.SERVICE_UUID))
            .build()
        advertiser.startAdvertising(settings, data, advertiseCallback)

        val filter = ScanFilter.Builder()
            .setServiceUuid(ParcelUuid(BleConstants.SERVICE_UUID))
            .build()
        val scanSettings = ScanSettings.Builder()
            .setScanMode(ScanSettings.SCAN_MODE_LOW_LATENCY)
            .build()
        bt.bluetoothLeScanner?.startScan(listOf(filter), scanSettings, scanCallback)
        running = true
    }

    @SuppressLint("MissingPermission")
    private fun stopBle() {
        if (!running) return
        adapter?.bluetoothLeAdvertiser?.stopAdvertising(advertiseCallback)
        adapter?.bluetoothLeScanner?.stopScan(scanCallback)
        running = false
    }

    private fun setStatus(text: String) { statusView.text = text }

    private fun renderPeers() {
        val now = System.currentTimeMillis()
        peers.entries.removeAll { now - it.value.second > 10_000 }
        peersView.text = peers.entries.joinToString("\n") { (addr, seen) ->
            "Relay peer $addr  (${seen.first} dBm, ${(now - seen.second) / 1000}s ago)"
        }.ifEmpty { "No Relay peers yet" }
    }

    private fun scanBlockedByLocationOff(): Boolean {
        if (Build.VERSION.SDK_INT > 30) return false
        val lm = getSystemService(LocationManager::class.java) ?: return false
        return !LocationManagerCompat.isLocationEnabled(lm)
    }
}