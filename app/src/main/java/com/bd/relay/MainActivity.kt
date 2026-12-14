package com.bd.relay

import android.os.Bundle
import androidx.appcompat.app.AppCompatActivity
import com.bd.relay.map.MapEngine
import com.bd.relay.map.MapsforgeEngine

class MainActivity : AppCompatActivity() {

    private lateinit var mapEngine: MapEngine

    override fun onCreate(savedInstanceState: Bundle?) {
        super.onCreate(savedInstanceState)
        mapEngine = com.bd.relay.map.MapsforgeEngine(this)
        val root = android.widget.FrameLayout(this)
        root.addView(mapEngine.createView(this))
        val bleButton = android.widget.Button(this).apply {
            text = "BLE test"
            setOnClickListener {
                startActivity(android.content.Intent(this@MainActivity, com.bd.relay.ble.BleTestActivity::class.java))
            }
        }
        root.addView(bleButton, android.widget.FrameLayout.LayoutParams(
            android.widget.FrameLayout.LayoutParams.WRAP_CONTENT,
            android.widget.FrameLayout.LayoutParams.WRAP_CONTENT,
            android.view.Gravity.TOP or android.view.Gravity.END
        ))
        setContentView(root)
        mapEngine.start()
    }

    override fun onDestroy() {
        mapEngine.destroy()
        super.onDestroy()
    }
}