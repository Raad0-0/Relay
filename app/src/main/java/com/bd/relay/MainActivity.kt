package com.bd.relay

import android.os.Bundle
import androidx.appcompat.app.AppCompatActivity
import com.bd.relay.map.MapEngine
import com.bd.relay.map.MapsforgeEngine

class MainActivity : AppCompatActivity() {

    private lateinit var mapEngine: MapEngine

    override fun onCreate(savedInstanceState: Bundle?) {
        super.onCreate(savedInstanceState)
        mapEngine = MapsforgeEngine(this)
        setContentView(mapEngine.createView(this))
        mapEngine.start()
    }

    override fun onDestroy() {
        mapEngine.destroy()
        super.onDestroy()
    }
}