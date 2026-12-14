package com.bd.relay.map

import android.content.Context
import android.os.Handler
import android.os.Looper
import android.view.Gravity
import android.view.View
import android.widget.FrameLayout
import android.widget.TextView
import org.mapsforge.core.model.BoundingBox
import org.mapsforge.core.model.LatLong
import org.mapsforge.map.android.graphics.AndroidGraphicFactory
import org.mapsforge.map.android.util.AndroidUtil
import org.mapsforge.map.android.view.MapView
import org.mapsforge.map.reader.MapFile
import org.mapsforge.map.rendertheme.internal.MapsforgeThemes
import java.io.File
import java.util.concurrent.Executors

class MapsforgeEngine(private val context: Context) : MapEngine {

    private lateinit var mapView: MapView
    private lateinit var status: TextView
    private var mapFile: MapFile? = null
    private val executor = Executors.newSingleThreadExecutor()
    private val main = Handler(Looper.getMainLooper())

    override fun createView(context: Context): View {
        AndroidGraphicFactory.createInstance(context)
        mapView = MapView(context)
        mapView.setBuiltInZoomControls(true)
        mapView.setZoomLevelMin(11)
        mapView.setZoomLevelMax(17)
        mapView.model.mapViewPosition.setMapLimit(
            BoundingBox(23.65, 90.25, 23.95, 90.55)
        )
        mapView.setCenter(LatLong(23.738, 90.395)) // Shahbagh
        mapView.setZoomLevel(14)

        status = TextView(context).apply {
            text = "Loading Dhaka map…"
            setPadding(24, 24, 24, 24)
        }
        val attribution = TextView(context).apply {
            text = "© OpenStreetMap contributors"
            textSize = 11f
            setPadding(16, 8, 16, 8)
        }
        return FrameLayout(context).apply {
            addView(mapView, FrameLayout.LayoutParams(-1, -1))
            addView(status, FrameLayout.LayoutParams(-2, -2, Gravity.TOP))
            addView(attribution, FrameLayout.LayoutParams(-2, -2, Gravity.BOTTOM or Gravity.END))
        }
    }

    override fun start() {
        executor.execute {
            try {
                val file = ensureMapFile()
                main.post { attachLayer(file) }
            } catch (e: Exception) {
                main.post { status.text = "Map failed: ${e.message}" }
            }
        }
    }

    // Bundled asset -> internal storage, once. Division packs later
    // download straight to this same folder.
    private fun ensureMapFile(): File {
        val dir = File(context.filesDir, "maps").apply { mkdirs() }
        val target = File(dir, "dhaka.map")
        if (target.length() == EXPECTED_SIZE) return target
        val tmp = File(dir, "dhaka.map.tmp")
        context.assets.open("dhaka.map").use { input ->
            tmp.outputStream().use { input.copyTo(it) }
        }
        check(tmp.length() == EXPECTED_SIZE) { "copied map has wrong size" }
        check(tmp.renameTo(target)) { "could not move map into place" }
        return target
    }

    private fun attachLayer(file: File) {
        val store = MapFile(file)
        mapFile = store
        val cache = AndroidUtil.createTileCache(
            context, "relay-map", 256, 1f, 1.0
        )
        val layer = AndroidUtil.createTileRendererLayer(
            cache, mapView.model.mapViewPosition, store, MapsforgeThemes.DEFAULT
        )
        mapView.layerManager.layers.add(layer)
        status.visibility = View.GONE
    }

    override fun destroy() {
        executor.shutdownNow()
        if (::mapView.isInitialized) mapView.destroyAll()
        mapFile?.close()
    }

    companion object {
        private const val EXPECTED_SIZE = 33_198_155L
    }
}