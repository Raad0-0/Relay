package com.bd.relay.map

import android.content.Context
import android.view.View

interface MapEngine {
    fun createView(context: Context): View
    fun start()
    fun destroy()
}