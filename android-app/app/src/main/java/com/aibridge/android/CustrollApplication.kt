package com.aibridge.android

import android.app.Application
import com.google.android.material.color.DynamicColors

class CustrollApplication : Application() {
    override fun onCreate() {
        super.onCreate()
        BridgeConfig.init(this)
        // Apply Material You dynamic wallpaper colors by default across all activities (Android 12+)
        DynamicColors.applyToActivitiesIfAvailable(this)
    }
}
