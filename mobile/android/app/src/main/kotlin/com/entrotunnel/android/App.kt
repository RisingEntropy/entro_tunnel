package com.entrotunnel.android

import android.app.Application
import android.app.NotificationChannel
import android.app.NotificationManager
import android.os.Build
import com.entrotunnel.android.core.Store

class App : Application() {
    override fun onCreate() {
        super.onCreate()
        Store.init(this)
        if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.O) {
            getSystemService(NotificationManager::class.java).createNotificationChannels(
                listOf(
                    NotificationChannel(STATUS_CHANNEL, "Connection status", NotificationManager.IMPORTANCE_LOW),
                    NotificationChannel(ALERT_CHANNEL, "Unexpected disconnects", NotificationManager.IMPORTANCE_DEFAULT),
                )
            )
        }
    }

    companion object {
        const val STATUS_CHANNEL = "entrotunnel_vpn"
        const val ALERT_CHANNEL = "entrotunnel_alert"
    }
}
