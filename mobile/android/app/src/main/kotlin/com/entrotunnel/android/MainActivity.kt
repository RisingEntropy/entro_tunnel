package com.entrotunnel.android

import android.content.Intent
import android.graphics.Color
import android.os.Bundle
import androidx.activity.ComponentActivity
import androidx.activity.SystemBarStyle
import androidx.activity.compose.setContent
import androidx.activity.enableEdgeToEdge
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.setValue
import com.entrotunnel.android.ui.AppRoot
import com.entrotunnel.android.ui.EntroTheme

class MainActivity : ComponentActivity() {
    /** An `entro://` link the app was opened with, waiting for the user's OK. */
    private var link by mutableStateOf<String?>(null)

    override fun onCreate(savedInstanceState: Bundle?) {
        super.onCreate(savedInstanceState)
        // The app is always dark, whatever the system theme.
        enableEdgeToEdge(SystemBarStyle.dark(Color.TRANSPARENT), SystemBarStyle.dark(Color.TRANSPARENT))
        // Reopening from Recents replays the original intent; that link is old news.
        val replayed = intent.flags and Intent.FLAG_ACTIVITY_LAUNCHED_FROM_HISTORY != 0
        if (savedInstanceState == null && !replayed) link = linkIn(intent)
        setContent {
            EntroTheme { AppRoot(link, onLinkHandled = { link = null }) }
        }
    }

    override fun onNewIntent(intent: Intent) {
        super.onNewIntent(intent)
        linkIn(intent)?.let { link = it }
    }

    private fun linkIn(i: Intent?): String? = i?.takeIf { it.action == Intent.ACTION_VIEW }?.dataString
}
