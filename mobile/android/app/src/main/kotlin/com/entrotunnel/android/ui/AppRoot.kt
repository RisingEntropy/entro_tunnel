package com.entrotunnel.android.ui

import androidx.compose.foundation.layout.Box
import androidx.compose.foundation.layout.consumeWindowInsets
import androidx.compose.foundation.layout.padding
import androidx.compose.material.icons.Icons
import androidx.compose.material.icons.automirrored.filled.List
import androidx.compose.material.icons.filled.Home
import androidx.compose.material.icons.filled.Menu
import androidx.compose.material.icons.filled.Settings
import androidx.compose.material3.Icon
import androidx.compose.material3.NavigationBar
import androidx.compose.material3.NavigationBarItem
import androidx.compose.material3.Scaffold
import androidx.compose.material3.Text
import androidx.compose.runtime.Composable
import androidx.compose.runtime.LaunchedEffect
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.remember
import androidx.compose.runtime.saveable.rememberSaveable
import androidx.compose.runtime.setValue
import androidx.compose.ui.Modifier
import androidx.compose.ui.graphics.vector.ImageVector
import androidx.lifecycle.compose.collectAsStateWithLifecycle
import com.entrotunnel.android.core.Store
import com.entrotunnel.android.vpn.Tunnel

private enum class Tab(val label: String, val icon: ImageVector) {
    Home("Home", Icons.Filled.Home),
    Profiles("Profiles", Icons.AutoMirrored.Filled.List),
    Settings("Settings", Icons.Filled.Settings),
    Logs("Logs", Icons.Filled.Menu),
}

@Composable
fun AppRoot(link: String?, onLinkHandled: () -> Unit) {
    val app by Store.state.collectAsStateWithLifecycle()
    val tunnel by Tunnel.state.collectAsStateWithLifecycle()
    var tab by rememberSaveable { mutableStateOf(Tab.Home) }
    // Kept here, so that looking at another tab doesn't lose what was typed.
    var editor by remember { mutableStateOf<ProfileEditorState?>(null) }
    LaunchedEffect(link) { if (link != null) tab = Tab.Profiles }

    Scaffold(
        bottomBar = {
            NavigationBar {
                Tab.entries.forEach { t ->
                    NavigationBarItem(
                        selected = tab == t,
                        onClick = { tab = t },
                        icon = { Icon(t.icon, null) },
                        label = { Text(t.label) },
                    )
                }
            }
        },
    ) { pad ->
        // Consumed, so that imePadding() inside doesn't add the bottom bar twice.
        Box(Modifier.padding(pad).consumeWindowInsets(pad)) {
            when (tab) {
                Tab.Home -> HomeScreen(app, tunnel, onNoProfile = { tab = Tab.Profiles })
                Tab.Profiles -> ProfilesScreen(app, tunnel.profile?.name, editor, { editor = it }, link, onLinkHandled)
                Tab.Settings -> SettingsScreen(app, tunnel.status.active)
                Tab.Logs -> LogsScreen()
            }
        }
    }
}
