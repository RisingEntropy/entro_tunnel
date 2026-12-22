package com.entrotunnel.android.ui

import android.content.Context
import android.content.Intent
import android.content.pm.ApplicationInfo
import android.provider.Settings
import androidx.activity.compose.BackHandler
import androidx.compose.foundation.clickable
import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.Row
import androidx.compose.foundation.layout.fillMaxSize
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.imePadding
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.lazy.LazyColumn
import androidx.compose.foundation.lazy.items
import androidx.compose.material.icons.Icons
import androidx.compose.material.icons.filled.Close
import androidx.compose.material3.Checkbox
import androidx.compose.material3.Icon
import androidx.compose.material3.IconButton
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.OutlinedButton
import androidx.compose.material3.Text
import androidx.compose.material3.TextButton
import androidx.compose.runtime.Composable
import androidx.compose.runtime.DisposableEffect
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.produceState
import androidx.compose.runtime.remember
import androidx.compose.runtime.rememberUpdatedState
import androidx.compose.runtime.setValue
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.focus.onFocusChanged
import androidx.compose.ui.platform.LocalContext
import androidx.compose.ui.text.font.FontFamily
import androidx.compose.ui.unit.dp
import androidx.lifecycle.Lifecycle
import androidx.lifecycle.compose.LifecycleEventEffect
import com.entrotunnel.android.core.AppMode
import com.entrotunnel.android.core.AppState
import com.entrotunnel.android.core.ConnectionSettings
import com.entrotunnel.android.core.RouteRule
import com.entrotunnel.android.core.SPLIT_BLACKLIST
import com.entrotunnel.android.core.SPLIT_WHITELIST
import com.entrotunnel.android.core.Store
import com.entrotunnel.android.core.Validate
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.withContext

private val LAN_RANGES = listOf("10.0.0.0/8", "172.16.0.0/12", "192.168.0.0/16")

private fun edit(change: (ConnectionSettings) -> ConnectionSettings) =
    Store.update { it.copy(settings = change(it.settings)) }

@Composable
fun SettingsScreen(app: AppState, running: Boolean) {
    var picking by remember { mutableStateOf(false) }
    if (picking) {
        AppPicker(app.apps.packages) { picking = false }
        return
    }
    val s = app.settings
    val context = LocalContext.current

    Page {
        if (running) Hint("Connected: changes take effect the next time you connect.")

        Section("Split tunnelling (global proxy)") {
            Picker(
                null, s.splitMode,
                listOf(
                    SPLIT_BLACKLIST to "Tunnel everything except the rules",
                    SPLIT_WHITELIST to "Tunnel only what the rules list",
                ),
            ) { v -> edit { it.copy(splitMode = v) } }
            if (s.splitMode == SPLIT_WHITELIST) Hint("DNS lookups stay on your normal network in this mode.")
            s.routes.forEachIndexed { i, r ->
                Row(verticalAlignment = Alignment.CenterVertically) {
                    Text(r.target, Modifier.weight(1f), fontFamily = FontFamily.Monospace)
                    TextButton({
                        val via = if (r.via == "tunnel") "direct" else "tunnel"
                        edit { it.copy(routes = it.routes.toMutableList().apply { this[i] = r.copy(via = via) }) }
                    }) { Text(if (r.via == "tunnel") "Tunnel" else "Direct") }
                    IconButton({ edit { it.copy(routes = it.routes.filterIndexed { j, _ -> j != i }) } }) {
                        Icon(Icons.Filled.Close, "Remove rule ${r.target}")
                    }
                }
            }
            AddRule(s)
            if (s.splitMode == SPLIT_BLACKLIST && s.routes.none { it.target in LAN_RANGES }) {
                TextButton({ edit { c -> c.copy(routes = c.routes + LAN_RANGES.map { RouteRule(it, "direct") }) } }) {
                    Text("Keep local network (LAN) direct")
                }
            }
            Hint("The most specific rule wins. Domains are looked up when connecting and after switching networks.")
        }

        Section("Per-app") {
            Picker(
                null, app.apps.mode,
                listOf(
                    AppMode.ALL to "All apps use the VPN",
                    AppMode.ONLY to "Only selected apps",
                    AppMode.EXCEPT to "All except selected apps",
                ),
            ) { m -> Store.update { it.copy(apps = it.apps.copy(mode = m)) } }
            if (app.apps.mode != AppMode.ALL) {
                OutlinedButton({ picking = true }, Modifier.fillMaxWidth()) {
                    Text("Choose apps (${app.apps.packages.size} selected)")
                }
            }
        }

        Section("Privacy") {
            LabeledSwitch(
                "Block IPv6 when the server has none",
                "Off: IPv6 traffic bypasses the tunnel and can reveal your real address",
                s.ipv6Killswitch,
            ) { v -> edit { it.copy(ipv6Killswitch = v) } }
            Hint("To also block traffic whenever the VPN is not connected, turn on \"Always-on VPN\" and \"Block connections without VPN\" for EntroTunnel in Android's settings.")
            TextButton({ runCatching { context.startActivity(Intent(Settings.ACTION_VPN_SETTINGS)) } }) { Text("Open VPN settings") }
        }

        Section("Advanced") {
            Setting("HTTP proxy address", s.httpListen, Validate::listen) { v -> edit { it.copy(httpListen = v) } }
            if (!s.httpListen.startsWith("127.")) {
                Hint("Other devices on your network can use this proxy without a password.", error = true)
            }
            Setting("Device name (shown in the admin panel)", s.clientName.orEmpty(), { null }) { v ->
                edit { it.copy(clientName = v.ifBlank { null }) }
            }
            Setting("Requested virtual IP (optional)", s.requestedIp.orEmpty(), Validate::optionalIpv4) { v ->
                edit { it.copy(requestedIp = v.ifBlank { null }) }
            }
        }
    }
}

/** A text setting, saved when you leave the field and only if it is valid. */
@Composable
private fun Setting(label: String, value: String, check: (String) -> String?, onSave: (String) -> Unit) {
    var text by remember { mutableStateOf(value) }
    val error = check(text.trim())
    val save by rememberUpdatedState {
        val t = text.trim()
        if (t != value && check(t) == null) onSave(t)
    }
    DisposableEffect(Unit) { onDispose { save() } }
    // Also when the app goes to the background, where it may be killed.
    LifecycleEventEffect(Lifecycle.Event.ON_STOP) { save() }
    Field(
        label, text, Modifier.onFocusChanged { if (!it.isFocused) save() },
        error = error?.let { "$it — not saved" },
    ) { text = it }
}

@Composable
private fun AddRule(s: ConnectionSettings) {
    var target by remember { mutableStateOf("") }
    var error by remember { mutableStateOf<String?>(null) }
    Field("Add domain, address or range", target, placeholder = "example.com or 10.0.0.0/8", error = error) {
        target = it
        error = null
    }
    fun add(via: String) {
        val t = target.trim()
        error = if (s.routes.any { it.target == t }) "Already listed" else Validate.target(t)
        if (error == null) {
            edit { it.copy(routes = it.routes + RouteRule(t, via)) }
            target = ""
        }
    }
    Row(horizontalArrangement = Arrangement.spacedBy(10.dp)) {
        OutlinedButton({ add("direct") }, Modifier.weight(1f)) { Text("Direct") }
        OutlinedButton({ add("tunnel") }, Modifier.weight(1f)) { Text("Tunnel") }
    }
}

private data class AppRow(val pkg: String, val label: String, val system: Boolean)

private fun installedApps(context: Context): List<AppRow> {
    val pm = context.packageManager
    return pm.getInstalledApplications(0)
        .filter { it.packageName != context.packageName }
        .map { AppRow(it.packageName, pm.getApplicationLabel(it).toString(), it.flags and ApplicationInfo.FLAG_SYSTEM != 0) }
        .sortedBy { it.label.lowercase() }
}

@Composable
private fun AppPicker(selected: Set<String>, onClose: () -> Unit) {
    BackHandler(onBack = onClose)
    val context = LocalContext.current
    val apps by produceState<List<AppRow>?>(null) { value = withContext(Dispatchers.IO) { installedApps(context) } }
    var query by remember { mutableStateOf("") }
    var system by remember { mutableStateOf(false) }
    // Selected apps come first, but don't jump around while being ticked.
    val pinned = remember { selected }
    // Uninstalled ones stay listed: otherwise they could never be unticked.
    val gone = apps?.let { all -> (pinned - all.map { it.pkg }.toSet()).map { AppRow(it, "Not installed", false) } }.orEmpty()
    val shown = (gone + apps.orEmpty())
        .filter { (system || !it.system || it.pkg in pinned) && (query in it.pkg || it.label.contains(query, ignoreCase = true)) }
        .sortedByDescending { it.pkg in pinned }

    Column(Modifier.fillMaxSize().imePadding().padding(16.dp), verticalArrangement = Arrangement.spacedBy(8.dp)) {
        Row(verticalAlignment = Alignment.CenterVertically) {
            Text("Choose apps", Modifier.weight(1f), style = MaterialTheme.typography.titleLarge)
            TextButton(onClose) { Text("Done") }
        }
        Field("Search", query) { query = it }
        LabeledSwitch("Show system apps", null, system) { system = it }
        if (apps == null) Hint("Loading…")
        LazyColumn(Modifier.weight(1f)) {
            items(shown, key = { it.pkg }) { a ->
                fun toggle() = Store.update {
                    val now = it.apps.packages
                    it.copy(apps = it.apps.copy(packages = if (a.pkg in now) now - a.pkg else now + a.pkg))
                }
                Row(Modifier.fillMaxWidth().clickable { toggle() }, verticalAlignment = Alignment.CenterVertically) {
                    Checkbox(a.pkg in selected, { toggle() })
                    Column {
                        Text(a.label)
                        Hint(a.pkg)
                    }
                }
            }
        }
    }
}
