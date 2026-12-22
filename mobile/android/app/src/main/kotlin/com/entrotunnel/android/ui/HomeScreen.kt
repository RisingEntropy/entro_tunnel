package com.entrotunnel.android.ui

import android.Manifest
import android.app.Activity
import android.content.ActivityNotFoundException
import android.net.VpnService
import android.os.Build
import androidx.activity.compose.rememberLauncherForActivityResult
import androidx.activity.result.contract.ActivityResultContracts.RequestPermission
import androidx.activity.result.contract.ActivityResultContracts.StartActivityForResult
import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Row
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.material.icons.Icons
import androidx.compose.material.icons.filled.Close
import androidx.compose.material.icons.filled.KeyboardArrowUp
import androidx.compose.material3.Button
import androidx.compose.material3.Icon
import androidx.compose.material3.IconButton
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.OutlinedButton
import androidx.compose.material3.Text
import androidx.compose.material3.TextButton
import androidx.compose.runtime.Composable
import androidx.compose.runtime.LaunchedEffect
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.remember
import androidx.compose.runtime.setValue
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.platform.LocalContext
import androidx.compose.ui.text.font.FontFamily
import androidx.compose.ui.unit.dp
import androidx.lifecycle.compose.collectAsStateWithLifecycle
import com.entrotunnel.android.core.AppState
import com.entrotunnel.android.core.ConnectionSettings
import com.entrotunnel.android.core.MODE_GLOBAL
import com.entrotunnel.android.core.MODE_HTTP
import com.entrotunnel.android.core.MODE_VPN
import com.entrotunnel.android.core.Phase
import com.entrotunnel.android.core.Store
import com.entrotunnel.android.core.unverified
import com.entrotunnel.android.vpn.Tunnel
import com.entrotunnel.android.vpn.TunnelState

private val MODES = listOf(
    MODE_GLOBAL to "Global proxy",
    MODE_VPN to "VPN (virtual LAN)",
    MODE_HTTP to "HTTP proxy",
)

private fun modeHint(mode: String, s: ConnectionSettings) = when (mode) {
    MODE_GLOBAL -> "All traffic goes through the server, subject to the split-tunnel rules in Settings."
    MODE_VPN -> "Only reach other devices on this server; internet traffic is unchanged."
    else -> "Runs a proxy at ${s.httpListen}. Only apps (or the Wi-Fi proxy setting) pointed at it use the tunnel."
}

private fun edit(change: (ConnectionSettings) -> ConnectionSettings) =
    Store.update { it.copy(settings = change(it.settings)) }

@Composable
fun HomeScreen(app: AppState, tunnel: TunnelState, onNoProfile: () -> Unit) {
    val context = LocalContext.current
    val st = tunnel.status
    val idle = !st.active
    // While a session runs, show that session, not what is selected for the next.
    val s = tunnel.settings?.takeIf { !idle } ?: app.session.copy(joinVpn = app.settings.joinVpn)
    val profile = tunnel.profile?.takeIf { !idle } ?: app.active
    val mode = s.mode
    val chain = s.chain
    val saveProblem by Store.problem.collectAsStateWithLifecycle()
    fun setChain(hops: List<String>) = Store.update { it.withChain(hops) }
    var problem by remember { mutableStateOf<String?>(null) }

    val consent = rememberLauncherForActivityResult(StartActivityForResult()) {
        if (it.resultCode == Activity.RESULT_OK) {
            Tunnel.start(context)
        } else {
            problem = "Android did not grant the VPN permission. If another VPN is set to \"always-on\", turn that off first."
        }
    }
    fun connect() {
        try {
            val ask = if (app.session.needsVpn) VpnService.prepare(context) else null
            if (ask != null) consent.launch(ask) else Tunnel.start(context)
        } catch (_: ActivityNotFoundException) {
            problem = "This device does not support VPN apps. HTTP proxy mode still works."
        }
    }
    // Without the permission the session still works, just with no visible notification.
    val notifications = rememberLauncherForActivityResult(RequestPermission()) { connect() }

    LaunchedEffect(idle) { if (!idle) problem = null }

    Page {
        saveProblem?.let {
            Section {
                Hint(it, error = true)
                TextButton(Store::dismissProblem) { Text("OK") }
            }
        }
        Section {
            Text(
                when {
                    st.phase == Phase.CONNECTED -> "Connected"
                    st.phase == Phase.CONNECTING -> "Connecting…"
                    st.phase == Phase.RECONNECTING -> "Reconnecting…"
                    st.phase == Phase.WAITING_NETWORK -> "Waiting for a network…"
                    profile == null -> "No profile"
                    else -> "Ready"
                },
                style = MaterialTheme.typography.headlineSmall,
            )
            (problem.takeIf { idle } ?: st.error)?.let { Hint(it, error = true) }
            if (st.phase == Phase.RECONNECTING || st.phase == Phase.WAITING_NETWORK) {
                if (st.mode == MODE_GLOBAL) Hint("Traffic is held back until the tunnel is up again. Disconnect to use the network without it.")
            }
            st.warnings.forEach { Hint("⚠ $it") }
            if (!idle) {
                st.assignedIp?.let { Line("Virtual IP", it) }
                st.assignedIp6?.let { Line("Virtual IPv6", it) }
                st.connectedSecs?.let { Line("Connected for", formatDuration(it)) }
                if (st.reconnects > 0) Line("Reconnects", st.reconnects.toString())
                Line("↑ Upload", "${formatBytes(st.upBytes)}  ·  ${formatBytes(tunnel.upRate)}/s")
                Line("↓ Download", "${formatBytes(st.downBytes)}  ·  ${formatBytes(tunnel.downRate)}/s")
            }
            when {
                !idle -> OutlinedButton({ Tunnel.stop(context) }, Modifier.fillMaxWidth()) { Text("Disconnect") }
                profile == null -> Button(onNoProfile, Modifier.fillMaxWidth()) { Text("Add a profile") }
                else -> Button(
                    onClick = {
                        problem = null
                        val granted = Build.VERSION.SDK_INT < Build.VERSION_CODES.TIRAMISU ||
                            context.checkSelfPermission(Manifest.permission.POST_NOTIFICATIONS) ==
                            android.content.pm.PackageManager.PERMISSION_GRANTED
                        if (granted) connect() else notifications.launch(Manifest.permission.POST_NOTIFICATIONS)
                    },
                    modifier = Modifier.fillMaxWidth(),
                ) { Text("Connect") }
            }
        }

        if (profile != null) Section("Connection") {
            Picker("Profile", profile.name, (app.profiles.map { it.name } + profile.name).distinct().map { it to it }, enabled = idle) { name ->
                Store.update { it.copy(activeProfile = name) }
            }
            Picker(
                if (chain.size >= 2) "Server (not used while a chain is set)" else "Server",
                profile.activeServer?.name,
                profile.servers.map { it.name to "${it.name}  ·  ${it.transport}" },
                enabled = idle && chain.size < 2,
            ) { name -> Store.update { it.with(profile.copy(selectedServer = name)) } }
            val used = if (chain.size >= 2) profile.servers.filter { it.name in chain } else listOfNotNull(profile.activeServer)
            used.filter { it.unverified }.forEach { Hint("${it.name}: $UNVERIFIED", error = true) }
            Picker("Mode", mode, MODES, enabled = idle) { m -> edit { it.copy(mode = m) } }
            Hint(modeHint(mode, s))
            if (mode != MODE_VPN) LabeledSwitch(
                "Join this server's VPN LAN",
                if (chain.size >= 2) "Not available with a proxy chain" else "Also reach other devices by virtual IP",
                checked = s.joinVpn && chain.size < 2,
                enabled = idle && chain.size < 2,
            ) { on -> edit { it.copy(joinVpn = on) } }
        }

        if (profile != null) Section("Proxy chain") {
            Hint(
                when {
                    chain.size < 2 -> "Optional: relay through two or more servers of this profile."
                    mode == MODE_VPN -> "VPN mode only uses the first server: ${chain.first()}"
                    else -> "you → ${chain.joinToString(" → ")} → internet"
                }
            )
            chain.forEachIndexed { i, hop ->
                Row(verticalAlignment = Alignment.CenterVertically, horizontalArrangement = Arrangement.spacedBy(6.dp)) {
                    Text("${i + 1}")
                    Picker(
                        null, hop, profile.servers.map { it.name to it.name }, Modifier.weight(1f), idle,
                        fallback = "$hop (not in this profile)",
                    ) { name -> setChain(chain.toMutableList().apply { this[i] = name }) }
                    IconButton(
                        { setChain(chain.toMutableList().apply { add(i - 1, removeAt(i)) }) },
                        enabled = idle && i > 0,
                    ) { Icon(Icons.Filled.KeyboardArrowUp, "Move hop ${i + 1} up") }
                    IconButton(
                        { setChain(chain.filterIndexed { j, _ -> j != i }) }, enabled = idle,
                    ) { Icon(Icons.Filled.Close, "Remove hop ${i + 1}") }
                }
            }
            if (chain.size == 1) Hint("Add at least one more server; a single hop has no effect.")
            TextButton(
                {
                    val next = profile.servers.firstOrNull { it.name !in chain } ?: profile.servers.first()
                    setChain(chain + next.name)
                },
                enabled = idle && profile.servers.isNotEmpty(),
            ) { Text("Add server") }
        }

        if (!idle && (mode == MODE_VPN || s.joinVpn)) Section("VPN peers (${st.peers.size})") {
            if (st.peers.isEmpty()) Hint("No other devices are online.")
            st.peers.forEach { Line(it.name.ifEmpty { "—" }, it.ip) }
        }
    }
}

@Composable
private fun Line(label: String, value: String) = Row(
    Modifier.fillMaxWidth(), horizontalArrangement = Arrangement.SpaceBetween,
) {
    Text(label, color = MaterialTheme.colorScheme.onSurfaceVariant)
    Text(value, fontFamily = FontFamily.Monospace)
}
