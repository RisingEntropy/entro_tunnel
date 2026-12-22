package com.entrotunnel.android.ui

import android.content.Intent
import androidx.activity.compose.BackHandler
import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.Row
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.width
import androidx.compose.foundation.rememberScrollState
import androidx.compose.foundation.selection.selectable
import androidx.compose.foundation.verticalScroll
import androidx.compose.material.icons.Icons
import androidx.compose.material.icons.filled.Delete
import androidx.compose.material.icons.filled.Edit
import androidx.compose.material.icons.filled.Share
import androidx.compose.material3.AlertDialog
import androidx.compose.material3.Button
import androidx.compose.material3.Icon
import androidx.compose.material3.IconButton
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.OutlinedButton
import androidx.compose.material3.OutlinedTextField
import androidx.compose.material3.RadioButton
import androidx.compose.material3.Text
import androidx.compose.material3.TextButton
import androidx.compose.runtime.Composable
import androidx.compose.runtime.LaunchedEffect
import androidx.compose.runtime.getValue
import androidx.compose.runtime.key
import androidx.compose.runtime.mutableStateListOf
import androidx.compose.runtime.mutableStateMapOf
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.remember
import androidx.compose.runtime.rememberCoroutineScope
import androidx.compose.runtime.setValue
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.platform.LocalContext
import androidx.compose.ui.text.input.KeyboardType
import androidx.compose.ui.unit.dp
import com.entrotunnel.android.core.AppState
import com.entrotunnel.android.core.Native
import com.entrotunnel.android.core.Profile
import com.entrotunnel.android.core.ServerEntry
import com.entrotunnel.android.core.Store
import com.entrotunnel.android.core.Validate
import com.entrotunnel.android.core.apart
import com.entrotunnel.android.core.unverified
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.launch
import kotlinx.coroutines.withContext

const val UNVERIFIED = "certificate not checked; anyone on the way there could pose as this server"

private val TRANSPORTS = listOf("tcp" to "TCP + Noise", "ws" to "WebSocket (WSS)", "quic" to "QUIC")

@Composable
fun ProfilesScreen(
    app: AppState,
    running: String?,
    editor: ProfileEditorState?,
    onEdit: (ProfileEditorState?) -> Unit,
    link: String?,
    onLinkHandled: () -> Unit,
) {
    if (editor != null) {
        // A link has to wait: it might replace the very profile being edited.
        ProfileEditor(editor, app.profiles.map { it.name } - setOfNotNull(editor.stored), link != null) { onEdit(null) }
        return
    }
    var importing by remember { mutableStateOf(false) }
    var deleting by remember { mutableStateOf<Profile?>(null) }
    var sharing by remember { mutableStateOf<Profile?>(null) }

    if (importing || link != null) {
        ImportDialog(link.orEmpty(), app.profiles.map { it.name }) { importing = false; onLinkHandled() }
    }
    deleting?.let { p ->
        Confirm("Delete ${p.name}?", "Its servers, tokens and keys are removed from this device.", "Delete", { deleting = null }) {
            Store.update { it.without(p.name) }
        }
    }
    val context = LocalContext.current
    sharing?.let { p ->
        Confirm("Share ${p.name}?", "Anyone with this link can connect as this device. Share it privately.", "Share", { sharing = null }) {
            val send = Intent(Intent.ACTION_SEND).setType("text/plain").putExtra(Intent.EXTRA_TEXT, Native.exportLink(p))
            context.startActivity(Intent.createChooser(send, null))
        }
    }

    Page {
        Row(horizontalArrangement = Arrangement.spacedBy(10.dp)) {
            Button({ importing = true }, Modifier.weight(1f)) { Text("Import") }
            OutlinedButton(
                { onEdit(ProfileEditorState(null, Profile("", servers = listOf(ServerEntry("server1"))))) }, Modifier.weight(1f),
            ) { Text("New profile") }
        }
        if (app.profiles.isEmpty()) Hint("Import an entro:// link from the server's admin panel or the desktop app, or create a profile by hand.")
        app.profiles.forEach { p ->
            Section {
                Row(verticalAlignment = Alignment.CenterVertically) {
                    Column(Modifier.weight(1f)) {
                        Text(p.name, style = MaterialTheme.typography.titleMedium)
                        if (p.name == running) Hint("In use; disconnect to edit") else if (p.name == app.active?.name) Hint("Selected")
                    }
                    IconButton({ sharing = p }) { Icon(Icons.Filled.Share, "Share ${p.name}") }
                    IconButton({ onEdit(ProfileEditorState(p.name, p)) }, enabled = p.name != running) { Icon(Icons.Filled.Edit, "Edit ${p.name}") }
                    IconButton({ deleting = p }, enabled = p.name != running) { Icon(Icons.Filled.Delete, "Delete ${p.name}") }
                }
                Latencies(p.servers)
            }
        }
    }
}

@Composable
private fun Latencies(servers: List<ServerEntry>) {
    val scope = rememberCoroutineScope()
    val results = remember(servers) { mutableStateMapOf<String, String>() }
    servers.forEach { s ->
        Row(Modifier.fillMaxWidth(), horizontalArrangement = Arrangement.SpaceBetween) {
            Column(Modifier.weight(1f)) {
                Text(s.name)
                Hint("${s.host}:${s.port} · ${s.transport}")
                if (s.unverified) Hint(UNVERIFIED, error = true)
            }
            Text(results[s.name].orEmpty())
        }
    }
    TextButton({
        servers.forEach { s ->
            results[s.name] = "…"
            scope.launch {
                results[s.name] = withContext(Dispatchers.IO) {
                    runCatching { "${Native.ping(s)} ms" }.getOrElse { "failed" }
                }
            }
        }
    }) { Text("Test latency") }
    Hint("Contacts each server directly, not through the tunnel or a chain.")
}

@Composable
private fun ImportDialog(initial: String, existing: List<String>, onClose: () -> Unit) {
    var text by remember(initial) { mutableStateOf(initial) }
    var parsed by remember { mutableStateOf<Result<List<Profile>>?>(null) }
    LaunchedEffect(text) { parsed = if (text.isBlank()) null else runCatching { Native.import(text) } }
    val profiles = parsed?.getOrNull().orEmpty()
    val replaced = profiles.map { it.name }.filter { it in existing }

    fun import(keepBoth: Boolean) {
        val named = apart(profiles, existing.toSet(), keepBoth)
        Store.update { named.fold(it) { s, p -> s.with(p) } }
        onClose()
    }

    AlertDialog(
        onDismissRequest = onClose,
        title = { Text("Import") },
        text = {
            // What matters comes first: a long import must not push it out of sight.
            Column(Modifier.verticalScroll(rememberScrollState()), verticalArrangement = Arrangement.spacedBy(8.dp)) {
                parsed?.exceptionOrNull()?.let { Hint(it.message ?: "Cannot read this", error = true) }
                if (replaced.isNotEmpty()) Hint("You already have ${replaced.joinToString()}. Replacing loses its current servers and keys.", error = true)
                if (profiles.any { p -> p.servers.any { it.unverified } }) Hint("Some servers: $UNVERIFIED", error = true)
                OutlinedTextField(
                    text, { text = it }, Modifier.fillMaxWidth(),
                    label = { Text("entro:// link or TOML") }, maxLines = 4,
                )
                profiles.forEach { p ->
                    Hint("${p.name}: " + p.servers.joinToString { "${it.name} (${it.host}:${it.port})" })
                }
            }
        },
        confirmButton = {
            if (replaced.isNotEmpty()) TextButton({ import(keepBoth = true) }) { Text("Keep both") }
            TextButton({ import(keepBoth = false) }, enabled = profiles.isNotEmpty()) {
                Text(if (replaced.isEmpty()) "Import" else "Replace")
            }
        },
        dismissButton = { TextButton(onClose) { Text("Cancel") } },
    )
}

/** A server being edited; the port stays text so that it can be half-typed. */
private class Draft(val original: ServerEntry?, initial: ServerEntry) {
    var s by mutableStateOf(initial)
    var port by mutableStateOf(initial.port.toString())

    val changed get() = s != original || port != original.port.toString()
    fun problems(others: List<String>) = listOfNotNull(
        Validate.name(s.name, others), Validate.host(s.host), Validate.port(port),
        Validate.token(s.token), Validate.psk(s.noisePsk), Validate.tlsName(s),
    )
}

/** An open profile editor. [stored] is the name it is saved under (null = new). */
class ProfileEditorState(val stored: String?, private val initial: Profile) {
    var name by mutableStateOf(initial.name)
    private val drafts = mutableStateListOf<Draft>().apply { addAll(initial.servers.map { Draft(it, it) }) }
    private val initialActive = drafts.getOrNull(initial.servers.indexOf(initial.activeServer))
    private var active by mutableStateOf(initialActive)
    /** Errors appear after the first attempt to save, not while typing. */
    private var checked by mutableStateOf(false)

    val changed
        get() = name != initial.name || active !== initialActive ||
            drafts.size != initial.servers.size || drafts.any { it.changed }

    private fun othersOf(d: Draft) = drafts.filter { it !== d }.map { it.s.name }

    /** Saves and returns true, or marks what is wrong. */
    fun save(otherProfiles: List<String>): Boolean {
        checked = true
        if (Validate.name(name.trim(), otherProfiles) != null || drafts.isEmpty()) return false
        if (drafts.any { it.problems(othersOf(it)).isNotEmpty() }) return false
        val servers = drafts.map { it.s.copy(port = it.port.toInt()) }
        val selected = servers[drafts.indexOf(active).coerceAtLeast(0)].name
        val renamed = buildMap<String, String> {
            // An import may contain a name twice; like everywhere, the first one counts.
            initial.servers.forEach { s ->
                drafts.firstOrNull { it.original === s }?.let { d -> getOrPut(s.name) { d.s.name } }
            }
        }
        val touched = active !== initialActive
        Store.update { now ->
            // Another server may have been picked on Home while this was open.
            val picked = now.profiles.firstOrNull { it.name == stored }?.activeServer?.name?.let { renamed[it] ?: it }
                ?.takeIf { p -> !touched && servers.any { it.name == p } }
            val p = Profile(name.trim(), picked ?: selected, servers)
            now.with(p, replacing = stored ?: p.name, renamed = renamed)
        }
        return true
    }

    @Composable
    fun Fields(otherProfiles: List<String>) {
        fun err(e: String?) = e.takeIf { checked }
        Field("Profile name", name, placeholder = "home / work", error = err(Validate.name(name.trim(), otherProfiles))) { name = it }
        drafts.forEach { d -> key(d) { Server(d, ::err) } }
        OutlinedButton({
            val taken = drafts.map { it.s.name }
            val free = generateSequence(1) { it + 1 }.map { "server$it" }.first { it !in taken }
            drafts += Draft(null, ServerEntry(free))
            if (active == null) active = drafts.last()
        }, Modifier.fillMaxWidth()) { Text("Add server") }
        if (checked && drafts.isEmpty()) Hint("Add at least one server.", error = true)
        if (checked && drafts.any { it.problems(othersOf(it)).isNotEmpty() }) Hint("Fix the marked fields first.", error = true)
    }

    @Composable
    private fun Server(d: Draft, err: (String?) -> String?) = Section {
        Row(verticalAlignment = Alignment.CenterVertically) {
            Row(
                Modifier.weight(1f).selectable(active === d) { active = d },
                verticalAlignment = Alignment.CenterVertically,
            ) {
                RadioButton(active === d, null)
                Text("  Active")
            }
            IconButton({
                drafts.remove(d)
                if (active === d) active = drafts.firstOrNull()
            }) { Icon(Icons.Filled.Delete, "Remove ${d.s.name}") }
        }
        Field("Name", d.s.name, error = err(Validate.name(d.s.name, othersOf(d)))) { d.s = d.s.copy(name = it) }
        Row(horizontalArrangement = Arrangement.spacedBy(10.dp)) {
            Field(
                "Host", d.s.host, Modifier.weight(1f), "vpn.example.com",
                err(Validate.host(d.s.host)), type = KeyboardType.Uri,
            ) { d.s = d.s.copy(host = it.trim()) }
            Field(
                "Port", d.port, Modifier.width(104.dp),
                error = err(Validate.port(d.port)), type = KeyboardType.Number,
            ) { d.port = it.trim() }
        }
        Picker("Transport", d.s.transport, TRANSPORTS) { d.s = d.s.copy(transport = it) }
        SecretField("Token", d.s.token, err(Validate.token(d.s.token))) { d.s = d.s.copy(token = it.trim()) }
        SecretField("Noise PSK (base64)", d.s.noisePsk, err(Validate.psk(d.s.noisePsk))) { d.s = d.s.copy(noisePsk = it.trim()) }
        if (d.s.transport != "tcp") {
            LabeledSwitch("Skip TLS verify", "Only for a server with a self-signed certificate", d.s.tlsSkipVerify) {
                d.s = d.s.copy(tlsSkipVerify = it)
            }
            if (d.s.unverified) Hint(UNVERIFIED, error = true)
            Field(
                "TLS server name (optional)", d.s.serverName.orEmpty(), placeholder = "Same as host",
                error = err(Validate.tlsName(d.s)),
            ) { d.s = d.s.copy(serverName = it.trim().ifEmpty { null }) }
        }
    }
}

@Composable
private fun ProfileEditor(editor: ProfileEditorState, otherNames: List<String>, linkWaiting: Boolean, onClose: () -> Unit) {
    var discarding by remember { mutableStateOf(false) }
    fun leave() { if (editor.changed) discarding = true else onClose() }
    BackHandler { leave() }
    if (discarding) Confirm("Discard changes?", "Your edits have not been saved.", "Discard", { discarding = false }, onClose)

    Page {
        Text(if (editor.stored == null) "New profile" else "Edit ${editor.stored}", style = MaterialTheme.typography.titleLarge)
        if (linkWaiting) Hint("Save or cancel to continue with the link you opened.", error = true)
        editor.Fields(otherNames)
        Row(horizontalArrangement = Arrangement.spacedBy(10.dp)) {
            OutlinedButton(::leave, Modifier.weight(1f)) { Text("Cancel") }
            Button({ if (editor.save(otherNames)) onClose() }, Modifier.weight(1f)) { Text("Save") }
        }
    }
}
