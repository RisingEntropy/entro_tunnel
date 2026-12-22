package com.entrotunnel.android.core

import android.content.Context
import android.util.AtomicFile
import android.util.Log
import kotlinx.coroutines.flow.MutableStateFlow
import kotlinx.coroutines.flow.StateFlow
import kotlinx.coroutines.flow.asStateFlow
import kotlinx.serialization.Serializable
import java.io.File
import java.io.FileNotFoundException
import java.io.FileOutputStream
import java.util.concurrent.Executors

/** Everything the app remembers. */
@Serializable
data class AppState(
    val profiles: List<Profile> = emptyList(),
    val activeProfile: String? = null,
    /** Its `chain` is unused; see [chains]. */
    val settings: ConnectionSettings = ConnectionSettings(),
    /** Proxy chain by profile name: a chain names servers of one profile. */
    val chains: Map<String, List<String>> = emptyMap(),
    val apps: AppFilter = AppFilter(),
) {
    val active: Profile?
        get() = profiles.firstOrNull { it.name == activeProfile } ?: profiles.firstOrNull()

    val chain: List<String> get() = chains[active?.name].orEmpty()

    /** What the engine gets: the settings as the UI presents them. */
    val session: ConnectionSettings
        get() = settings.copy(chain = chain, joinVpn = settings.joinVpn && chain.size < 2)

    /**
     * Add [profile], replacing the one called [replacing] (default: same name).
     * [renamed] maps old to new server names, to keep the proxy chain intact.
     */
    fun with(profile: Profile, replacing: String = profile.name, renamed: Map<String, String> = emptyMap()): AppState {
        val i = profiles.indexOfFirst { it.name == replacing }
        // A rename onto another existing profile replaces that one too.
        val others = profiles.filterIndexed { j, p -> j != i && p.name != profile.name }
        val at = profiles.take(if (i >= 0) i else profiles.size).count { it in others }
        // Resolved now, so that a new profile never becomes active by accident.
        val current = active?.name
        val hops = chains[replacing].orEmpty().map { renamed[it] ?: it }
        return copy(
            profiles = others.toMutableList().apply { add(at, profile) },
            activeProfile = if (current == replacing || current == null) profile.name else current,
            chains = chains - replacing - profile.name + if (hops.isEmpty()) emptyMap() else mapOf(profile.name to hops),
        )
    }

    fun without(name: String) = copy(
        profiles = profiles.filterNot { it.name == name },
        activeProfile = activeProfile.takeIf { it != name },
        chains = chains - name,
    )

    fun withChain(hops: List<String>) = active?.let { copy(chains = chains + (it.name to hops)) } ?: this
}

/** [name], or "name (2)" and so on if that is [taken]. */
fun freeName(name: String, taken: Set<String>): String =
    (sequenceOf(name) + generateSequence(2) { it + 1 }.map { "$name ($it)" }).first { it !in taken }

/**
 * Gives [imported] profiles distinct names. Only the first of a name may replace
 * one of [existing] (not with [keepBoth]): that is all the user was asked about.
 */
fun apart(imported: List<Profile>, existing: Set<String>, keepBoth: Boolean): List<Profile> {
    val taken = mutableSetOf<String>()
    return imported.map { p ->
        val avoid = if (keepBoth || p.name in taken) taken + existing else taken
        p.copy(name = freeName(p.name, avoid).also { taken += it })
    }
}

/** Persists [AppState] in the app's private storage (never backed up). */
object Store {
    private const val TAG = "EntroTunnel"
    private lateinit var file: AtomicFile
    private lateinit var damagedCopy: File
    private val writer = Executors.newSingleThreadExecutor()

    private val _state = MutableStateFlow(AppState())
    val state: StateFlow<AppState> = _state.asStateFlow()

    /** A problem with the saved data that the user should know about. */
    private val _problem = MutableStateFlow<String?>(null)
    val problem: StateFlow<String?> = _problem.asStateFlow()

    fun init(context: Context) {
        file = AtomicFile(File(context.filesDir, "state.json"))
        damagedCopy = File(context.filesDir, "state.json.bad")
        try {
            _state.value = ETJson.decodeFromString<AppState>(file.readFully().decodeToString())
        } catch (_: FileNotFoundException) {
            // First run.
        } catch (e: Exception) {
            // Not the message: it can quote the file, which holds keys.
            Log.e(TAG, "state.json is unreadable: ${e.javaClass.simpleName}")
            file.baseFile.renameTo(damagedCopy)
        }
        if (damagedCopy.exists()) _problem.value = "Your saved profiles could not be read, so the app started empty."
    }

    /** The user has seen [problem]; the unreadable copy (with its keys) can go. */
    fun dismissProblem() {
        damagedCopy.delete()
        _problem.value = null
    }

    @Synchronized
    fun update(change: (AppState) -> AppState) {
        val next = change(_state.value)
        if (next == _state.value) return
        _state.value = next
        writer.execute { save() }
    }

    private fun save() {
        var out: FileOutputStream? = null
        try {
            // The latest state, not the one that queued this: later is never worse.
            val bytes = ETJson.encodeToString(_state.value).encodeToByteArray()
            out = file.startWrite()
            out.write(bytes)
            file.finishWrite(out)
        } catch (e: Exception) {
            out?.let(file::failWrite)
            Log.e(TAG, "could not save state", e)
            _problem.value = "Your last change could not be saved: ${e.message}"
        }
    }
}
