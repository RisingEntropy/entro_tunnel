package com.entrotunnel.android.core

import kotlinx.serialization.Serializable
import java.util.concurrent.atomic.AtomicLong

/** The Rust core reported a failure; [message] is meant for the user. */
class EngineException(message: String) : Exception(message)

/**
 * The JNI bridge to the Rust core (`mobile/android/rust/src/lib.rs`, which also
 * documents the call sequence and what session numbers are for). Every native
 * call returns `{"ok"}` / `{"error"}`.
 */
object Native {
    init {
        System.loadLibrary("entrotunnel_jni")
    }

    @Serializable
    private data class Reply(val ok: String? = null, val error: String? = null)

    private fun unwrap(json: String?): String {
        val r = ETJson.decodeFromString<Reply>(json ?: throw EngineException("no reply from the engine"))
        return r.ok ?: throw EngineException(r.error ?: "unknown engine error")
    }

    private val sessions = AtomicLong()

    fun newSession(): Long = sessions.incrementAndGet()

    /**
     * Connect and handshake. Blocks; replaces any older session. Fails at the
     * first problem, or with [patient] keeps trying until it works or is stopped.
     */
    fun connect(id: Long, profile: Profile, settings: ConnectionSettings, patient: Boolean): NetPlan =
        ETJson.decodeFromString(
            unwrap(nativeConnect(id, ETJson.encodeToString(profile), ETJson.encodeToString(settings), patient))
        )

    /** The latest VPN configuration, after [Status.planRev] changed. */
    fun plan(id: Long): NetPlan = ETJson.decodeFromString(unwrap(nativePlan(id)))

    /** Hand over a VPN interface. The engine owns (and closes) [fd] from here on. */
    fun setTun(id: Long, fd: Int) { unwrap(nativeSetTun(id, fd)) }

    /** Stop session [id] and all older ones, even if it has yet to begin. */
    fun stop(id: Long) { unwrap(nativeStop(id)) }

    fun status(id: Long): Status = ETJson.decodeFromString(unwrap(nativeStatus(id)))

    /** Report the active physical network ([android.net.Network.getNetworkHandle]), 0 = none. */
    fun network(handle: Long) { unwrap(nativeNetwork(handle)) }

    /** Parse an `entro://` link, a TOML profile bundle, or a `client.toml`. */
    fun import(text: String): List<Profile> = ETJson.decodeFromString(unwrap(nativeImport(text)))

    fun exportLink(profile: Profile): String = unwrap(nativeExport(ETJson.encodeToString(profile)))

    /** Latency in ms. Blocks for up to 5 s. */
    fun ping(server: ServerEntry): Long = unwrap(nativePing(ETJson.encodeToString(server))).toLong()

    fun logs(since: Long): LogChunk = ETJson.decodeFromString(unwrap(nativeLogs(since)))

    fun clearLogs() { unwrap(nativeClearLogs()) }

    fun log(line: String) { unwrap(nativeLog(line)) }

    private external fun nativeConnect(id: Long, profile: String, settings: String, patient: Boolean): String?
    private external fun nativePlan(id: Long): String?
    private external fun nativeSetTun(id: Long, fd: Int): String?
    private external fun nativeStop(id: Long): String?
    private external fun nativeStatus(id: Long): String?
    private external fun nativeNetwork(handle: Long): String?
    private external fun nativeImport(text: String): String?
    private external fun nativeExport(profile: String): String?
    private external fun nativePing(server: String): String?
    private external fun nativeLogs(since: Long): String?
    private external fun nativeClearLogs(): String?
    private external fun nativeLog(line: String): String?
}
