package com.entrotunnel.android.vpn

import android.content.Context
import android.content.Intent
import android.os.SystemClock
import androidx.core.content.ContextCompat
import com.entrotunnel.android.core.ConnectionSettings
import com.entrotunnel.android.core.Phase
import com.entrotunnel.android.core.Profile
import com.entrotunnel.android.core.Status
import kotlinx.coroutines.flow.MutableStateFlow
import kotlinx.coroutines.flow.StateFlow
import kotlinx.coroutines.flow.asStateFlow

data class TunnelState(
    val status: Status = Status(),
    /** What the active session was started with; the Store may have moved on. */
    val profile: Profile? = null,
    val settings: ConnectionSettings? = null,
    /** Bytes per second. */
    val upRate: Long = 0,
    val downRate: Long = 0,
)

/** The UI's handle on [EntroVpnService]: start, stop, and observe. Main thread only. */
object Tunnel {
    private val _state = MutableStateFlow(TunnelState())
    val state: StateFlow<TunnelState> = _state.asStateFlow()
    private var lastAt = 0L

    /** Connect with whatever is currently in the Store. VPN consent must be granted. */
    fun start(context: Context) {
        ContextCompat.startForegroundService(
            context,
            Intent(context, EntroVpnService::class.java).setAction(EntroVpnService.ACTION_START),
        )
        publish(Status(phase = Phase.CONNECTING))
    }

    fun stop(context: Context) {
        context.startService(
            Intent(context, EntroVpnService::class.java).setAction(EntroVpnService.ACTION_STOP)
        )
    }

    internal fun publish(status: Status, profile: Profile? = null, settings: ConnectionSettings? = null) {
        val now = SystemClock.elapsedRealtime()
        val old = _state.value.status
        val dt = now - lastAt
        fun rate(new: Long, old: Long) =
            if (dt <= 0 || new < old || !status.active) 0 else (new - old) * 1000 / dt
        _state.value = TunnelState(
            status, profile, settings, rate(status.upBytes, old.upBytes), rate(status.downBytes, old.downBytes),
        )
        lastAt = now
    }
}
