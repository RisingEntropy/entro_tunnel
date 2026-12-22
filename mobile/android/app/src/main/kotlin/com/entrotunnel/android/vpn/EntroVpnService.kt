package com.entrotunnel.android.vpn

import android.app.Notification
import android.app.NotificationManager
import android.app.PendingIntent
import android.content.Context
import android.content.Intent
import android.content.pm.PackageManager
import android.content.pm.ServiceInfo
import android.net.ConnectivityManager
import android.net.Network
import android.net.VpnService
import android.os.Build
import android.system.OsConstants
import androidx.core.app.NotificationCompat
import androidx.core.app.ServiceCompat
import androidx.core.content.edit
import com.entrotunnel.android.App
import com.entrotunnel.android.MainActivity
import com.entrotunnel.android.core.AppFilter
import com.entrotunnel.android.core.AppMode
import com.entrotunnel.android.core.EngineException
import com.entrotunnel.android.core.MODE_GLOBAL
import com.entrotunnel.android.core.Native
import com.entrotunnel.android.core.NetPlan
import com.entrotunnel.android.core.Phase
import com.entrotunnel.android.core.Status
import com.entrotunnel.android.core.Store
import kotlinx.coroutines.CancellationException
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.Job
import kotlinx.coroutines.MainScope
import kotlinx.coroutines.async
import kotlinx.coroutines.cancel
import kotlinx.coroutines.coroutineScope
import kotlinx.coroutines.delay
import kotlinx.coroutines.ensureActive
import kotlinx.coroutines.launch
import kotlinx.coroutines.withContext
import java.net.InetAddress

/**
 * Runs one session in the foreground. The Rust engine does the tunnelling and
 * reconnecting; this class supplies what only Android can: the VPN interface
 * (built from the engine's [NetPlan]), news about the physical network, and the
 * notification that keeps the process alive.
 *
 * Plain HTTP-proxy sessions run here too, without a VPN interface, because a
 * local proxy outside a foreground service would be killed in the background.
 *
 * Threading: all state lives on the main thread; only calls that block (into the
 * engine, and `establish()`) run elsewhere. Every engine call names its session,
 * so one that outlives its job cannot touch the next session.
 */
class EntroVpnService : VpnService() {

    private val scope = MainScope()
    private var job: Job? = null
    private var session = 0L
    private var lastStartId = 0
    private var lastError: String? = null

    // This app is never inside its own VPN, so *its* default network is always
    // the physical one the tunnel's own connection uses.
    private val networkCallback = object : ConnectivityManager.NetworkCallback() {
        override fun onAvailable(network: Network) = Native.network(network.networkHandle)
        override fun onLost(network: Network) = Native.network(0)
    }

    private val notifications by lazy { getSystemService(NotificationManager::class.java) }
    private val prefs by lazy { getSharedPreferences("service", Context.MODE_PRIVATE) }

    override fun onCreate() {
        super.onCreate()
        Native.network(-1) // forget what an earlier instance reported
        getSystemService(ConnectivityManager::class.java).registerDefaultNetworkCallback(networkCallback)
    }

    override fun onStartCommand(intent: Intent?, flags: Int, startId: Int): Int {
        lastStartId = startId
        val action = intent?.action
        if (action == ACTION_STOP) {
            prefs.edit { remove(ALWAYS_ON) }
            shutdown(null)
            return START_NOT_STICKY
        }
        // Without an intent, Android is restarting us after killing the process;
        // it does not say whether that session had been an always-on one.
        if (action != null) prefs.edit { putBoolean(ALWAYS_ON, action == SERVICE_INTERFACE) }
        val alwaysOn = prefs.getBoolean(ALWAYS_ON, false)
        val byUser = action == ACTION_START
        try {
            ServiceCompat.startForeground(
                this, NOTIF_ID, notification("Connecting…"),
                if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.UPSIDE_DOWN_CAKE) {
                    ServiceInfo.FOREGROUND_SERVICE_TYPE_SPECIAL_USE
                } else 0,
            )
        } catch (e: Exception) { // e.g. ForegroundServiceStartNotAllowedException
            shutdown("Android refused to start the service: ${e.message}")
            return START_NOT_STICKY
        }
        notifications.cancel(ALERT_ID)
        lastError = null

        val previous = job
        previous?.cancel()
        Native.stop(session) // unblocks `previous` if it is still connecting
        val id = Native.newSession()
        session = id
        job = scope.launch {
            previous?.join()
            try {
                runSession(id, alwaysOn, patient = !byUser)
            } catch (e: CancellationException) {
                throw e
            } catch (e: Exception) {
                // Cancelling this job makes its blocking calls fail ("cancelled"), and
                // such a failure wins over the cancellation. It isn't one.
                ensureActive()
                shutdown(e.message ?: e.javaClass.simpleName)
            }
        }
        return START_STICKY
    }

    /** Runs until cancelled; throws if the session ends by itself. */
    private suspend fun runSession(id: Long, alwaysOn: Boolean, patient: Boolean) = coroutineScope {
        val app = Store.state.value
        val profile = app.active ?: throw EngineException("No profile configured")
        var settings = app.session
        // Always-on means "a VPN must be up", which a plain HTTP proxy is not.
        if (alwaysOn && !settings.needsVpn) settings = settings.copy(mode = MODE_GLOBAL)

        // Blocks until connected: with `patient`, for as long as it takes.
        val connecting = async(Dispatchers.IO) { Native.connect(id, profile, settings, patient) }
        var applied = -1L
        var shown = ""
        while (true) {
            if (applied < 0 && connecting.isCompleted) applied = apply(id, connecting.await(), app.apps)
            val st = Native.status(id)
            if (applied < 0 && !st.active) {
                // Either not begun yet, or over; then `connecting` throws the reason.
                if (connecting.isCompleted) connecting.await()
                delay(50)
                continue
            }
            if (!st.active) throw EngineException(st.error ?: "The tunnel closed unexpectedly")
            if (applied >= 0 && st.planRev != applied) applied = apply(id, withContext(Dispatchers.IO) { Native.plan(id) }, app.apps)
            Tunnel.publish(st, profile, settings)
            val text = describe(st, profile.name)
            if (text != shown) {
                shown = text
                notifications.notify(NOTIF_ID, notification(text))
            }
            // The first connection should show up as soon as it is there.
            delay(if (applied < 0) 200 else 1_000)
        }
    }

    private fun describe(st: Status, profile: String): String {
        val why = st.error?.let { ": $it" }.orEmpty()
        return when (st.phase) {
            Phase.CONNECTED -> "Connected · $profile" + st.assignedIp?.let { " · $it" }.orEmpty()
            Phase.WAITING_NETWORK -> "Waiting for a network…"
            Phase.RECONNECTING -> "Reconnecting…$why"
            else -> "Connecting…$why"
        }
    }

    /** Put up the VPN interface for [plan], if it needs one. Returns its revision. */
    private suspend fun apply(id: Long, plan: NetPlan, apps: AppFilter): Long {
        // In one go: the engine takes the fd, and closes it if the session is over.
        // Splitting this would leak the fd (and the VPN) on cancellation.
        if (plan.needsTun) withContext(Dispatchers.IO) { Native.setTun(id, establish(plan, apps)) }
        return plan.planRev
    }

    private fun establish(plan: NetPlan, apps: AppFilter): Int {
        val b = Builder()
            .setSession("EntroTunnel")
            .setMtu(plan.mtu)
            .setConfigureIntent(openApp())
        plan.addresses.forEach { b.addAddress(InetAddress.getByName(it.ip), it.prefix) }
        // A route that cannot be added must abort: skipping it would silently
        // send that traffic outside the tunnel.
        plan.routes.forEach { b.addRoute(InetAddress.getByName(it.ip), it.prefix) }
        plan.dns.forEach { b.addDnsServer(InetAddress.getByName(it)) }
        // Android blocks an address family that has nothing configured. That IS
        // the IPv6 kill-switch ("block"); otherwise let the family through.
        if (plan.ipv6 != "block") b.allowFamily(OsConstants.AF_INET6)
        b.applyApps(apps)
        // Otherwise Android 10+ treats every VPN as a metered connection.
        if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.Q) b.setMetered(false)
        val pfd = b.establish() ?: throw EngineException("VPN permission is missing; connect from the app")
        return pfd.detachFd()
    }

    /** Per-app selection. In every mode this app itself stays outside the VPN,
     *  so the engine's own connection to the server cannot loop into it. */
    private fun Builder.applyApps(apps: AppFilter) {
        fun add(pkg: String, how: (String) -> Unit): Boolean = try {
            how(pkg)
            true
        } catch (_: PackageManager.NameNotFoundException) {
            Native.log("per-app: $pkg is not installed; ignored")
            false
        }
        val chosen = apps.packages - packageName
        if (apps.mode == AppMode.ONLY) {
            // With zero allowed apps Android would apply the VPN to ALL apps.
            if (chosen.count { p -> add(p) { addAllowedApplication(it) } } == 0) {
                throw EngineException("Per-app mode is \"only selected apps\", but none of them is installed")
            }
        } else {
            addDisallowedApplication(packageName)
            if (apps.mode == AppMode.EXCEPT) chosen.forEach { p -> add(p) { addDisallowedApplication(it) } }
        }
    }

    /** Another VPN app took over, or the user revoked the permission. Runs on a binder thread. */
    override fun onRevoke() {
        scope.launch {
            prefs.edit { remove(ALWAYS_ON) }
            shutdown("The VPN was turned off in Android's settings or replaced by another VPN app")
        }
    }

    /** End the session. A non-null [error] means it was not the user's doing. */
    private fun shutdown(error: String?) {
        job?.cancel() // before stop(): the job must not take that for a failure
        Native.stop(session) // closes the VPN interface
        if (error != null) {
            lastError = error
            Native.log("session ended: $error")
            // The ongoing notification disappears; traffic is no longer protected.
            notifications.notify(ALERT_ID, alert(error))
        }
        ServiceCompat.stopForeground(this, ServiceCompat.STOP_FOREGROUND_REMOVE)
        Tunnel.publish(Status(error = lastError))
        // Not a plain stopSelf(): that would swallow a start that is on its way.
        stopSelf(lastStartId)
    }

    override fun onDestroy() {
        scope.cancel()
        Native.stop(session)
        getSystemService(ConnectivityManager::class.java).unregisterNetworkCallback(networkCallback)
        notifications.cancel(NOTIF_ID)
        Tunnel.publish(Status(error = lastError))
        super.onDestroy()
    }

    // ---- notifications ----

    private fun openApp(): PendingIntent = PendingIntent.getActivity(
        this, 0, Intent(this, MainActivity::class.java), PendingIntent.FLAG_IMMUTABLE,
    )

    private fun notification(text: String): Notification {
        val stop = PendingIntent.getService(
            this, 1, Intent(this, javaClass).setAction(ACTION_STOP), PendingIntent.FLAG_IMMUTABLE,
        )
        return NotificationCompat.Builder(this, App.STATUS_CHANNEL)
            .setContentTitle("EntroTunnel")
            .setContentText(text)
            .setStyle(NotificationCompat.BigTextStyle().bigText(text))
            .setSmallIcon(android.R.drawable.ic_lock_lock)
            .setOngoing(true)
            .setOnlyAlertOnce(true)
            .setContentIntent(openApp())
            .addAction(0, "Disconnect", stop)
            .build()
    }

    private fun alert(reason: String): Notification =
        NotificationCompat.Builder(this, App.ALERT_CHANNEL)
            .setContentTitle("EntroTunnel disconnected")
            .setContentText(reason)
            .setStyle(NotificationCompat.BigTextStyle().bigText("Traffic is not going through the tunnel. $reason"))
            .setSmallIcon(android.R.drawable.stat_notify_error)
            .setAutoCancel(true)
            .setContentIntent(openApp())
            .build()

    companion object {
        const val ACTION_START = "com.entrotunnel.android.START"
        const val ACTION_STOP = "com.entrotunnel.android.STOP"
        private const val NOTIF_ID = 1001
        private const val ALERT_ID = 1002
        private const val ALWAYS_ON = "always_on"
    }
}
