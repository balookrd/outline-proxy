package com.outline.proxy

import android.app.Notification
import android.app.NotificationChannel
import android.app.NotificationManager
import android.app.PendingIntent
import android.content.BroadcastReceiver
import android.content.Context
import android.content.Intent
import android.content.IntentFilter
import android.content.pm.PackageManager
import android.content.pm.ServiceInfo
import android.provider.Settings
import android.net.ConnectivityManager
import android.net.Network
import android.net.NetworkCapabilities
import android.net.NetworkRequest
import android.net.TrafficStats
import android.net.VpnService
import android.os.Build
import android.os.Handler
import android.os.Looper
import android.graphics.drawable.Icon
import android.os.ParcelFileDescriptor
import android.os.PowerManager
import android.util.Log
import androidx.core.content.ContextCompat
import com.outline.proxy.keepalive.WatchdogAlarm
import com.outline.proxy.keepalive.WatchdogWorker
import kotlinx.coroutines.CoroutineScope
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.Job
import kotlinx.coroutines.SupervisorJob
import kotlinx.coroutines.delay
import kotlinx.coroutines.isActive
import kotlinx.coroutines.launch
import kotlinx.coroutines.withContext
import uniffi.outline_android.drainDiagnostics
import uniffi.outline_android.sendDiagnostics
import uniffi.outline_android.setDiagnosticsEnabled
import uniffi.outline_android.isRunning
import uniffi.outline_android.onNetworkChanged
import uniffi.outline_android.setDialTimeoutSecs
import uniffi.outline_android.start
import uniffi.outline_android.stop
import uniffi.outline_android.tunnelStatus
import java.util.Locale

/**
 * The VPN tunnel service.
 *
 * Lifecycle: [MainActivity] obtains VPN consent, then sends [ACTION_CONNECT]
 * with the client TOML config. We open a TUN fd via [VpnService.Builder] and
 * hand it, plus the config, to the Rust core ([start]). [ACTION_DISCONNECT]
 * tears everything down.
 *
 * The Rust core attaches the native outline-tun engine directly to this fd and
 * brings up the uplinks. Loop avoidance is via [applySplitTunnel]
 * (addDisallowedApplication), so uplink sockets bypass the TUN.
 */
class OutlineVpnService : VpnService() {

    private var tunInterface: ParcelFileDescriptor? = null
    private var networkCallback: ConnectivityManager.NetworkCallback? = null
    private var wifiCallback: ConnectivityManager.NetworkCallback? = null
    @Volatile
    private var activeWifiNetwork: Network? = null
    @Volatile
    private var currentWifiSsid: String? = null
    private var airplaneReceiver: BroadcastReceiver? = null
    private var screenReceiver: BroadcastReceiver? = null
    @Volatile
    private var isScreenInteractive: Boolean = true
    @Volatile
    private var lastNotifStatus: String? = null
    @Volatile
    private var lastNotifDetail: String? = null
    private val mainHandler = Handler(Looper.getMainLooper())
    private var wifiLostRunnable: Runnable? = null
    private var wifiSsidRetryRunnable: Runnable? = null

    private enum class PauseReason {
        AIRPLANE_MODE,
        WIFI_NETWORK,
        APP_FOREGROUND,
    }

    /**
     * Whether the app owns the carrier-dial budget for this session — true when
     * the profile did not declare `[dial]` of its own. An explicit operator
     * value is never overridden, on start or on a later network change.
     */
    @Volatile
    private var dialBudgetManaged = false

    /**
     * Last budget handed to the core. `onCapabilitiesChanged` fires on every
     * signal-strength wobble, and re-applying the same number each time would
     * be pure noise in the log.
     */
    @Volatile
    private var appliedDialSecs: Int? = null

    /**
     * The network currently bound as the tunnel's underlying one. Written from
     * the ConnectivityManager callback thread, read from there and from
     * [disconnect] on the main thread, hence `@Volatile`.
     */
    @Volatile
    private var underlyingNetwork: Network? = null

    /**
     * Becomes `true` after the first non-null underlying network is bound in this
     * session, so subsequent transitions (including Wi-Fi → offline → cellular or
     * cellular → public Wi-Fi) notify the Rust core to evict stale pools and reset
     * network-scoped downgrade/DNS state.
     */
    @Volatile
    private var hadBoundNetwork = false

    /** Drives the periodic refresh of the ongoing tunnel notification. */
    private val notifScope = CoroutineScope(Dispatchers.IO + SupervisorJob())
    private var notifJob: Job? = null

    /** Periodic foreground-app monitor for app-triggered auto-pause (screen-ON only). */
    private var appAutoPauseJob: Job? = null
    private val foregroundTracker = ForegroundAppTracker()
    @Volatile
    private var lastUsageQueryWallMs: Long = 0L
    @Volatile
    private var lastWatchedAppSeenMs: Long? = null

    /** Background scope for off-main-thread FFI operations (start, stop) to prevent ANR. */
    private val serviceScope = CoroutineScope(Dispatchers.IO + SupervisorJob())

    /** When the tunnel last had a live link (or the session start). Debounces the
     *  status: a brief drop below the grace window reads "Connecting…", not the
     *  jarring "No link" flash. */
    @Volatile
    private var lastLinkAtMs = 0L

    /** Timestamp when the service was created, used to implement boot grace period. */
    private var serviceCreatedAtMs: Long = 0L
    private var bootGraceRunnable: Runnable? = null

    companion object {
        private const val TAG = "OutlineVpnService"
        const val ACTION_CONNECT = "com.outline.proxy.CONNECT"
        const val ACTION_DISCONNECT = "com.outline.proxy.DISCONNECT"
        const val ACTION_ENSURE = "com.outline.proxy.ENSURE"
        const val ACTION_STANDBY = "com.outline.proxy.STANDBY"
        const val ACTION_STOP_STANDBY = "com.outline.proxy.STOP_STANDBY"
        const val ACTION_CHECK_AUTOMATION = "com.outline.proxy.CHECK_AUTOMATION"
        const val ACTION_PAUSE_NOW = "com.outline.proxy.PAUSE_NOW"
        const val EXTRA_CONFIG_TOML = "config_toml"

        // Bumped from the original "outline_vpn": a channel's badge setting is
        // immutable once created, so a new id is the only way setShowBadge(false)
        // takes effect over an existing install. The old channel is deleted.
        private const val NOTIFICATION_CHANNEL_ID = "outline_vpn_status"
        private const val LEGACY_NOTIFICATION_CHANNEL_ID = "outline_vpn"
        private const val NOTIFICATION_ID = 1

        /** How long the status stays "Connecting…" after the link drops (or from
         *  connect) before it reads "No link" — debounces transient health flaps
         *  so a brief blip does not flash "No link". Mirrors the home screen. */
        private const val NO_LINK_GRACE_MS = 2_000L

        /** How often the ongoing notification refreshes its status and traffic while screen is on. */
        private const val NOTIFICATION_REFRESH_MS = 4_000L

        /** Channel for revival failures; separate from the ongoing tunnel notification. */
        const val NOTIFICATION_CHANNEL_ALERTS = "outline_vpn_alerts"
        private const val NOTIFICATION_ID_ALERT = 2

        private const val TASK_REMOVED_DELAY_MS = 1_000L
        private const val DESTROY_DELAY_MS = 2_000L
        private const val WIFI_LOST_DEBOUNCE_MS = 3_000L
        private const val WIFI_SSID_RETRY_DELAY_MS = 1_500L
        private const val BOOT_GRACE_PERIOD_MS = 25_000L
        private const val INITIAL_USAGE_LOOKBACK_MS = 60_000L
        private const val USAGE_QUERY_OVERLAP_MS = 250L

        @Volatile
        private var isTunnelActive: Boolean = false

        /**
         * Whether the tunnel is up, as reported by the Rust core (same process,
         * so this is the live state, not a cached flag). Used by
         * [ControlActivity] to decide what `outline://toggle` means. Defaults to
         * "down" if the native library cannot be loaded.
         */
        fun isActive(): Boolean = isTunnelActive || runCatching { isRunning() }.getOrDefault(false)

        /** Ask the service to bring the tunnel up with [configToml]. */
        fun requestConnect(context: Context, configToml: String) {
            context.startService(
                Intent(context, OutlineVpnService::class.java).apply {
                    action = ACTION_CONNECT
                    putExtra(EXTRA_CONFIG_TOML, configToml)
                },
            )
        }

        /** Ask the service to tear the tunnel down. */
        fun requestDisconnect(context: Context) {
            context.startService(
                Intent(context, OutlineVpnService::class.java).apply {
                    action = ACTION_DISCONNECT
                },
            )
        }

        /** Ask the service to pause the tunnel (return from override to automation pause). */
        fun requestPause(context: Context) {
            context.startService(
                Intent(context, OutlineVpnService::class.java).apply {
                    action = ACTION_PAUSE_NOW
                },
            )
        }

        /** Ask the service to evaluate Wi-Fi automation rules immediately. */
        fun requestCheckAutomation(context: Context) {
            runCatching {
                context.startService(
                    Intent(context, OutlineVpnService::class.java).apply {
                        action = ACTION_CHECK_AUTOMATION
                    },
                )
            }
        }

        /**
         * The single revival entry point: every path that might have to bring the
         * tunnel back (always-on VPN, boot, watchdog alarm, worker, onDestroy)
         * calls this instead of assembling a connect of its own.
         */
        fun ensure(context: Context) {
            val intent = Intent(context, OutlineVpnService::class.java).apply {
                action = ACTION_ENSURE
            }
            // Android 12+ forbids starting a foreground service from the
            // background unless an exemption applies (battery-optimisation
            // allowlist, exact alarm, BOOT_COMPLETED). Losing that race must not
            // crash the receiver we are called from.
            runCatching { ContextCompat.startForegroundService(context, intent) }
                .onFailure { Log.w(TAG, "cannot start the service from the background", it) }
        }

        /**
         * Show the ongoing notification in standby (tunnel down) — used when the
         * persistent-notification setting is on and the tunnel is not running.
         * Called only from the visible settings screen, so a plain `startService`
         * is a legal foreground start.
         */
        fun enterStandby(context: Context) {
            runCatching {
                context.startService(
                    Intent(context, OutlineVpnService::class.java).apply { action = ACTION_STANDBY },
                )
            }.onFailure { Log.w(TAG, "cannot start standby", it) }
        }

        /**
         * Drop a standby notification: stop the service when the tunnel is down.
         * A running tunnel is left untouched — its own notification stays, and
         * the (now-off) setting simply lets the next disconnect stop the service.
         */
        fun exitStandby(context: Context) {
            if (isActive()) return
            runCatching {
                context.startService(
                    Intent(context, OutlineVpnService::class.java).apply { action = ACTION_STOP_STANDBY },
                )
            }.onFailure { Log.w(TAG, "cannot stop standby", it) }
        }
    }

    override fun onCreate() {
        super.onCreate()
        serviceCreatedAtMs = android.os.SystemClock.elapsedRealtime()
        ensureNotificationChannels()
        registerAirplaneReceiver()
        registerScreenReceiver()
        if (AutomationStore(this).load().wifiAutomationEnabled) {
            registerWifiAutomationCallback()
        }
    }

    override fun onStartCommand(intent: Intent?, flags: Int, startId: Int): Int {
        when (intent?.action) {
            ACTION_DISCONNECT -> {
                cancelBootGraceRetry()
                stopAppAutoPauseMonitor()
                KeepAliveState(this).shouldRun = false
                val autoState = AutomationState(this)
                autoState.clearPauseFlags()
                autoState.clearOverride()
                WatchdogAlarm.cancel(this)
                WatchdogWorker.cancel(this)
                disconnect()
                return START_NOT_STICKY
            }
            ACTION_PAUSE_NOW -> {
                cancelBootGraceRetry()
                val autoState = AutomationState(this)
                autoState.clearOverride()
                val ssid = currentWifiSsid ?: LinkProbe.currentWifiSsid(this) ?: autoState.lastSeenWifiSsid
                pauseTunnel(PauseReason.WIFI_NETWORK, ssid)
                return START_STICKY
            }
            ACTION_CONNECT -> {
                cancelBootGraceRetry()
                val configToml = intent.getStringExtra(EXTRA_CONFIG_TOML)
                if (configToml.isNullOrBlank()) {
                    Log.e(TAG, "missing config TOML; refusing to start")
                    stopSelf()
                    return START_NOT_STICKY
                }
                KeepAliveState(this).shouldRun = true
                val autoState = AutomationState(this)
                val autoConfig = AutomationStore(this).load()
                val ssid = currentWifiSsid ?: LinkProbe.currentWifiSsid(this)

                // If user connects while the current network mandates pause, activate manual override
                val isOnWifi = LinkProbe.isOnWifi(this) || activeWifiNetwork != null
                val isPauseMandated = AutomationPolicy.isPauseMandated(
                    wifiAutomationEnabled = autoConfig.wifiAutomationEnabled,
                    wifiMode = autoConfig.wifiMode,
                    isOnWifi = isOnWifi,
                    currentSsid = ssid,
                    trustedSsids = autoConfig.trustedSsids,
                    pausedByWifi = autoState.pausedByWifi,
                )
                if (isPauseMandated) {
                    autoState.manualOverrideActive = true
                    autoState.manualOverrideSsid = ssid
                } else {
                    autoState.clearOverride()
                }
                autoState.clearPauseFlags()
                WatchdogWorker.schedule(this)
                if (autoConfig.wifiAutomationEnabled) {
                    registerWifiAutomationCallback()
                }
                connect(configToml)
                return START_STICKY
            }
            ACTION_CHECK_AUTOMATION -> {
                val autoConfig = AutomationStore(this).load()
                if (autoConfig.wifiAutomationEnabled) {
                    registerWifiAutomationCallback()
                    startServiceForeground(currentNotification())
                    evaluateWifiAutomation()
                } else {
                    unregisterWifiAutomationCallback()
                    val autoState = AutomationState(this)
                    if (autoState.pausedByWifi) {
                        resumeFromPause(PauseReason.WIFI_NETWORK)
                    } else {
                        startServiceForeground(currentNotification())
                    }
                }
                val autoState = AutomationState(this)
                if ((!autoConfig.appAutoPauseEnabled || autoConfig.autoPausePackages.isEmpty()) && autoState.pausedByApp) {
                    resumeFromPause(PauseReason.APP_FOREGROUND)
                }
                syncAppAutoPauseMonitor()
                return if (isActive() || autoState.isPausedAny) START_STICKY else START_NOT_STICKY
            }
            ACTION_STANDBY -> {
                // Persistent-notification mode wants the banner up even with the
                // tunnel down. Post it and stay foreground; do not touch the
                // tunnel. NOT_STICKY for standby: a killed standby returns when
                // the app is next opened, not via a sticky restart (the chosen
                // scope). If the tunnel is somehow already up (a race), keep it
                // sticky so we do not weaken a running tunnel's keep-alive.
                startServiceForeground(currentNotification())
                return if (isActive()) START_STICKY else START_NOT_STICKY
            }
            ACTION_STOP_STANDBY -> {
                if (!isActive()) {
                    stopForeground(STOP_FOREGROUND_REMOVE)
                    stopSelf()
                }
                return START_NOT_STICKY
            }
            // A null action is the system starting us: always-on VPN, or a
            // START_STICKY restart after the process was killed. Both mean
            // "bring the tunnel back if it should be up".
            ACTION_ENSURE, null -> {
                ensureTunnel()
                return START_STICKY
            }
            else -> {
                stopSelf()
                return START_NOT_STICKY
            }
        }
    }

    /**
     * Act on [KeepAlivePolicy]'s verdict.
     *
     * The foreground notification goes up first, unconditionally: we may have
     * been started with `startForegroundService`, and the system kills a service
     * that fails to call `startForeground` within a few seconds — including on
     * the paths where the answer turns out to be "do nothing".
     */
    private fun ensureTunnel() {
        startServiceForeground(currentNotification())

        val state = KeepAliveState(this)
        val store = ProfileStore(this)
        val profile = store.load().firstOrNull { it.id == store.selectedId }

        val autoConfig = AutomationStore(this).load()
        val autoState = AutomationState(this)

        if (autoConfig.wifiAutomationEnabled) {
            registerWifiAutomationCallback()
        }

        if (autoConfig.pauseOnAirplaneMode && isAirplaneModeOn(this)) {
            Log.i(TAG, "ensure: airplane mode is on; entering pause")
            pauseTunnel(PauseReason.AIRPLANE_MODE)
            return
        }

        val isOnWifi = activeWifiNetwork != null || LinkProbe.isOnWifi(this)
        val ssid = currentWifiSsid ?: LinkProbe.currentWifiSsid(this)

        // Boot grace period: immediately after device boot or service restart, Wi-Fi may take
        // 10-20 seconds to associate. If the tunnel was paused on Wi-Fi, preserve the pause state
        // and avoid a false RESUME_TUNNEL while the network stabilizes.
        val elapsedSinceCreate = android.os.SystemClock.elapsedRealtime() - serviceCreatedAtMs
        val inBootGrace = elapsedSinceCreate < BOOT_GRACE_PERIOD_MS
        if (autoConfig.wifiAutomationEnabled && autoState.pausedByWifi && !isOnWifi && inBootGrace) {
            val remainingGrace = BOOT_GRACE_PERIOD_MS - elapsedSinceCreate
            Log.i(TAG, "ensure: within boot grace period (${elapsedSinceCreate}ms < ${BOOT_GRACE_PERIOD_MS}ms); preserving wifi pause")
            scheduleBootGraceRetry(remainingGrace)
            pauseTunnel(PauseReason.WIFI_NETWORK, autoState.pausedWifiSsid ?: autoState.lastSeenWifiSsid)
            return
        }

        val wifiAction = AutomationPolicy.decideWifiChange(
            wifiAutomationEnabled = autoConfig.wifiAutomationEnabled,
            wifiMode = autoConfig.wifiMode,
            isOnWifi = isOnWifi,
            currentSsid = ssid,
            trustedSsids = autoConfig.trustedSsids,
            tunnelActive = isActive(),
            pausedByWifi = autoState.pausedByWifi,
            userIntentShouldRun = state.shouldRun,
            manualOverrideSsid = autoState.manualOverrideSsid,
            manualOverrideActive = autoState.manualOverrideActive,
        )
        if (wifiAction == AutomationAction.PAUSE_TUNNEL) {
            Log.i(TAG, "ensure: on selected wifi ($ssid); entering pause")
            pauseTunnel(PauseReason.WIFI_NETWORK, ssid)
            return
        }
        if (wifiAction == AutomationAction.RESUME_TUNNEL) {
            Log.i(TAG, "ensure: clearing wifi pause state")
            autoState.pausedByWifi = false
            autoState.pausedWifiSsid = null
        }

        val isPaused = autoState.isPausedAny
        val decision = KeepAlivePolicy.decide(
            shouldRun = state.shouldRun,
            coreAlive = isActive(),
            // prepare() returns an Intent when consent is missing; from a
            // background start there is no way to show it, only to detect it.
            consentGranted = prepare(this) == null,
            hasProfile = profile != null && profile.toToml().isNotBlank(),
            consecutiveFailures = state.consecutiveFailures,
            isPaused = isPaused,
        )
        Log.i(TAG, "ensure: ${decision.action}")

        when (decision.action) {
            KeepAliveAction.NOTHING -> {
                if (decision.retryDelayMs > 0) {
                    WatchdogAlarm.schedule(this, decision.retryDelayMs)
                } else {
                    WatchdogAlarm.cancel(this)
                }
                // Core already alive (e.g. a revived process): keep the banner
                // refreshing if nothing is doing so yet.
                if (isActive() && notifJob == null) {
                    // The session (and its baseline) is already live here; only the
                    // banner refresh needs restarting, not a fresh baseline.
                    seedLinkGrace()
                    startNotificationUpdates()
                }
            }
            KeepAliveAction.STOP -> {
                WatchdogAlarm.cancel(this)
                stopForeground(STOP_FOREGROUND_REMOVE)
                stopSelf()
            }
            KeepAliveAction.GIVE_UP -> {
                state.shouldRun = false
                WatchdogAlarm.cancel(this)
                alert(
                    getString(R.string.notif_alert_cannot_start_title),
                    getString(R.string.notif_alert_cannot_start_text),
                )
                stopForeground(STOP_FOREGROUND_REMOVE)
                stopSelf()
            }
            KeepAliveAction.CONNECT -> {
                // The core may be dead while this service is alive; the old fd is
                // nobody's now, so tear the tunnel down before rebuilding it.
                tunInterface?.close()
                tunInterface = null
                startServiceForeground(buildNotification())
                WatchdogAlarm.schedule(this, decision.retryDelayMs)
                // A revive can happen long after the last refresh (boot, an OEM
                // kill days later), so bring an expired subscription up to date
                // first; a failed fetch keeps the cached config.
                val target = profile!!
                notifScope.launch {
                    val config = SubscriptionRefresh.configForConnect(this@OutlineVpnService, target)
                    withContext(Dispatchers.Main) { connect(config) }
                }
            }
        }
    }

    /** A one-off notification about a failure the user has to fix. */
    private fun alert(title: String, text: String) {
        val manager = getSystemService(NotificationManager::class.java)
        manager.createNotificationChannel(
            NotificationChannel(
                NOTIFICATION_CHANNEL_ALERTS,
                getString(R.string.notif_channel_alerts),
                NotificationManager.IMPORTANCE_DEFAULT,
            ),
        )
        val openApp = PendingIntent.getActivity(
            this,
            0,
            Intent(this, MainActivity::class.java),
            PendingIntent.FLAG_IMMUTABLE,
        )
        manager.notify(
            NOTIFICATION_ID_ALERT,
            Notification.Builder(this, NOTIFICATION_CHANNEL_ALERTS)
                .setContentTitle(title)
                .setContentText(text)
                .setSmallIcon(android.R.drawable.ic_dialog_alert)
                .setContentIntent(openApp)
                .setAutoCancel(true)
                .build(),
        )
    }

    private var telemetryJob: Job? = null
    private val telemetryQueue by lazy { TelemetryQueue(file = java.io.File(filesDir, "tunnel-telemetry.queue")) }

    private fun connect(configToml: String) {
        if (isRunning()) {
            Log.w(TAG, "client already running")
            return
        }

        val builder = Builder()
            .setSession("Outline Proxy")
            .setMtu(ServerProfile.TUN_MTU) // single source of the TUN MTU; must match `[tun] mtu` in the TOML
            // A private address space for the tunnel interface.
            .addAddress("10.111.0.2", 32)
            .addAddress("fd00:0:0:111::2", 64)
            // Default routes: everything goes through the tunnel for now.
            // Per-app split tunneling (addAllowed/DisallowedApplication) lands
            // in a later increment.
            .addRoute("0.0.0.0", 0)
            .addRoute("::", 0)
            .addDnsServer("1.1.1.1")
            .addDnsServer("8.8.8.8")
            .addDnsServer("2606:4700:4700::1111")
            .addDnsServer("2001:4860:4860::8888")

        if (!applySplitTunnel(builder)) {
            Log.e(TAG, "failed to apply split-tunnel; aborting connection to prevent routing loop")
            android.os.Handler(android.os.Looper.getMainLooper()).post {
                android.widget.Toast.makeText(
                    this,
                    R.string.split_empty_allowlist_error,
                    android.widget.Toast.LENGTH_LONG,
                ).show()
            }
            KeepAliveState(this).recordFailure()
            stopSelf()
            return
        }

        val tun = builder.establish()
        if (tun == null) {
            Log.e(TAG, "VpnService.establish() returned null (no consent?)")
            KeepAliveState(this).recordFailure()
            stopSelf()
            return
        }
        tunInterface = tun
        startServiceForeground(buildNotification())
        telemetryQueue.setCollecting(true)
        telemetryQueue.batch(System.currentTimeMillis())
        setDiagnosticsEnabled(true)
        telemetryJob = serviceScope.launch(Dispatchers.IO) {
            var previousSelections = emptySet<Pair<String, String>>()
            var tick = 0
            var nextAttempt = 0L
            var failures = 0
            while (isActive) {
                drainDiagnostics().forEach { event ->
                    val fields = event.split('\t')
                    if (fields.size == 3) {
                        val time = fields[2].toLongOrNull()
                        if (time != null) telemetryQueue.record(fields[0], fields[1], time * 1000)
                    }
                }
                if (tick++ % 5 == 0) {
                    val status = runCatching { tunnelStatus() }.getOrNull()
                    val selections = setOfNotNull(
                        status?.tcpFamily?.let { family -> status.tcpCarrier?.let { family to it } },
                        status?.udpFamily?.let { family -> status.udpCarrier?.let { family to it } },
                    )
                    (selections - previousSelections).forEach { (family, carrier) ->
                        telemetryQueue.record(family, carrier, System.currentTimeMillis())
                    }
                    previousSelections = selections
                }
                val now = android.os.SystemClock.elapsedRealtime()
                if (now >= nextAttempt) {
                    val pending = telemetryQueue.batch(System.currentTimeMillis())
                    if (pending.isNotEmpty()) {
                        val accepted = runCatching {
                            sendDiagnostics(pending.first().id, pending.map { "${it.carrier}\t${it.reason}\t${it.time / 1000}" })
                        }.getOrDefault(false)
                        if (!isActive) break
                        if (accepted) {
                            telemetryQueue.acknowledge(pending.map { it.id }.toSet())
                            failures = 0
                            nextAttempt = android.os.SystemClock.elapsedRealtime() + 1_000
                        } else {
                            failures = (failures + 1).coerceAtMost(10)
                            val backoff = (1_000L shl failures).coerceAtMost(900_000L)
                            nextAttempt = android.os.SystemClock.elapsedRealtime() + backoff +
                                kotlin.random.Random.nextLong(0, backoff / 4 + 1)
                        }
                    }
                }
                delay(1_000)
            }
        }

        serviceScope.launch(Dispatchers.IO) {
            val state = KeepAliveState(this@OutlineVpnService)
            if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.Q) {
                state.alwaysOnSeen = isAlwaysOn
            }
            try {
                val store = ProfileStore(this@OutlineVpnService)
                val isTcpOnly = store.tcpOnly || (store.selectedProfile()?.tcpOnly == true)
                val tomlWithTcpOnly = if (isTcpOnly) {
                    Log.i(TAG, "TCP only mode active: HTTP/3 (QUIC) disabled, forced h2/h1")
                    TcpOnlyConfig.apply(configToml)
                } else {
                    configToml
                }
                val powerOptimizedToml = DeviceIdStore.injectIntoToml(
                    MobilePowerConfig.sanitize(withDialBudget(tomlWithTcpOnly)),
                    DeviceIdStore.getOrCreate(this@OutlineVpnService),
                )
                start(powerOptimizedToml, filesDir.absolutePath, tun.fd)
                isTunnelActive = true
                Log.i(TAG, "outline-client started with native TUN (fd=${tun.fd})")
                state.clearFailures()
                // Capture the session baseline once, together with the connect time —
                // a reconnect that keeps the session must not restart the counters.
                if (SessionTraffic.shouldCaptureBaseline(state.connectedSince)) {
                    state.connectedSince = System.currentTimeMillis()
                    captureTrafficBaseline(state)
                }
                seedLinkGrace()
                startNotificationUpdates()
                registerNetworkCallback()
                syncAppAutoPauseMonitor()
            } catch (e: Exception) {
                Log.e(TAG, "failed to start client", e)
                val failures = state.recordFailure()
                WatchdogAlarm.schedule(this@OutlineVpnService, KeepAlivePolicy.backoffFor(failures))
                withContext(Dispatchers.Main) {
                    disconnect()
                }
            }
        }
    }

    /**
     * Apply the per-app split-tunnel policy to the tunnel.
     *
     * Loop avoidance: the uplink sockets the Rust core opens must bypass the
     * TUN. In OFF / DENYLIST we exclude this app explicitly; in ALLOWLIST we
     * simply never add ourselves, so we bypass by omission. Android forbids
     * mixing allowed and disallowed apps, hence the exclusive branches.
     */
    private fun applySplitTunnel(builder: Builder): Boolean {
        val config = SplitTunnelStore(this).load()
        when (config.mode) {
            SplitMode.OFF -> disallow(builder, packageName)

            SplitMode.DENYLIST -> {
                config.denyPackages.forEach { disallow(builder, it) }
                disallow(builder, packageName)
            }

            SplitMode.ALLOWLIST -> {
                val allowed = config.allowPackages.filter { it != packageName }
                var added = 0
                for (pkg in allowed) {
                    if (allow(builder, pkg)) {
                        added++
                    }
                }
                if (added == 0) {
                    Log.e(
                        TAG,
                        "allowlist has 0 valid installed packages! Refusing to establish TUN to avoid routing loop.",
                    )
                    disallow(builder, packageName)
                    return false
                }
            }
        }
        Log.i(
            TAG,
            "split-tunnel mode=${config.mode} " +
                "allow=${config.allowPackages.size} deny=${config.denyPackages.size}",
        )
        return true
    }

    private fun allow(builder: Builder, pkg: String): Boolean {
        return try {
            builder.addAllowedApplication(pkg)
            true
        } catch (e: PackageManager.NameNotFoundException) {
            Log.w(TAG, "allow: package not found: $pkg")
            false
        }
    }

    private fun disallow(builder: Builder, pkg: String): Boolean {
        return try {
            builder.addDisallowedApplication(pkg)
            true
        } catch (e: PackageManager.NameNotFoundException) {
            Log.w(TAG, "disallow: package not found: $pkg")
            false
        }
    }

    /**
     * Track the network the (excluded) uplink sockets should ride, and follow
     * Wi-Fi ⇄ cellular handovers. When the underlying network changes,
     * in-flight uplink connections break and the outline-client failover layer re-dials
     * over the new path.
     *
     * Two traps this deliberately avoids:
     *
     *  - **Matching everything.** An empty [NetworkRequest] matches every
     *    network the device sees, so a cellular network coming up next to a
     *    perfectly good Wi-Fi would be bound as the underlying one. The request
     *    below asks for `INTERNET` and, on API 31+, lets the platform hand us
     *    the single *best* match instead of all of them.
     *  - **Binding our own tunnel.** [ConnectivityManager.registerDefaultNetworkCallback]
     *    reports the VPN network itself to the app that owns the VPN, which
     *    makes the tunnel its own underlying network (`underlying{[N]}` pointing
     *    at our own agent). `NET_CAPABILITY_NOT_VPN` keeps us on physical
     *    networks.
     */
    private fun registerNetworkCallback() {
        if (networkCallback != null) return
        val cm = getSystemService(ConnectivityManager::class.java) ?: return
        val request = NetworkRequest.Builder()
            .addCapability(NetworkCapabilities.NET_CAPABILITY_INTERNET)
            .addCapability(NetworkCapabilities.NET_CAPABILITY_NOT_VPN)
            .build()
        // API 31+ delivers exactly one network — the best match — and swaps it
        // on handover, so we follow it verbatim. Below that, every match is
        // delivered, so we pick the best one ourselves on each change.
        val bestMatching = Build.VERSION.SDK_INT >= Build.VERSION_CODES.S
        val cb = object : ConnectivityManager.NetworkCallback() {
            override fun onAvailable(network: Network) {
                if (bestMatching) bind(network) else bind(LinkProbe.bestNonVpn(cm))
                refreshDialBudget()
            }

            override fun onCapabilitiesChanged(
                network: Network,
                networkCapabilities: NetworkCapabilities,
            ) {
                refreshDialBudget()
            }

            override fun onLost(network: Network) {
                if (bestMatching) {
                    if (underlyingNetwork == network) bind(null)
                } else {
                    bind(LinkProbe.bestNonVpn(cm))
                }
                refreshDialBudget()
            }
        }
        // Losing the handover watch is not worth losing the tunnel over: the
        // uplinks still ride the system default, they just stop being re-bound.
        runCatching {
            if (bestMatching) {
                cm.registerBestMatchingNetworkCallback(
                    request,
                    cb,
                    Handler(Looper.getMainLooper()),
                )
            } else {
                cm.registerNetworkCallback(request, cb)
            }
        }
            .onSuccess { networkCallback = cb }
            .onFailure { Log.w(TAG, "cannot watch the underlying network", it) }
    }

    /**
     * Size the carrier-dial budget for the link this tunnel is about to ride and
     * write it into the profile.
     *
     * The generated profile ships no `[dial]` section, so every network gets the
     * core's 10 s default — the very budget that cannot complete a handshake on
     * an edge-class cell. See [DialTimeout] for the thresholds and for why the
     * choice is fixed at start.
     *
     * The network is resolved the same way the underlying-network watch resolves
     * it, and deliberately *not* via `activeNetwork`: `establish()` has already
     * run by this point, so our own VPN would answer for it.
     */
    private fun withDialBudget(configToml: String): String {
        dialBudgetManaged = !DialTimeout.declaresDial(configToml)
        val seconds = currentDialSeconds()
        appliedDialSecs = seconds
        if (seconds != null && dialBudgetManaged) {
            Log.i(TAG, "slow link: raising the carrier-dial budget to ${seconds}s")
        }
        return DialTimeout.applyTo(configToml, seconds)
    }

    /**
     * The budget this link calls for, or `null` for the engine default.
     *
     * Resolved off the same non-VPN network the underlying-network watch picks,
     * deliberately not `activeNetwork`: once `establish()` has run, our own VPN
     * would answer for it.
     */
    private fun currentDialSeconds(): Int? = runCatching {
        val cm = getSystemService(ConnectivityManager::class.java) ?: return@runCatching null
        val network = underlyingNetwork ?: LinkProbe.bestNonVpn(cm) ?: return@runCatching null
        val caps = cm.getNetworkCapabilities(network) ?: return@runCatching null
        // The core's own measurement, once it has one — it outranks the
        // platform's bandwidth claim, which some firmware invents. Null before
        // the first dial completes, and on the pre-start call where no engine is
        // running yet; the estimate covers that gap.
        val measured = runCatching { tunnelStatus() }.getOrNull()?.let {
            LinkQuality.worstOf(it.tcpLatencyMs?.toInt(), it.udpLatencyMs?.toInt())
        }
        DialTimeout.secondsFor(
            isCellular = caps.hasTransport(NetworkCapabilities.TRANSPORT_CELLULAR),
            downstreamKbps = caps.linkDownstreamBandwidthKbps,
            latencyMs = measured,
        )
    }.getOrNull()

    /**
     * Re-size the running engine's dial budget for the link now underneath it.
     *
     * The budget written into the TOML only describes the network the tunnel
     * *started* on. Walking from Wi-Fi into a 2G cell would otherwise leave the
     * 10 s default in place, where it expires mid-handshake and scores every
     * attempt a failure; walking back would leave a 60 s bound slowing every
     * failover down. Both directions are handled: `null` restores the default.
     */
    @Synchronized
    private fun refreshDialBudget() {
        if (!dialBudgetManaged) return
        val seconds = currentDialSeconds()
        if (seconds == appliedDialSecs) return
        appliedDialSecs = seconds
        runCatching { setDialTimeoutSecs(seconds?.toUInt()) }
            .onSuccess {
                Log.i(TAG, "carrier-dial budget -> ${seconds?.let { "${it}s" } ?: "engine default"}")
            }
            .onFailure { Log.w(TAG, "cannot re-size the carrier-dial budget", it) }
    }

    /** Bind [network] as the tunnel's underlying network; `null` = system default. */
    private fun bind(network: Network?) {
        if (network == underlyingNetwork) return
        val isHandover = hadBoundNetwork && network != null
        if (network != null) {
            hadBoundNetwork = true
        }
        underlyingNetwork = network
        setUnderlyingNetworks(network?.let { arrayOf(it) })
        Log.i(TAG, "underlying network -> ${network ?: "system default"}")
        val cm = getSystemService(ConnectivityManager::class.java)
        val caps = network?.let { cm?.getNetworkCapabilities(it) }
        val type = when {
            network == null -> "none"
            caps?.hasTransport(NetworkCapabilities.TRANSPORT_WIFI) == true -> "wifi"
            caps?.hasTransport(NetworkCapabilities.TRANSPORT_CELLULAR) == true -> "mobile"
            caps?.hasTransport(NetworkCapabilities.TRANSPORT_ETHERNET) == true -> "ethernet"
            else -> "other"
        }
        telemetryQueue.record("network", type, System.currentTimeMillis())
        if (isHandover && isTunnelActive) {
            serviceScope.launch(Dispatchers.IO) {
                runCatching { onNetworkChanged() }
                    .onFailure { Log.w(TAG, "onNetworkChanged failed", it) }
            }
        }
    }

    private fun unregisterNetworkCallback() {
        val cm = getSystemService(ConnectivityManager::class.java)
        networkCallback?.let { cb ->
            runCatching { cm?.unregisterNetworkCallback(cb) }
        }
        networkCallback = null
        underlyingNetwork = null
        hadBoundNetwork = false
        // The next session re-derives both from its own profile and network.
        dialBudgetManaged = false
        appliedDialSecs = null
    }

    /**
     * Tear the tunnel down — core, TUN, network callbacks, notification updates —
     * without deciding the service's fate. Shared by the deliberate-disconnect
     * path, pause path, and by [onDestroy].
     */
    private fun teardownTunnel() {
        setDiagnosticsEnabled(false)
        telemetryJob?.cancel()
        telemetryJob = null
        telemetryQueue.setCollecting(false)
        isTunnelActive = false
        stopNotificationUpdates()
        KeepAliveState(this).connectedSince = 0L
        unregisterNetworkCallback()
        val tun = tunInterface
        tunInterface = null
        serviceScope.launch(Dispatchers.IO) {
            try {
                stop()
            } catch (e: Exception) {
                Log.d(TAG, "client stop result: ${e.message}")
            } finally {
                try {
                    tun?.close()
                } catch (e: Exception) {
                    Log.e(TAG, "error closing tun interface", e)
                }
            }
        }
    }

    /**
     * A user-driven disconnect. Tears the tunnel down, then either drops into
     * standby (persistent-notification on: keep the ongoing banner with a Connect
     * button) or stops the service outright (the default, unchanged behaviour).
     */
    private fun disconnect() {
        stopAppAutoPauseMonitor()
        val keepStandby = KeepAliveState(this).persistentNotification
        teardownTunnel()
        if (keepStandby) {
            val autoConfig = AutomationStore(this).load()
            if (autoConfig.wifiAutomationEnabled) registerWifiAutomationCallback()
            val autoState = AutomationState(this)
            val statusText = if (autoState.pausedByWifi) {
                getPausedWifiStatus(autoState.lastSeenWifiSsid, autoConfig.wifiMode)
            } else {
                getString(R.string.status_disconnected)
            }
            startServiceForeground(
                buildNotification(running = false, status = statusText),
            )
        } else {
            unregisterWifiAutomationCallback()
            stopForeground(STOP_FOREGROUND_REMOVE)
            stopSelf()
        }
    }

    /**
     * The user swiped the app away. With `stopWithTask="false"` the service
     * survives, but some OEM builds tear the process down anyway — so schedule a
     * check right behind it.
     */
    override fun onTaskRemoved(rootIntent: Intent?) {
        val autoState = AutomationState(this)
        val isPaused = autoState.isPausedAny
        if (KeepAliveState(this).shouldRun && !isPaused) {
            WatchdogAlarm.schedule(this, TASK_REMOVED_DELAY_MS)
        }
        super.onTaskRemoved(rootIntent)
    }

    override fun onDestroy() {
        cancelBootGraceRetry()
        stopAppAutoPauseMonitor()
        unregisterScreenReceiver()
        unregisterAirplaneReceiver()
        unregisterWifiAutomationCallback()
        val autoState = AutomationState(this)
        val isPaused = autoState.isPausedAny
        // A deliberate disconnect clears shouldRun first, so this only fires
        // when something else killed us.
        if (KeepAliveState(this).shouldRun && !isPaused) {
            WatchdogAlarm.schedule(this, DESTROY_DELAY_MS)
        }
        teardownTunnel()
        super.onDestroy()
    }

    override fun onRevoke() {
        Log.i(TAG, "VPN permission revoked by system or user")
        disconnect()
        super.onRevoke()
    }

    private fun isAirplaneModeOn(context: Context): Boolean =
        Settings.Global.getInt(
            context.contentResolver,
            Settings.Global.AIRPLANE_MODE_ON,
            0,
        ) != 0

    private fun registerScreenReceiver() {
        if (screenReceiver != null) return
        val powerManager = getSystemService(PowerManager::class.java)
        isScreenInteractive = powerManager?.isInteractive ?: true
        val receiver = object : BroadcastReceiver() {
            override fun onReceive(context: Context, intent: Intent) {
                when (intent.action) {
                    Intent.ACTION_SCREEN_OFF -> {
                        isScreenInteractive = false
                        stopNotificationUpdates()
                        stopAppAutoPauseMonitor()
                        cancelWifiSsidRetry()
                    }
                    Intent.ACTION_SCREEN_ON -> {
                        isScreenInteractive = true
                        updateNotificationOnce()
                        if (isActive()) {
                            startNotificationUpdates()
                        } else {
                            val autoConfig = AutomationStore(this@OutlineVpnService).load()
                            val autoState = AutomationState(this@OutlineVpnService)
                            if (autoConfig.wifiAutomationEnabled && (autoState.pausedByWifi || activeWifiNetwork != null)) {
                                evaluateWifiAutomation()
                            }
                        }
                        syncAppAutoPauseMonitor()
                    }
                }
            }
        }
        val filter = IntentFilter().apply {
            addAction(Intent.ACTION_SCREEN_OFF)
            addAction(Intent.ACTION_SCREEN_ON)
        }
        ContextCompat.registerReceiver(this, receiver, filter, ContextCompat.RECEIVER_EXPORTED)
        screenReceiver = receiver
    }

    private fun unregisterScreenReceiver() {
        screenReceiver?.let {
            runCatching { unregisterReceiver(it) }
        }
        screenReceiver = null
    }

    private fun registerAirplaneReceiver() {
        if (airplaneReceiver != null) return
        val receiver = object : BroadcastReceiver() {
            override fun onReceive(context: Context, intent: Intent) {
                if (intent.action == Intent.ACTION_AIRPLANE_MODE_CHANGED) {
                    val isAirplaneOn = intent.getBooleanExtra("state", false)
                    handleAirplaneModeChange(isAirplaneOn)
                }
            }
        }
        val filter = IntentFilter(Intent.ACTION_AIRPLANE_MODE_CHANGED)
        ContextCompat.registerReceiver(this, receiver, filter, ContextCompat.RECEIVER_EXPORTED)
        airplaneReceiver = receiver
    }

    private fun unregisterAirplaneReceiver() {
        airplaneReceiver?.let {
            runCatching { unregisterReceiver(it) }
        }
        airplaneReceiver = null
    }

    private fun handleAirplaneModeChange(isAirplaneOn: Boolean) {
        val autoConfig = AutomationStore(this).load()
        val autoState = AutomationState(this)
        val keepAlive = KeepAliveState(this)

        val action = AutomationPolicy.decideAirplaneMode(
            airplaneModeEnabled = isAirplaneOn,
            pauseOnAirplaneMode = autoConfig.pauseOnAirplaneMode,
            tunnelActive = isActive(),
            pausedByAirplane = autoState.pausedByAirplane,
            userIntentShouldRun = keepAlive.shouldRun,
        )
        Log.i(TAG, "airplane mode changed (on=$isAirplaneOn) -> action=$action")
        when (action) {
            AutomationAction.PAUSE_TUNNEL -> pauseTunnel(PauseReason.AIRPLANE_MODE)
            AutomationAction.RESUME_TUNNEL -> resumeFromPause(PauseReason.AIRPLANE_MODE)
            AutomationAction.DO_NOTHING -> Unit
        }
    }

    private fun scheduleWifiLostDebounce() {
        cancelWifiLostDebounce()
        wifiLostRunnable = Runnable {
            Log.i(TAG, "wifi lost debounce expired; evaluating automation outside Wi-Fi")
            activeWifiNetwork = null
            currentWifiSsid = null
            evaluateWifiAutomation()
        }.also { runnable ->
            mainHandler.postDelayed(runnable, WIFI_LOST_DEBOUNCE_MS)
        }
    }

    private fun cancelWifiLostDebounce() {
        wifiLostRunnable?.let { mainHandler.removeCallbacks(it) }
        wifiLostRunnable = null
    }

    private fun scheduleWifiSsidRetry() {
        if (!isScreenInteractive) return
        if (wifiSsidRetryRunnable != null) return
        wifiSsidRetryRunnable = Runnable {
            wifiSsidRetryRunnable = null
            if (activeWifiNetwork != null && currentWifiSsid == null) {
                val cm = getSystemService(ConnectivityManager::class.java)
                val caps = activeWifiNetwork?.let { cm?.getNetworkCapabilities(it) }
                val ssid = LinkProbe.extractWifiSsid(this, caps) ?: LinkProbe.currentWifiSsid(this)
                if (ssid != null) {
                    Log.i(TAG, "wifi automation: retrieved SSID on retry: '$ssid'")
                    currentWifiSsid = ssid
                    evaluateWifiAutomation()
                }
            }
        }.also { runnable ->
            mainHandler.postDelayed(runnable, WIFI_SSID_RETRY_DELAY_MS)
        }
    }

    private fun cancelWifiSsidRetry() {
        wifiSsidRetryRunnable?.let { mainHandler.removeCallbacks(it) }
        wifiSsidRetryRunnable = null
    }

    private fun scheduleBootGraceRetry(delayMs: Long) {
        bootGraceRunnable?.let { mainHandler.removeCallbacks(it) }
        bootGraceRunnable = Runnable {
            bootGraceRunnable = null
            Log.i(TAG, "boot grace period expired; evaluating network automation")
            evaluateWifiAutomation()
        }.also { runnable ->
            mainHandler.postDelayed(runnable, delayMs.coerceAtLeast(1_000L))
        }
    }

    private fun cancelBootGraceRetry() {
        bootGraceRunnable?.let { mainHandler.removeCallbacks(it) }
        bootGraceRunnable = null
    }

    private fun registerWifiAutomationCallback() {
        if (wifiCallback != null) return
        startServiceForeground(currentNotification())
        val cm = getSystemService(ConnectivityManager::class.java) ?: return
        val request = NetworkRequest.Builder()
            .addTransportType(NetworkCapabilities.TRANSPORT_WIFI)
            .addCapability(NetworkCapabilities.NET_CAPABILITY_NOT_VPN)
            .build()

        fun handleAvailable(network: Network) {
            cancelWifiLostDebounce()
            val networkChanged = activeWifiNetwork != network
            activeWifiNetwork = network
            val extractedSsid = cm.getNetworkCapabilities(network)?.let { caps ->
                LinkProbe.extractWifiSsid(this@OutlineVpnService, caps)
            }
            if (extractedSsid != null) {
                currentWifiSsid = extractedSsid
                cancelWifiSsidRetry()
            } else if (networkChanged) {
                currentWifiSsid = null
                if (isScreenInteractive) {
                    scheduleWifiSsidRetry()
                }
            }
            evaluateWifiAutomation()
        }

        fun handleCapabilitiesChanged(network: Network, networkCapabilities: NetworkCapabilities) {
            cancelWifiLostDebounce()
            val networkChanged = activeWifiNetwork != network
            activeWifiNetwork = network

            val extractedSsid = LinkProbe.extractWifiSsid(this@OutlineVpnService, networkCapabilities)
            if (extractedSsid != null) {
                val ssidChanged = currentWifiSsid != extractedSsid
                currentWifiSsid = extractedSsid
                cancelWifiSsidRetry()
                if (networkChanged || ssidChanged) {
                    evaluateWifiAutomation()
                }
                return
            }

            // If we already know the SSID for this active network, ignore pure RSSI / signal fluctuations.
            if (!networkChanged && currentWifiSsid != null) {
                return
            }

            // SSID unknown for this network
            if (isScreenInteractive) {
                scheduleWifiSsidRetry()
            }
            if (networkChanged) {
                evaluateWifiAutomation()
            }
        }

        fun handleLost(network: Network) {
            if (activeWifiNetwork == network) {
                cancelWifiSsidRetry()
                scheduleWifiLostDebounce()
            }
        }

        val cb = if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.S) {
            object : ConnectivityManager.NetworkCallback(FLAG_INCLUDE_LOCATION_INFO) {
                override fun onAvailable(network: Network) = handleAvailable(network)
                override fun onCapabilitiesChanged(network: Network, networkCapabilities: NetworkCapabilities) =
                    handleCapabilitiesChanged(network, networkCapabilities)
                override fun onLost(network: Network) = handleLost(network)
            }
        } else {
            object : ConnectivityManager.NetworkCallback() {
                override fun onAvailable(network: Network) = handleAvailable(network)
                override fun onCapabilitiesChanged(network: Network, networkCapabilities: NetworkCapabilities) =
                    handleCapabilitiesChanged(network, networkCapabilities)
                override fun onLost(network: Network) = handleLost(network)
            }
        }
        runCatching {
            cm.registerNetworkCallback(request, cb, Handler(Looper.getMainLooper()))
        }
            .onSuccess { wifiCallback = cb }
            .onFailure { Log.w(TAG, "cannot watch wifi for automation", it) }
    }

    private fun unregisterWifiAutomationCallback() {
        cancelWifiLostDebounce()
        cancelWifiSsidRetry()
        val cm = getSystemService(ConnectivityManager::class.java)
        wifiCallback?.let { cb ->
            runCatching { cm?.unregisterNetworkCallback(cb) }
        }
        wifiCallback = null
        activeWifiNetwork = null
        currentWifiSsid = null
    }

    @Synchronized
    private fun evaluateWifiAutomation() {
        val autoConfig = AutomationStore(this).load()
        if (!autoConfig.wifiAutomationEnabled) return

        val isOnWifi = activeWifiNetwork != null || LinkProbe.isOnWifi(this)
        val ssid = currentWifiSsid ?: LinkProbe.currentWifiSsid(this)
        if (currentWifiSsid == null && ssid != null) {
            currentWifiSsid = ssid
            cancelWifiSsidRetry()
        }
        val autoState = AutomationState(this)
        val keepAlive = KeepAliveState(this)

        val isPauseMandated = AutomationPolicy.isPauseMandated(
            wifiAutomationEnabled = autoConfig.wifiAutomationEnabled,
            wifiMode = autoConfig.wifiMode,
            isOnWifi = isOnWifi,
            currentSsid = ssid,
            trustedSsids = autoConfig.trustedSsids,
            pausedByWifi = autoState.pausedByWifi,
        )

        if (autoState.manualOverrideActive) {
            if (!isOnWifi) {
                Log.i(TAG, "wifi automation: left Wi-Fi; clearing manual override")
                autoState.clearOverride()
            } else if (!isPauseMandated) {
                Log.i(TAG, "wifi automation: current network ($ssid) does not mandate pause; clearing manual override")
                autoState.clearOverride()
            } else if (autoState.manualOverrideSsid != null && ssid != null && autoState.manualOverrideSsid != ssid) {
                Log.i(TAG, "wifi automation: SSID changed (${autoState.manualOverrideSsid} -> $ssid); clearing override")
                autoState.clearOverride()
            }
        }

        val action = AutomationPolicy.decideWifiChange(
            wifiAutomationEnabled = autoConfig.wifiAutomationEnabled,
            wifiMode = autoConfig.wifiMode,
            isOnWifi = isOnWifi,
            currentSsid = ssid,
            trustedSsids = autoConfig.trustedSsids,
            tunnelActive = isActive(),
            pausedByWifi = autoState.pausedByWifi,
            userIntentShouldRun = keepAlive.shouldRun,
            manualOverrideSsid = autoState.manualOverrideSsid,
            manualOverrideActive = autoState.manualOverrideActive,
        )
        Log.i(TAG, "wifi automation: onWifi=$isOnWifi, ssid='$ssid', action=$action, pausedByWifi=${autoState.pausedByWifi}, active=${isActive()}, shouldRun=${keepAlive.shouldRun}, override=${autoState.manualOverrideActive}")

        when (action) {
            AutomationAction.PAUSE_TUNNEL -> {
                Log.i(TAG, "wifi automation: pausing tunnel on SSID: $ssid")
                pauseTunnel(PauseReason.WIFI_NETWORK, ssid)
            }
            AutomationAction.RESUME_TUNNEL -> {
                Log.i(TAG, "wifi automation: resuming tunnel outside trusted Wi-Fi (SSID: $ssid)")
                resumeFromPause(PauseReason.WIFI_NETWORK)
            }
            AutomationAction.DO_NOTHING -> Unit
        }
    }

    private fun pauseTunnel(reason: PauseReason, extra: String? = null) {
        cancelBootGraceRetry()
        val autoState = AutomationState(this)
        val statusText = when (reason) {
            PauseReason.AIRPLANE_MODE -> {
                autoState.pausedByAirplane = true
                getString(R.string.status_paused_airplane)
            }
            PauseReason.WIFI_NETWORK -> {
                autoState.pausedByWifi = true
                autoState.pausedWifiSsid = extra
                autoState.lastSeenWifiSsid = extra
                autoState.clearOverride()
                val autoConfig = AutomationStore(this).load()
                getPausedWifiStatus(extra, autoConfig.wifiMode)
            }
            PauseReason.APP_FOREGROUND -> {
                autoState.pausedByApp = true
                autoState.pausedByAppPackage = extra
                getPausedAppStatus(extra)
            }
        }
        WatchdogAlarm.cancel(this)
        teardownTunnel()
        startServiceForeground(
            buildNotification(running = false, status = statusText),
        )
        syncAppAutoPauseMonitor()
    }

    private fun resumeFromPause(reason: PauseReason) {
        val autoState = AutomationState(this)
        when (reason) {
            PauseReason.AIRPLANE_MODE -> autoState.pausedByAirplane = false
            PauseReason.WIFI_NETWORK -> {
                autoState.pausedByWifi = false
                autoState.pausedWifiSsid = null
            }
            PauseReason.APP_FOREGROUND -> {
                autoState.pausedByApp = false
                autoState.pausedByAppPackage = null
                lastWatchedAppSeenMs = null
            }
        }
        if (!autoState.isPausedAny && KeepAliveState(this).shouldRun) {
            Log.i(TAG, "resuming tunnel from $reason pause")
            ensureTunnel()
        } else {
            Log.i(TAG, "cleared $reason pause, keeping tunnel paused (remaining=${autoState.isPausedAny})")
            startServiceForeground(currentNotification())
        }
    }

    private fun getPausedAppStatus(packageName: String?): String {
        val label = UsageAccessHelper.resolveAppLabel(this, packageName)
        return if (label != null) {
            getString(R.string.status_paused_app_named, label)
        } else {
            getString(R.string.status_paused_app)
        }
    }

    private fun syncAppAutoPauseMonitor() {
        val autoConfig = AutomationStore(this).load()
        val autoState = AutomationState(this)
        val shouldWatch = isScreenInteractive &&
            autoConfig.appAutoPauseEnabled &&
            autoConfig.autoPausePackages.isNotEmpty() &&
            UsageAccessHelper.hasUsageAccess(this) &&
            (isActive() || autoState.pausedByApp || KeepAliveState(this).shouldRun)
        if (!shouldWatch) {
            stopAppAutoPauseMonitor()
            return
        }
        if (appAutoPauseJob?.isActive == true) return
        lastUsageQueryWallMs = 0L
        foregroundTracker.reset()
        appAutoPauseJob = serviceScope.launch {
            while (this.isActive && isScreenInteractive) {
                evaluateAppAutoPauseTick()
                val pausedByApp = AutomationState(this@OutlineVpnService).pausedByApp
                delay(AutomationPolicy.appAutoPausePollIntervalMs(pausedByApp))
            }
        }
    }

    private fun stopAppAutoPauseMonitor() {
        appAutoPauseJob?.cancel()
        appAutoPauseJob = null
    }

    private suspend fun evaluateAppAutoPauseTick() {
        val autoConfig = AutomationStore(this).load()
        val autoState = AutomationState(this)
        if (!autoConfig.appAutoPauseEnabled || autoConfig.autoPausePackages.isEmpty()) {
            stopAppAutoPauseMonitor()
            return
        }
        if (!UsageAccessHelper.hasUsageAccess(this)) {
            stopAppAutoPauseMonitor()
            return
        }
        val nowWall = System.currentTimeMillis()
        val fromWall = if (lastUsageQueryWallMs == 0L) {
            nowWall - INITIAL_USAGE_LOOKBACK_MS
        } else {
            (lastUsageQueryWallMs - USAGE_QUERY_OVERLAP_MS).coerceAtLeast(0L)
        }
        lastUsageQueryWallMs = nowWall
        val events = UsageAccessHelper.queryForegroundEvents(this, fromWall, nowWall)
        foregroundTracker.onEvents(events)
        val fgPkg = foregroundTracker.currentPackage
        val nowMono = android.os.SystemClock.elapsedRealtime()
        if (fgPkg != null && autoConfig.autoPausePackages.contains(fgPkg)) {
            lastWatchedAppSeenMs = nowMono
        }
        val otherPause = autoState.pausedByAirplane || autoState.pausedByWifi
        val action = AutomationPolicy.decideAppAutoPause(
            appAutoPauseEnabled = autoConfig.appAutoPauseEnabled,
            autoPausePackages = autoConfig.autoPausePackages,
            foregroundPackage = fgPkg,
            tunnelActive = isActive(),
            pausedByApp = autoState.pausedByApp,
            otherPauseActive = otherPause,
            userIntentShouldRun = KeepAliveState(this).shouldRun,
            nowMs = nowMono,
            lastWatchedSeenMs = lastWatchedAppSeenMs,
        )
        when (action) {
            AutomationAction.PAUSE_TUNNEL -> {
                Log.i(TAG, "app auto-pause: pausing tunnel for foreground app $fgPkg")
                withContext(Dispatchers.Main) {
                    pauseTunnel(PauseReason.APP_FOREGROUND, fgPkg)
                }
            }
            AutomationAction.RESUME_TUNNEL -> {
                Log.i(TAG, "app auto-pause: resuming tunnel after leaving watched app")
                withContext(Dispatchers.Main) {
                    resumeFromPause(PauseReason.APP_FOREGROUND)
                }
            }
            AutomationAction.DO_NOTHING -> Unit
        }
    }

    private fun getPausedWifiStatus(ssid: String?, wifiMode: WifiRuleMode): String {
        return if (ssid != null) {
            getString(R.string.status_paused_wifi_named, ssid)
        } else if (wifiMode == WifiRuleMode.PAUSE_ALL_WIFI) {
            getString(R.string.status_paused_wifi_all)
        } else {
            getString(R.string.status_paused_wifi)
        }
    }

    @Suppress("DEPRECATION")
    private fun startServiceForeground(
        notification: Notification,
        id: Int = NOTIFICATION_ID,
    ) {
        lastNotifStatus = null
        lastNotifDetail = null
        ensureNotificationChannels()
        val autoConfig = AutomationStore(this).load()
        val autoState = AutomationState(this)
        val isPaused = autoState.isPausedAny
        val shouldRun = KeepAliveState(this).shouldRun
        val needsLocation = shouldRun && !isPaused && autoConfig.wifiAutomationEnabled &&
            autoConfig.wifiMode != WifiRuleMode.PAUSE_ALL_WIFI &&
            LinkProbe.canReadWifiSsid(this)
        try {
            if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.UPSIDE_DOWN_CAKE) {
                val types = if (needsLocation) {
                    ServiceInfo.FOREGROUND_SERVICE_TYPE_SPECIAL_USE or ServiceInfo.FOREGROUND_SERVICE_TYPE_LOCATION
                } else {
                    ServiceInfo.FOREGROUND_SERVICE_TYPE_SPECIAL_USE
                }
                startForeground(id, notification, types)
            } else if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.Q) {
                val types = if (needsLocation) {
                    ServiceInfo.FOREGROUND_SERVICE_TYPE_LOCATION
                } else {
                    ServiceInfo.FOREGROUND_SERVICE_TYPE_NONE
                }
                startForeground(id, notification, types)
            } else {
                startForeground(id, notification)
            }
        } catch (e: SecurityException) {
            Log.e(TAG, "failed to start foreground with requested types", e)
            if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.UPSIDE_DOWN_CAKE) {
                runCatching {
                    startForeground(id, notification, ServiceInfo.FOREGROUND_SERVICE_TYPE_SPECIAL_USE)
                }.onFailure { Log.e(TAG, "fallback startForeground also failed", it) }
            }
        }
    }

    private fun ensureNotificationChannels() {
        val manager = getSystemService(NotificationManager::class.java) ?: return
        val channel = NotificationChannel(
            NOTIFICATION_CHANNEL_ID,
            getString(R.string.notif_channel_status),
            NotificationManager.IMPORTANCE_LOW,
        ).apply {
            setShowBadge(false)
        }
        manager.createNotificationChannel(channel)
        manager.deleteNotificationChannel(LEGACY_NOTIFICATION_CHANNEL_ID)
    }

    private fun isManualOverrideEffective(): Boolean {
        val autoState = AutomationState(this)
        if (!autoState.manualOverrideActive) return false
        val autoConfig = AutomationStore(this).load()
        val isOnWifi = activeWifiNetwork != null || LinkProbe.isOnWifi(this)
        val ssid = currentWifiSsid ?: LinkProbe.currentWifiSsid(this)
        return AutomationPolicy.isPauseMandated(
            wifiAutomationEnabled = autoConfig.wifiAutomationEnabled,
            wifiMode = autoConfig.wifiMode,
            isOnWifi = isOnWifi,
            currentSsid = ssid,
            trustedSsids = autoConfig.trustedSsids,
            pausedByWifi = autoState.pausedByWifi,
        )
    }

    private fun buildNotification(
        running: Boolean = true,
        status: String = getString(R.string.status_connecting) + "…",
        detail: String? = null,
    ): Notification {
        val openApp = PendingIntent.getActivity(
            this,
            0,
            Intent(this, MainActivity::class.java),
            PendingIntent.FLAG_IMMUTABLE,
        )

        // One status-aware toggle: Disconnect while the tunnel is up (straight to
        // the service, instant), Connect while it is down (an activity, because
        // showing VPN consent needs one — QuickConnectActivity, first-party and
        // exported=false).
        val (actionLabel, actionIcon, actionIntent) = when (NotificationPolicy.toggle(running)) {
            NotifToggle.DISCONNECT -> Triple(
                getString(R.string.btn_disconnect),
                android.R.drawable.ic_menu_close_clear_cancel,
                PendingIntent.getService(
                    this,
                    1,
                    Intent(this, OutlineVpnService::class.java).apply { action = ACTION_DISCONNECT },
                    PendingIntent.FLAG_IMMUTABLE,
                ),
            )
            NotifToggle.CONNECT -> Triple(
                getString(R.string.btn_connect),
                android.R.drawable.ic_media_play,
                PendingIntent.getActivity(
                    this,
                    2,
                    Intent(this, QuickConnectActivity::class.java),
                    PendingIntent.FLAG_IMMUTABLE,
                ),
            )
        }

        // Name the active profile in the banner so the user can tell at a glance
        // which server the tunnel is on. The title carries the live status.
        val store = ProfileStore(this)
        val profile = store.load().firstOrNull { it.id == store.selectedId }
        val name = profile?.name?.takeIf { it.isNotBlank() }
        val title = if (name != null) "$status · $name" else status

        // Second line: the live traffic readout while connected. With none to show
        // (standby / connecting) name the server's transport instead of leaving it
        // empty or padding it with the app name — an empty content line just opens
        // a gap above the action button, and the app name is already in the header.
        val body = detail ?: profile?.let {
            if (it.isSubscription) getString(R.string.home_subscription) else it.transport.ifBlank { null }
        }

        val notifBuilder = Notification.Builder(this, NOTIFICATION_CHANNEL_ID)
            .setContentTitle(title)
            .setContentText(body)
            .setSmallIcon(R.drawable.ic_stat_tunnel)
            // The cyan of the emblem's "wires"; the launcher tints the small-icon
            // circle with this instead of the OEM default accent.
            .setColor(0xFF40C4FF.toInt())
            .setContentIntent(openApp)
            .setOngoing(true)

        if (running && isManualOverrideEffective()) {
            val pauseIntent = PendingIntent.getService(
                this,
                4,
                Intent(this, OutlineVpnService::class.java).apply { action = ACTION_PAUSE_NOW },
                PendingIntent.FLAG_IMMUTABLE,
            )
            notifBuilder.addAction(
                Notification.Action.Builder(
                    Icon.createWithResource(this, android.R.drawable.ic_media_pause),
                    getString(R.string.btn_return_to_pause),
                    pauseIntent,
                ).build(),
            )
        }

        notifBuilder.addAction(
            Notification.Action.Builder(
                Icon.createWithResource(this, actionIcon),
                actionLabel,
                actionIntent,
            ).build(),
        )

        return notifBuilder.build()
    }

    /** Capture the current TrafficStats totals as this session's baseline, stored
     *  durably (see [KeepAliveState.trafficBaselineTx]) so the byte counters
     *  survive an Activity recreate or a reconnect. Taken once per session,
     *  alongside [KeepAliveState.connectedSince]. */
    private fun captureTrafficBaseline(state: KeepAliveState) {
        state.trafficBaselineTx = TrafficStats.getTotalTxBytes().coerceAtLeast(0)
        state.trafficBaselineRx = TrafficStats.getTotalRxBytes().coerceAtLeast(0)
    }

    /** Seed the link-grace clock so a fresh connect (or a service revive) gets a
     *  "Connecting…" window before any "No link". Unlike the baseline, this fires
     *  on every connect, not only at session start. */
    private fun seedLinkGrace() {
        lastLinkAtMs = System.currentTimeMillis()
    }

    /**
     * Refresh the ongoing notification with the live status and traffic until
     * the tunnel goes down. Runs off the main thread — `tunnelStatus()` blocks
     * briefly on the core's runtime.
     *
     * Only runs while the screen is interactive ([isScreenInteractive]): when the screen
     * is off, updates are halted so the CPU can stay in deep sleep.
     */
    private fun startNotificationUpdates() {
        if (!isScreenInteractive) {
            // Screen is off: do not run the loop; device should sleep in Deep Sleep.
            return
        }
        notifJob?.cancel()
        notifJob = notifScope.launch {
            val manager = getSystemService(NotificationManager::class.java)
            while (isActive && isScreenInteractive) {
                updateNotificationIfChanged(manager)
                delay(NOTIFICATION_REFRESH_MS)
            }
        }
    }

    private fun stopNotificationUpdates() {
        notifJob?.cancel()
        notifJob = null
        lastNotifStatus = null
        lastNotifDetail = null
    }

    private fun updateNotificationOnce() {
        val manager = getSystemService(NotificationManager::class.java)
        updateNotificationIfChanged(manager, force = true)
    }

    private fun updateNotificationIfChanged(manager: NotificationManager?, force: Boolean = false) {
        val (notification, status, detail) = buildCurrentNotificationWithPayload()
        if (force || status != lastNotifStatus || detail != lastNotifDetail) {
            lastNotifStatus = status
            lastNotifDetail = detail
            runCatching { manager?.notify(NOTIFICATION_ID, notification) }
        }
    }

    /**
     * Build the notification for the tunnel's current state: status mirroring the
     * home screen (Connecting… / Connected / No link) and the bytes moved this
     * session.
     */
    private fun currentNotification(): Notification =
        buildCurrentNotificationWithPayload().first

    private fun buildCurrentNotificationWithPayload(): Triple<Notification, String, String?> {
        val running = runCatching { isRunning() }.getOrDefault(false)
        if (!running) {
            val autoState = AutomationState(this)
            val pausedStatus = when {
                autoState.pausedByAirplane -> getString(R.string.status_paused_airplane)
                autoState.pausedByApp -> getPausedAppStatus(autoState.pausedByAppPackage)
                autoState.pausedByWifi -> {
                    val currentSsid = currentWifiSsid
                        ?: LinkProbe.currentWifiSsid(this)
                        ?: autoState.lastSeenWifiSsid
                    val autoConfig = AutomationStore(this).load()
                    getPausedWifiStatus(currentSsid, autoConfig.wifiMode)
                }
                else -> getString(R.string.status_disconnected)
            }
            return Triple(
                buildNotification(
                    running = false,
                    status = pausedStatus,
                    detail = null,
                ),
                pausedStatus,
                null,
            )
        }
        val status0 = runCatching { tunnelStatus() }.getOrNull()
        val hasLink = status0?.hasLiveLink ?: false
        // Same qualifier the home screen applies: an edge-class link is up and
        // unusable at once, and the banner is where the user looks first.
        val latencyMs = LinkQuality.worstOf(
            status0?.tcpLatencyMs?.toInt(),
            status0?.udpLatencyMs?.toInt(),
        )
        // The core health flag is instantaneous and can blip false for a tick;
        // keep "Connecting…" until the link has been absent past the grace window.
        if (hasLink) lastLinkAtMs = System.currentTimeMillis()
        val connecting = !hasLink &&
            System.currentTimeMillis() - lastLinkAtMs < NO_LINK_GRACE_MS
        val status = when {
            isManualOverrideEffective() -> getString(R.string.status_connected_override)
            hasLink -> if (LinkQuality.isSlow(latencyMs)) {
                getString(R.string.status_connected_slow)
            } else {
                getString(R.string.status_connected)
            }
            connecting -> getString(R.string.status_connecting) + "…"
            else -> getString(R.string.status_no_link)
        }
        val baseline = KeepAliveState(this)
        val up = SessionTraffic.sinceBaseline(TrafficStats.getTotalTxBytes(), baseline.trafficBaselineTx)
        val down = SessionTraffic.sinceBaseline(TrafficStats.getTotalRxBytes(), baseline.trafficBaselineRx)
        val detail = "↑ ${formatBytes(up)}   ↓ ${formatBytes(down)}"
        return Triple(
            buildNotification(
                running = true,
                status = status,
                detail = detail,
            ),
            status,
            detail,
        )
    }

    /** Human-readable byte count for the banner ("0 B", "1.2 MB"). */
    private fun formatBytes(bytes: Long): String {
        if (bytes < 1024) return "$bytes B"
        val units = arrayOf("KB", "MB", "GB", "TB")
        var value = bytes.toDouble() / 1024
        var unit = 0
        while (value >= 1024 && unit < units.lastIndex) {
            value /= 1024
            unit++
        }
        return if (value >= 100) {
            "${value.toInt()} ${units[unit]}"
        } else {
            String.format(Locale.ROOT, "%.1f %s", value, units[unit])
        }
    }
}
