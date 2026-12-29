package com.outline.proxy

import android.net.TrafficStats
import androidx.compose.foundation.Image
import androidx.compose.foundation.background
import androidx.compose.foundation.border
import androidx.compose.foundation.clickable
import androidx.compose.foundation.isSystemInDarkTheme
import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Box
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.Row
import androidx.compose.foundation.layout.Spacer
import androidx.compose.foundation.layout.WindowInsets
import androidx.compose.foundation.layout.fillMaxSize
import androidx.compose.foundation.layout.safeDrawing
import androidx.compose.foundation.layout.windowInsetsPadding
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.height
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.layout.size
import androidx.compose.foundation.layout.width
import androidx.compose.foundation.rememberScrollState
import androidx.compose.foundation.shape.CircleShape
import androidx.compose.foundation.shape.RoundedCornerShape
import androidx.compose.foundation.verticalScroll
import androidx.compose.material.icons.Icons
import androidx.compose.material.icons.filled.Add
import androidx.compose.material.icons.automirrored.filled.AltRoute
import androidx.compose.material.icons.filled.ArrowDownward
import androidx.compose.material.icons.filled.ArrowUpward
import androidx.compose.material.icons.filled.ChevronRight
import androidx.compose.material.icons.filled.GraphicEq
import androidx.compose.material.icons.filled.MonitorHeart
import androidx.compose.material.icons.filled.Pause
import androidx.compose.material.icons.filled.PowerSettingsNew
import androidx.compose.material.icons.filled.Schedule
import androidx.compose.material.icons.filled.Tune
import androidx.compose.material.icons.filled.Wifi
import androidx.compose.material3.CircularProgressIndicator
import androidx.compose.material3.HorizontalDivider
import androidx.compose.material3.Icon
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.OutlinedButton
import androidx.compose.material3.Surface
import androidx.compose.material3.Text
import androidx.compose.runtime.Composable
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableIntStateOf
import androidx.compose.runtime.mutableLongStateOf
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.remember
import androidx.compose.runtime.setValue
import androidx.compose.runtime.LaunchedEffect
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.draw.clip
import androidx.compose.ui.graphics.Brush
import androidx.compose.ui.graphics.Color
import androidx.compose.ui.graphics.ColorFilter
import androidx.compose.ui.graphics.vector.ImageVector
import androidx.compose.ui.layout.ContentScale
import androidx.compose.ui.platform.LocalContext
import androidx.compose.ui.res.painterResource
import androidx.compose.ui.res.stringResource
import androidx.compose.ui.text.font.FontWeight
import androidx.compose.ui.text.style.TextAlign
import androidx.compose.ui.unit.dp
import androidx.compose.ui.unit.sp
import kotlinx.coroutines.delay
import java.util.Locale

/** Which bucket a status-card "updated" timestamp falls into, and the number
 *  (minutes/hours/days) to interpolate into that bucket's string, if any. */
private enum class AgeBucket { NEVER, JUST_NOW, MINUTES, HOURS, DAYS }

private data class Age(val bucket: AgeBucket, val amount: Long = 0)

private fun ageOf(updatedAt: Long): Age {
    if (updatedAt <= 0L) return Age(AgeBucket.NEVER)
    val minutes = ((System.currentTimeMillis() - updatedAt).coerceAtLeast(0)) / 60_000
    val hours = minutes / 60
    val days = hours / 24
    return when {
        minutes < 1 -> Age(AgeBucket.JUST_NOW)
        minutes < 60 -> Age(AgeBucket.MINUTES, minutes)
        hours < 24 -> Age(AgeBucket.HOURS, hours)
        else -> Age(AgeBucket.DAYS, days)
    }
}

/** Compact "when refreshed" for the status card ("1h ago", "3d ago"). */
@Composable
private fun ageShort(updatedAt: Long): String {
    val age = ageOf(updatedAt)
    return when (age.bucket) {
        AgeBucket.NEVER -> stringResource(R.string.age_never)
        AgeBucket.JUST_NOW -> stringResource(R.string.age_just_now)
        AgeBucket.MINUTES -> stringResource(R.string.age_minutes, age.amount)
        AgeBucket.HOURS -> stringResource(R.string.age_hours, age.amount)
        AgeBucket.DAYS -> stringResource(R.string.age_days, age.amount)
    }
}

/**
 * The main screen: brand header, the active server's status card, the connect /
 * disconnect action, and shortcuts to the sub-screens. Server management (pick,
 * edit, delete) lives behind a tap on the status card.
 */
@Composable
fun HomeScreen(
    profile: ServerProfile?,
    connected: Boolean,
    connectedSinceMs: Long,
    hasLiveLink: Boolean,
    linkLatencyMs: Int?,
    link: LinkReadout?,
    connecting: Boolean,
    tcpFamily: String?,
    tcpCarrier: String?,
    udpFamily: String?,
    udpCarrier: String?,
    onToggle: () -> Unit,
    onReturnToPause: () -> Unit = {},
    onAddServer: () -> Unit,
    onOpenProfiles: () -> Unit,
    onOpenSplitTunnel: () -> Unit,
    onOpenRules: () -> Unit,
    onOpenExternalControl: () -> Unit,
    onOpenKeepAlive: () -> Unit,
    onCheckForUpdates: () -> Unit,
    updateStatus: String?,
) {
    val context = LocalContext.current
    val autoState = remember { AutomationState(context) }
    val autoConfig = remember { AutomationStore(context).load() }
    val currentSsid = LinkProbe.currentWifiSsid(context)
    val isOnWifi = LinkProbe.isOnWifi(context)
    val isPauseMandated = AutomationPolicy.isPauseMandated(
        wifiAutomationEnabled = autoConfig.wifiAutomationEnabled,
        wifiMode = autoConfig.wifiMode,
        isOnWifi = isOnWifi,
        currentSsid = currentSsid,
        trustedSsids = autoConfig.trustedSsids,
        pausedByWifi = autoState.pausedByWifi,
    )
    val isOverride = connected && autoState.manualOverrideActive && isPauseMandated

    Column(
        modifier = Modifier
            .fillMaxSize()
            // Keep the header clear of the status bar / camera cutout and the
            // bottom gesture bar — the app draws edge-to-edge on targetSdk 36.
            .windowInsetsPadding(WindowInsets.safeDrawing)
            .verticalScroll(rememberScrollState())
            .padding(horizontal = 16.dp, vertical = 12.dp),
        horizontalAlignment = Alignment.CenterHorizontally,
    ) {
        Header()
        Spacer(Modifier.height(20.dp))
        StatusCard(
            profile, connected, connectedSinceMs, hasLiveLink, linkLatencyMs, link, connecting,
            isOverride, tcpFamily, tcpCarrier, udpFamily, udpCarrier, onOpenProfiles,
        )
        Spacer(Modifier.height(16.dp))
        ActionRow(
            canConnect = profile != null,
            connected = connected,
            connecting = connecting,
            isOverrideActive = isOverride,
            onAddServer = onAddServer,
            onToggle = onToggle,
            onReturnToPause = onReturnToPause,
        )
        Spacer(Modifier.height(16.dp))
        QuickLinks(onOpenSplitTunnel, onOpenRules, onOpenExternalControl, onOpenKeepAlive)
        Spacer(Modifier.height(16.dp))
        VersionFooter(onCheckForUpdates, updateStatus)
    }
}

/** App build identity: version name, version code, and the commit it was built
 *  from — set by CI, or the local git SHA / "dev" for a developer build. */
@Composable
private fun VersionFooter(onCheckForUpdates: () -> Unit, updateStatus: String?) {
    // A tagged release is identified by its version; nightly and local builds
    // share one placeholder version that says nothing, so they name the channel
    // and the commit they were built from instead.
    val build = if (BuildConfig.CHANNEL == "release") {
        "v${BuildConfig.VERSION_NAME} (${BuildConfig.VERSION_CODE})"
    } else {
        "${BuildConfig.CHANNEL} · ${BuildConfig.GIT_SHA}"
    }
    // While an update check or download is running the footer reports it: this
    // is the only place the app says anything about updates, and a download with
    // no visible progress is indistinguishable from one that has stalled.
    Text(
        updateStatus?.let { "$build · $it" } ?: build,
        fontSize = 10.sp,
        textAlign = TextAlign.Center,
        color = MaterialTheme.colorScheme.onSurfaceVariant.copy(alpha = 0.7f),
        // The build label doubles as the update entry point: what you are running
        // and "is there anything newer" are the same question.
        modifier = Modifier
            .fillMaxWidth()
            .clickable(onClick = onCheckForUpdates)
            .padding(top = 2.dp, bottom = 4.dp),
    )
}

@Composable
private fun Header() {
    // The full-width brand banner with smooth Material 3 rounded corners
    val isDark = isSystemInDarkTheme()
    val logo = if (isDark) R.drawable.brand_logo_new_year_dark else R.drawable.brand_logo_new_year_light
    val shape = RoundedCornerShape(20.dp)
    val borderStroke = outlineCardBorder(isDark)
    Surface(
        modifier = Modifier
            .fillMaxWidth()
            .padding(vertical = 4.dp),
        shape = shape,
        color = MaterialTheme.colorScheme.surface,
    ) {
        Box(
            modifier = Modifier
                .fillMaxWidth()
                .clip(shape),
        ) {
            Image(
                painter = painterResource(logo),
                contentDescription = "outline-proxy",
                contentScale = ContentScale.FillWidth,
                modifier = Modifier.fillMaxWidth(),
            )
            // Overlay border drawn on top of the image so raster pixels never overwrite the outline
            Box(
                modifier = Modifier
                    .matchParentSize()
                    .border(borderStroke, shape),
            )
        }
    }
}

@Composable
private fun StatusCard(
    profile: ServerProfile?,
    connected: Boolean,
    connectedSinceMs: Long,
    hasLiveLink: Boolean,
    linkLatencyMs: Int?,
    link: LinkReadout?,
    connecting: Boolean,
    isOverride: Boolean,
    tcpFamily: String?,
    tcpCarrier: String?,
    udpFamily: String?,
    udpCarrier: String?,
    onClick: () -> Unit,
) {
    val isDark = isSystemInDarkTheme()
    val dotColor = MaterialTheme.colorScheme.onSurface.copy(alpha = if (isDark) 0.35f else 0.22f)
    Surface(
        modifier = Modifier.fillMaxWidth().clickable(onClick = onClick),
        shape = RoundedCornerShape(28.dp),
        color = MaterialTheme.colorScheme.surfaceContainer,
        tonalElevation = 2.dp,
        border = outlineCardBorder(isDark),
    ) {
        Box {
            // Full dotted world map across the card, tinted to the theme.
            Image(
                painter = painterResource(R.drawable.ic_worldmap),
                contentDescription = null,
                colorFilter = ColorFilter.tint(dotColor),
                alignment = Alignment.Center,
                contentScale = ContentScale.FillWidth,
                modifier = Modifier.matchParentSize(),
            )
            Column(modifier = Modifier.padding(18.dp)) {
                Row(verticalAlignment = Alignment.CenterVertically) {
                    EmblemRing()
                    Spacer(Modifier.width(16.dp))
                    Column(modifier = Modifier.weight(1f)) {
                        // Four states: disconnected (engine down), connecting (up,
                        // link not established yet), connected (a live uplink), and
                        // "No link" — up but no uplink is healthy, so traffic can't
                        // flow.
                        val context = LocalContext.current
                        val autoState = remember { AutomationState(context) }
                        val autoConfig = remember { AutomationStore(context).load() }
                        val isPaused = !connected && autoState.isPausedAny
                        val dots = connectingDots(active = connecting)
                        val statusText = when {
                            !connected -> when {
                                autoState.pausedByAirplane -> stringResource(R.string.status_paused_airplane)
                                autoState.pausedByApp -> {
                                    val appLabel = UsageAccessHelper.resolveAppLabel(context, autoState.pausedByAppPackage)
                                    if (appLabel != null) {
                                        stringResource(R.string.status_paused_app_named, appLabel)
                                    } else {
                                        stringResource(R.string.status_paused_app)
                                    }
                                }
                                autoState.pausedByWifi -> {
                                    val currentSsid = LinkProbe.currentWifiSsid(context)
                                    if (currentSsid != null) {
                                        stringResource(R.string.status_paused_wifi_named, currentSsid)
                                    } else if (autoConfig.wifiMode == WifiRuleMode.PAUSE_ALL_WIFI) {
                                        stringResource(R.string.status_paused_wifi_all)
                                    } else {
                                        stringResource(R.string.status_paused_wifi)
                                    }
                                }
                                else -> stringResource(R.string.status_disconnected)
                            }
                            isOverride -> stringResource(R.string.status_connected_override)
                            // A live link is not the same as a usable one: on an
                            // edge-class network the tunnel is up while nothing
                            // loads, so the label says so rather than sitting on
                            // a green the user can see is wrong.
                            hasLiveLink -> if (LinkQuality.isSlow(linkLatencyMs)) {
                                stringResource(R.string.status_connected_slow)
                            } else {
                                stringResource(R.string.status_connected)
                            }
                            connecting -> stringResource(R.string.status_connecting) + dots
                            else -> stringResource(R.string.status_no_link)
                        }
                        val statusColor = when {
                            isPaused -> StatusAmber
                            !connected -> MaterialTheme.colorScheme.outline
                            hasLiveLink -> StatusGreen
                            connecting -> MaterialTheme.colorScheme.primary
                            else -> StatusAmber
                        }
                        Row(verticalAlignment = Alignment.CenterVertically) {
                            Box(
                                Modifier.size(10.dp).clip(CircleShape).background(statusColor),
                            )
                            Spacer(Modifier.width(6.dp))
                            Text(
                                statusText,
                                color = if (connected) statusColor else MaterialTheme.colorScheme.onSurfaceVariant,
                                fontSize = 13.sp,
                                fontWeight = FontWeight.SemiBold,
                            )
                        }
                        // Why the status reads the way it does: what the phone
                        // is riding, how fast the platform thinks it is, and what
                        // it costs the tunnel. Absent until there is something to
                        // say — an empty line would only push the layout around.
                        // The head word is resolved here rather than in LinkInfo:
                        // "Wi-Fi"/"Ethernet"/RAN labels never translate, but
                        // "Cellular"/"Network" do, and only this layer has a
                        // Context to resolve them against string resources.
                        val head = when (val h = LinkInfo.head(link)) {
                            LinkInfo.Head.Wifi -> "Wi-Fi"
                            LinkInfo.Head.Ethernet -> "Ethernet"
                            is LinkInfo.Head.Ran -> h.label
                            LinkInfo.Head.Cellular -> stringResource(R.string.net_cellular)
                            LinkInfo.Head.Network -> stringResource(R.string.net_network)
                            LinkInfo.Head.None -> null
                        }
                        val summary = head?.let {
                            listOfNotNull(it, LinkInfo.latencyLabel(link?.latencyMs))
                                .joinToString(" · ")
                        }
                        summary?.let {
                            Spacer(Modifier.height(2.dp))
                            Text(
                                it,
                                fontSize = 11.sp,
                                color = MaterialTheme.colorScheme.onSurfaceVariant,
                            )
                        }
                        Spacer(Modifier.height(4.dp))
                        Text(
                            profile?.name?.takeIf { it.isNotBlank() }
                                ?: stringResource(R.string.home_no_server),
                            fontSize = 22.sp,
                            fontWeight = FontWeight.Bold,
                            color = MaterialTheme.colorScheme.onSurface,
                        )
                        Spacer(Modifier.height(4.dp))
                        when {
                            profile == null -> Text(
                                stringResource(R.string.home_add_a_server),
                                fontSize = 12.sp,
                                color = MaterialTheme.colorScheme.onSurfaceVariant,
                            )
                            profile.isSubscription -> {
                                Row(verticalAlignment = Alignment.CenterVertically) {
                                    Text(
                                        stringResource(R.string.home_subscription),
                                        fontSize = 12.sp,
                                        color = MaterialTheme.colorScheme.onSurfaceVariant,
                                    )
                                    Spacer(Modifier.width(6.dp))
                                    Badge(stringResource(R.string.home_badge_active))
                                }
                                Text(
                                    stringResource(
                                        R.string.home_sub_updated_every,
                                        ageShort(profile.updatedAt),
                                        SubscriptionRefresh.effectiveUpdateIntervalHours(profile),
                                    ),
                                    fontSize = 11.sp,
                                    color = MaterialTheme.colorScheme.onSurfaceVariant,
                                )
                            }
                            else -> Text(
                                profile.transport,
                                fontSize = 12.sp,
                                color = MaterialTheme.colorScheme.onSurfaceVariant,
                            )
                        }
                    }
                    Icon(
                        Icons.Filled.ChevronRight,
                        contentDescription = stringResource(R.string.a11y_servers),
                        tint = MaterialTheme.colorScheme.onSurfaceVariant,
                    )
                }

                // The live metrics strip, mirroring the connection card: how long
                // the tunnel has been up, how much it has moved, and which carrier
                // each transport is riding. Only meaningful while connected.
                if (connected) {
                    Spacer(Modifier.height(16.dp))
                    HorizontalDivider(color = MaterialTheme.colorScheme.onSurface.copy(alpha = 0.08f))
                    Spacer(Modifier.height(14.dp))
                    StatsStrip(connectedSinceMs, tcpFamily, tcpCarrier, udpFamily, udpCarrier)
                }
            }
        }
    }
}

/**
 * Three side-by-side readouts under the status card: connection duration, bytes
 * moved this session, and the active carrier per transport. The traffic figure
 * comes from the device's [TrafficStats] deltas — device-wide, so it tracks the
 * tunnel closely under a full-route VPN and slightly over-counts under a
 * split tunnel. The carriers come from the Rust core's active-wire state.
 */
@Composable
private fun StatsStrip(
    connectedSinceMs: Long,
    tcpFamily: String?,
    tcpCarrier: String?,
    udpFamily: String?,
    udpCarrier: String?,
) {
    // Elastic layout: each column is only as wide as its own content, and the
    // free space is shared out between them. The protocol column — the widest,
    // "tcp  vless/xhttp/h3" — takes exactly what it needs, so it never clips
    // regardless of the carrier string.
    Row(
        modifier = Modifier.fillMaxWidth(),
        horizontalArrangement = Arrangement.SpaceBetween,
        verticalAlignment = Alignment.Top,
    ) {
        StatColumn(icon = Icons.Filled.Schedule, label = stringResource(R.string.stat_duration)) {
            if (connectedSinceMs > 0L) {
                DurationText(connectedSinceMs)
            } else {
                StatValue("00:00:00")
            }
            StatCaption("hh:mm:ss")
        }
        StatDivider()
        StatColumn(icon = Icons.Filled.GraphicEq, label = stringResource(R.string.stat_traffic)) {
            TrafficReadout(connectedSinceMs)
        }
        StatDivider()
        StatColumn(icon = Icons.Filled.MonitorHeart, label = stringResource(R.string.stat_protocol)) {
            CarrierLine("TCP", tcpFamily, tcpCarrier)
            CarrierLine("UDP", udpFamily, udpCarrier)
        }
    }
}

@Composable
private fun StatColumn(
    icon: ImageVector,
    label: String,
    modifier: Modifier = Modifier,
    content: @Composable () -> Unit,
) {
    Column(modifier = modifier.padding(horizontal = 4.dp)) {
        Row(verticalAlignment = Alignment.CenterVertically) {
            Icon(
                icon,
                contentDescription = null,
                tint = MaterialTheme.colorScheme.primary,
                modifier = Modifier.size(13.dp),
            )
            Spacer(Modifier.width(4.dp))
            Text(
                label,
                fontSize = 9.sp,
                fontWeight = FontWeight.Medium,
                letterSpacing = 0.4.sp,
                color = MaterialTheme.colorScheme.onSurfaceVariant,
            )
        }
        Spacer(Modifier.height(6.dp))
        content()
    }
}

/** A thin vertical rule between two stat columns. */
@Composable
private fun StatDivider() {
    Box(
        Modifier
            .padding(horizontal = 2.dp)
            .width(1.dp)
            .height(34.dp)
            .background(MaterialTheme.colorScheme.onSurface.copy(alpha = 0.08f)),
    )
}

@Composable
private fun StatValue(text: String) {
    Text(
        text,
        fontSize = 15.sp,
        fontWeight = FontWeight.SemiBold,
        color = MaterialTheme.colorScheme.onSurface,
    )
}

@Composable
private fun StatCaption(text: String) {
    Text(text, fontSize = 9.sp, color = MaterialTheme.colorScheme.onSurfaceVariant)
}

/**
 * Up/down bytes moved this session, sampled from [TrafficStats] once a second.
 * The baseline is the service's persisted session baseline (captured at connect,
 * see [KeepAliveState.trafficBaselineTx]), not one taken here, so the figure
 * survives an Activity recreate (rotation, fold, carrier/`mcc` change) or a
 * reconnect instead of restarting from zero — mirroring the duration timer.
 * [connectedSinceMs] keys the sampler so a new session re-reads the new baseline.
 */
@Composable
private fun TrafficReadout(connectedSinceMs: Long) {
    val context = LocalContext.current
    var tx by remember { mutableStateOf(0L) }
    var rx by remember { mutableStateOf(0L) }
    LaunchedEffect(connectedSinceMs) {
        val state = KeepAliveState(context)
        while (true) {
            tx = SessionTraffic.sinceBaseline(TrafficStats.getTotalTxBytes(), state.trafficBaselineTx)
            rx = SessionTraffic.sinceBaseline(TrafficStats.getTotalRxBytes(), state.trafficBaselineRx)
            delay(1000)
        }
    }
    Row(verticalAlignment = Alignment.CenterVertically) {
        Icon(
            Icons.Filled.ArrowUpward,
            contentDescription = stringResource(R.string.a11y_uploaded),
            tint = MaterialTheme.colorScheme.primary,
            modifier = Modifier.size(12.dp),
        )
        Spacer(Modifier.width(2.dp))
        StatValue(formatBytes(tx))
    }
    Spacer(Modifier.height(2.dp))
    Row(verticalAlignment = Alignment.CenterVertically) {
        Icon(
            Icons.Filled.ArrowDownward,
            contentDescription = stringResource(R.string.a11y_downloaded),
            tint = MaterialTheme.colorScheme.primary,
            modifier = Modifier.size(12.dp),
        )
        Spacer(Modifier.width(2.dp))
        StatValue(formatBytes(rx))
    }
}

/** One transport's active carrier, e.g. "TCP  VLESS/XHTTP/H3"; "—" when idle. */
@Composable
private fun CarrierLine(transport: String, family: String?, carrier: String?) {
    Row(verticalAlignment = Alignment.Bottom) {
        Text(
            transport,
            fontSize = 9.sp,
            fontWeight = FontWeight.Medium,
            color = MaterialTheme.colorScheme.onSurfaceVariant,
            modifier = Modifier.width(22.dp),
        )
        Text(
            carrierLabel(family, carrier),
            fontSize = 11.sp,
            fontWeight = FontWeight.SemiBold,
            maxLines = 1,
            color = MaterialTheme.colorScheme.onSurface,
        )
    }
}

/**
 * Build a carrier label from the core's status. Family (`owf` / `ss` / `vless`)
 * and carrier are independent axes; for `owf`, the carrier is always `xhttp`
 * and is omitted (`owf/h3`, `owf/h2`, `owf/h1`) while `vless`/`ss` render as
 * `family/carrier/http` (e.g. `vless/xhttp/h3` or `ss/ws/h2`).
 * A missing carrier (no active wire) shows an em dash.
 */
internal fun carrierLabel(family: String?, mode: String?): String {
    if (mode.isNullOrBlank()) return "—"
    val parts = mode.split("_")
    val carrier = parts.getOrNull(0)?.lowercase(Locale.ROOT)
    val http = parts.getOrNull(1)?.lowercase(Locale.ROOT)
    if (family.equals("owf", ignoreCase = true)) {
        return listOfNotNull("owf", http ?: carrier).joinToString("/")
    }
    return listOfNotNull(family?.lowercase(Locale.ROOT), carrier, http).joinToString("/")
}

/** Human-readable byte count for the transfer readout ("0 B", "128 MB"). */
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

@Composable
private fun EmblemRing() {
    // The authored emblem-in-ring, per theme.
    val ring = if (isSystemInDarkTheme()) R.drawable.brand_ring_dark else R.drawable.brand_ring_light
    Image(
        painter = painterResource(ring),
        contentDescription = null,
        modifier = Modifier.size(80.dp),
    )
}

@Composable
private fun DurationText(sinceMs: Long) {
    var now by remember { mutableLongStateOf(sinceMs) }
    LaunchedEffect(sinceMs) {
        while (true) {
            now = System.currentTimeMillis()
            delay(1000)
        }
    }
    val elapsed = ((now - sinceMs).coerceAtLeast(0)) / 1000
    val text = "%02d:%02d:%02d".format(elapsed / 3600, (elapsed % 3600) / 60, elapsed % 60)
    StatValue(text)
}

/**
 * Cycles `"."` → `".."` → `"..."` → `"."` once a second while [active], so
 * "Connecting" visibly animates; returns `""` when inactive.
 */
@Composable
private fun connectingDots(active: Boolean): String {
    // Keyed on `active` so each new connecting spell restarts at a single dot.
    var count by remember(active) { mutableIntStateOf(1) }
    LaunchedEffect(active) {
        if (!active) return@LaunchedEffect
        while (true) {
            delay(1000)
            count = count % 3 + 1
        }
    }
    return if (active) ".".repeat(count) else ""
}

@Composable
private fun Badge(text: String) {
    Surface(
        shape = RoundedCornerShape(8.dp),
        color = MaterialTheme.colorScheme.primaryContainer.copy(alpha = 0.7f),
    ) {
        Text(
            text,
            modifier = Modifier.padding(horizontal = 8.dp, vertical = 2.dp),
            fontSize = 11.sp,
            fontWeight = FontWeight.SemiBold,
            color = MaterialTheme.colorScheme.primary,
        )
    }
}

@Composable
private fun ActionRow(
    canConnect: Boolean,
    connected: Boolean,
    connecting: Boolean,
    isOverrideActive: Boolean = false,
    onAddServer: () -> Unit,
    onToggle: () -> Unit,
    onReturnToPause: () -> Unit = {},
) {
    Row(
        modifier = Modifier.fillMaxWidth(),
        horizontalArrangement = Arrangement.spacedBy(12.dp),
    ) {
        if (connected && isOverrideActive) {
            // In manual override on a paused network: provide explicit Disconnect on the left...
            OutlinedButton(
                onClick = onToggle,
                modifier = Modifier.weight(1f).height(56.dp),
                shape = RoundedCornerShape(20.dp),
                border = outlineCardBorder(),
            ) {
                Icon(
                    Icons.Filled.PowerSettingsNew,
                    contentDescription = null,
                    modifier = Modifier.size(20.dp),
                    tint = MaterialTheme.colorScheme.error,
                )
                Spacer(Modifier.width(8.dp))
                Text(
                    stringResource(R.string.btn_disconnect),
                    color = MaterialTheme.colorScheme.error,
                )
            }
            // ...and primary "Return to pause" on the right.
            val pauseGradient = Brush.horizontalGradient(
                listOf(
                    StatusAmber,
                    Color(0xFFF59E0B),
                ),
            )
            Box(
                modifier = Modifier
                    .weight(1f)
                    .height(56.dp)
                    .clip(RoundedCornerShape(20.dp))
                    .background(pauseGradient)
                    .clickable(onClick = onReturnToPause),
                contentAlignment = Alignment.Center,
            ) {
                Row(verticalAlignment = Alignment.CenterVertically) {
                    Icon(
                        Icons.Filled.Pause,
                        contentDescription = null,
                        tint = Color.White,
                        modifier = Modifier.size(20.dp),
                    )
                    Spacer(Modifier.width(8.dp))
                    Text(
                        stringResource(R.string.btn_return_to_pause),
                        color = Color.White,
                        fontWeight = FontWeight.SemiBold,
                    )
                }
            }
        } else {
            OutlinedButton(
                onClick = onAddServer,
                modifier = Modifier.weight(1f).height(56.dp),
                shape = RoundedCornerShape(20.dp),
                border = outlineCardBorder(),
            ) {
                Icon(Icons.Filled.Add, contentDescription = null, modifier = Modifier.size(20.dp))
                Spacer(Modifier.width(8.dp))
                Text(stringResource(R.string.btn_add_server))
            }
            // Gradient primary action; a plain Material button cannot take a Brush,
            // so it is a clickable Box. Disabled until a server exists.
            val enabled = canConnect || connected
            // Primary to connect, red/error to disconnect — clear semantic states in M3
            val gradient = when {
                !enabled -> Brush.horizontalGradient(
                    listOf(
                        MaterialTheme.colorScheme.surfaceVariant,
                        MaterialTheme.colorScheme.surfaceVariant,
                    ),
                )
                connected -> Brush.horizontalGradient(
                    listOf(
                        MaterialTheme.colorScheme.error,
                        Color(0xFFEF4444),
                    ),
                )
                else -> Brush.horizontalGradient(
                    listOf(
                        MaterialTheme.colorScheme.primary,
                        MaterialTheme.colorScheme.secondary,
                    ),
                )
            }
            val contentColor = if (enabled) Color.White else MaterialTheme.colorScheme.onSurfaceVariant.copy(alpha = 0.6f)
            Box(
                modifier = Modifier
                    .weight(1f)
                    .height(56.dp)
                    .clip(RoundedCornerShape(20.dp))
                    .background(gradient)
                    .clickable(enabled = enabled, onClick = onToggle),
                contentAlignment = Alignment.Center,
            ) {
                Row(verticalAlignment = Alignment.CenterVertically) {
                    if (connecting) {
                        CircularProgressIndicator(
                            modifier = Modifier.size(20.dp),
                            color = Color.White,
                            strokeWidth = 2.5.dp,
                        )
                    } else {
                        Icon(
                            Icons.Filled.PowerSettingsNew,
                            contentDescription = null,
                            tint = contentColor,
                            modifier = Modifier.size(20.dp),
                        )
                    }
                    Spacer(Modifier.width(8.dp))
                    Text(
                        if (connected) {
                            stringResource(R.string.btn_disconnect)
                        } else if (connecting) {
                            stringResource(R.string.status_connecting)
                        } else {
                            stringResource(R.string.btn_connect)
                        },
                        color = contentColor,
                        fontWeight = FontWeight.SemiBold,
                    )
                }
            }
        }
    }
}

@Composable
private fun QuickLinks(
    onOpenSplitTunnel: () -> Unit,
    onOpenRules: () -> Unit,
    onOpenExternalControl: () -> Unit,
    onOpenKeepAlive: () -> Unit,
) {
    Surface(
        modifier = Modifier.fillMaxWidth(),
        shape = RoundedCornerShape(24.dp),
        color = MaterialTheme.colorScheme.surfaceContainer,
        tonalElevation = 2.dp,
        border = outlineCardBorder(),
    ) {
        Row(modifier = Modifier.padding(vertical = 16.dp)) {
            QuickLink(
                Icons.AutoMirrored.Filled.AltRoute, stringResource(R.string.home_link_split),
                Modifier.weight(1f), onOpenSplitTunnel,
            )
            QuickLink(
                Icons.Filled.Wifi, stringResource(R.string.home_link_rules),
                Modifier.weight(1f), onOpenRules,
            )
            QuickLink(
                Icons.Filled.Tune, stringResource(R.string.home_link_external),
                Modifier.weight(1f), onOpenExternalControl,
            )
            QuickLink(
                Icons.Filled.MonitorHeart, stringResource(R.string.home_link_keepalive),
                Modifier.weight(1f), onOpenKeepAlive,
            )
        }
    }
}

@Composable
private fun QuickLink(
    icon: ImageVector,
    title: String,
    modifier: Modifier,
    onClick: () -> Unit,
) {
    Column(
        modifier = modifier.clickable(onClick = onClick).padding(horizontal = 6.dp),
        horizontalAlignment = Alignment.CenterHorizontally,
    ) {
        Box(
            modifier = Modifier.size(44.dp).clip(CircleShape)
                .background(MaterialTheme.colorScheme.primaryContainer.copy(alpha = 0.6f)),
            contentAlignment = Alignment.Center,
        ) {
            Icon(icon, contentDescription = null, tint = MaterialTheme.colorScheme.primary, modifier = Modifier.size(22.dp))
        }
        Spacer(Modifier.height(8.dp))
        Text(
            title,
            fontSize = 12.sp,
            fontWeight = FontWeight.SemiBold,
            textAlign = TextAlign.Center,
            color = MaterialTheme.colorScheme.onSurface,
        )
    }
}
