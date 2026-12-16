package com.outline.proxy

import android.app.AppOpsManager
import android.app.usage.UsageEvents
import android.app.usage.UsageStatsManager
import android.content.Context
import android.content.Intent
import android.net.Uri
import android.os.Build
import android.os.Process
import android.provider.Settings

/**
 * Helpers around Android's Usage Access permission (`PACKAGE_USAGE_STATS`) and
 * `UsageStatsManager` queries used for app-triggered VPN auto-pause.
 */
object UsageAccessHelper {

    /** Returns true if the user granted "Usage access" to this app in system settings. */
    fun hasUsageAccess(context: Context): Boolean {
        val appOps = context.getSystemService(Context.APP_OPS_SERVICE) as? AppOpsManager
            ?: return false
        val mode = if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.Q) {
            @Suppress("DEPRECATION")
            appOps.unsafeCheckOpNoThrow(
                AppOpsManager.OPSTR_GET_USAGE_STATS,
                Process.myUid(),
                context.packageName,
            )
        } else {
            @Suppress("DEPRECATION")
            appOps.checkOpNoThrow(
                AppOpsManager.OPSTR_GET_USAGE_STATS,
                Process.myUid(),
                context.packageName,
            )
        }
        return mode == AppOpsManager.MODE_ALLOWED
    }

    /** Opens the system Usage Access settings screen, targeting this app when supported. */
    fun openUsageAccessSettings(context: Context) {
        val targeted = Intent(Settings.ACTION_USAGE_ACCESS_SETTINGS).apply {
            data = Uri.fromParts("package", context.packageName, null)
            addFlags(Intent.FLAG_ACTIVITY_NEW_TASK)
        }
        val launched = runCatching { context.startActivity(targeted) }.isSuccess
        if (!launched) {
            val fallback = Intent(Settings.ACTION_USAGE_ACCESS_SETTINGS).apply {
                addFlags(Intent.FLAG_ACTIVITY_NEW_TASK)
            }
            runCatching { context.startActivity(fallback) }
        }
    }

    /**
     * Opens the system App Info screen so users on Android 13+ (including Honor/Samsung)
     * can tap "⋮ -> Allow restricted settings" for sideloaded APKs.
     */
    fun openAppDetailsSettings(context: Context) {
        val intent = Intent(Settings.ACTION_APPLICATION_DETAILS_SETTINGS).apply {
            data = Uri.fromParts("package", context.packageName, null)
            addFlags(Intent.FLAG_ACTIVITY_NEW_TASK)
        }
        runCatching { context.startActivity(intent) }
    }

    /**
     * Queries foreground transition events in `[fromWallMs, toWallMs]`.
     * Returns an empty list if permission is missing or the system service is unavailable.
     */
    fun queryForegroundEvents(
        context: Context,
        fromWallMs: Long,
        toWallMs: Long,
    ): List<ForegroundEvent> {
        if (toWallMs <= fromWallMs) return emptyList()
        val usm = context.getSystemService(Context.USAGE_STATS_SERVICE) as? UsageStatsManager
            ?: return emptyList()
        val usageEvents = runCatching { usm.queryEvents(fromWallMs, toWallMs) }.getOrNull()
            ?: return emptyList()
        val result = ArrayList<ForegroundEvent>(8)
        val event = UsageEvents.Event()
        while (usageEvents.hasNextEvent()) {
            usageEvents.getNextEvent(event)
            val pkg = event.packageName ?: continue
            val mappedType = when (event.eventType) {
                UsageEvents.Event.ACTIVITY_RESUMED -> ForegroundEventType.RESUMED
                UsageEvents.Event.ACTIVITY_PAUSED -> ForegroundEventType.PAUSED
                else -> {
                    @Suppress("DEPRECATION")
                    if (event.eventType == UsageEvents.Event.MOVE_TO_FOREGROUND) {
                        ForegroundEventType.RESUMED
                    } else if (event.eventType == UsageEvents.Event.MOVE_TO_BACKGROUND) {
                        ForegroundEventType.PAUSED
                    } else {
                        null
                    }
                }
            }
            if (mappedType != null) {
                result.add(ForegroundEvent(pkg, mappedType, event.timeStamp))
            }
        }
        return result
    }

    /** Resolves a human-readable application label, falling back to [packageName]. */
    fun resolveAppLabel(context: Context, packageName: String?): String? {
        if (packageName.isNullOrBlank()) return null
        return runCatching {
            val pm = context.packageManager
            val info = pm.getApplicationInfo(packageName, 0)
            pm.getApplicationLabel(info).toString().takeIf { it.isNotBlank() }
        }.getOrNull() ?: packageName
    }
}
