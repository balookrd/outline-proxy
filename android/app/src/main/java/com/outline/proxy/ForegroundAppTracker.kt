package com.outline.proxy

/** Simplified usage-event kind decoupled from Android's UsageEvents constants. */
enum class ForegroundEventType {
    RESUMED,
    PAUSED,
}

/** A single foreground transition event from UsageStatsManager. */
data class ForegroundEvent(
    val packageName: String,
    val type: ForegroundEventType,
    val timestampMs: Long,
)

/**
 * Pure state machine tracking the current foreground application package across
 * periodic UsageStatsManager event windows.
 *
 * - Empty event windows preserve the last resumed package (the user simply
 *   stayed inside the same app).
 * - Transient `com.android.systemui` overlays (notification shade, volume HUD)
 *   are ignored so pulling down the shade does not flicker the foreground app.
 * - A `PAUSED` event without a subsequent `RESUMED` does not clear the package
 *   to `null` mid-transition; the next real `RESUMED` updates it cleanly.
 */
class ForegroundAppTracker {
    var currentPackage: String? = null
        private set

    fun onEvents(events: List<ForegroundEvent>) {
        for (event in events) {
            val pkg = event.packageName
            if (pkg.isBlank() || pkg == PACKAGE_SYSTEM_UI) continue
            if (event.type == ForegroundEventType.RESUMED) {
                currentPackage = pkg
            }
        }
    }

    fun reset() {
        currentPackage = null
    }

    companion object {
        const val PACKAGE_SYSTEM_UI = "com.android.systemui"
    }
}
