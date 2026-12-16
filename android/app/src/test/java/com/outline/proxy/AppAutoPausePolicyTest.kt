package com.outline.proxy

import org.junit.Assert.assertEquals
import org.junit.Test

class AppAutoPausePolicyTest {

    private val aeroflot = "ru.aeroflot.android"
    private val browser = "com.android.chrome"

    @Test
    fun `disabled feature does nothing when not paused by app`() {
        val action = AutomationPolicy.decideAppAutoPause(
            appAutoPauseEnabled = false,
            autoPausePackages = setOf(aeroflot),
            foregroundPackage = aeroflot,
            tunnelActive = true,
            pausedByApp = false,
            otherPauseActive = false,
            userIntentShouldRun = true,
            nowMs = 10_000L,
            lastWatchedSeenMs = 10_000L,
        )
        assertEquals(AutomationAction.DO_NOTHING, action)
    }

    @Test
    fun `disabled feature resumes if currently paused by app and no other pause`() {
        val action = AutomationPolicy.decideAppAutoPause(
            appAutoPauseEnabled = false,
            autoPausePackages = setOf(aeroflot),
            foregroundPackage = aeroflot,
            tunnelActive = false,
            pausedByApp = true,
            otherPauseActive = false,
            userIntentShouldRun = true,
            nowMs = 10_000L,
            lastWatchedSeenMs = 10_000L,
        )
        assertEquals(AutomationAction.RESUME_TUNNEL, action)
    }

    @Test
    fun `watched app in foreground pauses active tunnel immediately`() {
        val action = AutomationPolicy.decideAppAutoPause(
            appAutoPauseEnabled = true,
            autoPausePackages = setOf(aeroflot),
            foregroundPackage = aeroflot,
            tunnelActive = true,
            pausedByApp = false,
            otherPauseActive = false,
            userIntentShouldRun = true,
            nowMs = 10_000L,
            lastWatchedSeenMs = 10_000L,
        )
        assertEquals(AutomationAction.PAUSE_TUNNEL, action)
    }

    @Test
    fun `watched app in foreground does nothing if already paused by app`() {
        val action = AutomationPolicy.decideAppAutoPause(
            appAutoPauseEnabled = true,
            autoPausePackages = setOf(aeroflot),
            foregroundPackage = aeroflot,
            tunnelActive = false,
            pausedByApp = true,
            otherPauseActive = false,
            userIntentShouldRun = true,
            nowMs = 12_000L,
            lastWatchedSeenMs = 12_000L,
        )
        assertEquals(AutomationAction.DO_NOTHING, action)
    }

    @Test
    fun `watched app does not pause when user manually disconnected`() {
        val action = AutomationPolicy.decideAppAutoPause(
            appAutoPauseEnabled = true,
            autoPausePackages = setOf(aeroflot),
            foregroundPackage = aeroflot,
            tunnelActive = false,
            pausedByApp = false,
            otherPauseActive = false,
            userIntentShouldRun = false,
            nowMs = 10_000L,
            lastWatchedSeenMs = 10_000L,
        )
        assertEquals(AutomationAction.DO_NOTHING, action)
    }

    @Test
    fun `leaving watched app waits for 5s grace period before resuming`() {
        val tooEarly = AutomationPolicy.decideAppAutoPause(
            appAutoPauseEnabled = true,
            autoPausePackages = setOf(aeroflot),
            foregroundPackage = browser,
            tunnelActive = false,
            pausedByApp = true,
            otherPauseActive = false,
            userIntentShouldRun = true,
            nowMs = 14_999L,
            lastWatchedSeenMs = 10_000L,
        )
        assertEquals(AutomationAction.DO_NOTHING, tooEarly)

        val afterGrace = AutomationPolicy.decideAppAutoPause(
            appAutoPauseEnabled = true,
            autoPausePackages = setOf(aeroflot),
            foregroundPackage = browser,
            tunnelActive = false,
            pausedByApp = true,
            otherPauseActive = false,
            userIntentShouldRun = true,
            nowMs = 15_000L,
            lastWatchedSeenMs = 10_000L,
        )
        assertEquals(AutomationAction.RESUME_TUNNEL, afterGrace)
    }

    @Test
    fun `leaving watched app does not resume if wifi or airplane pause is also active`() {
        val action = AutomationPolicy.decideAppAutoPause(
            appAutoPauseEnabled = true,
            autoPausePackages = setOf(aeroflot),
            foregroundPackage = browser,
            tunnelActive = false,
            pausedByApp = true,
            otherPauseActive = true,
            userIntentShouldRun = true,
            nowMs = 20_000L,
            lastWatchedSeenMs = 10_000L,
        )
        assertEquals(AutomationAction.DO_NOTHING, action)
    }

    @Test
    fun `leaving watched app does not resume if user disconnected while paused`() {
        val action = AutomationPolicy.decideAppAutoPause(
            appAutoPauseEnabled = true,
            autoPausePackages = setOf(aeroflot),
            foregroundPackage = browser,
            tunnelActive = false,
            pausedByApp = true,
            otherPauseActive = false,
            userIntentShouldRun = false,
            nowMs = 20_000L,
            lastWatchedSeenMs = 10_000L,
        )
        assertEquals(AutomationAction.DO_NOTHING, action)
    }

    @Test
    fun `empty package list resumes if paused by app and otherwise does nothing`() {
        val resume = AutomationPolicy.decideAppAutoPause(
            appAutoPauseEnabled = true,
            autoPausePackages = emptySet(),
            foregroundPackage = aeroflot,
            tunnelActive = false,
            pausedByApp = true,
            otherPauseActive = false,
            userIntentShouldRun = true,
            nowMs = 10_000L,
            lastWatchedSeenMs = 10_000L,
        )
        assertEquals(AutomationAction.RESUME_TUNNEL, resume)

        val noop = AutomationPolicy.decideAppAutoPause(
            appAutoPauseEnabled = true,
            autoPausePackages = emptySet(),
            foregroundPackage = aeroflot,
            tunnelActive = true,
            pausedByApp = false,
            otherPauseActive = false,
            userIntentShouldRun = true,
            nowMs = 10_000L,
            lastWatchedSeenMs = null,
        )
        assertEquals(AutomationAction.DO_NOTHING, noop)
    }

    @Test
    fun `poll interval is 1s when active and 2s when paused by app`() {
        assertEquals(1_000L, AutomationPolicy.appAutoPausePollIntervalMs(pausedByApp = false))
        assertEquals(2_000L, AutomationPolicy.appAutoPausePollIntervalMs(pausedByApp = true))
    }
}
