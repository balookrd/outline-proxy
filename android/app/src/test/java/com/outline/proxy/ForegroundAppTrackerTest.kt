package com.outline.proxy

import org.junit.Assert.assertEquals
import org.junit.Assert.assertNull
import org.junit.Test

class ForegroundAppTrackerTest {

    private val aeroflot = "ru.aeroflot.android"
    private val browser = "com.android.chrome"

    @Test
    fun `tracks latest resumed package across batches`() {
        val tracker = ForegroundAppTracker()
        assertNull(tracker.currentPackage)

        tracker.onEvents(
            listOf(
                ForegroundEvent(browser, ForegroundEventType.RESUMED, 1_000L),
                ForegroundEvent(browser, ForegroundEventType.PAUSED, 2_000L),
                ForegroundEvent(aeroflot, ForegroundEventType.RESUMED, 2_050L),
            ),
        )
        assertEquals(aeroflot, tracker.currentPackage)

        // Empty window (user stays inside Aeroflot without switching) preserves current package.
        tracker.onEvents(emptyList())
        assertEquals(aeroflot, tracker.currentPackage)
    }

    @Test
    fun `ignores systemui overlays so notification shade does not drop foreground app`() {
        val tracker = ForegroundAppTracker()
        tracker.onEvents(
            listOf(
                ForegroundEvent(aeroflot, ForegroundEventType.RESUMED, 1_000L),
                ForegroundEvent("com.android.systemui", ForegroundEventType.RESUMED, 1_500L),
            ),
        )
        assertEquals(aeroflot, tracker.currentPackage)
    }

    @Test
    fun `paused event without subsequent resumed does not flicker to null`() {
        val tracker = ForegroundAppTracker()
        tracker.onEvents(listOf(ForegroundEvent(aeroflot, ForegroundEventType.RESUMED, 1_000L)))
        tracker.onEvents(listOf(ForegroundEvent(aeroflot, ForegroundEventType.PAUSED, 2_000L)))
        assertEquals(aeroflot, tracker.currentPackage)

        // Once another real app resumes, current package updates.
        tracker.onEvents(listOf(ForegroundEvent(browser, ForegroundEventType.RESUMED, 2_050L)))
        assertEquals(browser, tracker.currentPackage)
    }

    @Test
    fun `reset clears tracked package`() {
        val tracker = ForegroundAppTracker()
        tracker.onEvents(listOf(ForegroundEvent(aeroflot, ForegroundEventType.RESUMED, 1_000L)))
        tracker.reset()
        assertNull(tracker.currentPackage)
    }
}
