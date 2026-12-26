package com.outline.proxy

import org.junit.Assert.*
import org.junit.Test

class TelemetryQueueTest {
    @Test fun waitsThirtySecondsBeforeSendingAnIncompleteBatch() {
        val queue = TelemetryQueue()
        queue.setCollecting(true)
        queue.record("h3", "timeout", 100)

        assertTrue(queue.batch(30_099).isEmpty())
        assertEquals(listOf("h3"), queue.batch(30_100).map { it.carrier })
    }

    @Test fun sendsFullBatchWithoutWaitingThirtySeconds() {
        val queue = TelemetryQueue()
        queue.setCollecting(true)
        repeat(50) { queue.record("h3", "timeout", 100L + it) }

        assertEquals(50, queue.batch(200).size)
    }

    @Test fun pausedOrDisconnectedDropsPendingAndRejectsLateEvents() {
        val queue = TelemetryQueue()
        queue.setCollecting(true)
        queue.record("h3", "timeout", 100)
        queue.setCollecting(false)
        queue.record("h2", "timeout", 101)
        assertTrue(queue.batch(102).isEmpty())
        queue.setCollecting(true)
        assertTrue(queue.batch(103).isEmpty())
    }

    @Test fun overflowDropsOldestAndExpiresEvents() {
        val queue = TelemetryQueue(maxEvents = 2, ttlMs = 100, batchDelayMs = 0)
        queue.setCollecting(true)
        queue.record("h3", "timeout", 10)
        queue.record("h2", "timeout", 20)
        queue.record("h1", "timeout", 30)
        assertEquals(listOf("h2", "h1"), queue.batch(40).map { it.carrier })
        assertTrue(queue.batch(131).isEmpty())
    }

    @Test fun persistedQueueStaysWithinByteLimit() {
        val directory = java.nio.file.Files.createTempDirectory("telemetry-test").toFile()
        try {
            val file = java.io.File(directory, "queue")
            val queue = TelemetryQueue(maxEvents = 10000, file = file)
            queue.setCollecting(true)
            repeat(6000) { queue.record("h3", "http_status", 100) }
            assertTrue(file.length() <= 256 * 1024)
            assertTrue(queue.batch(101).isNotEmpty())
        } finally {
            directory.deleteRecursively()
        }
    }

    @Test fun recordsCarrierFallbackAndNetworkChangesWithoutIdentifiers() {
        val queue = TelemetryQueue(batchDelayMs = 0)
        queue.setCollecting(true)
        queue.record("h3", "fallback", 100)
        queue.record("network", "wifi", 101)
        queue.record("network", "mobile", 102)
        queue.record("network", "private-ssid", 103)
        assertEquals(
            listOf("h3" to "fallback", "network" to "wifi", "network" to "mobile"),
            queue.batch(104).map { it.carrier to it.reason },
        )
    }

    @Test fun recordsOnlyKnownProtocolSelections() {
        val queue = TelemetryQueue(batchDelayMs = 0)
        queue.setCollecting(true)
        queue.record("ss", "xhttp_h3", 100)
        queue.record("vless", "xhttp_h2", 101)
        queue.record("ss", "private-host", 102)
        assertEquals(
            listOf("ss" to "xhttp_h3", "vless" to "xhttp_h2"),
            queue.batch(103).map { it.carrier to it.reason },
        )
    }

    @Test fun recordsOnlyKnownFailureLabelsWithOriginalTimes() {
        val queue = TelemetryQueue(batchDelayMs = 0)
        queue.setCollecting(true)
        queue.record("ss_udp_ws_h3", "runtime", 100)
        queue.record("vless_xhttp_h2", "connect", 101)
        queue.record("vless_udp_private", "runtime", 102)
        queue.record("ss_ws_h3", "private-error", 103)
        val events = queue.batch(104)
        assertEquals(listOf("ss_udp_ws_h3", "vless_xhttp_h2"), events.map { it.carrier })
        assertEquals(listOf(100L, 101L), events.map { it.time })
    }

    @Test fun retryAfterRestartKeepsTheOriginalBatch() {
        val directory = java.nio.file.Files.createTempDirectory("telemetry-retry").toFile()
        try {
            val file = java.io.File(directory, "queue")
            val first = TelemetryQueue(batchDelayMs = 0, file = file)
            first.setCollecting(true)
            first.record("h3", "timeout", 100)
            val sent = first.batch(101)
            val restored = TelemetryQueue(batchDelayMs = 0, file = file)
            restored.setCollecting(true)
            restored.record("h2", "tls", 102)
            assertEquals(sent, restored.batch(103))
            restored.acknowledge(sent.map { it.id }.toSet())
            assertEquals(listOf("h2"), restored.batch(104).map { it.carrier })
        } finally {
            directory.deleteRecursively()
        }
    }

    @Test fun unacknowledgedEventsRemainForRetry() {
        val queue = TelemetryQueue(batchDelayMs = 0)
        queue.setCollecting(true)
        queue.record("h3", "timeout", 100)
        val batch = queue.batch(101)
        assertEquals(batch, queue.batch(102))
        queue.acknowledge(batch.map { it.id }.toSet())
        assertTrue(queue.batch(103).isEmpty())
    }
}
