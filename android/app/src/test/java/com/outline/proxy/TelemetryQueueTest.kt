package com.outline.proxy

import org.junit.Assert.*
import org.junit.Test

class TelemetryQueueTest {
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
        val queue = TelemetryQueue(maxEvents = 2, ttlMs = 100)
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

    @Test fun unacknowledgedEventsRemainForRetry() {
        val queue = TelemetryQueue()
        queue.setCollecting(true)
        queue.record("h3", "timeout", 100)
        val batch = queue.batch(101)
        assertEquals(batch, queue.batch(102))
        queue.acknowledge(batch.map { it.id }.toSet())
        assertTrue(queue.batch(103).isEmpty())
    }
}
