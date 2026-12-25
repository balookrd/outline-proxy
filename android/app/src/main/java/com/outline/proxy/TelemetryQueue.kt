package com.outline.proxy

import java.io.File
import java.util.UUID

/** Bounded queue for tunnel diagnostics. All state changes are serialized. */
class TelemetryQueue(
    private val maxEvents: Int = 500,
    private val ttlMs: Long = 24 * 60 * 60 * 1000L,
    private val file: File? = null,
) {
    data class Event(val id: String, val carrier: String, val reason: String, val time: Long)

    private val events = mutableListOf<Event>()
    private var collecting = false

    @Synchronized fun setCollecting(enabled: Boolean) {
        collecting = enabled
        if (!enabled) {
            events.clear()
            file?.delete()
        } else if (events.isEmpty()) {
            restore()
        }
    }

    @Synchronized fun record(carrier: String, reason: String, now: Long) {
        if (!collecting || !validEvent(carrier, reason)) return
        expire(now)
        events.add(Event(UUID.randomUUID().toString(), carrier, reason, now))
        while (events.size > maxEvents.coerceIn(0, 500)) events.removeAt(0)
        persist()
    }

    @Synchronized fun batch(now: Long): List<Event> {
        if (!collecting) return emptyList()
        expire(now)
        persist()
        return events.take(50)
    }

    @Synchronized fun acknowledge(ids: Set<String>) {
        if (!collecting) return
        events.removeAll { it.id in ids }
        persist()
    }

    private fun validEvent(carrier: String, reason: String): Boolean {
        if (carrier == "ss" || carrier == "vless") {
            return reason in setOf("direct", "ws_h1", "ws_h2", "ws_h3", "xhttp_h1", "xhttp_h2", "xhttp_h3")
        }
        if (carrier == "network") return reason in setOf("wifi", "mobile", "ethernet", "other", "none")
        return carrier in setOf("h1", "h2", "h3") &&
            reason in setOf("timeout", "l4", "tls", "http_status", "accept_tag", "open_ok", "h1_cap", "other", "ok", "fallback")
    }

    private fun expire(now: Long) {
        events.removeAll { now - it.time >= ttlMs || it.time > now }
    }

    private fun persist() {
        val destination = file ?: return
        runCatching {
            val temporary = File(destination.parentFile, destination.name + ".tmp")
            temporary.outputStream().bufferedWriter().use { writer ->
                events.forEach { writer.appendLine("${it.id}\t${it.carrier}\t${it.reason}\t${it.time}") }
            }
            if (!temporary.renameTo(destination)) temporary.delete()
        }
    }

    private fun restore() {
        val source = file ?: return
        if (!source.exists()) return
        runCatching {
            if (source.length() > 256 * 1024) {
                source.delete()
                return
            }
            val restored = source.readLines().takeLast(maxEvents.coerceIn(0, 500)).mapNotNull { line ->
                val fields = line.split('\t')
                if (fields.size != 4) return@mapNotNull null
                val time = fields[3].toLongOrNull() ?: return@mapNotNull null
                if (fields[0].length != 36 || !validEvent(fields[1], fields[2])) return@mapNotNull null
                Event(fields[0], fields[1], fields[2], time)
            }
            events.addAll(restored)
        }
    }
}
