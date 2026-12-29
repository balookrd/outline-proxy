package com.outline.proxy

import org.junit.Assert.assertArrayEquals
import org.junit.Assert.assertEquals
import org.junit.Assert.assertNull
import org.junit.Assert.assertTrue
import org.junit.Assert.fail
import org.junit.Test
import java.io.File
import java.net.ServerSocket
import java.util.concurrent.atomic.AtomicInteger
import kotlin.concurrent.thread

class UpdateCheckerTest {

    @Test
    fun `download reports indeterminate progress when length is unknown`() {
        val server = ServerSocket(0)
        val payload = "apk payload".toByteArray()
        val serverThread = thread {
            server.accept().use { socket ->
                val reader = socket.getInputStream().bufferedReader()
                while (true) {
                    val line = reader.readLine() ?: break
                    if (line.isEmpty()) break
                }
                socket.getOutputStream().apply {
                    write("HTTP/1.1 200 OK\r\nConnection: close\r\n\r\n".toByteArray())
                    write(payload)
                    flush()
                }
            }
        }
        val tmp = File.createTempFile("upd-unknown-length-", ".apk")
        try {
            val progresses = mutableListOf<Int>()
            val total = UpdateChecker.downloadResumableToFile(
                url = "http://127.0.0.1:${server.localPort}/app.apk",
                targetFile = tmp,
                onProgress = { progresses.add(it) },
                sleepFn = {},
            )
            assertEquals(payload.size.toLong(), total)
            assertArrayEquals(payload, tmp.readBytes())
            assertEquals(listOf(-1), progresses)
        } finally {
            server.close()
            serverThread.join(2000)
            tmp.delete()
        }
    }

    @Test
    fun `evaluateRelease detects newer CalVer release over legacy 1_9_x`() {
        val release = UpdateChecker.ReleaseMeta(
            tagName = "v26.11.0",
            draft = false,
            body = "### ⭐ Features\n- Unified release",
            assets = listOf(
                UpdateChecker.ReleaseAsset(
                    name = "outline-proxy-26.11.0-arm64-v8a.apk",
                    downloadUrl = "https://example.invalid/outline-proxy-26.11.0-arm64-v8a.apk",
                ),
            ),
        )

        val result = UpdateChecker.evaluateRelease(release, "1.9.1")
        assertTrue(result is UpdateChecker.Result.Available)
        val avail = result as UpdateChecker.Result.Available
        assertEquals("v26.11.0", avail.label)
        assertEquals("outline-proxy-26.11.0-arm64-v8a.apk", avail.assetName)
    }

    @Test
    fun `evaluateRelease compares CalVer minor and patch numerically`() {
        val newerPatch = UpdateChecker.ReleaseMeta(
            tagName = "v26.11.1",
            draft = false,
            body = "",
            assets = listOf(
                UpdateChecker.ReleaseAsset(
                    name = "outline-proxy-26.11.1-arm64-v8a.apk",
                    downloadUrl = "https://example.invalid/apk",
                ),
            ),
        )
        assertTrue(UpdateChecker.evaluateRelease(newerPatch, "26.11.0") is UpdateChecker.Result.Available)
        assertEquals(UpdateChecker.Result.UpToDate, UpdateChecker.evaluateRelease(newerPatch, "26.11.1"))
        assertEquals(UpdateChecker.Result.UpToDate, UpdateChecker.evaluateRelease(newerPatch, "26.12.0"))
        assertEquals(UpdateChecker.Result.UpToDate, UpdateChecker.evaluateRelease(newerPatch, "27.1.0"))
    }

    @Test
    fun `evaluateRelease rejects release without APK or draft`() {
        val noApk = UpdateChecker.ReleaseMeta(
            tagName = "v26.11.0",
            draft = false,
            body = "",
            assets = listOf(UpdateChecker.ReleaseAsset("SHA256SUMS.txt", "https://example.invalid/sums")),
        )
        assertTrue(UpdateChecker.evaluateRelease(noApk, "1.9.1") is UpdateChecker.Result.Failed)

        val draft = noApk.copy(
            draft = true,
            assets = listOf(UpdateChecker.ReleaseAsset("outline-proxy-26.11.0-arm64-v8a.apk", "https://example.invalid/apk")),
        )
        assertTrue(UpdateChecker.evaluateRelease(draft, "1.9.1") is UpdateChecker.Result.Failed)
    }

    @Test
    fun `sanitizeFilename keeps legitimate apk names`() {
        assertEquals(
            "outline-proxy-v1.9.1-arm64-v8a.apk",
            UpdateChecker.sanitizeFilename("outline-proxy-v1.9.1-arm64-v8a.apk"),
        )
    }

    @Test
    fun `sanitizeFilename strips path components and traversal`() {
        assertEquals(
            "update.apk",
            UpdateChecker.sanitizeFilename("../../update.apk"),
        )
        assertEquals(
            "trojan.apk",
            UpdateChecker.sanitizeFilename("subdir/nested\\trojan.apk"),
        )
        assertEquals(
            "evil.apk",
            UpdateChecker.sanitizeFilename("/etc/passwd/../../evil.apk"),
        )
    }

    @Test
    fun `sanitizeFilename falls back to default on non-apk or empty names`() {
        assertEquals("outline-proxy-update.apk", UpdateChecker.sanitizeFilename(""))
        assertEquals("outline-proxy-update.apk", UpdateChecker.sanitizeFilename("../../"))
        assertEquals("outline-proxy-update.apk", UpdateChecker.sanitizeFilename("malicious.so"))
        assertEquals("outline-proxy-update.apk", UpdateChecker.sanitizeFilename(".apk"))
    }

    @Test
    fun `parseContentRange parses valid ranges and rejects invalid`() {
        assertEquals(
            UpdateChecker.ContentRange(100, 199, 500),
            UpdateChecker.parseContentRange("bytes 100-199/500"),
        )
        assertNull(UpdateChecker.parseContentRange(null))
        assertNull(UpdateChecker.parseContentRange("bytes */500"))
        assertNull(UpdateChecker.parseContentRange("bytes 100-199/*"))
        assertNull(UpdateChecker.parseContentRange("bytes 200-100/500"))
        assertNull(UpdateChecker.parseContentRange("bytes 0-500/500"))
    }

    @Test
    fun `expectedDigest parses sha256sum lines`() {
        val sums = """
            aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa  other.apk
            BBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBB *outline-proxy-26.11.0-arm64-v8a.apk
        """.trimIndent()
        assertEquals(
            "bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb",
            UpdateChecker.expectedDigest(sums, "outline-proxy-26.11.0-arm64-v8a.apk"),
        )
        assertNull(UpdateChecker.expectedDigest(sums, "missing.apk"))
    }

    @Test
    fun `downloadResumableToFile resumes across premature EOFs via Range`() {
        val payload = ByteArray(256 * 1024) { (it % 251).toByte() }
        val server = ServerSocket(0)
        val requests = AtomicInteger(0)
        val serverThread = thread {
            try {
                while (!server.isClosed) {
                    val sock = try { server.accept() } catch (_: Exception) { break }
                    sock.use {
                        val reader = it.getInputStream().bufferedReader()
                        var rangeStart = 0
                        while (true) {
                            val line = reader.readLine() ?: break
                            if (line.isEmpty()) break
                            if (line.startsWith("Range:", ignoreCase = true)) {
                                rangeStart = line.substringAfter("bytes=").substringBefore("-").toInt()
                            }
                        }
                        val attempt = requests.incrementAndGet()
                        val out = it.getOutputStream()
                        when (attempt) {
                            1 -> {
                                // Send 200 OK with full Content-Length but cut off after 80 KiB
                                val headers = "HTTP/1.1 200 OK\r\nContent-Length: ${payload.size}\r\nConnection: close\r\n\r\n"
                                out.write(headers.toByteArray())
                                out.write(payload, 0, 80 * 1024)
                                out.flush()
                            }
                            2 -> {
                                assertEquals(80 * 1024, rangeStart)
                                val end = 170 * 1024 - 1
                                val headers = "HTTP/1.1 206 Partial Content\r\nContent-Range: bytes $rangeStart-$end/${payload.size}\r\nContent-Length: ${end - rangeStart + 1}\r\nConnection: close\r\n\r\n"
                                out.write(headers.toByteArray())
                                // Cut off early at 60 KiB of the remaining chunk
                                out.write(payload, rangeStart, 60 * 1024)
                                out.flush()
                            }
                            else -> {
                                assertEquals(140 * 1024, rangeStart)
                                val rem = payload.size - rangeStart
                                val headers = "HTTP/1.1 206 Partial Content\r\nContent-Range: bytes $rangeStart-${payload.size - 1}/${payload.size}\r\nContent-Length: $rem\r\nConnection: close\r\n\r\n"
                                out.write(headers.toByteArray())
                                out.write(payload, rangeStart, rem)
                                out.flush()
                            }
                        }
                    }
                }
            } finally {
                runCatching { server.close() }
            }
        }

        val tmp = File.createTempFile("upd-resume-", ".apk")
        try {
            val progresses = mutableListOf<Int>()
            val total = UpdateChecker.downloadResumableToFile(
                url = "http://127.0.0.1:${server.localPort}/app.apk",
                targetFile = tmp,
                onProgress = { progresses.add(it) },
                sleepFn = {},
            )
            assertEquals(payload.size.toLong(), total)
            assertArrayEquals(payload, tmp.readBytes())
            assertEquals(100, progresses.last())
            assertEquals(3, requests.get())
        } finally {
            runCatching { server.close() }
            serverThread.join(2000)
            tmp.delete()
        }
    }

    @Test
    fun `downloadResumableToFile handles 200 OK fallback without duplicating bytes`() {
        val payload = ByteArray(100 * 1024) { (it % 199).toByte() }
        val server = ServerSocket(0)
        val requests = AtomicInteger(0)
        val serverThread = thread {
            try {
                while (!server.isClosed) {
                    val sock = try { server.accept() } catch (_: Exception) { break }
                    sock.use {
                        val reader = it.getInputStream().bufferedReader()
                        while (true) {
                            val line = reader.readLine() ?: break
                            if (line.isEmpty()) break
                        }
                        val out = it.getOutputStream()
                        if (requests.incrementAndGet() == 1) {
                            out.write("HTTP/1.1 200 OK\r\nContent-Length: ${payload.size}\r\nConnection: close\r\n\r\n".toByteArray())
                            out.write(payload, 0, 32 * 1024)
                            out.flush()
                        } else {
                            // Server ignores Range and sends full 200 OK
                            out.write("HTTP/1.1 200 OK\r\nContent-Length: ${payload.size}\r\nConnection: close\r\n\r\n".toByteArray())
                            out.write(payload)
                            out.flush()
                        }
                    }
                }
            } finally {
                runCatching { server.close() }
            }
        }

        val tmp = File.createTempFile("upd-200-", ".apk")
        try {
            val total = UpdateChecker.downloadResumableToFile(
                url = "http://127.0.0.1:${server.localPort}/app.apk",
                targetFile = tmp,
                sleepFn = {},
            )
            assertEquals(payload.size.toLong(), total)
            assertArrayEquals(payload, tmp.readBytes())
            assertEquals(2, requests.get())
        } finally {
            runCatching { server.close() }
            serverThread.join(2000)
            tmp.delete()
        }
    }

    @Test
    fun `downloadResumableToFile fails immediately on 404 and stalls after maxConsecutiveStalls`() {
        val server404 = ServerSocket(0)
        val reqs404 = AtomicInteger(0)
        val thread404 = thread {
            try {
                while (!server404.isClosed) {
                    val sock = try { server404.accept() } catch (_: Exception) { break }
                    sock.use {
                        reqs404.incrementAndGet()
                        it.getOutputStream().write("HTTP/1.1 404 Not Found\r\nContent-Length: 0\r\nConnection: close\r\n\r\n".toByteArray())
                    }
                }
            } finally {
                runCatching { server404.close() }
            }
        }
        val tmp1 = File.createTempFile("upd-404-", ".apk")
        try {
            try {
                UpdateChecker.downloadResumableToFile(
                    url = "http://127.0.0.1:${server404.localPort}/missing.apk",
                    targetFile = tmp1,
                    sleepFn = {},
                )
                fail("expected HTTP 404 failure")
            } catch (e: IllegalStateException) {
                assertTrue(e.message!!.contains("404"))
                assertEquals(1, reqs404.get())
            }
        } finally {
            runCatching { server404.close() }
            thread404.join(2000)
            tmp1.delete()
        }

        val server503 = ServerSocket(0)
        val reqs503 = AtomicInteger(0)
        val thread503 = thread {
            try {
                while (!server503.isClosed) {
                    val sock = try { server503.accept() } catch (_: Exception) { break }
                    sock.use {
                        reqs503.incrementAndGet()
                        it.getOutputStream().write("HTTP/1.1 503 Service Unavailable\r\nContent-Length: 0\r\nConnection: close\r\n\r\n".toByteArray())
                    }
                }
            } finally {
                runCatching { server503.close() }
            }
        }
        val tmp2 = File.createTempFile("upd-503-", ".apk")
        try {
            try {
                UpdateChecker.downloadResumableToFile(
                    url = "http://127.0.0.1:${server503.localPort}/down.apk",
                    targetFile = tmp2,
                    maxConsecutiveStalls = 3,
                    sleepFn = {},
                )
                fail("expected stall failure")
            } catch (e: IllegalStateException) {
                assertTrue(e.message!!.contains("stalled"))
                assertEquals(3, reqs503.get())
            }
        } finally {
            runCatching { server503.close() }
            thread503.join(2000)
            tmp2.delete()
        }
    }

    @Test
    fun `downloadResumableToFile sends strong ETag in If-Range on resume`() {
        val payload = ByteArray(100 * 1024) { (it % 233).toByte() }
        val server = ServerSocket(0)
        val requests = AtomicInteger(0)
        val seenIfRange = mutableListOf<String?>()
        val serverThread = thread {
            try {
                while (!server.isClosed) {
                    val sock = try { server.accept() } catch (_: Exception) { break }
                    sock.use {
                        val reader = it.getInputStream().bufferedReader()
                        var ifRange: String? = null
                        while (true) {
                            val line = reader.readLine() ?: break
                            if (line.isEmpty()) break
                            if (line.lowercase().startsWith("if-range:")) {
                                ifRange = line.substringAfter(":").trim()
                            }
                        }
                        seenIfRange.add(ifRange)
                        val out = it.getOutputStream()
                        if (requests.incrementAndGet() == 1) {
                            out.write("HTTP/1.1 200 OK\r\nContent-Length: ${payload.size}\r\nETag: \"abc123\"\r\nConnection: close\r\n\r\n".toByteArray())
                            out.write(payload, 0, 32 * 1024)
                            out.flush()
                        } else {
                            out.write("HTTP/1.1 206 Partial Content\r\nContent-Range: bytes ${32 * 1024}-${payload.size - 1}/${payload.size}\r\nContent-Length: ${payload.size - 32 * 1024}\r\nETag: \"abc123\"\r\nConnection: close\r\n\r\n".toByteArray())
                            out.write(payload, 32 * 1024, payload.size - 32 * 1024)
                            out.flush()
                        }
                    }
                }
            } finally {
                runCatching { server.close() }
            }
        }

        val tmp = File.createTempFile("upd-etag-", ".apk")
        try {
            val total = UpdateChecker.downloadResumableToFile(
                url = "http://127.0.0.1:${server.localPort}/app.apk",
                targetFile = tmp,
                sleepFn = {},
            )
            assertEquals(payload.size.toLong(), total)
            assertArrayEquals(payload, tmp.readBytes())
            assertEquals(listOf(null, "\"abc123\""), seenIfRange)
        } finally {
            runCatching { server.close() }
            serverThread.join(2000)
            tmp.delete()
        }
    }

    @Test
    fun `downloadResumableToFile resets partial on ETag mismatch in 206, respects Locale ROOT, and checks interruption`() {
        val payload1 = ByteArray(80 * 1024) { 0x11 }
        val payload2 = ByteArray(80 * 1024) { 0x22 }
        val server = ServerSocket(0)
        val requests = AtomicInteger(0)
        val serverThread = thread {
            try {
                while (!server.isClosed) {
                    val sock = try { server.accept() } catch (_: Exception) { break }
                    sock.use {
                        val reader = it.getInputStream().bufferedReader()
                        while (true) {
                            val line = reader.readLine() ?: break
                            if (line.isEmpty()) break
                        }
                        val out = it.getOutputStream()
                        when (requests.incrementAndGet()) {
                            1 -> {
                                out.write("HTTP/1.1 200 OK\r\nContent-Length: ${payload1.size}\r\nETag: \"v1\"\r\nConnection: close\r\n\r\n".toByteArray())
                                out.write(payload1, 0, 32 * 1024)
                                out.flush()
                            }
                            2 -> {
                                out.write("HTTP/1.1 206 Partial Content\r\nContent-Range: bytes ${32 * 1024}-${payload2.size - 1}/${payload2.size}\r\nContent-Length: ${payload2.size - 32 * 1024}\r\nETag: \"v2\"\r\nConnection: close\r\n\r\n".toByteArray())
                                out.write(payload2, 32 * 1024, payload2.size - 32 * 1024)
                                out.flush()
                            }
                            else -> {
                                out.write("HTTP/1.1 200 OK\r\nContent-Length: ${payload2.size}\r\nETag: \"v2\"\r\nConnection: close\r\n\r\n".toByteArray())
                                out.write(payload2)
                                out.flush()
                            }
                        }
                    }
                }
            } finally {
                runCatching { server.close() }
            }
        }

        val tmp = File.createTempFile("upd-etag-mismatch-", ".apk")
        try {
            val total = UpdateChecker.downloadResumableToFile(
                url = "http://127.0.0.1:${server.localPort}/app.apk",
                targetFile = tmp,
                sleepFn = {},
            )
            assertEquals(payload2.size.toLong(), total)
            assertArrayEquals(payload2, tmp.readBytes())
        } finally {
            runCatching { server.close() }
            serverThread.join(2000)
            tmp.delete()
        }

        // Locale independence for sha256Hex / expectedDigest (Turkish & Arabic locales)
        val prevLocale = java.util.Locale.getDefault()
        try {
            java.util.Locale.setDefault(java.util.Locale("tr", "TR"))
            val upperHex = "0123456789ABCDEF".repeat(4)
            assertEquals(
                upperHex.lowercase(java.util.Locale.ROOT),
                UpdateChecker.expectedDigest("$upperHex  outline-proxy-v1.apk\n", "outline-proxy-v1.apk"),
            )
            java.util.Locale.setDefault(java.util.Locale("ar", "EG"))
            val f = File.createTempFile("sha-", ".bin")
            try {
                f.writeBytes(byteArrayOf(1, 2, 3))
                val hex = UpdateChecker.sha256Hex(f)
                assertTrue("sha256Hex must produce ASCII hex under ar_EG: $hex", hex.all { it in '0'..'9' || it in 'a'..'f' })
            } finally {
                f.delete()
            }
        } finally {
            java.util.Locale.setDefault(prevLocale)
        }

        // Interruption fast-fail
        val tmpInt = File.createTempFile("upd-int-", ".apk")
        try {
            Thread.currentThread().interrupt()
            try {
                UpdateChecker.downloadResumableToFile(
                    url = "http://127.0.0.1:1/unreachable.apk",
                    targetFile = tmpInt,
                    sleepFn = {},
                )
                fail("expected InterruptedException when thread is interrupted")
            } catch (_: InterruptedException) {
                // expected
            }
        } finally {
            Thread.interrupted()
            tmpInt.delete()
        }
    }
}
