import Darwin
import Foundation

func assertEq<T: Equatable>(_ actual: T, _ expected: T, _ msg: String) {
    if actual != expected {
        fputs("FAIL: \(msg) — expected [\(expected)], got [\(actual)]\n", stderr)
        exit(1)
    }
}

func assertTrue(_ condition: Bool, _ msg: String) {
    if !condition {
        fputs("FAIL: \(msg)\n", stderr)
        exit(1)
    }
}

final class MiniHttpServer: @unchecked Sendable {
    private let listenFd: Int32
    let port: UInt16
    private let lock = NSLock()
    private var stopped = false
    private var requestCount = 0

    init(handler: @escaping @Sendable (Int32, Int, String) -> Void) {
        let fd = socket(AF_INET, SOCK_STREAM, 0)
        assertTrue(fd >= 0, "socket() failed")
        listenFd = fd

        var yes: Int32 = 1
        setsockopt(fd, SOL_SOCKET, SO_REUSEADDR, &yes, socklen_t(MemoryLayout<Int32>.size))

        var addr = sockaddr_in()
        addr.sin_len = UInt8(MemoryLayout<sockaddr_in>.size)
        addr.sin_family = sa_family_t(AF_INET)
        addr.sin_port = 0
        addr.sin_addr = in_addr(s_addr: inet_addr("127.0.0.1"))

        let bindRes = withUnsafePointer(to: &addr) { ptr in
            ptr.withMemoryRebound(to: sockaddr.self, capacity: 1) { sa in
                Darwin.bind(fd, sa, socklen_t(MemoryLayout<sockaddr_in>.size))
            }
        }
        assertEq(bindRes, 0, "bind() failed")
        assertEq(listen(fd, 16), 0, "listen() failed")

        var boundAddr = sockaddr_in()
        var len = socklen_t(MemoryLayout<sockaddr_in>.size)
        _ = withUnsafeMutablePointer(to: &boundAddr) { ptr in
            ptr.withMemoryRebound(to: sockaddr.self, capacity: 1) { sa in
                getsockname(fd, sa, &len)
            }
        }
        port = UInt16(bigEndian: boundAddr.sin_port)

        DispatchQueue.global().async { [weak self] in
            guard let self else { return }
            while true {
                self.lock.lock()
                let isStopped = self.stopped
                self.lock.unlock()
                if isStopped { break }

                let clientFd = accept(self.listenFd, nil, nil)
                if clientFd < 0 { break }

                self.lock.lock()
                self.requestCount += 1
                let reqNum = self.requestCount
                self.lock.unlock()

                var buf = [UInt8](repeating: 0, count: 8192)
                let n = recv(clientFd, &buf, buf.count, 0)
                let reqStr = n > 0 ? (String(bytes: buf[0..<n], encoding: .utf8) ?? "") : ""
                handler(clientFd, reqNum, reqStr)
                close(clientFd)
            }
        }
    }

    var totalRequests: Int {
        lock.lock()
        defer { lock.unlock() }
        return requestCount
    }

    func stop() {
        lock.lock()
        stopped = true
        lock.unlock()
        close(listenFd)
    }
}

func sendAll(_ fd: Int32, _ data: Data) {
    data.withUnsafeBytes { raw in
        guard let base = raw.baseAddress else { return }
        var sent = 0
        while sent < data.count {
            let n = send(fd, base.advanced(by: sent), data.count - sent, 0)
            if n <= 0 { break }
            sent += n
        }
    }
}

func parseRangeStart(_ request: String) -> Int? {
    for line in request.components(separatedBy: "\r\n") {
        if line.lowercased().hasPrefix("range:") {
            let val = line.dropFirst(6).trimmingCharacters(in: .whitespaces)
            if val.hasPrefix("bytes="), let dash = val.firstIndex(of: "-") {
                return Int(val[val.index(val.startIndex, offsetBy: 6)..<dash])
            }
        }
    }
    return nil
}

@main
enum VerifyUpdateDownload {
    static func main() async throws {
        print("-> Testing parseContentRange...")
        let cr = UpdateInstaller.parseContentRange("bytes 100-199/500")
        assertTrue(cr?.start == 100 && cr?.end == 199 && cr?.total == 500, "valid Content-Range")
        assertTrue(UpdateInstaller.parseContentRange("bytes */500") == nil, "unsatisfied range")
        assertTrue(UpdateInstaller.parseContentRange("bytes 0-500/500") == nil, "end == total invalid")
        print("   [OK] parseContentRange passed")

        print("-> Testing resumable Range download...")
        let payload = Data((0..<(256 * 1024)).map { UInt8($0 % 251) })
        let rangeLock = NSLock()
        var saw80k = false
        var saw140k = false
        let server1 = MiniHttpServer { fd, _, req in
            let rangeStart = parseRangeStart(req)
            if rangeStart == nil {
                let hdr = "HTTP/1.1 200 OK\r\nContent-Length: \(payload.count)\r\nConnection: close\r\n\r\n"
                sendAll(fd, Data(hdr.utf8))
                sendAll(fd, payload.prefix(80 * 1024))
            } else if rangeStart == 80 * 1024 {
                rangeLock.lock()
                saw80k = true
                rangeLock.unlock()
                let start = 80 * 1024
                let end = 170 * 1024 - 1
                let hdr = "HTTP/1.1 206 Partial Content\r\nContent-Range: bytes \(start)-\(end)/\(payload.count)\r\nContent-Length: \(end - start + 1)\r\nConnection: close\r\n\r\n"
                sendAll(fd, Data(hdr.utf8))
                sendAll(fd, payload.subdata(in: start..<(start + 60 * 1024)))
            } else if rangeStart == 140 * 1024 {
                rangeLock.lock()
                saw140k = true
                rangeLock.unlock()
                let start = 140 * 1024
                let rem = payload.count - start
                let hdr = "HTTP/1.1 206 Partial Content\r\nContent-Range: bytes \(start)-\(payload.count - 1)/\(payload.count)\r\nContent-Length: \(rem)\r\nConnection: close\r\n\r\n"
                sendAll(fd, Data(hdr.utf8))
                sendAll(fd, payload.subdata(in: start..<payload.count))
            } else {
                assertTrue(false, "unexpected rangeStart: \(String(describing: rangeStart))")
            }
        }
        defer { server1.stop() }

        let dmg1 = try await UpdateInstaller.downloadFile(
            URL(string: "http://127.0.0.1:\(server1.port)/test.dmg")!,
            sleepNanoseconds: { _ in },
            onProgress: { _ in }
        )
        let downloaded1 = try Data(contentsOf: dmg1)
        try? FileManager.default.removeItem(at: dmg1)
        assertEq(downloaded1, payload, "resumed payload must match byte-for-byte")
        assertTrue(saw80k, "expected Range: bytes=81920- request")
        assertTrue(saw140k, "expected Range: bytes=143360- request")
        assertTrue(server1.totalRequests >= 3, "expected at least 3 HTTP attempts")
        print("   [OK] Resumable Range download passed")

        print("-> Testing 200 OK fallback...")
        let payload2 = Data((0..<(100 * 1024)).map { UInt8($0 % 199) })
        let server2 = MiniHttpServer { fd, attempt, _ in
            if attempt == 1 {
                let hdr = "HTTP/1.1 200 OK\r\nContent-Length: \(payload2.count)\r\nConnection: close\r\n\r\n"
                sendAll(fd, Data(hdr.utf8))
                sendAll(fd, payload2.prefix(32 * 1024))
            } else {
                let hdr = "HTTP/1.1 200 OK\r\nContent-Length: \(payload2.count)\r\nConnection: close\r\n\r\n"
                sendAll(fd, Data(hdr.utf8))
                sendAll(fd, payload2)
            }
        }
        defer { server2.stop() }

        let dmg2 = try await UpdateInstaller.downloadFile(
            URL(string: "http://127.0.0.1:\(server2.port)/fallback.dmg")!,
            sleepNanoseconds: { _ in },
            onProgress: { _ in }
        )
        let downloaded2 = try Data(contentsOf: dmg2)
        try? FileManager.default.removeItem(at: dmg2)
        assertEq(downloaded2, payload2, "200 OK fallback must not duplicate bytes")
        assertTrue(server2.totalRequests >= 2, "expected at least 2 attempts")
        print("   [OK] 200 OK fallback passed")

        print("-> Testing 404 fail-fast...")
        let server3 = MiniHttpServer { fd, _, _ in
            let hdr = "HTTP/1.1 404 Not Found\r\nContent-Length: 0\r\nConnection: close\r\n\r\n"
            sendAll(fd, Data(hdr.utf8))
        }
        defer { server3.stop() }

        var failed404 = false
        do {
            _ = try await UpdateInstaller.downloadFile(
                URL(string: "http://127.0.0.1:\(server3.port)/missing.dmg")!,
                sleepNanoseconds: { _ in },
                onProgress: { _ in }
            )
        } catch {
            failed404 = true
        }
        assertTrue(failed404, "404 must fail")
        assertEq(server3.totalRequests, 1, "404 must not retry")
        print("   [OK] 404 fail-fast passed")

        print("-> Testing UpdateChecker.expectedDigest...")
        let validHex = String(repeating: "a", count: 64)
        let checksums = """
        # \(validHex)  OutlineProxy-v1.0-macOS-Universal.dmg
        zzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzz  OutlineProxy-v1.0-macOS-Universal.dmg
        \(validHex)\t*./dist/outlineproxy-v1.0-macos-universal.dmg
        """
        assertEq(
            UpdateChecker.expectedDigest(in: checksums, for: "OutlineProxy-v1.0-macOS-Universal.dmg"),
            validHex,
            "expectedDigest must ignore # comments and non-hex hashes, accept tabs and ./dist/ basename"
        )
        let badOnly = "not-a-hex-digest  OutlineProxy-v1.0-macOS-Universal.dmg\n"
        assertTrue(
            UpdateChecker.expectedDigest(in: badOnly, for: "OutlineProxy-v1.0-macOS-Universal.dmg") == nil,
            "expectedDigest must reject non-64-hex digests"
        )
        print("   [OK] UpdateChecker.expectedDigest passed")

        print("-> Testing UpdateInstaller 200 OK & duplicate response guards...")
        let installerSrc = try String(
            contentsOfFile: "macos/Sources/OutlineProxy/Core/Services/UpdateInstaller.swift",
            encoding: .utf8
        )
        assertTrue(
            installerSrc.contains("resetFromZero: self.resetFromZero"),
            "hasReceivedResponse guard must preserve resetFromZero: self.resetFromZero"
        )
        assertTrue(
            !installerSrc.contains("if currentOffset > 0 {\n                    try handle.truncate(atOffset: 0)"),
            "case 200 must truncate(atOffset: 0) unconditionally before checking currentOffset > 0"
        )
        print("   [OK] UpdateInstaller guards passed")
    }
}
