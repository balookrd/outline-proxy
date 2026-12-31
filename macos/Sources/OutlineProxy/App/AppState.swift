import Foundation
import AppKit

/// High-level application state and action coordinator.
@MainActor
public final class AppState: ObservableObject {
    public static let shared = AppState()

    public enum ConnectionStatus: Equatable {
        case disconnected
        case connecting
        case connected(serverName: String)
        case disconnecting
        case error(String)
    }

    @Published public private(set) var status: ConnectionStatus = .disconnected
    @Published public private(set) var mode: ProxyMode = .socks5
    @Published public private(set) var tcpOnly: Bool = false
    @Published public private(set) var currentLogs: [String] = []
    @Published public private(set) var splitHealth: SplitHealthStatus?
    private var subscriptionRefreshTask: Task<Void, Never>?

    private init() {
        // Load saved proxy mode preference
        if let savedModeStr = UserDefaults.standard.string(forKey: "OutlineProxy.Mode"),
           let savedMode = ProxyMode(rawValue: savedModeStr) {
            self.mode = savedMode
        }

        // Load saved tcpOnly preference
        self.tcpOnly = UserDefaults.standard.bool(forKey: "OutlineProxy.TcpOnly")

        // Monitor process controller callbacks
        ProcessController.shared.onStateChanged = { [weak self] state in
            Task { @MainActor [weak self] in
                guard let self = self else { return }
                switch state {
                case .stopped:
                    self.splitHealth = nil
                    if case .disconnecting = self.status {
                        self.status = .disconnected
                    } else if case .connected = self.status {
                        // Unexpected exit
                        Task.detached(priority: .utility) {
                            SystemProxyManager.shared.disableProxy()
                        }
                        self.status = .disconnected
                    }
                case .starting:
                    self.splitHealth = nil
                    self.status = .connecting
                case .running:
                    let name = ProfileStore.shared.activeProfile?.displayName ?? "Сервер"
                    self.status = .connected(serverName: name)
                case .stopping:
                    self.status = .disconnecting
                case .error(let msg):
                    self.splitHealth = nil
                    Task.detached(priority: .utility) {
                        SystemProxyManager.shared.disableProxy()
                    }
                    self.status = .error(msg)
                }
                NotificationCenter.default.post(name: NSNotification.Name("AppStateUpdated"), object: nil)
            }
        }

        // Clean up any stale system proxy on launch in background
        Task.detached(priority: .utility) {
            SystemProxyManager.shared.cleanupStaleSettings()
        }

        ProcessController.shared.onLogLine = { [weak self] line in
            guard let parsed = SplitHealthStatus.parse(fromLogLine: line) else { return }
            Task { @MainActor [weak self] in
                guard let self = self, self.splitHealth != parsed else { return }
                self.splitHealth = parsed
                NotificationCenter.default.post(name: NSNotification.Name("AppStateUpdated"), object: nil)
            }
        }
    }

    public var isConnected: Bool {
        if case .connected = status { return true }
        return false
    }

    public func setMode(_ newMode: ProxyMode) {
        guard mode != newMode else { return }
        let wasConnected = isConnected
        if wasConnected {
            disconnect()
        }

        mode = newMode
        UserDefaults.standard.set(newMode.rawValue, forKey: "OutlineProxy.Mode")
        NotificationCenter.default.post(name: NSNotification.Name("AppStateUpdated"), object: nil)

        if wasConnected {
            DispatchQueue.main.asyncAfter(deadline: .now() + 0.6) { [weak self] in
                self?.connect()
            }
        }
    }

    public func setTcpOnly(_ enabled: Bool) {
        guard tcpOnly != enabled else { return }
        let wasConnected = isConnected
        if wasConnected {
            disconnect()
        }

        tcpOnly = enabled
        UserDefaults.standard.set(enabled, forKey: "OutlineProxy.TcpOnly")
        NotificationCenter.default.post(name: NSNotification.Name("AppStateUpdated"), object: nil)

        if wasConnected {
            DispatchQueue.main.asyncAfter(deadline: .now() + 0.6) { [weak self] in
                self?.connect()
            }
        }
    }

    public func toggleConnection() {
        if isConnected {
            disconnect()
        } else {
            connect()
        }
    }

    public func connect() {
        guard let profile = ProfileStore.shared.activeProfile else {
            status = .error("Нет активного профиля. Добавьте сервер в настройках.")
            return
        }

        status = .connecting
        NotificationCenter.default.post(name: NSNotification.Name("AppStateUpdated"), object: nil)

        let targetMode = self.mode
        let forceTcp = self.tcpOnly

        Task.detached(priority: .userInitiated) {
            var currentProfile = profile

            // 1. Fetch or auto-refresh subscription if cache is empty, stale (per profile-update-interval), or contains removed type=ws
            let hasCachedToml = !currentProfile.cachedToml.trimmingCharacters(in: .whitespacesAndNewlines).isEmpty
            if currentProfile.isSubscription && SubscriptionFetcher.needsAutoRefresh(currentProfile) {
                do {
                    currentProfile = try await SubscriptionFetcher.updateSubscription(currentProfile)
                } catch {
                    if !hasCachedToml {
                        await MainActor.run {
                            AppState.shared.status = .error("Ошибка загрузки подписки: \(error.localizedDescription)")
                            NotificationCenter.default.post(name: NSNotification.Name("AppStateUpdated"), object: nil)
                        }
                        return
                    }
                    await MainActor.run {
                        AppState.shared.currentLogs.append("[WARN] Не удалось обновить подписку, используется кэш: \(error.localizedDescription)")
                    }
                }
            }

            // 2. Generate config adapted for current mode and tcpOnly setting
            let toml = ConfigGenerator.generateConfig(
                for: currentProfile,
                mode: targetMode,
                socksPort: 1080,
                forceTcpOnly: forceTcp
            )

            // 3. Start process and apply proxy
            do {
                switch targetMode {
                case .socks5:
                    try ProcessController.shared.start(withConfigToml: toml, mode: .socks5)
                    SystemProxyManager.shared.enableProxy(port: 1080)
                case .tun:
                    SystemProxyManager.shared.disableProxy()
                    try ProcessController.shared.start(withConfigToml: toml, mode: .tun, serverHost: currentProfile.serverHost)
                }

                let serverName = currentProfile.displayName
                await MainActor.run {
                    AppState.shared.status = .connected(serverName: serverName)
                    NotificationCenter.default.post(name: NSNotification.Name("AppStateUpdated"), object: nil)
                }
            } catch {
                SystemProxyManager.shared.disableProxy()
                await MainActor.run {
                    AppState.shared.status = .error(error.localizedDescription)
                    NotificationCenter.default.post(name: NSNotification.Name("AppStateUpdated"), object: nil)
                }
            }
        }
    }

    public func disconnect() {
        status = .disconnecting
        NotificationCenter.default.post(name: NSNotification.Name("AppStateUpdated"), object: nil)

        Task.detached(priority: .userInitiated) {
            SystemProxyManager.shared.disableProxy()
            ProcessController.shared.stop()
            await MainActor.run {
                AppState.shared.status = .disconnected
                NotificationCenter.default.post(name: NSNotification.Name("AppStateUpdated"), object: nil)
            }
        }
    }

    public func switchProfile(to id: String) {
        ProfileStore.shared.selectProfile(id: id)
        if isConnected {
            disconnect()
            DispatchQueue.main.asyncAfter(deadline: .now() + 0.6) { [weak self] in
                self?.connect()
            }
        }
    }

    public func startSubscriptionAutoRefresh() {
        subscriptionRefreshTask?.cancel()
        subscriptionRefreshTask = Task.detached(priority: .utility) {
            while !Task.isCancelled {
                let profiles = ProfileStore.shared.profiles
                var updatedAny = false
                for profile in profiles where SubscriptionFetcher.needsAutoRefresh(profile) {
                    if (try? await SubscriptionFetcher.updateSubscription(profile)) != nil {
                        updatedAny = true
                    }
                }
                if updatedAny {
                    await MainActor.run {
                        NotificationCenter.default.post(name: NSNotification.Name("AppStateUpdated"), object: nil)
                    }
                }
                try? await Task.sleep(nanoseconds: 900 * 1_000_000_000)
            }
        }
    }

    public func cleanupOnExit() {
        subscriptionRefreshTask?.cancel()
        subscriptionRefreshTask = nil
        SystemProxyManager.shared.disableProxy()
        ProcessController.shared.stopSync(timeout: 2.0)
    }
}
