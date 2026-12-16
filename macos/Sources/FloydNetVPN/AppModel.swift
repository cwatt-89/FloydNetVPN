import AppKit
import FNVPNCore
import Foundation
import SwiftUI

enum Phase: Equatable {
    case noProfile
    case needsHelper(update: Bool)
    case setup               // first run: sign in to register this Mac
    case idle
    case onFloydNet          // directly on the LAN: VPN not needed
    case connecting(String)  // step description
    case signIn
    case enrolling(Enrollment)
    case connected(Session)
}

@MainActor
final class AppModel: ObservableObject {
    @Published var phase: Phase = .noProfile
    @Published var profile: Profile?
    @Published var tunnel = TunnelStatus.down
    @Published var routeConflict = false
    @Published var message: String?          // last error, shown as a banner
    @Published var busy = false
    /// The current enrolment is part of first-time setup (public registration service).
    private(set) var registering = false

    // Plain @Published + UserDefaults: @AppStorage inside an ObservableObject neither
    // publishes changes nor round-trips reliably through `$model.x` bindings.
    @Published var endpointOverride = UserDefaults.standard.string(forKey: "endpointOverride") ?? "" {
        didSet { UserDefaults.standard.set(endpointOverride, forKey: "endpointOverride") }
    }
    @Published var connectOnFloydNet = false
    @Published var lastUser = UserDefaults.standard.string(forKey: "lastUser") ?? "" {
        didSet { UserDefaults.standard.set(lastUser, forKey: "lastUser") }
    }

    private var poll: Task<Void, Never>?
    private var helperVersion: String?

    var auth: AuthClient? { profile.flatMap { URL(string: $0.authURL) }.map { AuthClient(base: $0) } }
    var isTunnelUp: Bool { tunnel.up }
    var effectiveEndpoint: String {
        let o = endpointOverride.trimmingCharacters(in: .whitespaces)
        return !o.isEmpty && Validate.endpoint(o) ? o : (profile?.endpoint ?? "")
    }

    // MARK: lifecycle

    func start() async {
        profile = ProfileStore.load()
        if let p = profile, lastUser.isEmpty { lastUser = p.owner }
        await refreshHelper()
        if case .idle = phase, let s = try? await Helper.call(.init(.status), timeout: 3).status, s.up {
            // The tunnel survived an app restart: pick the session back up.
            tunnel = s
            await afterTunnelUp()
        }
        startPolling()
    }

    func refreshHelper() async {
        let info = await Helper.info()
        helperVersion = info?.version
        if helperVersion == nil { phase = .needsHelper(update: false); return }
        if helperVersion != FNVPN.helperVersion { phase = .needsHelper(update: true); return }
        guard profile != nil else { phase = .setup; return }
        if info?.devicePublicKey == nil { await moveKeyToHelper() }
        switch phase {
        case .needsHelper, .noProfile, .setup: phase = .idle
        default: break
        }
    }

    /// One-time move of a key waiting in the Keychain (older versions kept it there) into
    /// the root helper. Ad-hoc signed builds can't keep Keychain access across rebuilds,
    /// so after this the app never touches the Keychain again.
    private func moveKeyToHelper() async {
        guard let k = Keychain.load() else { return }
        do {
            let r = try await Helper.call(.init(.setKey, key: k))
            guard r.ok else { throw FNError(r.error ?? "helper refused the key") }
            Keychain.delete()
        } catch {
            message = "Couldn't hand the device key to the helper: \(error.localizedDescription)"
        }
    }

    func importProfile(_ url: URL) {
        do {
            let (p, key) = try ProfileStore.importFile(url)
            profile = p
            lastUser = p.owner
            message = nil
            Task {
                if let key {
                    if await Helper.installedVersion() == FNVPN.helperVersion,
                       let r = try? await Helper.call(.init(.setKey, key: key)), r.ok {
                        Keychain.delete()
                    } else {
                        do { try Keychain.save(key) }   // parked until the helper is installed
                        catch { message = error.localizedDescription }
                    }
                }
                await refreshHelper()
            }
        } catch {
            message = "Couldn't import profile: \(error.localizedDescription)"
        }
    }

    func removeProfile() async {
        await disconnect()
        _ = try? await Helper.call(.init(.clearKey))
        ProfileStore.remove()
        profile = nil
        await refreshHelper()
    }

    func installHelper() async {
        busy = true; defer { busy = false }
        do {
            try await Helper.install()
            message = nil
            await refreshHelper()
        } catch {
            message = error.localizedDescription
        }
    }

    // MARK: connect / disconnect

    func connect() async {
        guard let p = profile else { return }
        message = nil
        busy = true; defer { busy = false }

        phase = .connecting("Checking network")
        let local = LocalNet.networks()
        let gw = LocalNet.defaultGateway()
        let plan = RoutePlan.routes(profile: p, localNetworks: local, localGateway: gw)
        routeConflict = plan.conflict
        if plan.conflict, !connectOnFloydNet, await Task.detached(operation: { LocalNet.reachable(p.dns, port: 88) }).value {
            phase = .onFloydNet
            return
        }
        if plan.routes.isEmpty {
            phase = .idle
            message = "This network overlaps FloydNet's addresses and no FloydNet hosts could be routed."
            return
        }

        phase = .connecting("Starting tunnel")
        let cfg = TunnelConfig(privateKey: nil, address: p.tunnelIP, serverPublicKey: p.serverPublicKey,
                               endpoint: effectiveEndpoint, routes: plan.routes, dnsServer: p.dns,
                               dnsDomains: p.dnsDomains)
        do {
            let r = try await Helper.call(.init(.up, config: cfg), timeout: 30)
            guard r.ok, let s = r.status else { throw FNError(r.error ?? "Helper refused to start the tunnel.") }
            tunnel = s
        } catch {
            phase = .idle
            let host = effectiveEndpoint.split(separator: ":").first.map(String.init) ?? ""
            if error.localizedDescription.contains("nodename nor servname") {
                message = "Can't find the VPN server \(host) in DNS. Its public name isn't set up yet — for now, set Endpoint override in Settings (from inside FloydNet: 192.168.0.160:51820)."
            } else {
                message = "Couldn't start the tunnel: \(error.localizedDescription)"
            }
            return
        }

        phase = .connecting("Reaching FloydNet")
        var handshake = false
        for _ in 0..<30 {
            if let s = try? await Helper.call(.init(.status), timeout: 3).status {
                tunnel = s
                if s.lastHandshake != nil { handshake = true; break }
                if !s.up { break }
            }
            try? await Task.sleep(nanoseconds: 500_000_000)
        }
        guard handshake else {
            _ = try? await Helper.call(.init(.down))
            tunnel = .down
            phase = .idle
            message = "No answer from the VPN server at \(effectiveEndpoint). Check your internet connection, or that FloydNet's router forwards UDP \(effectiveEndpoint.split(separator: ":").last ?? "")."
            return
        }
        await afterTunnelUp()
    }

    private func afterTunnelUp() async {
        phase = .connecting("Checking sign-in")
        do {
            if let s = try await auth?.status() { phase = .connected(s) } else { phase = .signIn }
        } catch {
            phase = .signIn
            message = "Sign-in service didn't answer: \(error.localizedDescription)"
        }
    }

    func signIn(user: String, password: String, code: String) async {
        guard let auth else { return }
        busy = true; defer { busy = false }
        message = nil
        do {
            switch try await auth.login(user: user, password: password, code: code) {
            case .signedIn(let s): lastUser = user; phase = .connected(s)
            case .enroll(let e): lastUser = user; phase = .enrolling(e)
            }
        } catch {
            message = error.localizedDescription
        }
    }

    func finishEnrollment(_ e: Enrollment, code: String) async {
        if registering { await finishRegistration(e, code: code); return }
        guard let auth else { return }
        busy = true; defer { busy = false }
        message = nil
        do {
            phase = .connected(try await auth.enroll(token: e.token, code: code))
        } catch {
            message = error.localizedDescription
        }
    }

    // MARK: first-time setup (self-service registration)

    static var deviceName: String {
        Host.current().localizedName ?? ProcessInfo.processInfo.hostName
    }

    /// Signs in on the public service with a key the helper made (it never leaves the helper);
    /// the server adds this Mac and opens a session, so the tunnel comes up already signed in.
    func registerAs(user: String, password: String, code: String) async {
        guard let cfg = ClientConfig.builtIn else { message = "This build has no server details."; return }
        busy = true; defer { busy = false }
        message = nil
        do {
            let k = try await Helper.call(.init(.genKey))
            guard k.ok, let pub = k.devicePublicKey else { throw FNError(k.error ?? "The helper couldn't make a device key.") }
            let client = RegisterClient(cfg)
            registerClient = client
            let r = try await client.register(user: user, password: password, code: code,
                                              publicKey: pub, deviceName: Self.deviceName)
            lastUser = user
            if let e = r.enrollment { registering = true; phase = .enrolling(e); return }
            try await registered(r)
        } catch {
            message = error.localizedDescription
        }
    }

    private var registerClient: RegisterClient?

    private func finishRegistration(_ e: Enrollment, code: String) async {
        guard let client = registerClient else { return }
        busy = true
        message = nil
        do {
            let r = try await client.enroll(token: e.token, code: code)
            registering = false
            busy = false
            try await registered(r)
        } catch {
            busy = false
            message = error.localizedDescription
        }
    }

    private func registered(_ r: RegisterResult) async throws {
        guard let p = r.profile else { throw FNError("The server didn't send this Mac's settings.") }
        try ProfileStore.save(p)
        profile = p
        busy = false
        await connect()
    }

    func disconnect() async {
        busy = true; defer { busy = false }
        if tunnel.up {
            if case .connected = phase { await auth?.logout() }
            _ = try? await Helper.call(.init(.down))
        }
        tunnel = .down
        routeConflict = false
        if profile != nil, case .needsHelper = phase {} else if profile != nil { phase = .idle }
    }

    // MARK: polling

    private func startPolling() {
        poll?.cancel()
        poll = Task { [weak self] in
            var tick = 0
            while !Task.isCancelled {
                try? await Task.sleep(nanoseconds: 2_000_000_000)
                guard let self else { return }
                tick += 1
                await self.pollOnce(checkSession: tick % 15 == 0)
            }
        }
    }

    private func pollOnce(checkSession: Bool) async {
        switch phase {
        case .connected, .signIn, .enrolling:
            break
        default:
            return
        }
        if let s = try? await Helper.call(.init(.status), timeout: 3).status {
            tunnel = s
            if !s.up {
                phase = .idle
                message = s.error ?? "The tunnel went down."
                return
            }
        }
        if case .connected(let sess) = phase {
            if sess.expires <= Date() || checkSession {
                var ended = false
                do {
                    if let s = try await auth?.status() { phase = .connected(s) } else { ended = true }
                } catch {
                    ended = sess.expires <= Date()  // service unreachable: trust the local clock
                }
                if ended {
                    phase = .signIn
                    message = "Your FloydNet session ended. Sign in again."
                    NSApp.requestUserAttention(.informationalRequest)
                }
            }
        }
    }
}
