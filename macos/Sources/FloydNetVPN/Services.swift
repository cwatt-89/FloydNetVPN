import Darwin
import FNVPNCore
import CryptoKit
import Foundation
import Security

// MARK: - Keychain (device private key)

enum Keychain {
    static let service = "com.carterwatt.FloydNetVPN"
    static let account = "device-key"

    static func save(_ secret: String) throws {
        let base: [String: Any] = [kSecClass as String: kSecClassGenericPassword,
                                   kSecAttrService as String: service, kSecAttrAccount as String: account]
        SecItemDelete(base as CFDictionary)
        var add = base
        add[kSecValueData as String] = Data(secret.utf8)
        add[kSecAttrAccessible as String] = kSecAttrAccessibleWhenUnlockedThisDeviceOnly
        add[kSecAttrLabel as String] = "FloydNet VPN device key"
        let st = SecItemAdd(add as CFDictionary, nil)
        guard st == errSecSuccess else { throw FNError("Keychain save failed (\(st)).") }
    }

    static func load() -> String? {
        let q: [String: Any] = [kSecClass as String: kSecClassGenericPassword,
                                kSecAttrService as String: service, kSecAttrAccount as String: account,
                                kSecReturnData as String: true, kSecMatchLimit as String: kSecMatchLimitOne]
        var out: CFTypeRef?
        guard SecItemCopyMatching(q as CFDictionary, &out) == errSecSuccess, let d = out as? Data else { return nil }
        return String(data: d, encoding: .utf8)
    }

    static func delete() {
        SecItemDelete([kSecClass as String: kSecClassGenericPassword,
                       kSecAttrService as String: service, kSecAttrAccount as String: account] as CFDictionary)
    }
}

// MARK: - Profile storage

enum ProfileStore {
    static var dir: URL {
        if let d = ProcessInfo.processInfo.environment["FNVPN_DATA_DIR"] { return URL(fileURLWithPath: d) }
        return FileManager.default.urls(for: .applicationSupportDirectory, in: .userDomainMask)[0]
            .appendingPathComponent("FloydNetVPN")
    }
    static var file: URL { dir.appendingPathComponent("profile.json") }

    static func load() -> Profile? {
        guard let d = try? Data(contentsOf: file) else { return nil }
        return try? Profile.parse(d)
    }

    /// Imports a .fnvpn file. Returns the profile (without its key) and the device key, if
    /// the file had one: the caller hands that to the root helper. If the helper isn't
    /// installed yet, the key waits in the Keychain until it is.
    static func importFile(_ url: URL) throws -> (Profile, String?) {
        let data = try Data(contentsOf: url)
        var p = try Profile.parse(data)
        let key = p.privateKey
        p.privateKey = nil
        try FileManager.default.createDirectory(at: dir, withIntermediateDirectories: true)
        let enc = JSONEncoder(); enc.outputFormatting = [.prettyPrinted, .sortedKeys]
        try enc.encode(p).write(to: file, options: [.atomic, .completeFileProtection])
        return (p, key)
    }

    static func save(_ profile: Profile) throws {
        var p = profile
        p.privateKey = nil
        try FileManager.default.createDirectory(at: dir, withIntermediateDirectories: true)
        let enc = JSONEncoder(); enc.outputFormatting = [.prettyPrinted, .sortedKeys]
        try enc.encode(p).write(to: file, options: [.atomic, .completeFileProtection])
    }

    static func remove() {
        try? FileManager.default.removeItem(at: file)
        Keychain.delete()
    }
}

// MARK: - Self-service registration (public HTTPS, pinned certificate)

extension ClientConfig {
    /// clients/server.json from the app bundle.
    static let builtIn: ClientConfig? = Bundle.main.url(forResource: "server", withExtension: "json")
        .flatMap { try? Data(contentsOf: $0) }.flatMap { try? ClientConfig.parse($0) }
}

/// Trusts exactly one certificate, by SHA-256 of its DER bytes; no CA, no host-name check.
final class PinnedTrust: NSObject, URLSessionDelegate {
    let pin: Data
    private(set) var mismatch = false
    init(pin: Data) { self.pin = pin }

    func urlSession(_ session: URLSession, didReceive challenge: URLAuthenticationChallenge,
                    completionHandler: @escaping (URLSession.AuthChallengeDisposition, URLCredential?) -> Void) {
        guard challenge.protectionSpace.authenticationMethod == NSURLAuthenticationMethodServerTrust,
              let trust = challenge.protectionSpace.serverTrust,
              let leaf = (SecTrustCopyCertificateChain(trust) as? [SecCertificate])?.first
        else { completionHandler(.cancelAuthenticationChallenge, nil); return }
        let der = SecCertificateCopyData(leaf) as Data
        if Data(SHA256.hash(data: der)) == pin {
            completionHandler(.useCredential, URLCredential(trust: trust))
        } else {
            mismatch = true
            completionHandler(.cancelAuthenticationChallenge, nil)
        }
    }
}

struct RegisterResult {
    var profile: Profile?
    var session: Session?
    var enrollment: Enrollment?
}

final class RegisterClient {
    let cfg: ClientConfig
    private let trust: PinnedTrust
    private let session: URLSession
    private var workingURL: String?

    init(_ cfg: ClientConfig) {
        self.cfg = cfg
        trust = PinnedTrust(pin: Data(base64Encoded: cfg.certSHA256) ?? Data())
        let c = URLSessionConfiguration.ephemeral
        c.timeoutIntervalForRequest = 15
        c.timeoutIntervalForResource = 30
        c.waitsForConnectivity = false
        c.connectionProxyDictionary = [:]
        session = URLSession(configuration: c, delegate: trust, delegateQueue: nil)
    }

    /// Tries each URL only while it can't be reached (inside FloydNet the public name may not loop back).
    private func post(_ path: String, _ body: [String: String]) async throws -> (Int, [String: Any]) {
        var lastError: Error?
        for base in workingURL.map({ [$0] }) ?? cfg.registerURLs {
            guard let url = URL(string: base + path) else { continue }
            var req = URLRequest(url: url)
            req.httpMethod = "POST"
            req.httpBody = try JSONSerialization.data(withJSONObject: body)
            req.setValue("application/json", forHTTPHeaderField: "Content-Type")
            do {
                let (data, resp) = try await session.data(for: req)
                workingURL = base
                let json = (try? JSONSerialization.jsonObject(with: data)) as? [String: Any] ?? [:]
                return ((resp as? HTTPURLResponse)?.statusCode ?? 0, json)
            } catch {
                if trust.mismatch { throw FNError("The FloydNet server's identity didn't match. Not sending your password.") }
                lastError = error
            }
        }
        throw FNError("Can't reach FloydNet's sign-in server. Check your internet connection."
                      + (lastError.map { " (\($0.localizedDescription))" } ?? ""))
    }

    private func parse(_ st: Int, _ j: [String: Any]) throws -> RegisterResult {
        if st == 200, let p = j["profile"] as? [String: Any], let s = j["session"] as? [String: Any] {
            let profile = try Profile.parse(JSONSerialization.data(withJSONObject: p))
            guard profile.serverPublicKey == cfg.serverPublicKey else { throw FNError("Server sent an unexpected key.") }
            var sess: Session?
            if let u = s["user"] as? String, let e = (s["expires"] as? NSNumber)?.doubleValue {
                sess = Session(user: u, device: s["device"] as? String ?? profile.device, expires: Date(timeIntervalSince1970: e))
            }
            return RegisterResult(profile: profile, session: sess)
        }
        if st == 428, let e = j["enroll"] as? [String: Any], let t = e["token"] as? String,
           let sec = e["secret"] as? String, let uri = e["uri"] as? String {
            return RegisterResult(enrollment: Enrollment(token: t, secret: sec, uri: uri))
        }
        throw FNError(j["error"] as? String ?? "Sign-in server returned \(st).")
    }

    func register(user: String, password: String, code: String, publicKey: String, deviceName: String) async throws -> RegisterResult {
        let (st, j) = try await post("/v1/register", ["username": user, "password": password, "code": code,
                                                       "public_key": publicKey, "device_name": deviceName])
        return try parse(st, j)
    }

    func enroll(token: String, code: String) async throws -> RegisterResult {
        let (st, j) = try await post("/v1/register/enroll", ["token": token, "code": code])
        return try parse(st, j)
    }
}

// MARK: - Login service client

struct Session: Equatable {
    var user: String
    var device: String
    var expires: Date
}

struct Enrollment: Equatable {
    var token: String
    var secret: String
    var uri: String
}

enum AuthResult: Equatable {
    case signedIn(Session)
    case enroll(Enrollment)
}

struct AuthClient {
    let base: URL
    var session: URLSession = {
        let c = URLSessionConfiguration.ephemeral
        c.timeoutIntervalForRequest = 15
        c.timeoutIntervalForResource = 20
        c.waitsForConnectivity = false
        return URLSession(configuration: c)
    }()

    private func call(_ method: String, _ path: String, _ body: [String: String]? = nil) async throws -> (Int, [String: Any]) {
        var req = URLRequest(url: base.appendingPathComponent(path))
        req.httpMethod = method
        if let body {
            req.httpBody = try JSONSerialization.data(withJSONObject: body)
            req.setValue("application/json", forHTTPHeaderField: "Content-Type")
        }
        let (data, resp) = try await session.data(for: req)
        let json = (try? JSONSerialization.jsonObject(with: data)) as? [String: Any] ?? [:]
        return ((resp as? HTTPURLResponse)?.statusCode ?? 0, json)
    }

    private static func session(_ j: [String: Any]) -> Session? {
        guard j["authorized"] as? Bool == true, let u = j["user"] as? String,
              let e = (j["expires"] as? NSNumber)?.doubleValue else { return nil }
        return Session(user: u, device: j["device"] as? String ?? "", expires: Date(timeIntervalSince1970: e))
    }

    private static func failure(_ status: Int, _ j: [String: Any]) -> FNError {
        FNError(j["error"] as? String ?? "Sign-in service returned \(status).")
    }

    func status() async throws -> Session? {
        let (st, j) = try await call("GET", "v1/status")
        guard st == 200 else { throw Self.failure(st, j) }
        return Self.session(j)
    }

    func login(user: String, password: String, code: String) async throws -> AuthResult {
        let (st, j) = try await call("POST", "v1/login", ["username": user, "password": password, "code": code])
        if st == 200, let s = Self.session(j) { return .signedIn(s) }
        if st == 428, let e = j["enroll"] as? [String: Any], let t = e["token"] as? String,
           let sec = e["secret"] as? String, let uri = e["uri"] as? String {
            return .enroll(Enrollment(token: t, secret: sec, uri: uri))
        }
        throw Self.failure(st, j)
    }

    func enroll(token: String, code: String) async throws -> Session {
        let (st, j) = try await call("POST", "v1/enroll", ["token": token, "code": code])
        if st == 200, let s = Self.session(j) { return s }
        throw Self.failure(st, j)
    }

    func logout() async {
        _ = try? await call("POST", "v1/logout", [:])
    }
}

// MARK: - Local network facts

enum LocalNet {
    /// IPv4 networks of the Mac's own interfaces (excluding loopback and tunnels).
    static func networks() -> [(UInt32, Int)] {
        var out: [(UInt32, Int)] = []
        var ifap: UnsafeMutablePointer<ifaddrs>?
        guard getifaddrs(&ifap) == 0 else { return out }
        defer { freeifaddrs(ifap) }
        var p = ifap
        while let ifa = p?.pointee {
            defer { p = ifa.ifa_next }
            let name = String(cString: ifa.ifa_name)
            guard let a = ifa.ifa_addr, a.pointee.sa_family == UInt8(AF_INET), let m = ifa.ifa_netmask,
                  ifa.ifa_flags & UInt32(IFF_UP) != 0, !name.hasPrefix("lo"), !name.hasPrefix("utun") else { continue }
            let ip = a.withMemoryRebound(to: sockaddr_in.self, capacity: 1) { UInt32(bigEndian: $0.pointee.sin_addr.s_addr) }
            let mask = m.withMemoryRebound(to: sockaddr_in.self, capacity: 1) { UInt32(bigEndian: $0.pointee.sin_addr.s_addr) }
            out.append((ip & mask, mask.nonzeroBitCount))
        }
        return out
    }

    static func defaultGateway() -> UInt32? {
        let p = Process()
        p.executableURL = URL(fileURLWithPath: "/sbin/route")
        p.arguments = ["-n", "get", "default"]
        let pipe = Pipe()
        p.standardOutput = pipe
        p.standardError = FileHandle.nullDevice
        guard (try? p.run()) != nil else { return nil }
        let out = String(decoding: pipe.fileHandleForReading.readDataToEndOfFile(), as: UTF8.self)
        p.waitUntilExit()
        for line in out.split(separator: "\n") {
            let t = line.trimmingCharacters(in: .whitespaces)
            if t.hasPrefix("gateway:") {
                return Validate.ipv4(t.dropFirst(8).trimmingCharacters(in: .whitespaces))
            }
        }
        return nil
    }

    /// True if host:port answers directly (used to tell "I'm on FloydNet" before tunnelling).
    static func reachable(_ host: String, port: UInt16, timeout: Double = 1.0) -> Bool {
        guard let ip = Validate.ipv4(host) else { return false }
        let fd = socket(AF_INET, SOCK_STREAM, 0)
        guard fd >= 0 else { return false }
        defer { close(fd) }
        _ = fcntl(fd, F_SETFL, fcntl(fd, F_GETFL) | O_NONBLOCK)
        var sa = sockaddr_in()
        sa.sin_family = sa_family_t(AF_INET)
        sa.sin_port = port.bigEndian
        sa.sin_addr.s_addr = ip.bigEndian
        let r = withUnsafePointer(to: &sa) {
            $0.withMemoryRebound(to: sockaddr.self, capacity: 1) { connect(fd, $0, socklen_t(MemoryLayout<sockaddr_in>.size)) }
        }
        if r == 0 { return true }
        guard errno == EINPROGRESS else { return false }
        var pfd = pollfd(fd: fd, events: Int16(POLLOUT), revents: 0)
        guard poll(&pfd, 1, Int32(timeout * 1000)) == 1 else { return false }
        var err: Int32 = 0
        var len = socklen_t(MemoryLayout<Int32>.size)
        getsockopt(fd, SOL_SOCKET, SO_ERROR, &err, &len)
        return err == 0
    }
}

// MARK: - Helper (root daemon) client + installer

enum Helper {
    static func call(_ req: HelperRequest, timeout: TimeInterval = 20) async throws -> HelperResponse {
        try await Task.detached { try SocketIO.call(req, timeout: timeout) }.value
    }

    /// nil = not installed / not answering. An older helper still reports its version,
    /// so the app can offer an update rather than a fresh install.
    static func info() async -> HelperResponse? {
        guard let r = try? await call(.init(.version), timeout: 3), r.ok else { return nil }
        return r
    }

    static func installedVersion() async -> String? { await info()?.version }

    static var bundledDir: URL? {
        Bundle.main.resourceURL?.appendingPathComponent("helper")
    }

    /// Installs/updates the LaunchDaemon. Shows the standard macOS admin password prompt.
    static func install() async throws {
        guard let src = bundledDir, FileManager.default.fileExists(atPath: src.appendingPathComponent("install-helper.sh").path)
        else { throw FNError("Helper files are missing from the app bundle. Rebuild with scripts/build.sh.") }
        func asString(_ s: String) -> String {
            "\"" + s.replacingOccurrences(of: "\\", with: "\\\\").replacingOccurrences(of: "\"", with: "\\\"") + "\""
        }
        let script = src.appendingPathComponent("install-helper.sh").path
        let source = "do shell script \"/bin/bash \" & quoted form of \(asString(script)) & \" \" & quoted form of \(asString(src.path)) & \" \(getuid())\" with prompt \"FloydNet VPN needs to install its network helper.\" with administrator privileges"
        try await MainActor.run {
            var err: NSDictionary?
            guard let s = NSAppleScript(source: source) else { throw FNError("Couldn't prepare installer.") }
            s.executeAndReturnError(&err)
            if let err {
                let n = err[NSAppleScript.errorNumber] as? Int ?? 0
                throw FNError(n == -128 ? "Install cancelled." : (err[NSAppleScript.errorMessage] as? String ?? "Install failed."))
            }
        }
        for _ in 0..<30 {
            if await installedVersion() != nil { return }
            try await Task.sleep(nanoseconds: 200_000_000)
        }
        throw FNError("The helper was installed but isn't answering. See /var/log/fnvpn-helper.log.")
    }
}
