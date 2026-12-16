import Foundation

/// Shared between the app and the root helper. The helper trusts nothing the app sends:
/// every field goes through `TunnelConfig.validated()` before it reaches a command line.
public enum FNVPN {
    public static let helperLabel = "com.carterwatt.fnvpn.helper"
    public static let helperDir = "/Library/PrivilegedHelperTools/com.carterwatt.fnvpn"
    public static let socketPath = "/var/run/com.carterwatt.fnvpn.sock"
    public static let ownerFile = "/Library/Application Support/FloydNetVPN/owner"
    public static let protocolVersion = 3
    /// Bumped whenever the helper binary changes, so the app offers to update it.
    public static let helperVersion = "0.3.0"
    /// Device private key, held by the helper (root-only), never in the user's Keychain.
    public static let keyFile = "/Library/Application Support/FloydNetVPN/device.key"
}

// MARK: - Profile (.fnvpn file from fnvpn-admin add-device)

public struct Profile: Codable, Equatable {
    public var format: String
    public var name: String
    public var device: String
    public var owner: String
    public var endpoint: String
    public var serverPublicKey: String
    public var address: String           // "10.99.0.2/32"
    public var authURL: String           // "http://10.99.0.1:8080"
    public var routes: [String]          // ["10.99.0.1/32", "192.168.0.0/24"]
    public var dns: String
    public var dnsDomains: [String]
    public var lanCIDRs: [String]
    public var privateKey: String?       // only in the file; moved to the Keychain on import
    /// Hosts routed individually when the local network overlaps FloydNet's range.
    public var conflictHosts: [String]?

    enum CodingKeys: String, CodingKey {
        case format, name, device, owner, endpoint, address, routes, dns
        case serverPublicKey = "server_public_key", authURL = "auth_url", dnsDomains = "dns_domains"
        case lanCIDRs = "lan_cidrs", privateKey = "private_key", conflictHosts = "conflict_hosts"
    }

    public static func parse(_ data: Data) throws -> Profile {
        let p = try JSONDecoder().decode(Profile.self, from: data)
        guard p.format == "fnvpn-profile/1" else { throw FNError("Unsupported profile format \(p.format).") }
        guard Validate.key(p.serverPublicKey) else { throw FNError("Profile has a bad server key.") }
        if let k = p.privateKey, !Validate.key(k) { throw FNError("Profile has a bad device key.") }
        guard Validate.cidr(p.address) != nil else { throw FNError("Profile has a bad address.") }
        guard Validate.endpoint(p.endpoint) else { throw FNError("Profile has a bad endpoint.") }
        guard URL(string: p.authURL)?.host != nil else { throw FNError("Profile has a bad sign-in URL.") }
        for r in p.routes + p.lanCIDRs where Validate.cidr(r) == nil { throw FNError("Profile has a bad route \(r).") }
        guard Validate.ipv4(p.dns) != nil else { throw FNError("Profile has a bad DNS server.") }
        for d in p.dnsDomains where !Validate.domain(d) { throw FNError("Profile has a bad DNS domain.") }
        return p
    }

    public var tunnelIP: String { String(address.split(separator: "/")[0]) }
    public var authHost: String { URL(string: authURL)?.host ?? "10.99.0.1" }
}

public struct FNError: LocalizedError, Equatable {
    public let message: String
    public init(_ m: String) { message = m }
    public var errorDescription: String? { message }
}

// MARK: - Helper protocol (one JSON object per line over the Unix socket)

public struct TunnelConfig: Codable, Equatable {
    /// nil = use the key stored in the helper (normal); set only by tests.
    public var privateKey: String?
    public var address: String           // tunnel IP, no prefix
    public var serverPublicKey: String
    public var endpoint: String          // host:port
    public var routes: [String]          // CIDRs
    public var dnsServer: String?
    public var dnsDomains: [String]
    public var keepalive: Int

    public init(privateKey: String?, address: String, serverPublicKey: String, endpoint: String,
                routes: [String], dnsServer: String?, dnsDomains: [String], keepalive: Int = 25) {
        self.privateKey = privateKey; self.address = address; self.serverPublicKey = serverPublicKey
        self.endpoint = endpoint; self.routes = routes; self.dnsServer = dnsServer
        self.dnsDomains = dnsDomains; self.keepalive = keepalive
    }

    /// Throws unless every field is strictly what we expect. Run by the helper (as root).
    public func validated() throws -> TunnelConfig {
        if let k = privateKey, !Validate.key(k) { throw FNError("bad key") }
        guard Validate.key(serverPublicKey) else { throw FNError("bad key") }
        guard Validate.ipv4(address) != nil else { throw FNError("bad address") }
        guard Validate.endpoint(endpoint) else { throw FNError("bad endpoint") }
        guard !routes.isEmpty, routes.count <= 64 else { throw FNError("bad route list") }
        for r in routes {
            guard let (_, prefix) = Validate.cidr(r), prefix >= 8 else { throw FNError("refusing route \(r)") }
        }
        if let d = dnsServer, Validate.ipv4(d) == nil { throw FNError("bad dns server") }
        guard dnsDomains.count <= 8, dnsDomains.allSatisfy(Validate.domain) else { throw FNError("bad dns domain") }
        guard (0...120).contains(keepalive) else { throw FNError("bad keepalive") }
        return self
    }
}

/// Built-in server details (clients/server.json, copied into the app bundle at build time).
public struct ClientConfig: Codable, Equatable {
    public var format: String
    public var name: String
    public var registerURLs: [String]
    public var certSHA256: String
    public var serverPublicKey: String
    public var endpoint: String

    enum CodingKeys: String, CodingKey {
        case format, name, endpoint
        case registerURLs = "register_urls", certSHA256 = "cert_sha256", serverPublicKey = "server_public_key"
    }

    public static func parse(_ data: Data) throws -> ClientConfig {
        let c = try JSONDecoder().decode(ClientConfig.self, from: data)
        guard c.format == "fnvpn-client/1", Validate.key(c.serverPublicKey), Validate.endpoint(c.endpoint),
              !c.registerURLs.isEmpty, c.registerURLs.allSatisfy({ $0.hasPrefix("https://") && URL(string: $0) != nil }),
              Data(base64Encoded: c.certSHA256)?.count == 32
        else { throw FNError("bad built-in client config") }
        return c
    }
}

public struct HelperRequest: Codable {
    public enum Command: String, Codable { case version, status, up, down, setKey, clearKey, genKey }
    public var cmd: Command
    public var config: TunnelConfig?
    public var key: String?
    /// genKey: replace an existing key.
    public var fresh: Bool?
    public init(_ cmd: Command, config: TunnelConfig? = nil, key: String? = nil, fresh: Bool? = nil) {
        self.cmd = cmd; self.config = config; self.key = key; self.fresh = fresh
    }
}

public struct TunnelStatus: Codable, Equatable {
    public var up: Bool
    public var interface: String?
    public var address: String?
    public var endpoint: String?
    public var lastHandshake: Double?    // unix seconds, nil = never
    public var rxBytes: UInt64
    public var txBytes: UInt64
    public var routes: [String]
    public var error: String?
    public static let down = TunnelStatus(up: false, rxBytes: 0, txBytes: 0, routes: [])

    public init(up: Bool, interface: String? = nil, address: String? = nil, endpoint: String? = nil,
                lastHandshake: Double? = nil, rxBytes: UInt64, txBytes: UInt64, routes: [String], error: String? = nil) {
        self.up = up; self.interface = interface; self.address = address; self.endpoint = endpoint
        self.lastHandshake = lastHandshake; self.rxBytes = rxBytes; self.txBytes = txBytes
        self.routes = routes; self.error = error
    }
}

public struct HelperResponse: Codable {
    public var ok: Bool
    public var error: String?
    public var version: String?
    public var protocolVersion: Int?
    public var status: TunnelStatus?
    /// Public half of the stored device key (nil = none stored).
    public var devicePublicKey: String?
    public init(ok: Bool, error: String? = nil, version: String? = nil, protocolVersion: Int? = nil,
                status: TunnelStatus? = nil, devicePublicKey: String? = nil) {
        self.ok = ok; self.error = error; self.version = version
        self.protocolVersion = protocolVersion; self.status = status; self.devicePublicKey = devicePublicKey
    }
}

// MARK: - Validation

public enum Validate {
    /// WireGuard key: 32 bytes base64 (44 chars, ends in '=').
    public static func key(_ s: String) -> Bool {
        guard s.count == 44, s.hasSuffix("="),
              s.allSatisfy({ $0.isASCII && ($0.isLetter || $0.isNumber || $0 == "+" || $0 == "/" || $0 == "=") }),
              let d = Data(base64Encoded: s) else { return false }
        return d.count == 32
    }

    public static func ipv4(_ s: String) -> UInt32? {
        let parts = s.split(separator: ".", omittingEmptySubsequences: false)
        guard parts.count == 4 else { return nil }
        var v: UInt32 = 0
        for p in parts {
            guard !p.isEmpty, p.count <= 3, p.allSatisfy(\.isASCII), p.allSatisfy(\.isNumber),
                  let n = UInt32(p), n <= 255, !(p.count > 1 && p.first == "0") else { return nil }
            v = v << 8 | n
        }
        return v
    }

    public static func ipString(_ v: UInt32) -> String {
        "\(v >> 24 & 255).\(v >> 16 & 255).\(v >> 8 & 255).\(v & 255)"
    }

    /// "a.b.c.d/n" -> (network, prefix); also accepts a bare IP as /32. Host bits must be zero.
    public static func cidr(_ s: String) -> (UInt32, Int)? {
        let parts = s.split(separator: "/", omittingEmptySubsequences: false)
        guard parts.count <= 2, let ip = ipv4(String(parts[0])) else { return nil }
        var prefix = 32
        if parts.count == 2 {
            guard parts[1].allSatisfy(\.isNumber), let n = Int(parts[1]), (0...32).contains(n) else { return nil }
            prefix = n
        }
        let mask: UInt32 = prefix == 0 ? 0 : ~UInt32(0) << (32 - prefix)
        guard ip & ~mask == 0 else { return nil }
        return (ip, prefix)
    }

    public static func overlaps(_ a: (UInt32, Int), _ b: (UInt32, Int)) -> Bool {
        let p = min(a.1, b.1)
        let mask: UInt32 = p == 0 ? 0 : ~UInt32(0) << (32 - p)
        return a.0 & mask == b.0 & mask
    }

    public static func domain(_ s: String) -> Bool {
        guard (1...253).contains(s.count) else { return false }
        return s.split(separator: ".", omittingEmptySubsequences: false).allSatisfy { label in
            (1...63).contains(label.count) && label.first != "-" && label.last != "-"
                && label.allSatisfy { $0.isASCII && ($0.isLetter || $0.isNumber || $0 == "-") }
        }
    }

    /// host:port where host is an IPv4 address or DNS name.
    public static func endpoint(_ s: String) -> Bool {
        guard let i = s.lastIndex(of: ":") else { return false }
        let host = String(s[..<i]), port = s[s.index(after: i)...]
        guard let p = Int(port), (1...65535).contains(p), port.allSatisfy(\.isNumber) else { return false }
        return ipv4(host) != nil || domain(host)
    }
}

// MARK: - Route planning

public enum RoutePlan {
    /// Routes to install. If a FloydNet range overlaps a network the Mac is directly on
    /// (a home router also using 192.168.0.x), routing the whole range through the tunnel
    /// would cut off the local network — so route only specific FloydNet hosts as /32s
    /// (more specific than the local /24), never the local gateway.
    public static func routes(profile: Profile, localNetworks: [(UInt32, Int)], localGateway: UInt32?)
        -> (routes: [String], conflict: Bool) {
        var out: [String] = []
        var conflict = false
        for r in profile.routes {
            guard let c = Validate.cidr(r) else { continue }
            if c.1 < 32, localNetworks.contains(where: { Validate.overlaps($0, c) }) {
                conflict = true
                var hosts = profile.conflictHosts ?? []
                if hosts.isEmpty { hosts = [profile.dns] }
                for h in hosts {
                    guard let ip = Validate.ipv4(h), Validate.overlaps((ip, 32), c), ip != localGateway else { continue }
                    let s = "\(h)/32"
                    if !out.contains(s) { out.append(s) }
                }
            } else if !out.contains(r) {
                out.append(r)
            }
        }
        return (out, conflict)
    }
}

// MARK: - Line-delimited JSON over a Unix socket

public enum SocketIO {
    public static func connect(_ path: String, timeout: TimeInterval = 5) throws -> Int32 {
        let fd = socket(AF_UNIX, SOCK_STREAM, 0)
        guard fd >= 0 else { throw FNError("socket: \(errno)") }
        var tv = timeval(tv_sec: Int(timeout), tv_usec: 0)
        setsockopt(fd, SOL_SOCKET, SO_RCVTIMEO, &tv, socklen_t(MemoryLayout<timeval>.size))
        setsockopt(fd, SOL_SOCKET, SO_SNDTIMEO, &tv, socklen_t(MemoryLayout<timeval>.size))
        var addr = sockaddr_un()
        addr.sun_family = sa_family_t(AF_UNIX)
        let bytes = Array(path.utf8)
        guard bytes.count < MemoryLayout.size(ofValue: addr.sun_path) else { close(fd); throw FNError("path too long") }
        withUnsafeMutableBytes(of: &addr.sun_path) { buf in
            for (i, b) in bytes.enumerated() { buf[i] = b }
        }
        let r = withUnsafePointer(to: &addr) {
            $0.withMemoryRebound(to: sockaddr.self, capacity: 1) {
                Darwin.connect(fd, $0, socklen_t(MemoryLayout<sockaddr_un>.size))
            }
        }
        guard r == 0 else { close(fd); throw FNError("helper not running") }
        return fd
    }

    public static func writeLine(_ fd: Int32, _ data: Data) throws {
        var d = data; d.append(0x0A)
        try d.withUnsafeBytes { buf in
            var off = 0
            while off < buf.count {
                let n = write(fd, buf.baseAddress! + off, buf.count - off)
                guard n > 0 else { throw FNError("write failed") }
                off += n
            }
        }
    }

    /// Reads up to the first newline (max 1 MiB).
    public static func readLine(_ fd: Int32, max: Int = 1 << 20) throws -> Data {
        var out = Data()
        var byte: UInt8 = 0
        while out.count < max {
            let n = read(fd, &byte, 1)
            guard n == 1 else { if out.isEmpty { throw FNError("connection closed") }; break }
            if byte == 0x0A { break }
            out.append(byte)
        }
        return out
    }

    /// One request/response round trip to the helper.
    public static func call(_ req: HelperRequest, timeout: TimeInterval = 20) throws -> HelperResponse {
        let fd = try connect(FNVPN.socketPath, timeout: timeout)
        defer { close(fd) }
        try writeLine(fd, JSONEncoder().encode(req))
        return try JSONDecoder().decode(HelperResponse.self, from: readLine(fd))
    }
}
