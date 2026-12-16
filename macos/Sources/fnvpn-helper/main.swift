import Darwin
import FNVPNCore
import Foundation

// fnvpn-helper — root LaunchDaemon that owns the WireGuard tunnel for FloydNet VPN.
//
// Without a paid Apple developer account the app can't use Network Extension, so this
// small daemon does what wg-quick does: run wireguard-go on a utun, configure it with
// `wg`, add routes and /etc/resolver split DNS. It listens on a Unix socket and only
// accepts the user recorded at install time (and root). Every request is validated;
// commands are run with argument arrays, never a shell.

let dir = FNVPN.helperDir
let wgGo = "\(dir)/wireguard-go"
let wgTool = "\(dir)/wg"
let nameFile = "/var/run/com.carterwatt.fnvpn.name"
let resolverMarker = "# managed by FloydNet VPN"

func log(_ s: String) {
    FileHandle.standardError.write(Data("[fnvpn-helper] \(s)\n".utf8))
}

@discardableResult
func run(_ path: String, _ args: [String], stdin: Data? = nil, env: [String: String]? = nil) -> (Int32, String) {
    let p = Process()
    p.executableURL = URL(fileURLWithPath: path)
    p.arguments = args
    if let env { p.environment = env }
    let out = Pipe()
    p.standardOutput = out
    p.standardError = out
    let inPipe = Pipe()
    if stdin != nil { p.standardInput = inPipe }
    do { try p.run() } catch { return (-1, "\(error)") }
    if let stdin {
        inPipe.fileHandleForWriting.write(stdin)
        try? inPipe.fileHandleForWriting.close()
    }
    let data = out.fileHandleForReading.readDataToEndOfFile()
    p.waitUntilExit()
    return (p.terminationStatus, String(decoding: data, as: UTF8.self))
}

final class Tunnel {
    private(set) var process: Process?
    private(set) var iface: String?
    private(set) var config: TunnelConfig?
    private var resolverFiles: [String] = []
    var lastError: String?
    let lock = NSLock()

    func up(_ cfgIn: TunnelConfig) throws {
        var cfg = cfgIn
        if cfg.privateKey == nil { cfg.privateKey = try storedKey() }
        guard let privateKey = cfg.privateKey else { throw FNError("no device key") }
        down()
        lastError = nil
        // Never route the endpoint itself into the tunnel (it would loop).
        if let host = cfg.endpoint.split(separator: ":").first.map(String.init), let ip = Validate.ipv4(host) {
            for r in cfg.routes {
                if let c = Validate.cidr(r), Validate.overlaps(c, (ip, 32)) {
                    throw FNError("route \(r) contains the VPN server's address")
                }
            }
        }

        unlink(nameFile)
        let p = Process()
        p.executableURL = URL(fileURLWithPath: wgGo)
        p.arguments = ["-f", "utun"]
        p.environment = ["WG_TUN_NAME_FILE": nameFile, "LOG_LEVEL": "error",
                         "PATH": "/usr/bin:/bin:/usr/sbin:/sbin"]
        p.standardOutput = FileHandle.nullDevice
        p.standardError = FileHandle.standardError
        p.terminationHandler = { [weak self] proc in
            guard let self else { return }
            self.lock.lock(); defer { self.lock.unlock() }
            if self.process === proc {
                self.lastError = "WireGuard stopped unexpectedly (exit \(proc.terminationStatus))"
                log(self.lastError!)
                self.cleanupAfterExit()
            }
        }
        try p.run()
        process = p

        // wireguard-go writes the utun name it got once the device is ready.
        var name: String?
        for _ in 0..<50 {
            if let s = try? String(contentsOfFile: nameFile, encoding: .utf8) {
                let t = s.trimmingCharacters(in: .whitespacesAndNewlines)
                if t.hasPrefix("utun"), t.dropFirst(4).allSatisfy(\.isNumber) { name = t; break }
            }
            usleep(100_000)
        }
        guard let name else { down(); throw FNError("WireGuard didn't create a tunnel interface") }
        iface = name
        config = cfg

        // wg setconf via a private temp file (the key never appears on a command line).
        let tmp = "/var/run/com.carterwatt.fnvpn.conf"
        let conf = """
        [Interface]
        PrivateKey = \(privateKey)

        [Peer]
        PublicKey = \(cfg.serverPublicKey)
        Endpoint = \(cfg.endpoint)
        AllowedIPs = \(cfg.routes.joined(separator: ", "))
        PersistentKeepalive = \(cfg.keepalive)

        """
        unlink(tmp)
        let fd = open(tmp, O_WRONLY | O_CREAT | O_EXCL, 0o600)
        guard fd >= 0 else { down(); throw FNError("can't write config") }
        _ = conf.utf8CString.withUnsafeBufferPointer { write(fd, $0.baseAddress, $0.count - 1) }
        close(fd)
        let (rc, out) = run(wgTool, ["setconf", name, tmp])
        unlink(tmp)
        guard rc == 0 else { down(); throw FNError("wg setconf: \(out.trimmingCharacters(in: .whitespacesAndNewlines))") }

        for args in [["ifconfig", name, "inet", cfg.address, cfg.address, "netmask", "255.255.255.255"],
                     ["ifconfig", name, "mtu", "1380"],
                     ["ifconfig", name, "up"]] {
            let (rc, out) = run("/sbin/ifconfig", Array(args.dropFirst()))
            guard rc == 0 else { down(); throw FNError("ifconfig: \(out)") }
        }
        for r in cfg.routes {
            let (rc, out) = run("/sbin/route", ["-q", "-n", "add", "-inet", r, "-interface", name])
            if rc != 0 {
                // An existing identical route (e.g. left over) — replace it.
                run("/sbin/route", ["-q", "-n", "delete", "-inet", r])
                let (rc2, _) = run("/sbin/route", ["-q", "-n", "add", "-inet", r, "-interface", name])
                if rc2 != 0 { down(); throw FNError("route add \(r): \(out)") }
            }
        }
        if let dns = cfg.dnsServer {
            try? FileManager.default.createDirectory(atPath: "/etc/resolver", withIntermediateDirectories: true)
            for d in cfg.dnsDomains {
                let path = "/etc/resolver/\(d)"
                if let existing = try? String(contentsOfFile: path, encoding: .utf8), !existing.contains(resolverMarker) {
                    continue  // someone else's resolver file (e.g. set up by hand) — leave it
                }
                let body = "\(resolverMarker)\nnameserver \(dns)\n"
                if (try? body.write(toFile: path, atomically: true, encoding: .utf8)) != nil {
                    resolverFiles.append(path)
                }
            }
            run("/usr/bin/dscacheutil", ["-flushcache"])
            run("/usr/bin/killall", ["-HUP", "mDNSResponder"])
        }
        log("up \(name) \(cfg.address) -> \(cfg.endpoint) routes \(cfg.routes)")
    }

    private func cleanupAfterExit() {
        for f in resolverFiles { unlink(f) }
        if !resolverFiles.isEmpty { run("/usr/bin/killall", ["-HUP", "mDNSResponder"]) }
        resolverFiles = []
        process = nil
        iface = nil
        config = nil
        unlink(nameFile)
    }

    func down() {
        lock.lock()
        let p = process
        process = nil  // so the termination handler doesn't report an error
        lock.unlock()
        if let p, p.isRunning {
            p.terminate()
            for _ in 0..<30 where p.isRunning { usleep(100_000) }
            if p.isRunning { kill(p.processIdentifier, SIGKILL) }
        }
        if p != nil || iface != nil { log("down") }
        lock.lock(); cleanupAfterExit(); lock.unlock()
    }

    func status() -> TunnelStatus {
        guard let name = iface, let cfg = config, process?.isRunning == true else {
            var s = TunnelStatus.down
            s.error = lastError
            return s
        }
        var s = TunnelStatus(up: true, interface: name, address: cfg.address, endpoint: cfg.endpoint,
                             rxBytes: 0, txBytes: 0, routes: cfg.routes)
        let (rc, out) = run(wgTool, ["show", name, "dump"])
        if rc == 0 {
            let lines = out.split(separator: "\n")
            if lines.count >= 2 {
                let f = lines[1].split(separator: "\t", omittingEmptySubsequences: false)
                if f.count >= 7 {
                    if f[2] != "(none)" { s.endpoint = String(f[2]) }
                    if let hs = Double(f[4]), hs > 0 { s.lastHandshake = hs }
                    s.rxBytes = UInt64(f[5]) ?? 0
                    s.txBytes = UInt64(f[6]) ?? 0
                }
            }
        }
        return s
    }
}

let tunnel = Tunnel()

// MARK: - Device key storage (root-only file)

func storedKey() throws -> String {
    var st = stat()
    guard stat(FNVPN.keyFile, &st) == 0 else {
        throw FNError("No device key on this Mac. Re-import the .fnvpn profile.")
    }
    guard st.st_uid == 0, st.st_mode & 0o077 == 0 else { throw FNError("device key file has unsafe permissions") }
    let k = try String(contentsOfFile: FNVPN.keyFile, encoding: .utf8).trimmingCharacters(in: .whitespacesAndNewlines)
    guard Validate.key(k) else { throw FNError("stored device key is corrupt") }
    return k
}

func storeKey(_ k: String) throws {
    guard Validate.key(k) else { throw FNError("bad key") }
    let dir = (FNVPN.keyFile as NSString).deletingLastPathComponent
    try FileManager.default.createDirectory(atPath: dir, withIntermediateDirectories: true,
                                            attributes: [.posixPermissions: 0o755])
    let tmp = FNVPN.keyFile + ".new"
    unlink(tmp)
    let fd = open(tmp, O_WRONLY | O_CREAT | O_EXCL, 0o600)
    guard fd >= 0 else { throw FNError("can't write key file") }
    let ok = (k + "\n").utf8CString.withUnsafeBufferPointer { write(fd, $0.baseAddress, $0.count - 1) } > 0
    fsync(fd); close(fd)
    guard ok, rename(tmp, FNVPN.keyFile) == 0 else { unlink(tmp); throw FNError("can't save key") }
}

func publicKey(of priv: String) -> String? {
    let (rc, out) = run(wgTool, ["pubkey"], stdin: Data((priv + "\n").utf8))
    let k = out.trimmingCharacters(in: .whitespacesAndNewlines)
    return rc == 0 && Validate.key(k) ? k : nil
}

func allowedUID() -> uid_t? {
    guard let s = try? String(contentsOfFile: FNVPN.ownerFile, encoding: .utf8),
          let n = UInt32(s.trimmingCharacters(in: .whitespacesAndNewlines)) else { return nil }
    // The owner file must be root-owned and not writable by others.
    var st = stat()
    guard stat(FNVPN.ownerFile, &st) == 0, st.st_uid == 0, st.st_mode & 0o022 == 0 else { return nil }
    return n
}

func handle(_ fd: Int32) {
    defer { close(fd) }
    var uid: uid_t = 0, gid: gid_t = 0
    guard getpeereid(fd, &uid, &gid) == 0, uid == 0 || uid == allowedUID() else {
        try? SocketIO.writeLine(fd, JSONEncoder().encode(HelperResponse(ok: false, error: "not allowed")))
        return
    }
    var tv = timeval(tv_sec: 10, tv_usec: 0)
    setsockopt(fd, SOL_SOCKET, SO_RCVTIMEO, &tv, socklen_t(MemoryLayout<timeval>.size))
    let resp: HelperResponse
    do {
        let req = try JSONDecoder().decode(HelperRequest.self, from: SocketIO.readLine(fd, max: 64 * 1024))
        switch req.cmd {
        case .version:
            resp = HelperResponse(ok: true, version: FNVPN.helperVersion, protocolVersion: FNVPN.protocolVersion,
                                  devicePublicKey: (try? storedKey()).flatMap(publicKey))
        case .setKey:
            guard let k = req.key else { throw FNError("missing key") }
            try storeKey(k)
            resp = HelperResponse(ok: true, devicePublicKey: publicKey(of: k))
        case .genKey:
            // Self-service setup: the key is made here (root) and never leaves the helper.
            if req.fresh == true { tunnel.down() }
            if req.fresh == true || (try? storedKey()) == nil {
                let (rc, out) = run(wgTool, ["genkey"])
                let k = out.trimmingCharacters(in: .whitespacesAndNewlines)
                guard rc == 0, Validate.key(k) else { throw FNError("wg genkey failed") }
                try storeKey(k)
            }
            guard let pub = publicKey(of: try storedKey()) else { throw FNError("wg pubkey failed") }
            resp = HelperResponse(ok: true, devicePublicKey: pub)
        case .clearKey:
            tunnel.down()
            unlink(FNVPN.keyFile)
            resp = HelperResponse(ok: true)
        case .status:
            resp = HelperResponse(ok: true, status: tunnel.status())
        case .up:
            guard let cfg = try req.config?.validated() else { throw FNError("missing config") }
            try tunnel.up(cfg)
            resp = HelperResponse(ok: true, status: tunnel.status())
        case .down:
            tunnel.down()
            resp = HelperResponse(ok: true, status: tunnel.status())
        }
    } catch {
        resp = HelperResponse(ok: false, error: error.localizedDescription, status: tunnel.status())
    }
    try? SocketIO.writeLine(fd, JSONEncoder().encode(resp))
}

// MARK: - main

guard getuid() == 0 else { log("must run as root"); exit(1) }
signal(SIGPIPE, SIG_IGN)
for sig in [SIGTERM, SIGINT] {
    signal(sig, SIG_IGN)
    let src = DispatchSource.makeSignalSource(signal: sig, queue: .main)
    src.setEventHandler { tunnel.down(); unlink(FNVPN.socketPath); exit(0) }
    src.resume()
    objc_setAssociatedObject(tunnel, "sig\(sig)", src, .OBJC_ASSOCIATION_RETAIN)
}

unlink(FNVPN.socketPath)
let server = socket(AF_UNIX, SOCK_STREAM, 0)
var addr = sockaddr_un()
addr.sun_family = sa_family_t(AF_UNIX)
withUnsafeMutableBytes(of: &addr.sun_path) { buf in
    for (i, b) in Array(FNVPN.socketPath.utf8).enumerated() { buf[i] = b }
}
let bound = withUnsafePointer(to: &addr) {
    $0.withMemoryRebound(to: sockaddr.self, capacity: 1) { bind(server, $0, socklen_t(MemoryLayout<sockaddr_un>.size)) }
}
guard bound == 0, listen(server, 8) == 0 else { log("bind/listen failed: \(errno)"); exit(1) }
chmod(FNVPN.socketPath, 0o666)  // access is decided per connection by getpeereid
log("listening on \(FNVPN.socketPath), version \(FNVPN.helperVersion)")

// One request at a time on a serial queue: up/down never race.
let work = DispatchQueue(label: "fnvpn.helper")
Thread.detachNewThread {
    while true {
        let fd = accept(server, nil, nil)
        if fd < 0 { continue }
        work.async { handle(fd) }
    }
}
dispatchMain()
