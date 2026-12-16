import AppKit
import FNVPNCore
import SwiftUI

/// `FloydNetVPN --selftest` — offline checks of parsing, validation and route planning.
enum SelfTest {
    static func run() -> Bool {
        var pass = 0, fail = 0
        func check(_ name: String, _ ok: Bool) {
            print("\(ok ? "PASS" : "FAIL")  \(name)")
            if ok { pass += 1 } else { fail += 1 }
        }
        let key = "k7067g6sEQpctBEw4k2vjUSzrpfkbMzxCaBvPKTPZRg="

        check("built-in server details load", ClientConfig.builtIn.map { $0.registerURLs.first?.hasPrefix("https://") == true } ?? false)
        check("client config refuses http", (try? ClientConfig.parse(Data(#"{"format":"fnvpn-client/1","name":"x","register_urls":["http://x"],"cert_sha256":"cs0kvLA8EYlOvzj1MZEIc0R6g4AViW2IK1QEePZvh6s=","server_public_key":"k7067g6sEQpctBEw4k2vjUSzrpfkbMzxCaBvPKTPZRg=","endpoint":"vpn.floydnetgroup.org:51820"}"#.utf8))) == nil)
        check("genKey request encodes", (try? JSONEncoder().encode(HelperRequest(.genKey, fresh: true))).flatMap { String(data: $0, encoding: .utf8) }?.contains("\"genKey\"") == true)
        if let probe = ProcessInfo.processInfo.environment["FNVPN_REGPROBE"], var cfg = ClientConfig.builtIn {
            // Live: wrong credentials against the real service (right pin), then a wrong pin.
            func attempt(_ c: ClientConfig) -> String {
                let sem = DispatchSemaphore(value: 0)
                var out = ""
                Task.detached {
                    do { _ = try await RegisterClient(c).register(user: "fnvpn-probe", password: "x", code: "000000", publicKey: key, deviceName: "probe"); out = "unexpected success" }
                    catch { out = error.localizedDescription }
                    sem.signal()
                }
                sem.wait()
                return out
            }
            cfg.registerURLs = [probe]
            print("probe (right pin): " + attempt(cfg))
            cfg.certSHA256 = Data(count: 32).base64EncodedString()
            print("probe (wrong pin): " + attempt(cfg))
        }
        check("valid key", Validate.key(key))
        check("short key rejected", !Validate.key("abc="))
        check("key with newline rejected", !Validate.key(String(key.dropLast()) + "\n"))
        check("ipv4 ok", Validate.ipv4("192.168.0.150") == 0xC0A80096)
        for bad in ["192.168.0", "1.2.3.256", "01.2.3.4", "1.2.3.4 ", "a.b.c.d", "1.2.3.-4"] {
            check("ipv4 rejects '\(bad)'", Validate.ipv4(bad) == nil)
        }
        check("cidr ok", Validate.cidr("192.168.0.0/24")! == (0xC0A80000, 24))
        check("cidr host bits rejected", Validate.cidr("192.168.0.1/24") == nil)
        check("cidr bare ip = /32", Validate.cidr("10.99.0.1")!.1 == 32)
        check("overlap", Validate.overlaps((0xC0A80000, 24), (0xC0A80096, 32)))
        check("no overlap", !Validate.overlaps((0xC0A80000, 24), (0xC0A80100, 24)))
        check("endpoint host", Validate.endpoint("vpn.floydnetgroup.com:51820"))
        check("endpoint ip", Validate.endpoint("192.168.0.160:51820"))
        for bad in ["vpn.floydnetgroup.com", "x:0", "x:70000", "-bad.com:1", "a b:1", "host;rm:1"] {
            check("endpoint rejects '\(bad)'", !Validate.endpoint(bad))
        }

        var cfg = TunnelConfig(privateKey: key, address: "10.99.0.2", serverPublicKey: key,
                               endpoint: "192.168.0.160:51820", routes: ["192.168.0.150/32"],
                               dnsServer: "192.168.0.150", dnsDomains: ["ad.floydnetgroup.com"])
        check("tunnel config valid", (try? cfg.validated()) != nil)
        cfg.routes = ["0.0.0.0/0"]
        check("default route refused", (try? cfg.validated()) == nil)
        cfg.routes = ["10.0.0.0/7"]
        check("/7 refused", (try? cfg.validated()) == nil)
        cfg.routes = ["192.168.0.0/24"]; cfg.dnsDomains = ["../../etc/passwd"]
        check("path in dns domain refused", (try? cfg.validated()) == nil)

        let json = """
        {"format":"fnvpn-profile/1","name":"FloydNet","device":"carter-mbp","owner":"cwatt-da",
         "endpoint":"vpn.floydnetgroup.com:51820","server_public_key":"\(key)","address":"10.99.0.2/32",
         "auth_url":"http://10.99.0.1:8080","routes":["10.99.0.1/32","192.168.0.0/24"],"dns":"192.168.0.150",
         "dns_domains":["ad.floydnetgroup.com"],"lan_cidrs":["192.168.0.0/24"],"private_key":"\(key)"}
        """
        let p = try? Profile.parse(Data(json.utf8))
        check("profile parses", p?.tunnelIP == "10.99.0.2" && p?.authHost == "10.99.0.1")
        check("bad profile key rejected",
              (try? Profile.parse(Data(json.replacingOccurrences(of: "\"private_key\":\"\(key)\"", with: "\"private_key\":\"x\"").utf8))) == nil)

        if let p {
            let away = RoutePlan.routes(profile: p, localNetworks: [(0x0A000000, 24)], localGateway: 0x0A000001)
            check("away: full FloydNet range routed", away.routes == ["10.99.0.1/32", "192.168.0.0/24"] && !away.conflict)
            let clash = RoutePlan.routes(profile: p, localNetworks: [(0xC0A80000, 24)], localGateway: 0xC0A80001)
            check("clashing LAN: only host routes", clash.conflict && clash.routes == ["10.99.0.1/32", "192.168.0.150/32"])
            var p2 = p; p2.conflictHosts = ["192.168.0.1", "192.168.0.160"]
            let gw = RoutePlan.routes(profile: p2, localNetworks: [(0xC0A80000, 24)], localGateway: 0xC0A80001)
            check("clashing LAN: local gateway never routed", gw.routes == ["10.99.0.1/32", "192.168.0.160/32"])
        }

        let req = HelperRequest(.up, config: cfg)
        let round = try? JSONDecoder().decode(HelperRequest.self, from: JSONEncoder().encode(req))
        check("helper request round-trips", round?.config == cfg && round?.cmd == .up)

        check("QR renders", QRView.image("otpauth://totp/FloydNet%20VPN:cwatt-da?secret=ABC") != nil)

        print("\n\(pass)/\(pass + fail) passed")
        return fail == 0
    }
}

/// FNVPN_SNAPSHOT=<dir> — renders each screen to PNG with demo state (no windows, no network).
@MainActor
enum Snapshots {
    static func render(to dir: String) {
        try? FileManager.default.createDirectory(atPath: dir, withIntermediateDirectories: true)
        MainView.snapshotMode = true
        let key = "k7067g6sEQpctBEw4k2vjUSzrpfkbMzxCaBvPKTPZRg="
        let profile = try! Profile.parse(Data("""
        {"format":"fnvpn-profile/1","name":"FloydNet","device":"carter-mbp","owner":"cwatt-da",
         "endpoint":"vpn.floydnetgroup.com:51820","server_public_key":"\(key)","address":"10.99.0.2/32",
         "auth_url":"http://10.99.0.1:8080","routes":["10.99.0.1/32","192.168.0.0/24"],"dns":"192.168.0.150",
         "dns_domains":["ad.floydnetgroup.com"],"lan_cidrs":["192.168.0.0/24"]}
        """.utf8))
        let enrol = Enrollment(token: "t", secret: "JBSWY3DPEHPK3PXPJBSWY3DPEHPK3PXP",
                               uri: "otpauth://totp/FloydNet%20VPN:cwatt-da?secret=JBSWY3DPEHPK3PXPJBSWY3DPEHPK3PXP&issuer=FloydNet%20VPN")
        let sess = Session(user: "cwatt-da", device: "carter-mbp", expires: Date().addingTimeInterval(11 * 3600 + 1234))
        let up = TunnelStatus(up: true, interface: "utun7", address: "10.99.0.2", endpoint: "203.0.113.9:51820",
                              lastHandshake: Date().timeIntervalSince1970 - 12, rxBytes: 48_213_337, txBytes: 3_911_204,
                              routes: ["10.99.0.1/32", "192.168.0.0/24"])
        let cases: [(String, Phase, TunnelStatus, String?)] = [
            ("1-setup", .setup, .down, nil),
            ("2-helper", .needsHelper(update: false), .down, nil),
            ("3-idle", .idle, .down, nil),
            ("4-signin", .signIn, up, "Username, password or code is incorrect."),
            ("5-enroll", .enrolling(enrol), up, nil),
            ("6-connected", .connected(sess), up, nil),
            ("7-onfloydnet", .onFloydNet, .down, nil),
        ]
        for (name, phase, tunnel, msg) in cases {
            let m = AppModel()
            m.profile = phase == .noProfile || phase == .setup ? nil : profile
            m.phase = phase
            m.tunnel = tunnel
            m.message = msg
            m.lastUser = "cwatt-da"
            let view = MainView().environmentObject(m).frame(width: 620, height: 720)
            let r = ImageRenderer(content: view)
            r.scale = 2
            if let img = r.nsImage, let tiff = img.tiffRepresentation,
               let png = NSBitmapImageRep(data: tiff)?.representation(using: .png, properties: [:]) {
                try? png.write(to: URL(fileURLWithPath: dir).appendingPathComponent("\(name).png"))
                print("wrote \(name).png")
            }
        }
    }
}
