using System.Buffers.Binary;
using System.Net;
using System.Text.Json;

namespace FloydNetVPN.Core;

/// <summary>Offline checks: FloydNetVPN.exe --selftest (also runs on macOS via dotnet run).</summary>
public static class SelfTest
{
    private static int _pass, _fail;

    private static void Check(string name, bool ok)
    {
        if (ok) _pass++; else _fail++;
        Console.WriteLine($"{(ok ? "PASS" : "FAIL")}  {name}");
    }

    private static bool Throws(Action a) { try { a(); return false; } catch (FNException) { return true; } }

    public const string ServerKey = "VyfJrTnwqSr3HdPCV8AXeXJN8/7Y1mVOEsZIWn9vt0Q=";
    public const string DeviceKey = "kEb3o6b3VqGQWv0uWNMrqJt9xYbqbz4Q0VZJcvl8b3k=";

    public static string SampleProfileJson(string? key = DeviceKey) => JsonSerializer.Serialize(new Dictionary<string, object?>
    {
        ["format"] = "fnvpn-profile/1", ["name"] = "FloydNet", ["device"] = "carter-pc", ["owner"] = "cwatt-da",
        ["endpoint"] = "vpn.floydnetgroup.org:51820", ["server_public_key"] = ServerKey, ["address"] = "10.99.0.3/32",
        ["auth_url"] = "http://10.99.0.1:8080", ["routes"] = new[] { "192.168.0.0/24" }, ["dns"] = "192.168.0.150",
        ["dns_domains"] = new[] { "ad.floydnetgroup.com" }, ["lan_cidrs"] = new[] { "192.168.0.0/24" }, ["private_key"] = key,
    });

    public static bool Run()
    {
        // Validation
        Check("key accepts 32-byte base64", Validate.Key(ServerKey));
        Check("key rejects short / junk", !Validate.Key("abc=") && !Validate.Key(new string('A', 43) + "!"));
        Check("ipv4 parses", Validate.IPv4("192.168.0.150") == 0xC0A80096);
        Check("ipv4 rejects 256 / leading zero / 3 parts", Validate.IPv4("1.2.3.256") == null && Validate.IPv4("01.2.3.4") == null && Validate.IPv4("1.2.3") == null);
        Check("cidr parses", Validate.Cidr("192.168.0.0/24") == (0xC0A80000u, 24));
        Check("cidr rejects host bits", Validate.Cidr("192.168.0.1/24") == null);
        Check("cidr bare ip = /32", Validate.Cidr("10.0.0.1") == (0x0A000001u, 32));
        Check("overlap detection", Validate.Overlaps((0xC0A80000, 24), (0xC0A80000, 16)) && !Validate.Overlaps((0xC0A80000, 24), (0xC0A80100, 24)));
        Check("domain ok / bad", Validate.Domain("ad.floydnetgroup.com") && !Validate.Domain("a..b") && !Validate.Domain("x'; rm") && !Validate.Domain("-a.com"));
        Check("endpoint ok / bad", Validate.Endpoint("vpn.floydnetgroup.org:51820") && Validate.Endpoint("192.168.0.160:51820")
                                   && !Validate.Endpoint("vpn:0") && !Validate.Endpoint("vpn") && !Validate.Endpoint("a b:1"));

        // Profile
        var p = Profile.Parse(SampleProfileJson());
        Check("profile parses", p.Device == "carter-pc" && p.TunnelIP == "10.99.0.3" && p.PrivateKey == DeviceKey);
        Check("profile rejects wrong format", Throws(() => Profile.Parse(SampleProfileJson().Replace("fnvpn-profile/1", "x"))));
        Check("profile rejects bad key", Throws(() => Profile.Parse(SampleProfileJson("nope"))));
        Check("profile rejects junk", Throws(() => Profile.Parse("{")));
        p.PrivateKey = null;
        Check("profile json omits null key", !p.ToJson().Contains("private_key"));

        // Tunnel config validation (what the helper enforces)
        TunnelConfig Cfg() => new() { Address = "10.99.0.3", ServerPublicKey = ServerKey, Endpoint = "vpn.floydnetgroup.org:51820", Routes = ["192.168.0.0/24"], DnsServer = "192.168.0.150", DnsDomains = ["ad.floydnetgroup.com"] };
        Check("config valid", !Throws(() => Cfg().Validated()));
        Check("config refuses /0 and /7 routes", Throws(() => { var c = Cfg(); c.Routes = ["0.0.0.0/0"]; c.Validated(); }) && Throws(() => { var c = Cfg(); c.Routes = ["0.0.0.0/7"]; c.Validated(); }));
        Check("config refuses >64 routes", Throws(() => { var c = Cfg(); c.Routes = Enumerable.Range(0, 65).Select(i => $"10.{i}.0.0/16").ToList(); c.Validated(); }));
        Check("config refuses quote in domain", Throws(() => { var c = Cfg(); c.DnsDomains = ["a'b.com"]; c.Validated(); }));
        Check("config refuses bad address", Throws(() => { var c = Cfg(); c.Address = "10.99.0.3/32"; c.Validated(); }));

        // Route plan
        var (r1, c1) = RoutePlan.Plan(p, [(0x0A000000, 8)], 0x0A000001);
        Check("no conflict routes whole LAN", !c1 && r1.SequenceEqual(["192.168.0.0/24"]));
        var (r2, c2) = RoutePlan.Plan(p, [(0xC0A80000, 24)], 0xC0A80001);
        Check("conflict routes only FloydDC /32", c2 && r2.SequenceEqual(["192.168.0.150/32"]));
        p.ConflictHosts = ["192.168.0.1", "192.168.0.150"];
        var (r3, _) = RoutePlan.Plan(p, [(0xC0A80000, 24)], 0xC0A80001);
        Check("conflict never routes local gateway", r3.SequenceEqual(["192.168.0.150/32"]));
        p.ConflictHosts = null;

        // WireGuardNT config buffer (offsets verified against wireguard.h with clang)
        var priv = Convert.FromBase64String(DeviceKey);
        var peer = Convert.FromBase64String(ServerKey);
        var buf = WireGuardNT.BuildConfig(priv, peer, new IPEndPoint(IPAddress.Parse("24.220.157.160"), 51820), 25, [(0xC0A80000, 24), (0xC0A80096, 32)]);
        var s = buf.AsSpan();
        Check("buffer size 80+136+2*24", buf.Length == 264);
        Check("iface flags = private key | replace peers", BinaryPrimitives.ReadInt32LittleEndian(s) == 0b1010);
        Check("iface private key @6", s.Slice(6, 32).SequenceEqual(priv));
        Check("iface peers count @72", BinaryPrimitives.ReadUInt32LittleEndian(s[72..]) == 1);
        var ps = s[80..];
        Check("peer flags", BinaryPrimitives.ReadInt32LittleEndian(ps) == (1 | 4 | 8 | 32));
        Check("peer public key @8", ps.Slice(8, 32).SequenceEqual(peer));
        Check("peer keepalive @72", BinaryPrimitives.ReadUInt16LittleEndian(ps[72..]) == 25);
        Check("peer endpoint AF_INET, port BE, addr", BinaryPrimitives.ReadUInt16LittleEndian(ps[76..]) == 2
              && BinaryPrimitives.ReadUInt16BigEndian(ps[78..]) == 51820 && ps.Slice(80, 4).SequenceEqual(new byte[] { 24, 220, 157, 160 }));
        Check("peer allowed count @128", BinaryPrimitives.ReadUInt32LittleEndian(ps[128..]) == 2);
        var a1 = s[(216 + 24)..];
        Check("allowed ip #2 = 192.168.0.150/32 AF_INET", a1.Slice(0, 4).SequenceEqual(new byte[] { 192, 168, 0, 150 }) && BinaryPrimitives.ReadUInt16LittleEndian(a1[16..]) == 2 && a1[18] == 32);

        // Stats parse: fake a driver reply.
        BinaryPrimitives.WriteUInt64LittleEndian(s[(80 + 104)..], 1234);
        BinaryPrimitives.WriteUInt64LittleEndian(s[(80 + 112)..], 5678);
        BinaryPrimitives.WriteUInt64LittleEndian(s[(80 + 120)..], 116444736000000000UL + 17_000_000_000_000_000UL);
        var st = WireGuardNT.ParseStats(s);
        Check("stats parse tx/rx/handshake/endpoint", st is { Tx: 1234, Rx: 5678 } && Math.Abs(st.Value.LastHandshake!.Value - 1_700_000_000) < 1 && st.Value.Endpoint == "24.220.157.160:51820");

        // Helper protocol round trip
        var req = new HelperRequest { Cmd = "up", Config = Cfg() };
        var back = JsonSerializer.Deserialize<HelperRequest>(JsonSerializer.Serialize(req, FNVPN.Json), FNVPN.Json)!;
        Check("pipe json round trip", back.Cmd == "up" && back.Config!.Routes[0] == "192.168.0.0/24" && JsonSerializer.Serialize(req, FNVPN.Json).Contains("\"serverPublicKey\""));
        Check("unknown helper command refused", HelperService.Handle(new HelperRequest { Cmd = "rm -rf" }) is { Ok: false });
        Check("helper refuses bad config", HelperService.Handle(new HelperRequest { Cmd = "up", Config = new TunnelConfig() }) is { Ok: false });

        // X25519 (RFC 7748 §6.1 vectors)
        var alice = Convert.FromHexString("77076d0a7318a57d3c16c17251b26645df4c2f87ebc0992ab177fba51db92c2a");
        var bob = Convert.FromHexString("5dab087e624a8a4b79e17f8b83800ee66f3bb1292618b6fd1c2f8b27ff88e0eb");
        Check("x25519 alice public", Convert.ToHexString(X25519.PublicKey(alice)).ToLowerInvariant() == "8520f0098930a754748b7ddcb43ef75a0dbf3a0d26381af4eba4a98eaa9b4e6a");
        Check("x25519 bob public", Convert.ToHexString(X25519.PublicKey(bob)).ToLowerInvariant() == "de9edb7d7b7dc1b4d35b61c2ece435373f8343c85b78674dadfc7e146f882b4f");
        Check("x25519 shared secret agrees", Convert.ToHexString(X25519.ScalarMult(alice, X25519.PublicKey(bob))).ToLowerInvariant()
              == "4a5d9d5ba4ce2de1728e3bf480350f25e07e21c947d19e3376f09b3c1e161742"
              && X25519.ScalarMult(bob, X25519.PublicKey(alice)).AsSpan().SequenceEqual(X25519.ScalarMult(alice, X25519.PublicKey(bob))));
        var fresh = X25519.NewPrivateKey();
        Check("x25519 new key is clamped and valid", (fresh[0] & 7) == 0 && (fresh[31] & 0xC0) == 0x40 && Validate.Key(Convert.ToBase64String(X25519.PublicKey(fresh))));

        // Built-in server details
        var cc = ClientConfig.BuiltIn;
        Check("built-in client config parses", cc.RegisterUrls[0].StartsWith("https://") && Validate.Key(cc.ServerPublicKey));
        Check("client config refuses http url", Throws(() => ClientConfig.Parse(JsonSerializer.Serialize(new Dictionary<string, object>
        {
            ["format"] = "fnvpn-client/1", ["register_urls"] = new[] { "http://x" }, ["cert_sha256"] = cc.CertSha256,
            ["server_public_key"] = cc.ServerPublicKey, ["endpoint"] = cc.Endpoint,
        }))));
        if (Environment.GetEnvironmentVariable("FNVPN_REGPROBE") is { } rp)
        {
            // Live: wrong credentials against the real service (pinned cert), then a wrong pin.
            var live = JsonSerializer.Deserialize<ClientConfig>(JsonSerializer.Serialize(cc))!;
            live.RegisterUrls = [rp];
            try { new RegisterClient(live).Register("fnvpn-probe", "x", "000000", ServerKey, "probe").GetAwaiter().GetResult(); Console.WriteLine("probe: unexpected success"); }
            catch (Exception e) { Console.WriteLine("probe (right pin): " + e.Message); }
            live.CertSha256 = Convert.ToBase64String(new byte[32]);
            try { new RegisterClient(live).Register("fnvpn-probe", "x", "000000", ServerKey, "probe").GetAwaiter().GetResult(); }
            catch (Exception e) { Console.WriteLine("probe (wrong pin): " + e.Message); }
        }

        // QR
        var qr = QR.Encode("otpauth://totp/FloydNet%20VPN:cwatt-da?secret=JBSWY3DPEHPK3PXPJBSWY3DPEHPK3PXP&issuer=FloydNet%20VPN&algorithm=SHA1&digits=6&period=30");
        Check("qr size is a valid version", (qr.GetLength(0) - 17) % 4 == 0 && qr.GetLength(0) >= 21);
        Check("qr has finder patterns", qr[0, 0] && qr[0, 6] && !qr[1, 1] && qr[2, 2] && qr[0, qr.GetLength(0) - 1]);

        if (Environment.GetEnvironmentVariable("FNVPN_QRDUMP") is { } qd)
        {
            Directory.CreateDirectory(qd);
            foreach (var len in new[] { 20, 80, 140, 200, 300, 500, 900 })
            {
                var text = "otpauth://totp/" + new string('x', len);
                var mm = QR.Encode(text);
                int n = mm.GetLength(0);
                File.WriteAllLines(Path.Join(qd, $"{len}.txt"), [text, .. Enumerable.Range(0, n).Select(y => string.Concat(Enumerable.Range(0, n).Select(x => mm[y, x] ? '1' : '0')))]);
            }
        }

        if (Environment.GetEnvironmentVariable("FNVPN_AUTHPROBE") is { } probe)
        {
            try { new AuthClient(probe).Login("cwatt-da", "pw", "123456").GetAwaiter().GetResult(); }
            catch (Exception e) { Console.WriteLine("probe reply: " + e.Message); }
        }

        Check("bytes format", Fmt.Bytes(1536) == "1.5 KB" && Fmt.Bytes(12) == "12 B");
        Check("grouped secret", Fmt.Grouped("ABCDEFGHIJ") == "ABCD EFGH IJ");

        Console.WriteLine($"\n{_pass} passed, {_fail} failed");
        return _fail == 0;
    }
}
