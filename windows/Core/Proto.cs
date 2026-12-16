using System.Net;
using System.Net.NetworkInformation;
using System.Net.Sockets;
using System.Text.Json;
using System.Text.Json.Serialization;

namespace FloydNetVPN.Core;

/// <summary>Shared between the app (runs as the user) and the helper service (runs as SYSTEM).
/// The helper trusts nothing the app sends: every field goes through <see cref="TunnelConfig.Validated"/>.</summary>
public static class FNVPN
{
    public const string ServiceName = "FloydNetVPNHelper";
    public const string ServiceDisplay = "FloydNet VPN Helper";
    public const string PipeName = "FloydNetVPN.Helper";
    public const string AdapterName = "FloydNet";
    public const int ProtocolVersion = 1;
    /// <summary>Bumped whenever the helper changes, so the app offers to update it.</summary>
    public const string HelperVersion = "0.2.0";
    public const string NrptComment = "FloydNet VPN";

    public static string ProgramDir => Path.Join(Environment.GetFolderPath(Environment.SpecialFolder.ProgramFiles), "FloydNet VPN");
    public static string InstalledExe => Path.GetFullPath(Path.Join(ProgramDir, "FloydNetVPN.exe"));
    public static string DataDir => Path.Join(Environment.GetFolderPath(Environment.SpecialFolder.CommonApplicationData), "FloydNetVPN");
    public static string KeyFile => Path.Join(DataDir, "device.key");
    public static string OwnerFile => Path.Join(DataDir, "owner.sid");
    public static string UserDir => Path.Join(Environment.GetFolderPath(Environment.SpecialFolder.LocalApplicationData), "FloydNetVPN");

    public static readonly JsonSerializerOptions Json = new()
    {
        PropertyNamingPolicy = JsonNamingPolicy.CamelCase,
        DefaultIgnoreCondition = JsonIgnoreCondition.WhenWritingNull,
    };
}

public sealed class FNException(string message) : Exception(message);

// MARK: - Profile (.fnvpn from fnvpn-admin add-device)

public sealed class Profile
{
    [JsonPropertyName("format")] public string Format { get; set; } = "";
    [JsonPropertyName("name")] public string Name { get; set; } = "";
    [JsonPropertyName("device")] public string Device { get; set; } = "";
    [JsonPropertyName("owner")] public string Owner { get; set; } = "";
    [JsonPropertyName("endpoint")] public string Endpoint { get; set; } = "";
    [JsonPropertyName("server_public_key")] public string ServerPublicKey { get; set; } = "";
    [JsonPropertyName("address")] public string Address { get; set; } = "";
    [JsonPropertyName("auth_url")] public string AuthUrl { get; set; } = "";
    [JsonPropertyName("routes")] public List<string> Routes { get; set; } = [];
    [JsonPropertyName("dns")] public string Dns { get; set; } = "";
    [JsonPropertyName("dns_domains")] public List<string> DnsDomains { get; set; } = [];
    [JsonPropertyName("lan_cidrs")] public List<string> LanCidrs { get; set; } = [];
    [JsonPropertyName("private_key")] public string? PrivateKey { get; set; }
    [JsonPropertyName("conflict_hosts")] public List<string>? ConflictHosts { get; set; }

    private static readonly JsonSerializerOptions Opts = new() { DefaultIgnoreCondition = JsonIgnoreCondition.WhenWritingNull, WriteIndented = true };

    public static Profile Parse(string json)
    {
        Profile p;
        try { p = JsonSerializer.Deserialize<Profile>(json, Opts) ?? throw new FNException("Empty profile."); }
        catch (JsonException e) { throw new FNException("Not a FloydNet VPN profile: " + e.Message); }
        if (p.Format != "fnvpn-profile/1") throw new FNException($"Unsupported profile format {p.Format}.");
        if (!Validate.Key(p.ServerPublicKey)) throw new FNException("Profile has a bad server key.");
        if (p.PrivateKey != null && !Validate.Key(p.PrivateKey)) throw new FNException("Profile has a bad device key.");
        if (Validate.Cidr(p.Address) == null) throw new FNException("Profile has a bad address.");
        if (!Validate.Endpoint(p.Endpoint)) throw new FNException("Profile has a bad endpoint.");
        if (!Uri.TryCreate(p.AuthUrl, UriKind.Absolute, out var u) || u.Scheme != "http" && u.Scheme != "https") throw new FNException("Profile has a bad sign-in URL.");
        foreach (var r in p.Routes.Concat(p.LanCidrs)) if (Validate.Cidr(r) == null) throw new FNException($"Profile has a bad route {r}.");
        if (Validate.IPv4(p.Dns) == null) throw new FNException("Profile has a bad DNS server.");
        if (!p.DnsDomains.All(Validate.Domain)) throw new FNException("Profile has a bad DNS domain.");
        return p;
    }

    public string ToJson() => JsonSerializer.Serialize(this, Opts);
    [JsonIgnore] public string TunnelIP => Address.Split('/')[0];
}

// MARK: - Built-in server details (clients/server.json, embedded at build time)

public sealed class ClientConfig
{
    [JsonPropertyName("format")] public string Format { get; set; } = "";
    [JsonPropertyName("name")] public string Name { get; set; } = "";
    [JsonPropertyName("register_urls")] public List<string> RegisterUrls { get; set; } = [];
    [JsonPropertyName("cert_sha256")] public string CertSha256 { get; set; } = "";
    [JsonPropertyName("server_public_key")] public string ServerPublicKey { get; set; } = "";
    [JsonPropertyName("endpoint")] public string Endpoint { get; set; } = "";

    public static ClientConfig Parse(string json)
    {
        var c = JsonSerializer.Deserialize<ClientConfig>(json) ?? throw new FNException("empty client config");
        if (c.Format != "fnvpn-client/1" || !Validate.Key(c.ServerPublicKey) || !Validate.Endpoint(c.Endpoint)
            || c.RegisterUrls.Count == 0 || c.RegisterUrls.Any(u => !u.StartsWith("https://"))
            || Convert.FromBase64String(c.CertSha256).Length != 32)
            throw new FNException("bad built-in client config");
        return c;
    }

    private static ClientConfig? _builtIn;
    public static ClientConfig BuiltIn => _builtIn ??= Load();

    private static ClientConfig Load()
    {
        using var s = typeof(ClientConfig).Assembly.GetManifestResourceStream("server.json")
                      ?? throw new FNException("server.json not embedded");
        return Parse(new StreamReader(s).ReadToEnd());
    }
}

// MARK: - Helper protocol (one JSON object per line over the named pipe)

public sealed class TunnelConfig
{
    public string Address { get; set; } = "";          // tunnel IP, no prefix
    public string ServerPublicKey { get; set; } = "";
    public string Endpoint { get; set; } = "";         // host:port
    public List<string> Routes { get; set; } = [];
    public string? DnsServer { get; set; }
    public List<string> DnsDomains { get; set; } = [];
    public int Keepalive { get; set; } = 25;

    public TunnelConfig Validated()
    {
        if (!Validate.Key(ServerPublicKey)) throw new FNException("bad key");
        if (Validate.IPv4(Address) == null) throw new FNException("bad address");
        if (!Validate.Endpoint(Endpoint)) throw new FNException("bad endpoint");
        if (Routes.Count is 0 or > 64) throw new FNException("bad route list");
        foreach (var r in Routes)
            if (Validate.Cidr(r) is not { } c || c.Prefix < 8) throw new FNException($"refusing route {r}");
        if (DnsServer != null && Validate.IPv4(DnsServer) == null) throw new FNException("bad dns server");
        if (DnsDomains.Count > 8 || !DnsDomains.All(Validate.Domain)) throw new FNException("bad dns domain");
        if (Keepalive is < 0 or > 120) throw new FNException("bad keepalive");
        return this;
    }
}

public sealed class HelperRequest
{
    public string Cmd { get; set; } = "";              // version | status | up | down | setKey | clearKey | genKey
    public TunnelConfig? Config { get; set; }
    public string? Key { get; set; }
    public bool? Fresh { get; set; }                   // genKey: replace an existing key
}

public sealed class TunnelStatus
{
    public bool Up { get; set; }
    public string? Interface { get; set; }
    public string? Address { get; set; }
    public string? Endpoint { get; set; }
    public double? LastHandshake { get; set; }         // unix seconds
    public ulong RxBytes { get; set; }
    public ulong TxBytes { get; set; }
    public List<string> Routes { get; set; } = [];
    public string? Error { get; set; }
}

public sealed class HelperResponse
{
    public bool Ok { get; set; }
    public string? Error { get; set; }
    public string? Version { get; set; }
    public int? ProtocolVersion { get; set; }
    public TunnelStatus? Status { get; set; }
    public bool? HasKey { get; set; }
    public string? DevicePublicKey { get; set; }
}

// MARK: - Validation

public static class Validate
{
    /// <summary>WireGuard key: 32 bytes base64 (44 chars, ends in '=').</summary>
    public static bool Key(string? s)
    {
        if (s is not { Length: 44 } || !s.EndsWith('=')) return false;
        if (!s.All(c => c is >= 'A' and <= 'Z' or >= 'a' and <= 'z' or >= '0' and <= '9' or '+' or '/' or '=')) return false;
        try { return Convert.FromBase64String(s).Length == 32; } catch { return false; }
    }

    public static uint? IPv4(string? s)
    {
        if (s == null) return null;
        var parts = s.Split('.');
        if (parts.Length != 4) return null;
        uint v = 0;
        foreach (var p in parts)
        {
            if (p.Length is 0 or > 3 || !p.All(char.IsAsciiDigit) || p.Length > 1 && p[0] == '0') return null;
            var n = uint.Parse(p);
            if (n > 255) return null;
            v = v << 8 | n;
        }
        return v;
    }

    public static string IpString(uint v) => $"{v >> 24 & 255}.{v >> 16 & 255}.{v >> 8 & 255}.{v & 255}";

    /// <summary>"a.b.c.d/n" → (network, prefix); bare IP = /32. Host bits must be zero.</summary>
    public static (uint Net, int Prefix)? Cidr(string? s)
    {
        if (s == null) return null;
        var parts = s.Split('/');
        if (parts.Length > 2 || IPv4(parts[0]) is not { } ip) return null;
        int prefix = 32;
        if (parts.Length == 2 && (!parts[1].All(char.IsAsciiDigit) || !int.TryParse(parts[1], out prefix) || prefix is < 0 or > 32)) return null;
        uint mask = Mask(prefix);
        return (ip & ~mask) == 0 ? (ip, prefix) : null;
    }

    public static uint Mask(int prefix) => prefix == 0 ? 0 : ~0u << (32 - prefix);

    public static bool Overlaps((uint Net, int Prefix) a, (uint Net, int Prefix) b)
    {
        uint m = Mask(Math.Min(a.Prefix, b.Prefix));
        return (a.Net & m) == (b.Net & m);
    }

    public static bool Domain(string? s)
    {
        if (s is null || s.Length is < 1 or > 253) return false;
        return s.Split('.').All(l => l.Length is >= 1 and <= 63 && l[0] != '-' && l[^1] != '-'
                                     && l.All(c => char.IsAsciiLetterOrDigit(c) || c == '-'));
    }

    /// <summary>host:port where host is an IPv4 address or DNS name.</summary>
    public static bool Endpoint(string? s)
    {
        if (s == null) return false;
        int i = s.LastIndexOf(':');
        if (i <= 0) return false;
        var host = s[..i]; var port = s[(i + 1)..];
        if (port.Length == 0 || !port.All(char.IsAsciiDigit) || !int.TryParse(port, out var p) || p is < 1 or > 65535) return false;
        return IPv4(host) != null || Domain(host);
    }
}

// MARK: - Route planning

public static class RoutePlan
{
    /// <summary>If a FloydNet range overlaps a network this PC is directly on (a home router also on
    /// 192.168.0.x), route only specific FloydNet hosts as /32s — never the local gateway.</summary>
    public static (List<string> Routes, bool Conflict) Plan(Profile p, IEnumerable<(uint Net, int Prefix)> local, uint? gateway)
    {
        var localList = local.ToList();
        var outp = new List<string>();
        bool conflict = false;
        foreach (var r in p.Routes)
        {
            if (Validate.Cidr(r) is not { } c) continue;
            if (c.Prefix < 32 && localList.Any(l => Validate.Overlaps(l, c)))
            {
                conflict = true;
                var hosts = p.ConflictHosts is { Count: > 0 } h ? h : [p.Dns];
                foreach (var host in hosts)
                {
                    if (Validate.IPv4(host) is not { } ip || !Validate.Overlaps((ip, 32), c) || ip == gateway) continue;
                    var s = host + "/32";
                    if (!outp.Contains(s)) outp.Add(s);
                }
            }
            else if (!outp.Contains(r)) outp.Add(r);
        }
        return (outp, conflict);
    }

    /// <summary>IPv4 networks on this PC's own adapters (not loopback, not our tunnel) and the default gateway.</summary>
    public static (List<(uint, int)> Nets, uint? Gateway) LocalNetworks()
    {
        var nets = new List<(uint, int)>();
        uint? gw = null;
        foreach (var ni in NetworkInterface.GetAllNetworkInterfaces())
        {
            if (ni.OperationalStatus != OperationalStatus.Up || ni.NetworkInterfaceType == NetworkInterfaceType.Loopback
                || ni.Name == FNVPN.AdapterName || ni.Description.Contains("WireGuard", StringComparison.OrdinalIgnoreCase)) continue;
            var props = ni.GetIPProperties();
            foreach (var ua in props.UnicastAddresses)
            {
                if (ua.Address.AddressFamily != AddressFamily.InterNetwork) continue;
                uint ip = ToUInt(ua.Address);
                int prefix = ua.PrefixLength;
                nets.Add((ip & Validate.Mask(prefix), prefix));
            }
            foreach (var g in props.GatewayAddresses)
                if (g.Address.AddressFamily == AddressFamily.InterNetwork && !g.Address.Equals(IPAddress.Any)) gw ??= ToUInt(g.Address);
        }
        return (nets, gw);
    }

    public static uint ToUInt(IPAddress a)
    {
        var b = a.GetAddressBytes();
        return (uint)(b[0] << 24 | b[1] << 16 | b[2] << 8 | b[3]);
    }
}
