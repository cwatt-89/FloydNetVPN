using System.Diagnostics;
using System.Net;
using System.Net.Sockets;
using System.Security.AccessControl;
using System.Security.Principal;

namespace FloydNetVPN.Core;

/// <summary>
/// Runs inside the helper service (SYSTEM). Owns the WireGuardNT adapter "FloydNet":
/// creates it, configures the one peer, sets the address/routes with netsh (active store only,
/// so nothing survives a reboot), and adds an NRPT rule for split DNS. All inputs are validated
/// before they get here; netsh/PowerShell get argument lists, never a command string built from input.
/// </summary>
public sealed class Tunnel
{
    private static readonly Guid AdapterGuid = new("5f0c6a64-7e0e-4c55-9a6c-46c1f0e3d2a1");
    private readonly object _lock = new();
    private WireGuardNT? _wg;
    private nint _adapter;
    private TunnelConfig? _cfg;
    private bool _nrpt;
    public string? LastError { get; private set; }
    public static Action<string> Log = s => Console.Error.WriteLine("[helper] " + s);

    private WireGuardNT Wg => _wg ??= new WireGuardNT(Path.Join(AppContext.BaseDirectory, "wireguard.dll"));

    // MARK: device key (C:\ProgramData\FloydNetVPN\device.key — SYSTEM + Administrators only)

    public static void SecureDataDir()
    {
        var ds = new DirectorySecurity();
        ds.SetAccessRuleProtection(true, false);
        var sys = new SecurityIdentifier(WellKnownSidType.LocalSystemSid, null);
        var adm = new SecurityIdentifier(WellKnownSidType.BuiltinAdministratorsSid, null);
        foreach (var sid in new[] { sys, adm })
            ds.AddAccessRule(new FileSystemAccessRule(sid, FileSystemRights.FullControl,
                InheritanceFlags.ContainerInherit | InheritanceFlags.ObjectInherit, PropagationFlags.None, AccessControlType.Allow));
        var di = Directory.CreateDirectory(FNVPN.DataDir);
        di.SetAccessControl(ds);
    }

    public static bool HasKey() => File.Exists(FNVPN.KeyFile) && Validate.Key(File.ReadAllText(FNVPN.KeyFile).Trim());

    public static void StoreKey(string key)
    {
        if (!Validate.Key(key)) throw new FNException("bad key");
        SecureDataDir();
        var tmp = FNVPN.KeyFile + ".new";
        File.WriteAllText(tmp, key + "\n");
        File.Move(tmp, FNVPN.KeyFile, overwrite: true);
    }

    /// <summary>The device key for self-service registration: made here (SYSTEM) so the private
    /// half never passes through the app. Reuses the stored key unless <paramref name="fresh"/>.</summary>
    public static string EnsureKey(bool fresh)
    {
        if (fresh || !HasKey()) StoreKey(Convert.ToBase64String(X25519.NewPrivateKey()));
        return PublicKeyOfStored()!;
    }

    public static string? PublicKeyOfStored() =>
        HasKey() ? Convert.ToBase64String(X25519.PublicKey(LoadKey())) : null;

    public static void ClearKey() { try { File.Delete(FNVPN.KeyFile); } catch { } }

    private static byte[] LoadKey()
    {
        if (!File.Exists(FNVPN.KeyFile)) throw new FNException("No device key on this PC. Re-import the .fnvpn profile.");
        var k = File.ReadAllText(FNVPN.KeyFile).Trim();
        if (!Validate.Key(k)) throw new FNException("Stored device key is corrupt.");
        return Convert.FromBase64String(k);
    }

    // MARK: up / down / status

    public TunnelStatus Up(TunnelConfig cfg)
    {
        lock (_lock)
        {
            DownLocked();
            LastError = null;
            var key = LoadKey();

            int colon = cfg.Endpoint.LastIndexOf(':');
            string host = cfg.Endpoint[..colon];
            int port = int.Parse(cfg.Endpoint[(colon + 1)..]);
            IPAddress ip = Validate.IPv4(host) != null ? IPAddress.Parse(host)
                : Dns.GetHostAddresses(host).FirstOrDefault(a => a.AddressFamily == AddressFamily.InterNetwork)
                  ?? throw new FNException($"Can't find the VPN server {host} in DNS.");
            uint ipv = RoutePlan.ToUInt(ip);
            var routes = cfg.Routes.Select(r => Validate.Cidr(r)!.Value).ToList();
            if (routes.Any(r => Validate.Overlaps(r, (ipv, 32))))
                throw new FNException("A route contains the VPN server's own address.");

            try
            {
                // The adapter disappears when its last handle closes (including on helper exit);
                // reuse one by name only if something else still holds it open.
                _adapter = Wg.Open(FNVPN.AdapterName);
                if (_adapter == 0) _adapter = Wg.Create(FNVPN.AdapterName, "FloydNet VPN", AdapterGuid);
                Wg.SetConfig(_adapter, WireGuardNT.BuildConfig(key, Convert.FromBase64String(cfg.ServerPublicKey),
                    new IPEndPoint(ip, port), (ushort)cfg.Keepalive, routes));
                Wg.SetUp(_adapter, true);
                _cfg = cfg;

                string ifc = $"name={FNVPN.AdapterName}";
                Netsh("interface", "ipv4", "set", "subinterface", FNVPN.AdapterName, "mtu=1380", "store=active");
                Netsh("interface", "ipv4", "add", "address", ifc, $"address={cfg.Address}", "mask=255.255.255.255", "store=active");
                Netsh("interface", "ipv4", "set", "interface", FNVPN.AdapterName, "metric=5");
                foreach (var r in cfg.Routes)
                    Netsh("interface", "ipv4", "add", "route", $"prefix={r}", $"interface={FNVPN.AdapterName}", "metric=5", "store=active");
                if (cfg.DnsServer != null && cfg.DnsDomains.Count > 0)
                {
                    AddNrpt(cfg.DnsDomains, cfg.DnsServer);
                    SetSuffix(cfg.DnsDomains[0]);
                }
                Log($"up {FNVPN.AdapterName} {cfg.Address} -> {ip}:{port} routes [{string.Join(", ", cfg.Routes)}]");
                return StatusLocked();
            }
            catch
            {
                DownLocked();
                throw;
            }
        }
    }

    public TunnelStatus Down()
    {
        lock (_lock) { DownLocked(); return StatusLocked(); }
    }

    private void DownLocked()
    {
        if (_nrpt || _cfg != null) RemoveNrpt();
        _nrpt = false;
        if (_adapter != 0)
        {
            try { Wg.SetUp(_adapter, false); } catch { }
            Wg.Close(_adapter);   // closing the last handle removes the adapter, its address and routes
            _adapter = 0;
            Log("down");
        }
        _cfg = null;
    }

    public TunnelStatus Status()
    {
        lock (_lock) return StatusLocked();
    }

    private TunnelStatus StatusLocked()
    {
        if (_adapter == 0 || _cfg == null) return new TunnelStatus { Up = false, Error = LastError };
        var st = new TunnelStatus { Up = true, Interface = FNVPN.AdapterName, Address = _cfg.Address, Endpoint = _cfg.Endpoint, Routes = _cfg.Routes };
        if (Wg.Stats(_adapter) is { } s)
        {
            st.RxBytes = s.Rx; st.TxBytes = s.Tx; st.LastHandshake = s.LastHandshake;
            if (s.Endpoint != null) st.Endpoint = s.Endpoint;
        }
        return st;
    }

    // MARK: netsh / NRPT

    private static void Netsh(params string[] args)
    {
        var (rc, output) = Run("netsh.exe", args);
        if (rc != 0) throw new FNException($"netsh {string.Join(' ', args.Take(4))}: {output.Trim()}");
    }

    private void AddNrpt(List<string> domains, string server)
    {
        RemoveNrpt();
        // Domains and server are validated (letters/digits/dots/hyphens, dotted IPv4), so they can't
        // break out of the single-quoted PowerShell literals below.
        var ns = string.Join(",", domains.SelectMany(d => new[] { $"'{d}'", $"'.{d}'" }));
        var (rc, output) = PowerShell($"Add-DnsClientNrptRule -Namespace {ns} -NameServers '{server}' -Comment '{FNVPN.NrptComment}' -ErrorAction Stop; Clear-DnsClientCache");
        if (rc != 0) throw new FNException("Couldn't add the split-DNS rule: " + output.Trim());
        _nrpt = true;
    }

    /// <summary>Gives the tunnel adapter a connection-specific DNS suffix, so Windows tries
    /// "floyddc" as "floyddc.ad.floydnetgroup.com" (which the NRPT rule then sends to FloydDC).
    /// The suffix lives on the adapter, so it disappears with it on disconnect. Not fatal on failure.</summary>
    private static void SetSuffix(string domain)
    {
        // domain is validated (letters/digits/dots/hyphens): safe inside the single-quoted literal.
        var (rc, output) = PowerShell($"Set-DnsClient -InterfaceAlias '{FNVPN.AdapterName}' -ConnectionSpecificSuffix '{domain}' -ErrorAction Stop; Clear-DnsClientCache");
        Log(rc == 0 ? $"dns suffix {domain}" : "dns suffix failed: " + output.Trim());
    }

    public static void RemoveNrpt()
    {
        PowerShell($"Get-DnsClientNrptRule | Where-Object Comment -eq '{FNVPN.NrptComment}' | Remove-DnsClientNrptRule -Force; Clear-DnsClientCache");
    }

    private static (int, string) PowerShell(string script) =>
        Run(PowerShellPath, ["-NoProfile", "-NonInteractive", "-ExecutionPolicy", "Bypass", "-Command", script]);

    public static (int, string) Run(string exe, IEnumerable<string> args)
    {
        var psi = new ProcessStartInfo(Path.IsPathRooted(exe) ? exe : Path.Join(Environment.SystemDirectory, exe))
        {
            RedirectStandardOutput = true, RedirectStandardError = true, UseShellExecute = false, CreateNoWindow = true,
        };
        foreach (var a in args) psi.ArgumentList.Add(a);
        using var p = Process.Start(psi)!;
        var o = p.StandardOutput.ReadToEndAsync();
        var e = p.StandardError.ReadToEnd();
        p.WaitForExit(30000);
        return (p.HasExited ? p.ExitCode : -1, o.Result + e);
    }

    public static string PowerShellPath => Path.Join(Environment.SystemDirectory, "WindowsPowerShell", "v1.0", "powershell.exe");
}
