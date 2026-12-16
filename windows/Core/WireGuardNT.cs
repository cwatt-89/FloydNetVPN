using System.Buffers.Binary;
using System.Net;
using System.Runtime.InteropServices;

namespace FloydNetVPN.Core;

/// <summary>
/// Thin wrapper over wireguard.dll (WireGuardNT, the official signed kernel driver + API).
/// The DLL is loaded by full path from the install directory (never the search path).
/// Configuration structs are built as raw byte buffers with explicit offsets that match
/// wireguard.h on 64-bit Windows (x64 / ARM64), where every struct is 8-byte aligned.
/// </summary>
public sealed unsafe class WireGuardNT : IDisposable
{
    private readonly nint _lib;
    private readonly delegate* unmanaged[Stdcall]<char*, char*, Guid*, nint> _create;
    private readonly delegate* unmanaged[Stdcall]<char*, nint> _open;
    private readonly delegate* unmanaged[Stdcall]<nint, void> _close;
    private readonly delegate* unmanaged[Stdcall]<nint, ulong*, void> _getLuid;
    private readonly delegate* unmanaged[Stdcall]<nint, int, int> _setState;
    private readonly delegate* unmanaged[Stdcall]<nint, byte*, uint, int> _setConfig;
    private readonly delegate* unmanaged[Stdcall]<nint, byte*, uint*, int> _getConfig;
    private readonly delegate* unmanaged[Stdcall]<uint> _driverVersion;

    // Layout constants (see wireguard.h).
    public const int IfaceSize = 80, PeerSize = 136, AllowedIpSize = 24;
    private const int IFACE_HAS_PRIVATE_KEY = 1 << 1, IFACE_REPLACE_PEERS = 1 << 3;
    private const int PEER_HAS_PUBLIC_KEY = 1 << 0, PEER_HAS_KEEPALIVE = 1 << 2, PEER_HAS_ENDPOINT = 1 << 3,
        PEER_REPLACE_ALLOWED_IPS = 1 << 5;

    public WireGuardNT(string dllPath)
    {
        // LOAD_LIBRARY_SEARCH_DLL_LOAD_DIR | LOAD_LIBRARY_SEARCH_SYSTEM32: no DLL planting via the search path.
        _lib = LoadLibraryExW(dllPath, 0, 0x00000100 | 0x00000800);
        if (_lib == 0) throw new FNException($"Can't load {dllPath} (error {Marshal.GetLastWin32Error()}).");
        nint F(string name) => NativeLibrary.GetExport(_lib, name);
        _create = (delegate* unmanaged[Stdcall]<char*, char*, Guid*, nint>)F("WireGuardCreateAdapter");
        _open = (delegate* unmanaged[Stdcall]<char*, nint>)F("WireGuardOpenAdapter");
        _close = (delegate* unmanaged[Stdcall]<nint, void>)F("WireGuardCloseAdapter");
        _getLuid = (delegate* unmanaged[Stdcall]<nint, ulong*, void>)F("WireGuardGetAdapterLUID");
        _setState = (delegate* unmanaged[Stdcall]<nint, int, int>)F("WireGuardSetAdapterState");
        _setConfig = (delegate* unmanaged[Stdcall]<nint, byte*, uint, int>)F("WireGuardSetConfiguration");
        _getConfig = (delegate* unmanaged[Stdcall]<nint, byte*, uint*, int>)F("WireGuardGetConfiguration");
        _driverVersion = (delegate* unmanaged[Stdcall]<uint>)F("WireGuardGetRunningDriverVersion");
    }

    public void Dispose() { if (_lib != 0) FreeLibrary(_lib); }

    public uint DriverVersion => _driverVersion();

    public nint Create(string name, string tunnelType, Guid guid)
    {
        nint h;
        fixed (char* n = name) fixed (char* t = tunnelType) h = _create(n, t, &guid);
        if (h == 0) throw new FNException($"WireGuardCreateAdapter failed (error {Marshal.GetLastWin32Error()}).");
        return h;
    }

    public nint Open(string name)
    {
        fixed (char* n = name) return _open(n);
    }

    public void Close(nint h) { if (h != 0) _close(h); }

    public ulong Luid(nint h) { ulong l; _getLuid(h, &l); return l; }

    public void SetUp(nint h, bool up)
    {
        if (_setState(h, up ? 1 : 0) == 0) throw new FNException($"WireGuardSetAdapterState failed (error {Marshal.GetLastWin32Error()}).");
    }

    /// <summary>Interface with our private key and exactly one peer (the VPN server).</summary>
    public static byte[] BuildConfig(byte[] privateKey, byte[] peerKey, IPEndPoint endpoint, ushort keepalive,
                                     IReadOnlyList<(uint Net, int Prefix)> allowed)
    {
        var buf = new byte[IfaceSize + PeerSize + AllowedIpSize * allowed.Count];
        var s = buf.AsSpan();
        // WIREGUARD_INTERFACE
        BinaryPrimitives.WriteInt32LittleEndian(s, IFACE_HAS_PRIVATE_KEY | IFACE_REPLACE_PEERS); // Flags @0
        // ListenPort @4 = 0 (random)
        privateKey.CopyTo(s[6..]);                                                              // PrivateKey @6
        BinaryPrimitives.WriteUInt32LittleEndian(s[72..], 1);                                   // PeersCount @72 (DWORD-aligned after 2 keys)
        // WIREGUARD_PEER @80
        var p = s[IfaceSize..];
        BinaryPrimitives.WriteInt32LittleEndian(p, PEER_HAS_PUBLIC_KEY | PEER_HAS_KEEPALIVE | PEER_HAS_ENDPOINT | PEER_REPLACE_ALLOWED_IPS);
        peerKey.CopyTo(p[8..]);                                                                 // PublicKey @8
        BinaryPrimitives.WriteUInt16LittleEndian(p[72..], keepalive);                           // PersistentKeepalive @72
        // SOCKADDR_INET @76 (sockaddr_in): family, port (network order), addr
        BinaryPrimitives.WriteUInt16LittleEndian(p[76..], 2);                                   // AF_INET
        BinaryPrimitives.WriteUInt16BigEndian(p[78..], (ushort)endpoint.Port);
        endpoint.Address.GetAddressBytes().CopyTo(p[80..]);
        BinaryPrimitives.WriteUInt32LittleEndian(p[128..], (uint)allowed.Count);               // AllowedIPsCount @128
        // WIREGUARD_ALLOWED_IP[] @216
        for (int i = 0; i < allowed.Count; i++)
        {
            var a = s[(IfaceSize + PeerSize + AllowedIpSize * i)..];
            BinaryPrimitives.WriteUInt32BigEndian(a, allowed[i].Net);                           // V4 @0
            BinaryPrimitives.WriteUInt16LittleEndian(a[16..], 2);                               // AddressFamily @16
            a[18] = (byte)allowed[i].Prefix;                                                    // Cidr @18
        }
        return buf;
    }

    public void SetConfig(nint h, byte[] cfg)
    {
        fixed (byte* b = cfg)
            if (_setConfig(h, b, (uint)cfg.Length) == 0)
                throw new FNException($"WireGuardSetConfiguration failed (error {Marshal.GetLastWin32Error()}).");
    }

    public readonly record struct PeerStats(ulong Rx, ulong Tx, double? LastHandshake, string? Endpoint);

    /// <summary>Stats of the first peer (we only ever configure one).</summary>
    public PeerStats? Stats(nint h)
    {
        uint size = 4096;
        for (int attempt = 0; attempt < 3; attempt++)
        {
            var buf = new byte[size];
            fixed (byte* b = buf)
            {
                if (_getConfig(h, b, &size) == 0)
                {
                    if (Marshal.GetLastWin32Error() == 234 /* ERROR_MORE_DATA */) continue;
                    return null;
                }
            }
            return ParseStats(buf);
        }
        return null;
    }

    public static PeerStats? ParseStats(ReadOnlySpan<byte> s)
    {
        if (s.Length < IfaceSize + PeerSize || BinaryPrimitives.ReadUInt32LittleEndian(s[72..]) == 0) return null;
        var p = s[IfaceSize..];
        ulong tx = BinaryPrimitives.ReadUInt64LittleEndian(p[104..]);
        ulong rx = BinaryPrimitives.ReadUInt64LittleEndian(p[112..]);
        ulong hs = BinaryPrimitives.ReadUInt64LittleEndian(p[120..]);
        double? last = hs == 0 ? null : (hs - 116444736000000000UL) / 1e7;   // FILETIME → unix seconds
        string? ep = null;
        if (BinaryPrimitives.ReadUInt16LittleEndian(p[76..]) == 2)
            ep = $"{new IPAddress(p.Slice(80, 4))}:{BinaryPrimitives.ReadUInt16BigEndian(p[78..])}";
        return new PeerStats(rx, tx, last, ep);
    }

    [DllImport("kernel32", SetLastError = true, CharSet = CharSet.Unicode)]
    private static extern nint LoadLibraryExW(string path, nint file, uint flags);
    [DllImport("kernel32", SetLastError = true)]
    private static extern bool FreeLibrary(nint h);
}
