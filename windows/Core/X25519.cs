using System.Numerics;
using System.Security.Cryptography;

namespace FloydNetVPN.Core;

/// <summary>
/// X25519 (RFC 7748) — only what WireGuard key generation needs: a random clamped private key
/// and its public key. Runs once per device inside the helper, so BigInteger speed is fine.
/// </summary>
public static class X25519
{
    private static readonly BigInteger P = BigInteger.Pow(2, 255) - 19;
    private static readonly BigInteger A24 = 121665;

    public static byte[] NewPrivateKey()
    {
        var k = RandomNumberGenerator.GetBytes(32);
        k[0] &= 248; k[31] &= 127; k[31] |= 64;   // clamp, as `wg genkey` does
        return k;
    }

    public static byte[] PublicKey(byte[] privateKey)
    {
        var basePoint = new byte[32];
        basePoint[0] = 9;
        return ScalarMult(privateKey, basePoint);
    }

    public static byte[] ScalarMult(byte[] scalar, byte[] u)
    {
        if (scalar.Length != 32 || u.Length != 32) throw new ArgumentException("32-byte inputs");
        var k = (byte[])scalar.Clone();
        k[0] &= 248; k[31] &= 127; k[31] |= 64;
        var uu = (byte[])u.Clone();
        uu[31] &= 127;
        BigInteger x1 = FromLE(uu), x2 = 1, z2 = 0, x3 = x1, z3 = 1;
        int swap = 0;
        for (int t = 254; t >= 0; t--)
        {
            int kt = k[t >> 3] >> (t & 7) & 1;
            swap ^= kt;
            if (swap == 1) { (x2, x3) = (x3, x2); (z2, z3) = (z3, z2); }
            swap = kt;
            var a = Mod(x2 + z2); var aa = Mod(a * a);
            var b = Mod(x2 - z2); var bb = Mod(b * b);
            var e = Mod(aa - bb);
            var c = Mod(x3 + z3); var d = Mod(x3 - z3);
            var da = Mod(d * a); var cb = Mod(c * b);
            x3 = Mod((da + cb) * (da + cb));
            z3 = Mod(x1 * Mod((da - cb) * (da - cb)));
            x2 = Mod(aa * bb);
            z2 = Mod(e * (aa + A24 * e));
        }
        if (swap == 1) { (x2, x3) = (x3, x2); (z2, z3) = (z3, z2); }
        return ToLE(Mod(x2 * BigInteger.ModPow(z2, P - 2, P)));
    }

    private static BigInteger Mod(BigInteger v) { var r = v % P; return r.Sign < 0 ? r + P : r; }

    private static BigInteger FromLE(byte[] b) => new(b, isUnsigned: true, isBigEndian: false);

    private static byte[] ToLE(BigInteger v)
    {
        var raw = v.ToByteArray(isUnsigned: true, isBigEndian: false);
        var outp = new byte[32];
        Array.Copy(raw, outp, Math.Min(32, raw.Length));
        return outp;
    }
}
