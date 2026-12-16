using System.Text;

namespace FloydNetVPN.Core;

/// <summary>
/// Minimal QR Code encoder (byte mode, error correction level M, versions 1–40, all 8 masks tried).
/// Written from the ISO/IEC 18004 tables so the app needs no extra package for the enrolment QR.
/// </summary>
public static class QR
{
    // Per version (index 1..40) for level M: EC codewords per block, and number of blocks.
    private static readonly int[] EccPerBlockM = [-1, 10, 16, 26, 18, 24, 16, 18, 22, 22, 26, 30, 22, 22, 24, 24, 28, 28, 26, 26, 26, 26, 28, 28, 28, 28, 28, 28, 28, 28, 28, 28, 28, 28, 28, 28, 28, 28, 28, 28, 28];
    private static readonly int[] BlocksM = [-1, 1, 1, 1, 2, 2, 4, 4, 4, 5, 5, 5, 8, 9, 9, 10, 10, 11, 13, 14, 16, 17, 17, 18, 20, 21, 23, 25, 26, 28, 29, 31, 33, 35, 37, 38, 40, 43, 45, 47, 49];

    public static bool[,] Encode(string text) => Encode(Encoding.UTF8.GetBytes(text));

    public static bool[,] Encode(byte[] data)
    {
        int ver = 1;
        for (; ver <= 40; ver++)
        {
            int cap = DataCodewords(ver) * 8;
            int need = 4 + (ver < 10 ? 8 : 16) + data.Length * 8;
            if (need <= cap) break;
        }
        if (ver > 40) throw new ArgumentException("Data too long for a QR code.");

        // Bit stream: mode 0100 (byte), count, data, terminator, pad.
        var bits = new List<bool>();
        void Put(int v, int n) { for (int i = n - 1; i >= 0; i--) bits.Add((v >> i & 1) != 0); }
        Put(0b0100, 4);
        Put(data.Length, ver < 10 ? 8 : 16);
        foreach (var b in data) Put(b, 8);
        int capBits = DataCodewords(ver) * 8;
        Put(0, Math.Min(4, capBits - bits.Count));
        while (bits.Count % 8 != 0) bits.Add(false);
        for (int pad = 0xEC; bits.Count < capBits; pad ^= 0xEC ^ 0x11) Put(pad, 8);
        var dataCw = new byte[bits.Count / 8];
        for (int i = 0; i < bits.Count; i++) if (bits[i]) dataCw[i >> 3] |= (byte)(0x80 >> (i & 7));

        var all = AddEcc(dataCw, ver);
        int size = ver * 4 + 17;
        var m = new bool[size, size];
        var fn = new bool[size, size];
        DrawFunctionPatterns(m, fn, ver);
        DrawCodewords(m, fn, all);

        int bestMask = 0; long bestPenalty = long.MaxValue;
        for (int mask = 0; mask < 8; mask++)
        {
            ApplyMask(m, fn, mask);
            DrawFormat(m, fn, mask);
            long p = Penalty(m);
            if (p < bestPenalty) { bestPenalty = p; bestMask = mask; }
            ApplyMask(m, fn, mask);   // XOR undo
        }
        ApplyMask(m, fn, bestMask);
        DrawFormat(m, fn, bestMask);
        return m;
    }

    private static int RawModules(int ver)
    {
        int r = (16 * ver + 128) * ver + 64;
        if (ver >= 2)
        {
            int n = ver / 7 + 2;
            r -= (25 * n - 10) * n - 55;
            if (ver >= 7) r -= 36;
        }
        return r;
    }

    private static int DataCodewords(int ver) => RawModules(ver) / 8 - EccPerBlockM[ver] * BlocksM[ver];

    // MARK: Reed–Solomon over GF(256), polynomial 0x11D

    private static byte Mul(byte x, byte y)
    {
        int z = 0;
        for (int i = 7; i >= 0; i--)
        {
            z = z << 1 ^ (z >> 7) * 0x11D;
            z ^= (y >> i & 1) * x;
        }
        return (byte)z;
    }

    private static byte[] Divisor(int degree)
    {
        var r = new byte[degree];
        r[degree - 1] = 1;
        byte root = 1;
        for (int i = 0; i < degree; i++)
        {
            for (int j = 0; j < degree; j++)
            {
                r[j] = Mul(r[j], root);
                if (j + 1 < degree) r[j] ^= r[j + 1];
            }
            root = Mul(root, 2);
        }
        return r;
    }

    private static byte[] Remainder(byte[] data, byte[] div)
    {
        var r = new byte[div.Length];
        foreach (var b in data)
        {
            byte f = (byte)(b ^ r[0]);
            Array.Copy(r, 1, r, 0, r.Length - 1);
            r[^1] = 0;
            for (int i = 0; i < r.Length; i++) r[i] ^= Mul(div[i], f);
        }
        return r;
    }

    private static byte[] AddEcc(byte[] data, int ver)
    {
        int numBlocks = BlocksM[ver], eccLen = EccPerBlockM[ver];
        int raw = RawModules(ver) / 8;
        int numShort = numBlocks - raw % numBlocks;
        int shortLen = raw / numBlocks;
        var div = Divisor(eccLen);
        var blocks = new List<byte[]>();
        for (int i = 0, k = 0; i < numBlocks; i++)
        {
            int dlen = shortLen - eccLen + (i < numShort ? 0 : 1);
            var d = data[k..(k + dlen)];
            k += dlen;
            var ecc = Remainder(d, div);
            var block = new byte[shortLen + 1];
            d.CopyTo(block, 0);
            // Short blocks leave a gap at position shortLen-eccLen so columns line up when interleaving.
            ecc.CopyTo(block, shortLen + 1 - eccLen);
            blocks.Add(block);
        }
        var result = new List<byte>(raw);
        for (int i = 0; i <= shortLen; i++)
            for (int j = 0; j < blocks.Count; j++)
                if (i != shortLen - eccLen || j >= numShort) result.Add(blocks[j][i]);
        return result.ToArray();
    }

    // MARK: Layout

    private static void Set(bool[,] m, bool[,] fn, int x, int y, bool dark) { m[y, x] = dark; fn[y, x] = true; }

    private static void DrawFunctionPatterns(bool[,] m, bool[,] fn, int ver)
    {
        int size = m.GetLength(0);
        for (int i = 0; i < size; i++) { Set(m, fn, 6, i, i % 2 == 0); Set(m, fn, i, 6, i % 2 == 0); }
        foreach (var (cx, cy) in new[] { (3, 3), (size - 4, 3), (3, size - 4) })
            for (int dy = -4; dy <= 4; dy++)
                for (int dx = -4; dx <= 4; dx++)
                {
                    int d = Math.Max(Math.Abs(dx), Math.Abs(dy)), x = cx + dx, y = cy + dy;
                    if (x >= 0 && x < size && y >= 0 && y < size) Set(m, fn, x, y, d != 2 && d != 4);
                }
        var pos = AlignmentPositions(ver);
        int n = pos.Length;
        for (int i = 0; i < n; i++)
            for (int j = 0; j < n; j++)
            {
                if (i == 0 && j == 0 || i == 0 && j == n - 1 || i == n - 1 && j == 0) continue;
                for (int dy = -2; dy <= 2; dy++)
                    for (int dx = -2; dx <= 2; dx++)
                        Set(m, fn, pos[i] + dx, pos[j] + dy, Math.Max(Math.Abs(dx), Math.Abs(dy)) != 1);
            }
        DrawFormat(m, fn, 0);   // reserve
        if (ver >= 7)
        {
            int rem = ver;
            for (int i = 0; i < 12; i++) rem = rem << 1 ^ (rem >> 11) * 0x1F25;
            int bits = ver << 12 | rem;
            for (int i = 0; i < 18; i++)
            {
                bool b = (bits >> i & 1) != 0;
                int a = size - 11 + i % 3, c = i / 3;
                Set(m, fn, a, c, b);
                Set(m, fn, c, a, b);
            }
        }
    }

    private static int[] AlignmentPositions(int ver)
    {
        if (ver == 1) return [];
        int n = ver / 7 + 2;
        int step = ver == 32 ? 26 : (ver * 4 + n * 2 + 1) / (n * 2 - 2) * 2;
        var r = new int[n];
        r[0] = 6;
        for (int i = n - 1, p = ver * 4 + 10; i >= 1; i--, p -= step) r[i] = p;
        return r;
    }

    private static void DrawFormat(bool[,] m, bool[,] fn, int mask)
    {
        int size = m.GetLength(0);
        int data = 0b00 << 3 | mask;   // level M = 00
        int rem = data;
        for (int i = 0; i < 10; i++) rem = rem << 1 ^ (rem >> 9) * 0x537;
        int bits = (data << 10 | rem) ^ 0x5412;
        bool B(int i) => (bits >> i & 1) != 0;
        for (int i = 0; i <= 5; i++) Set(m, fn, 8, i, B(i));
        Set(m, fn, 8, 7, B(6));
        Set(m, fn, 8, 8, B(7));
        Set(m, fn, 7, 8, B(8));
        for (int i = 9; i < 15; i++) Set(m, fn, 14 - i, 8, B(i));
        for (int i = 0; i < 8; i++) Set(m, fn, size - 1 - i, 8, B(i));
        for (int i = 8; i < 15; i++) Set(m, fn, 8, size - 15 + i, B(i));
        Set(m, fn, 8, size - 8, true);   // dark module
    }

    private static void DrawCodewords(bool[,] m, bool[,] fn, byte[] data)
    {
        int size = m.GetLength(0), i = 0;
        for (int right = size - 1; right >= 1; right -= 2)
        {
            if (right == 6) right = 5;
            for (int vert = 0; vert < size; vert++)
                for (int j = 0; j < 2; j++)
                {
                    int x = right - j;
                    bool upward = (right + 1 & 2) == 0;
                    int y = upward ? size - 1 - vert : vert;
                    if (!fn[y, x] && i < data.Length * 8)
                    {
                        m[y, x] = (data[i >> 3] >> (7 - (i & 7)) & 1) != 0;
                        i++;
                    }
                }
        }
    }

    private static void ApplyMask(bool[,] m, bool[,] fn, int mask)
    {
        int size = m.GetLength(0);
        for (int y = 0; y < size; y++)
            for (int x = 0; x < size; x++)
            {
                if (fn[y, x]) continue;
                bool inv = mask switch
                {
                    0 => (x + y) % 2 == 0,
                    1 => y % 2 == 0,
                    2 => x % 3 == 0,
                    3 => (x + y) % 3 == 0,
                    4 => (x / 3 + y / 2) % 2 == 0,
                    5 => x * y % 2 + x * y % 3 == 0,
                    6 => (x * y % 2 + x * y % 3) % 2 == 0,
                    _ => ((x + y) % 2 + x * y % 3) % 2 == 0,
                };
                if (inv) m[y, x] = !m[y, x];
            }
    }

    private static long Penalty(bool[,] m)
    {
        int size = m.GetLength(0);
        long p = 0;
        // Rule 1: runs of 5+ in rows/columns. Rule 3: finder-like 1011101 with 4 light either side.
        for (int pass = 0; pass < 2; pass++)
            for (int a = 0; a < size; a++)
            {
                int run = 0; bool last = false;
                for (int b = 0; b < size; b++)
                {
                    bool c = pass == 0 ? m[a, b] : m[b, a];
                    if (b > 0 && c == last) run++;
                    else { if (run >= 5) p += run - 2; run = 1; last = c; }
                    if (b >= 10)
                    {
                        bool At(int k) => pass == 0 ? m[a, b - 10 + k] : m[b - 10 + k, a];
                        bool core = At(4) && !At(5) && At(6) && At(7) && At(8) && !At(9) && At(10);
                        bool f1 = !At(0) && !At(1) && !At(2) && !At(3) && core;
                        bool f2 = At(0) && !At(1) && At(2) && At(3) && At(4) && !At(5) && At(6) && !At(7) && !At(8) && !At(9) && !At(10);
                        if (f1 || f2) p += 40;
                    }
                }
                if (run >= 5) p += run - 2;
            }
        // Rule 2: 2x2 blocks.
        for (int y = 0; y < size - 1; y++)
            for (int x = 0; x < size - 1; x++)
                if (m[y, x] == m[y, x + 1] && m[y, x] == m[y + 1, x] && m[y, x] == m[y + 1, x + 1]) p += 3;
        // Rule 4: dark balance.
        int dark = 0;
        foreach (var c in m) if (c) dark++;
        int total = size * size;
        int k = (Math.Abs(dark * 20 - total * 10) + total - 1) / total - 1;
        p += Math.Max(0, k) * 10;
        return p;
    }
}
