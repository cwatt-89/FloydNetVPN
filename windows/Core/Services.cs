using System.Net.Sockets;
using System.Text.Json;
using System.Text.Json.Nodes;

namespace FloydNetVPN.Core;

public sealed record Session(string User, string Device, DateTimeOffset Expires);
public sealed record Enrollment(string Token, string Secret, string Uri);

/// <summary>The sign-in service at 10.99.0.1:8080, reachable only through the tunnel.</summary>
public sealed class AuthClient(string baseUrl)
{
    private static readonly HttpClient Http = new(new SocketsHttpHandler { UseProxy = false, UseCookies = false })
    {
        Timeout = TimeSpan.FromSeconds(15),
    };
    private readonly Uri _base = new(baseUrl.EndsWith('/') ? baseUrl : baseUrl + "/");

    private async Task<(int, JsonObject)> Call(HttpMethod m, string path, object? body = null)
    {
        using var req = new HttpRequestMessage(m, new Uri(_base, path));
        // A plain string body carries Content-Length; JsonContent streams chunked, which the
        // sign-in service (reads by Content-Length) sees as an empty request.
        if (body != null) req.Content = new StringContent(JsonSerializer.Serialize(body), System.Text.Encoding.UTF8, "application/json");
        using var resp = await Http.SendAsync(req);
        JsonObject j;
        try { j = JsonNode.Parse(await resp.Content.ReadAsStringAsync()) as JsonObject ?? []; } catch { j = []; }
        return ((int)resp.StatusCode, j);
    }

    private static Session? ToSession(JsonObject j)
    {
        if (j["authorized"]?.GetValue<bool>() != true || j["user"]?.GetValue<string>() is not { } u || j["expires"] is not { } e) return null;
        return new Session(u, j["device"]?.GetValue<string>() ?? "", DateTimeOffset.FromUnixTimeMilliseconds((long)(e.GetValue<double>() * 1000)));
    }

    private static FNException Failure(int st, JsonObject j) => new(j["error"]?.GetValue<string>() ?? $"Sign-in service returned {st}.");

    public async Task<Session?> Status()
    {
        var (st, j) = await Call(HttpMethod.Get, "v1/status");
        if (st != 200) throw Failure(st, j);
        return ToSession(j);
    }

    /// <summary>Signed in, or enrolment needed (HTTP 428).</summary>
    public async Task<(Session? Session, Enrollment? Enroll)> Login(string user, string password, string code)
    {
        var (st, j) = await Call(HttpMethod.Post, "v1/login", new { username = user, password, code });
        if (st == 200 && ToSession(j) is { } s) return (s, null);
        if (st == 428 && j["enroll"] is JsonObject e && e["token"]?.GetValue<string>() is { } t
            && e["secret"]?.GetValue<string>() is { } sec && e["uri"]?.GetValue<string>() is { } uri)
            return (null, new Enrollment(t, sec, uri));
        throw Failure(st, j);
    }

    public async Task<Session> Enroll(string token, string code)
    {
        var (st, j) = await Call(HttpMethod.Post, "v1/enroll", new { token, code });
        if (st == 200 && ToSession(j) is { } s) return s;
        throw Failure(st, j);
    }

    public async Task Logout()
    {
        try { await Call(HttpMethod.Post, "v1/logout", new { }); } catch { }
    }
}

/// <summary>
/// Self-service registration on the public HTTPS service. Trusts exactly one certificate,
/// by SHA-256 fingerprint (built in), so no CA and no host-name match are involved.
/// Tries each URL in turn only when it can't be reached (inside FloydNet the public name may not loop back).
/// </summary>
public sealed class RegisterClient
{
    private readonly ClientConfig _cfg;
    private readonly HttpClient _http;
    private string? _workingUrl;

    public RegisterClient(ClientConfig cfg)
    {
        _cfg = cfg;
        var pin = Convert.FromBase64String(cfg.CertSha256);
        var handler = new SocketsHttpHandler
        {
            UseProxy = false, UseCookies = false, ConnectTimeout = TimeSpan.FromSeconds(6),
            SslOptions = new System.Net.Security.SslClientAuthenticationOptions
            {
                RemoteCertificateValidationCallback = (_, cert, _, _) =>
                    cert != null && System.Security.Cryptography.SHA256.HashData(cert.GetRawCertData()).AsSpan().SequenceEqual(pin),
            },
        };
        _http = new HttpClient(handler) { Timeout = TimeSpan.FromSeconds(30) };
    }

    public sealed record Result(Profile? Profile, Session? Session, Enrollment? Enroll);

    private async Task<(int, JsonObject)> Post(string path, object body)
    {
        var urls = _workingUrl != null ? [_workingUrl] : _cfg.RegisterUrls;
        Exception? last = null;
        foreach (var u in urls)
        {
            try
            {
                using var req = new HttpRequestMessage(HttpMethod.Post, u.TrimEnd('/') + path)
                {
                    Content = new StringContent(JsonSerializer.Serialize(body), System.Text.Encoding.UTF8, "application/json"),
                };
                using var resp = await _http.SendAsync(req);
                _workingUrl = u;
                JsonObject j;
                try { j = JsonNode.Parse(await resp.Content.ReadAsStringAsync()) as JsonObject ?? []; } catch { j = []; }
                return ((int)resp.StatusCode, j);
            }
            catch (HttpRequestException e) when (e.InnerException is System.Security.Authentication.AuthenticationException)
            {
                throw new FNException("The FloydNet server's identity didn't match. Not sending your password.");
            }
            catch (Exception e) when (e is HttpRequestException or TaskCanceledException) { last = e; }
        }
        throw new FNException("Can't reach FloydNet's sign-in server. Check your internet connection." +
                              (last != null ? $" ({last.Message})" : ""));
    }

    private Result Parse(int st, JsonObject j)
    {
        if (st == 200 && j["profile"] is JsonObject p && j["session"] is JsonObject s)
        {
            var profile = Profile.Parse(p.ToJsonString());
            if (profile.ServerPublicKey != _cfg.ServerPublicKey) throw new FNException("Server sent an unexpected key.");
            var sess = s["user"]?.GetValue<string>() is { } u && s["expires"] is { } e
                ? new Session(u, s["device"]?.GetValue<string>() ?? profile.Device, DateTimeOffset.FromUnixTimeMilliseconds((long)(e.GetValue<double>() * 1000)))
                : null;
            return new Result(profile, sess, null);
        }
        if (st == 428 && j["enroll"] is JsonObject en && en["token"]?.GetValue<string>() is { } t
            && en["secret"]?.GetValue<string>() is { } sec && en["uri"]?.GetValue<string>() is { } uri)
            return new Result(null, null, new Enrollment(t, sec, uri));
        throw new FNException(j["error"]?.GetValue<string>() ?? $"Sign-in server returned {st}.");
    }

    public async Task<Result> Register(string user, string password, string code, string publicKey, string deviceName)
    {
        var (st, j) = await Post("/v1/register", new { username = user, password, code, public_key = publicKey, device_name = deviceName });
        return Parse(st, j);
    }

    public async Task<Result> Enroll(string token, string code)
    {
        var (st, j) = await Post("/v1/register/enroll", new { token, code });
        return Parse(st, j);
    }
}

/// <summary>Profile (without the private key) + small settings in %LOCALAPPDATA%\FloydNetVPN.</summary>
public static class ProfileStore
{
    private static string ProfilePath => Path.Join(FNVPN.UserDir, "profile.json");
    private static string SettingsPath => Path.Join(FNVPN.UserDir, "settings.json");

    public static Profile? Load()
    {
        try { return File.Exists(ProfilePath) ? Profile.Parse(File.ReadAllText(ProfilePath)) : null; }
        catch { return null; }
    }

    /// <summary>Returns the profile and the private key it carried (if any); the key is never written here.</summary>
    public static (Profile, string?) Import(string path)
    {
        var info = new FileInfo(path);
        if (!info.Exists) throw new FNException("File not found.");
        if (info.Length > 64 * 1024) throw new FNException("That file is too big to be a profile.");
        var p = Profile.Parse(File.ReadAllText(path));
        var key = p.PrivateKey;
        p.PrivateKey = null;
        Directory.CreateDirectory(FNVPN.UserDir);
        File.WriteAllText(ProfilePath, p.ToJson());
        return (p, key);
    }

    public static void Save(Profile p)
    {
        p.PrivateKey = null;
        Directory.CreateDirectory(FNVPN.UserDir);
        File.WriteAllText(ProfilePath, p.ToJson());
    }

    public static void Remove() { try { File.Delete(ProfilePath); } catch { } }

    public sealed class Settings
    {
        public string EndpointOverride { get; set; } = "";
        public string LastUser { get; set; } = "";
    }

    public static Settings LoadSettings()
    {
        try { return JsonSerializer.Deserialize<Settings>(File.ReadAllText(SettingsPath)) ?? new(); } catch { return new(); }
    }

    public static void SaveSettings(Settings s)
    {
        Directory.CreateDirectory(FNVPN.UserDir);
        File.WriteAllText(SettingsPath, JsonSerializer.Serialize(s, new JsonSerializerOptions { WriteIndented = true }));
    }
}

public static class LocalNet
{
    /// <summary>Kerberos on FloydDC answering directly means we're on FloydNet's LAN.</summary>
    public static async Task<bool> Reachable(string host, int port, int ms = 1500)
    {
        try
        {
            using var c = new TcpClient();
            using var cts = new CancellationTokenSource(ms);
            await c.ConnectAsync(host, port, cts.Token);
            return true;
        }
        catch { return false; }
    }
}

public static class Fmt
{
    public static string Bytes(ulong b)
    {
        string[] u = ["B", "KB", "MB", "GB", "TB"];
        double v = b; int i = 0;
        while (v >= 1024 && i < u.Length - 1) { v /= 1024; i++; }
        return i == 0 ? $"{b} B" : $"{v:0.0} {u[i]}";
    }

    public static string Left(TimeSpan d)
    {
        var s = Math.Max(0, (int)d.TotalSeconds);
        return s >= 3600 ? $"{s / 3600}h {s % 3600 / 60}m" : $"{s / 60}m {s % 60}s";
    }

    public static string Grouped(string s) => string.Join(' ', Enumerable.Range(0, (s.Length + 3) / 4).Select(i => s.Substring(i * 4, Math.Min(4, s.Length - i * 4))));
}
