namespace FloydNetVPN.Core;

public enum PhaseKind { NoProfile, NeedsHelper, Setup, Idle, OnFloydNet, Connecting, SignIn, Enrolling, Connected }

/// <param name="Registering">Enrolling as part of first-time setup (public registration service).</param>
public sealed record Phase(PhaseKind Kind, string? Step = null, bool Update = false, Enrollment? Enroll = null, Session? Session = null, bool Registering = false)
{
    public static readonly Phase NoProfile = new(PhaseKind.NoProfile), Idle = new(PhaseKind.Idle),
        OnFloydNet = new(PhaseKind.OnFloydNet), SignIn = new(PhaseKind.SignIn), Setup = new(PhaseKind.Setup);
}

/// <summary>Same flow as the Mac app: tunnel first (only the sign-in service is reachable), then
/// password + TOTP, then the server opens FloydNet to this device's tunnel IP.</summary>
public sealed class AppModel
{
    public static Action<Action> Ui = a => a();
    public event Action? Changed;

    public Phase Phase { get; private set; } = Phase.NoProfile;
    public Profile? Profile { get; private set; }
    public TunnelStatus Tunnel { get; private set; } = new();
    public bool RouteConflict { get; private set; }
    public string? Message { get; set; }
    public bool Busy { get; private set; }
    public ProfileStore.Settings Settings { get; } = ProfileStore.LoadSettings();
    public bool ConnectOnFloydNet { get; set; }
    /// <summary>Raised when the user should look at the window (session ended).</summary>
    public event Action? Attention;

    private string? _pendingKey;     // imported before the helper existed; memory only
    private CancellationTokenSource? _poll;

    private AuthClient? Auth => Profile == null ? null : new AuthClient(Profile.AuthUrl);

    public string EffectiveEndpoint
    {
        get
        {
            var o = Settings.EndpointOverride.Trim();
            return o.Length > 0 && Validate.Endpoint(o) ? o : Profile?.Endpoint ?? "";
        }
    }

    public void SetEndpointOverride(string v) { Settings.EndpointOverride = v; ProfileStore.SaveSettings(Settings); Notify(); }

    private void Set(Phase p) { Phase = p; Notify(); }
    public void Notify() => Ui(() => Changed?.Invoke());
    private void SetBusy(bool b) { Busy = b; Notify(); }

    // MARK: lifecycle

    public async Task Start()
    {
        Profile = ProfileStore.Load();
        if (Profile != null && Settings.LastUser.Length == 0) Settings.LastUser = Profile.Owner;
        await RefreshHelper();
        if (Phase.Kind == PhaseKind.Idle)
        {
            try
            {
                var r = await HelperClient.Call(new HelperRequest { Cmd = "status" }, 3000);
                if (r.Status is { Up: true } s) { Tunnel = s; await AfterTunnelUp(); }
            }
            catch { }
        }
        StartPolling();
    }

    public async Task RefreshHelper()
    {
        var info = await HelperClient.Info();
        if (info == null) { Set(new Phase(PhaseKind.NeedsHelper, Update: false)); return; }
        if (info.Version != FNVPN.HelperVersion || info.ProtocolVersion != FNVPN.ProtocolVersion)
        {
            Set(new Phase(PhaseKind.NeedsHelper, Update: true));
            return;
        }
        if (Profile == null) { Set(Phase.Setup); return; }   // first run: sign in to register this PC
        if (_pendingKey != null)
        {
            var r = await HelperClient.Call(new HelperRequest { Cmd = "setKey", Key = _pendingKey });
            if (r.Ok) _pendingKey = null; else Message = "Helper refused the device key: " + r.Error;
        }
        else if (info.HasKey != true)
        {
            Message = "This PC has no device key yet. Import the .fnvpn profile again (Settings → Remove profile, then import).";
        }
        if (Phase.Kind is PhaseKind.NeedsHelper or PhaseKind.NoProfile or PhaseKind.Setup) Set(Phase.Idle);
    }

    public async Task ImportProfile(string path)
    {
        try
        {
            var (p, key) = ProfileStore.Import(path);
            Profile = p;
            Settings.LastUser = p.Owner;
            ProfileStore.SaveSettings(Settings);
            Message = null;
            _pendingKey = key;
            await RefreshHelper();
            Notify();
        }
        catch (Exception e) { Message = "Couldn't import profile: " + e.Message; Notify(); }
    }

    public async Task RemoveProfile()
    {
        await Disconnect();
        try { await HelperClient.Call(new HelperRequest { Cmd = "clearKey" }); } catch { }
        ProfileStore.Remove();
        Profile = null;
        _pendingKey = null;
        await RefreshHelper();
    }

    /// <summary>After installing from a downloaded copy: start the Program Files copy, quit this one.</summary>
    public event Action? RelaunchInstalled;

    public async Task InstallHelper()
    {
        SetBusy(true);
        try
        {
            await HelperClient.Install();
            Message = null;
            if (OperatingSystem.IsWindows() && !HelperClient.RunningInstalledCopy && File.Exists(FNVPN.InstalledExe))
            {
                Ui(() => RelaunchInstalled?.Invoke());
                return;
            }
            await RefreshHelper();
        }
        catch (Exception e) { Message = e.Message; }
        finally { SetBusy(false); }
    }

    // MARK: connect / disconnect

    public async Task Connect()
    {
        if (Profile is not { } p) return;
        Message = null;
        SetBusy(true);
        try
        {
            Set(new Phase(PhaseKind.Connecting, "Checking network"));
            var (nets, gw) = RoutePlan.LocalNetworks();
            var (routes, conflict) = RoutePlan.Plan(p, nets, gw);
            RouteConflict = conflict;
            if (conflict && !ConnectOnFloydNet && await LocalNet.Reachable(p.Dns, 88))
            {
                Set(Phase.OnFloydNet);
                return;
            }
            if (routes.Count == 0)
            {
                Message = "This network overlaps FloydNet's addresses and no FloydNet hosts could be routed.";
                Set(Phase.Idle);
                return;
            }

            Set(new Phase(PhaseKind.Connecting, "Starting tunnel"));
            var cfg = new TunnelConfig
            {
                Address = p.TunnelIP, ServerPublicKey = p.ServerPublicKey, Endpoint = EffectiveEndpoint,
                Routes = routes, DnsServer = p.Dns, DnsDomains = p.DnsDomains,
            };
            try
            {
                var r = await HelperClient.Call(new HelperRequest { Cmd = "up", Config = cfg }, 45000);
                if (!r.Ok || r.Status == null) throw new FNException(r.Error ?? "Helper refused to start the tunnel.");
                Tunnel = r.Status;
            }
            catch (Exception e)
            {
                Message = e.Message.StartsWith("Can't find the VPN server")
                    ? e.Message + " From inside FloydNet, set Endpoint override in Settings to 192.168.0.160:51820."
                    : "Couldn't start the tunnel: " + e.Message;
                Set(Phase.Idle);
                return;
            }

            Set(new Phase(PhaseKind.Connecting, "Reaching FloydNet"));
            bool handshake = false;
            for (int i = 0; i < 30 && !handshake; i++)
            {
                try
                {
                    var s = (await HelperClient.Call(new HelperRequest { Cmd = "status" }, 3000)).Status;
                    if (s != null)
                    {
                        Tunnel = s;
                        if (s.LastHandshake != null) handshake = true;
                        else if (!s.Up) break;
                    }
                }
                catch { }
                if (!handshake) await Task.Delay(500);
            }
            if (!handshake)
            {
                try { await HelperClient.Call(new HelperRequest { Cmd = "down" }); } catch { }
                Tunnel = new TunnelStatus();
                var port = EffectiveEndpoint.Split(':').LastOrDefault();
                Message = $"No answer from the VPN server at {EffectiveEndpoint}. Check your internet connection, or that FloydNet's router forwards UDP {port}.";
                Set(Phase.Idle);
                return;
            }
            await AfterTunnelUp();
        }
        finally { SetBusy(false); }
    }

    private async Task AfterTunnelUp()
    {
        Set(new Phase(PhaseKind.Connecting, "Checking sign-in"));
        try
        {
            var s = Auth == null ? null : await Auth.Status();
            Set(s != null ? new Phase(PhaseKind.Connected, Session: s) : Phase.SignIn);
        }
        catch (Exception e)
        {
            Message = "Sign-in service didn't answer: " + e.Message;
            Set(Phase.SignIn);
        }
    }

    public async Task SignInAs(string user, string password, string code)
    {
        if (Auth is not { } auth) return;
        SetBusy(true);
        Message = null;
        try
        {
            var (s, e) = await auth.Login(user, password, code);
            Settings.LastUser = user;
            ProfileStore.SaveSettings(Settings);
            Set(s != null ? new Phase(PhaseKind.Connected, Session: s) : new Phase(PhaseKind.Enrolling, Enroll: e));
        }
        catch (Exception ex) { Message = ex is FNException ? ex.Message : "Sign-in failed: " + ex.Message; }
        finally { SetBusy(false); }
    }

    public async Task FinishEnrollment(Enrollment e, string code)
    {
        if (Phase.Registering) { await FinishRegistration(e, code); return; }
        if (Auth is not { } auth) return;
        SetBusy(true);
        Message = null;
        try { Set(new Phase(PhaseKind.Connected, Session: await auth.Enroll(e.Token, code))); }
        catch (Exception ex) { Message = ex.Message; }
        finally { SetBusy(false); }
    }

    // MARK: first-time setup (self-service registration)

    private RegisterClient? _register;
    private RegisterClient Register => _register ??= new RegisterClient(ClientConfig.BuiltIn);
    public static string DeviceName => Environment.MachineName;

    /// <summary>Sign in on the public service with a key the helper made; the server adds this
    /// PC and opens a session, then the tunnel comes up already signed in.</summary>
    public async Task RegisterAs(string user, string password, string code)
    {
        SetBusy(true);
        Message = null;
        try
        {
            var k = await HelperClient.Call(new HelperRequest { Cmd = "genKey" });
            if (!k.Ok || k.DevicePublicKey == null) throw new FNException(k.Error ?? "The helper couldn't make a device key.");
            var r = await Register.Register(user, password, code, k.DevicePublicKey, DeviceName);
            Settings.LastUser = user;
            ProfileStore.SaveSettings(Settings);
            if (r.Enroll != null) { Set(new Phase(PhaseKind.Enrolling, Enroll: r.Enroll, Registering: true)); return; }
            await Registered(r);
        }
        catch (Exception ex) { Message = ex is FNException ? ex.Message : "Setup failed: " + ex.Message; Notify(); }
        finally { SetBusy(false); }
    }

    private async Task FinishRegistration(Enrollment e, string code)
    {
        SetBusy(true);
        Message = null;
        try { await Registered(await Register.Enroll(e.Token, code)); }
        catch (Exception ex) { Message = ex.Message; Notify(); }
        finally { SetBusy(false); }
    }

    private async Task Registered(RegisterClient.Result r)
    {
        ProfileStore.Save(r.Profile!);
        Profile = r.Profile;
        SetBusy(false);
        await Connect();
    }

    public async Task Disconnect()
    {
        SetBusy(true);
        try
        {
            if (Tunnel.Up)
            {
                if (Phase.Kind == PhaseKind.Connected && Auth != null) await Auth.Logout();
                try { await HelperClient.Call(new HelperRequest { Cmd = "down" }); } catch { }
            }
            Tunnel = new TunnelStatus();
            RouteConflict = false;
            if (Profile != null && Phase.Kind is not (PhaseKind.NeedsHelper or PhaseKind.Setup)) Phase = Phase.Idle;
        }
        finally { SetBusy(false); }
    }

    /// <summary>Snapshot/selftest hook: show a phase with canned data, no helper or network.</summary>
    public void Preview(Phase p, Profile? profile, TunnelStatus? tunnel = null, string? message = null, bool conflict = false)
    {
        Profile = profile; Tunnel = tunnel ?? new TunnelStatus(); Message = message; RouteConflict = conflict;
        Set(p);
    }

    // MARK: polling

    private void StartPolling()
    {
        _poll?.Cancel();
        _poll = new CancellationTokenSource();
        var ct = _poll.Token;
        _ = Task.Run(async () =>
        {
            int tick = 0;
            while (!ct.IsCancellationRequested)
            {
                await Task.Delay(2000, ct).ContinueWith(_ => { });
                tick++;
                try { await PollOnce(tick % 15 == 0); } catch { }
            }
        }, ct);
    }

    private async Task PollOnce(bool checkSession)
    {
        if (Phase.Kind is not (PhaseKind.Connected or PhaseKind.SignIn or PhaseKind.Enrolling)) return;
        try
        {
            var s = (await HelperClient.Call(new HelperRequest { Cmd = "status" }, 3000)).Status;
            if (s != null)
            {
                Tunnel = s;
                if (!s.Up)
                {
                    Message = s.Error ?? "The tunnel went down.";
                    Set(Phase.Idle);
                    return;
                }
            }
        }
        catch { }
        if (Phase is { Kind: PhaseKind.Connected, Session: { } sess })
        {
            bool expired = sess.Expires <= DateTimeOffset.Now;
            if (expired || checkSession)
            {
                bool ended;
                try
                {
                    var now = Auth == null ? null : await Auth.Status();
                    ended = now == null;
                    if (now != null) Phase = Phase with { Session = now };
                }
                catch { ended = expired; }   // service unreachable: trust the local clock
                if (ended)
                {
                    Message = "Your FloydNet session ended. Sign in again.";
                    Set(Phase.SignIn);
                    Ui(() => Attention?.Invoke());
                    return;
                }
            }
        }
        Notify();
    }
}
