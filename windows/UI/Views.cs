using Avalonia;
using Avalonia.Controls;
using Avalonia.Controls.ApplicationLifetimes;
using Avalonia.Input;
using Avalonia.Layout;
using Avalonia.LogicalTree;
using Avalonia.Media;
using Avalonia.Platform.Storage;
using Avalonia.Threading;
using FloydNetVPN.Core;

namespace FloydNetVPN.UI;

public sealed class MainWindow : Window
{
    private readonly AppModel M;
    private readonly ContentControl _pill = new(), _body = new();
    private readonly DispatcherTimer _tick;
    private PhaseKind? _shown;
    private Enrollment? _shownEnroll;
    private bool _quitting;
    // Live fields that must survive a re-render (polls re-render every 2 s).
    private TextBox? _user, _password, _code;

    public MainWindow(AppModel model)
    {
        M = model;
        Title = "FloydNet VPN";
        Width = 640; Height = 720; MinWidth = 560; MinHeight = 560;
        Background = FN.Bg;
        WindowStartupLocation = WindowStartupLocation.CenterScreen;
        try { Icon = new WindowIcon(Avalonia.Platform.AssetLoader.Open(new Uri("avares://FloydNetVPN/Assets/FloydNetVPN.ico"))); } catch { }

        var header = new Grid { ColumnDefinitions = new ColumnDefinitions("Auto,Auto,*,Auto"), Margin = new Thickness(FN.S6, FN.S4) };
        var word = FN.Wordmark(30, "FloydNet");
        var vpn = FN.Small("VPN", FN.Muted);
        vpn.Margin = new Thickness(FN.S2, 10, 0, 0);
        vpn.VerticalAlignment = VerticalAlignment.Center;
        _pill.VerticalAlignment = VerticalAlignment.Center;
        Grid.SetColumn(vpn, 1);
        Grid.SetColumn(_pill, 3);
        header.Children.Add(word);
        header.Children.Add(vpn);
        header.Children.Add(_pill);

        var root = new DockPanel();
        DockPanel.SetDock(header, Dock.Top);
        var rule = FN.Rule();
        DockPanel.SetDock(rule, Dock.Top);
        root.Children.Add(header);
        root.Children.Add(rule);
        root.Children.Add(FN.Scroll(new Border { Child = _body, Padding = new Thickness(FN.S6) }));
        Content = root;

        DragDrop.SetAllowDrop(this, true);
        AddHandler(DragDrop.DropEvent, (_, e) =>
        {
#pragma warning disable CS0618 // DataTransfer replacement is new in 11.3; GetFiles still works
            if (e.Data.GetFiles()?.FirstOrDefault()?.TryGetLocalPath() is { } path) _ = M.ImportProfile(path);
#pragma warning restore CS0618
        });

        M.Changed += Render;
        M.Attention += ShowAndActivate;
        Closing += (_, e) => { if (!_quitting) { e.Cancel = true; Hide(); } };   // close = hide to tray
        _tick = new DispatcherTimer(TimeSpan.FromSeconds(1), DispatcherPriority.Background, (_, _) => { if (M.Phase.Kind == PhaseKind.Connected) Render(); });
        _tick.Start();
        Render();
    }

    public void ShowAndActivate()
    {
        Show();
        if (WindowState == WindowState.Minimized) WindowState = WindowState.Normal;
        Activate();
        Topmost = true; Topmost = false;
    }

    public void Quit()
    {
        _quitting = true;
        (Application.Current?.ApplicationLifetime as IClassicDesktopStyleApplicationLifetime)?.Shutdown();
    }

    // MARK: render

    private void Render()
    {
        _pill.Content = Pill();
        var p = M.Phase;
        // Forms keep their typed text: rebuild the sign-in/enrol screens only when the phase changes.
        bool form = p.Kind is PhaseKind.SignIn or PhaseKind.Enrolling or PhaseKind.Setup;
        if (form && _shown == p.Kind && _shownEnroll == p.Enroll && _body.Content is StackPanel sp && sp.Children.Count > 0)
        {
            sp.Children[0] = BannerSlot();
            SetBusy(sp);
            return;
        }
        _shown = p.Kind;
        _shownEnroll = p.Enroll;
        var content = p.Kind switch
        {
            PhaseKind.NoProfile => ImportView(),
            PhaseKind.NeedsHelper => HelperView(p.Update),
            PhaseKind.Idle => FN.V(FN.S4, IdleView(), SettingsView()),
            PhaseKind.OnFloydNet => OnFloydNetView(),
            PhaseKind.Connecting => FN.Section("Connecting", new ProgressBar { IsIndeterminate = true, Foreground = FN.Accent, Background = FN.Track, Height = 3, MinHeight = 3, CornerRadius = new CornerRadius(0) }, p.Step),
            PhaseKind.SignIn => SignInView(setup: false),
            PhaseKind.Setup => SignInView(setup: true),
            PhaseKind.Enrolling => EnrollView(p.Enroll!),
            _ => ConnectedView(p.Session!),
        };
        var stack = new StackPanel { Spacing = FN.S4 };
        stack.Children.Add(BannerSlot());
        stack.Children.Add(content);
        SetBusy(stack);
        _body.Content = stack;
    }

    private void SetBusy(StackPanel sp)
    {
        foreach (var b in sp.GetLogicalDescendants().OfType<FNButton>().Where(b => b.Tag as string == "busy"))
            b.IsEnabled = !M.Busy;
    }

    private Control BannerSlot()
    {
        if (M.Message is not { } msg) return new Panel();
        var text = FN.T(msg, 12, FN.Fg, wrap: true);
        var close = FN.IconButton("x", FNButton.Kind.Ghost, () => { M.Message = null; M.Notify(); });
        var row = new Grid { ColumnDefinitions = new ColumnDefinitions("Auto,*,Auto") };
        var icon = FN.Icon("warn", 12, FN.Warn);
        icon.Margin = new Thickness(0, 2, FN.S2, 0);
        icon.VerticalAlignment = VerticalAlignment.Top;
        Grid.SetColumn(text, 1);
        Grid.SetColumn(close, 2);
        close.VerticalAlignment = VerticalAlignment.Top;
        row.Children.Add(icon); row.Children.Add(text); row.Children.Add(close);
        return new Border { Child = row, Padding = new Thickness(FN.S3), Background = FN.Surface, BorderBrush = FN.Warn, BorderThickness = new Thickness(1) };
    }

    private Control Pill() => M.Phase.Kind switch
    {
        PhaseKind.Connected => FN.Pill("Connected", FN.PillState.Ok),
        PhaseKind.SignIn or PhaseKind.Enrolling => FN.Pill("Sign-in needed", FN.PillState.Warn),
        PhaseKind.Connecting => FN.Pill("Connecting", FN.PillState.Normal),
        PhaseKind.OnFloydNet => FN.Pill("On FloydNet", FN.PillState.Ok),
        PhaseKind.NeedsHelper or PhaseKind.Setup => FN.Pill("Setup", FN.PillState.Warn),
        _ => FN.Pill("Disconnected", FN.PillState.Neutral),
    };

    private static FNButton Busy(FNButton b) { b.Tag = "busy"; return b; }
    private static TextBlock Muted(string s) => FN.T(s, 12, FN.Muted, wrap: true);

    private static Control KV(string k, string v)
    {
        var g = new Grid { ColumnDefinitions = new ColumnDefinitions("130,*") };
        var l = FN.Label(k);
        var t = new SelectableTextBlock { Text = v, FontFamily = FN.Mono, FontSize = 12, Foreground = FN.Fg, TextWrapping = TextWrapping.Wrap };
        Grid.SetColumn(t, 1);
        g.Children.Add(l); g.Children.Add(t);
        return g;
    }

    private static Control Code(string s) => new Border
    {
        Child = new SelectableTextBlock { Text = s, FontFamily = FN.Mono, FontSize = 11, Foreground = FN.Accent, TextWrapping = TextWrapping.Wrap },
        Padding = new Thickness(FN.S2), BorderBrush = FN.Line, BorderThickness = new Thickness(1), Background = FN.Bg,
    };

    // MARK: screens

    private async Task PickProfile()
    {
        var files = await StorageProvider.OpenFilePickerAsync(new FilePickerOpenOptions
        {
            Title = "Choose your .fnvpn profile",
            AllowMultiple = false,
            FileTypeFilter = [new FilePickerFileType("FloydNet VPN profile") { Patterns = ["*.fnvpn", "*.json"] }, FilePickerFileTypes.All],
        });
        if (files.FirstOrDefault()?.TryGetLocalPath() is { } path) await M.ImportProfile(path);
    }

    private Control ImportView()
    {
        var choose = FN.Button("Choose profile", FNButton.Kind.Primary, async () =>
        {
            var files = await StorageProvider.OpenFilePickerAsync(new FilePickerOpenOptions
            {
                Title = "Choose your .fnvpn profile",
                AllowMultiple = false,
                FileTypeFilter = [new FilePickerFileType("FloydNet VPN profile") { Patterns = ["*.fnvpn", "*.json"] }, FilePickerFileTypes.All],
            });
            if (files.FirstOrDefault()?.TryGetLocalPath() is { } path) await M.ImportProfile(path);
        }, "folderplus");
        choose.HorizontalAlignment = HorizontalAlignment.Left;
        return FN.Section("Add this PC", FN.V(FN.S3,
            Muted("On the VPN server an admin runs:"),
            Code("sudo fnvpn-admin add-device <name> --owner <you> -o <name>.fnvpn\nsudo fnvpn-admin allow-enroll <you>"),
            Muted("Copy the file to this PC, then choose it or drop it on this window. The device key is handed to the VPN helper service and stored where only Windows administrators can read it."),
            choose), "Import the .fnvpn profile made for this device");
    }

    private Control HelperView(bool update)
    {
        var b = Busy(FN.Button(update ? "Update helper" : "Install helper", FNButton.Kind.Primary, () => _ = M.InstallHelper(), "shield"));
        b.HorizontalAlignment = HorizontalAlignment.Left;
        return FN.Section(update ? "Update helper" : "Install helper", FN.V(FN.S3,
            Muted("FloydNet VPN runs the WireGuard tunnel through a small background service (\"FloydNet VPN Helper\") that can change network settings. Windows asks for permission once; after that, connecting needs no admin prompt. The app is installed to Program Files with a Start menu shortcut."),
            b), "One-time setup, needs administrator approval");
    }

    private Control IdleView()
    {
        var b = Busy(FN.Button("Connect", FNButton.Kind.Primary, () => _ = M.Connect(), "play"));
        b.HorizontalAlignment = HorizontalAlignment.Left;
        var p = M.Profile!;
        return FN.Section("Disconnected", FN.V(FN.S4,
            Muted("Connect to reach FloydNet (192.168.0.x and ad.floydnetgroup.com). Everything else keeps using this network."),
            b), $"Device {p.Device} · {M.EffectiveEndpoint}");
    }

    private Control OnFloydNetView() =>
        FN.Section("You're on FloydNet", FN.H(FN.S2,
            Busy(FN.Button("Check again", FNButton.Kind.Secondary, () => _ = M.Connect())),
            Busy(FN.Button("Connect anyway", FNButton.Kind.Ghost, async () =>
            {
                M.ConnectOnFloydNet = true;
                await M.Connect();
                M.ConnectOnFloydNet = false;
            }))), "FloydDC answers directly — no VPN needed");

    private TextBox CodeBox()
    {
        var tb = new TextBox { Watermark = "000000", Width = 180, FontSize = 22, FontWeight = FontWeight.SemiBold, MaxLength = 6, HorizontalAlignment = HorizontalAlignment.Left, LetterSpacing = 6 };
        tb.TextChanged += (_, _) =>
        {
            var d = new string((tb.Text ?? "").Where(char.IsAsciiDigit).Take(6).ToArray());
            if (d != tb.Text) { tb.Text = d; tb.CaretIndex = d.Length; }
        };
        return tb;
    }

    private Control SignInView(bool setup)
    {
        _user = new TextBox { Watermark = "AD username", Text = M.Settings.LastUser };
        _password = new TextBox { Watermark = "Domain password", PasswordChar = '•', RevealPassword = false };
        _code = CodeBox();
        void Submit()
        {
            var (u, pw, c) = (_user.Text?.Trim() ?? "", _password.Text ?? "", _code.Text ?? "");
            if (u.Length == 0 || pw.Length == 0 || M.Busy) return;
            _ = Task.Run(async () =>
            {
                if (setup) await M.RegisterAs(u, pw, c); else await M.SignInAs(u, pw, c);
                await Dispatcher.UIThread.InvokeAsync(() => { if (_password != null) _password.Text = ""; if (_code != null) _code.Text = ""; });
            });
        }
        foreach (var tb in new[] { _user, _password, _code })
            tb.KeyDown += (_, e) => { if (e.Key == Key.Enter) { e.Handled = true; Submit(); } };
        Dispatcher.UIThread.Post(() => (_user.Text?.Length > 0 ? _password : _user)?.Focus(), DispatcherPriority.Background);
        var actions = setup
            ? FN.H(FN.S3, Busy(FN.Button("Sign in", FNButton.Kind.Primary, Submit, "lock")),
                   FN.Link("Import a .fnvpn file instead", () => _ = PickProfile()))
            : FN.H(FN.S2, Busy(FN.Button("Sign in", FNButton.Kind.Primary, Submit, "lock")),
                   Busy(FN.Button("Disconnect", FNButton.Kind.Secondary, () => _ = M.Disconnect())));
        return FN.Section(setup ? "Sign in to FloydNet" : "Sign in", FN.V(FN.S3,
            FN.Label("Username"), _user,
            FN.Label("Password"), _password,
            FN.Label("Authenticator code"), _code,
            FN.Caption(setup
                ? $"Use your FloydNet (AD) account. This PC is added as \"{AppModel.DeviceName}\". First time with an authenticator? Leave the code empty to set one up — the FloydNet admin must allow it first."
                : "First sign-in on this account? Leave the code empty to set up your authenticator."),
            actions),
            setup ? "First time on this PC — signing in sets it up" : "Tunnel is up — FloydNet stays locked until you sign in");
    }

    private Control EnrollView(Enrollment e)
    {
        _code = CodeBox();
        void Submit()
        {
            var c = _code.Text ?? "";
            if (c.Length != 6 || M.Busy) return;
            _ = Task.Run(async () =>
            {
                await M.FinishEnrollment(e, c);
                await Dispatcher.UIThread.InvokeAsync(() => { if (_code != null) _code.Text = ""; });
            });
        }
        _code.KeyDown += (_, k) => { if (k.Key == Key.Enter) { k.Handled = true; Submit(); } };
        var secret = new SelectableTextBlock { Text = Fmt.Grouped(e.Secret), FontFamily = FN.Mono, FontSize = 13, FontWeight = FontWeight.SemiBold, Foreground = FN.Fg, TextWrapping = TextWrapping.Wrap };
        var right = FN.V(FN.S3,
            FN.Label("Or enter this key"), secret,
            FN.H(FN.S2,
                FN.Button("Copy key", FNButton.Kind.Secondary, () => Clipboard?.SetTextAsync(e.Secret), compact: true),
                FN.Button("Copy setup link", FNButton.Kind.Secondary, () => Clipboard?.SetTextAsync(e.Uri), compact: true)),
            FN.Label("Then enter the 6-digit code it shows"), _code,
            Busy(FN.Button("Finish", FNButton.Kind.Primary, Submit, "check")));
        var qr = new QRControl(e.Uri) { Width = 180, Height = 180, VerticalAlignment = VerticalAlignment.Top };
        var row = new Grid { ColumnDefinitions = new ColumnDefinitions("Auto,*") };
        right.Margin = new Thickness(FN.S5, 0, 0, 0);
        Grid.SetColumn(right, 1);
        row.Children.Add(qr); row.Children.Add(right);
        Dispatcher.UIThread.Post(() => _code?.Focus(), DispatcherPriority.Background);
        return FN.Section("Set up authenticator", FN.V(FN.S3, row,
            FN.Caption("This key is shown once. The setup expires in 10 minutes.")),
            "Scan with FloydPass or any authenticator app");
    }

    private Control ConnectedView(Session s)
    {
        var now = DateTimeOffset.Now;
        var left = s.Expires - now;
        var t = M.Tunnel;
        double? age = t.LastHandshake is { } h ? now.ToUnixTimeSeconds() - h : null;
        var p = M.Profile!;
        var routes = FN.V(6, [KV("Interface", $"{t.Interface ?? "—"} · {t.Address}"), .. t.Routes.Select(r => KV("Route", r)),
            KV("DNS", $"{string.Join(", ", p.DnsDomains)} → {p.Dns}")]);
        var off = Busy(FN.Button("Sign out & disconnect", FNButton.Kind.Danger, () => _ = M.Disconnect(), "stop"));
        off.HorizontalAlignment = HorizontalAlignment.Left;
        return FN.V(FN.S4,
            FN.TileRow(
                FN.StatTile("Signed in", s.User, s.Device),
                FN.StatTile("Session left", Fmt.Left(left), s.Expires.ToLocalTime().ToString("t"), left.TotalMinutes < 10 ? FN.Warn : FN.Fg)),
            FN.TileRow(
                FN.StatTile("Handshake", age is { } a ? $"{Math.Max(0, (int)a)}s ago" : "—", t.Endpoint ?? M.EffectiveEndpoint, (age ?? 999) > 180 ? FN.Warn : FN.Accent),
                FN.StatTile("Traffic", "↓ " + Fmt.Bytes(t.RxBytes), "↑ " + Fmt.Bytes(t.TxBytes))),
            FN.Section("Routes", routes, M.RouteConflict
                ? "This network also uses FloydNet's addresses — only these hosts go through the VPN"
                : "Only FloydNet traffic uses the tunnel"),
            off);
    }

    private Control SettingsView()
    {
        var p = M.Profile!;
        var caption = new ContentControl();
        void UpdateCaption()
        {
            var typed = M.Settings.EndpointOverride.Trim();
            caption.Content = typed.Length > 0 && !Validate.Endpoint(typed)
                ? FN.Caption("Not a valid host:port — using the profile's server.", FN.Warn)
                : FN.Caption($"Will dial {M.EffectiveEndpoint}. From inside FloydNet use 192.168.0.160:51820.");
        }
        var field = new TextBox { Watermark = "host:port (blank = use profile)", Text = M.Settings.EndpointOverride };
        field.TextChanged += (_, _) => { M.Settings.EndpointOverride = field.Text ?? ""; ProfileStore.SaveSettings(M.Settings); UpdateCaption(); };
        UpdateCaption();
        return FN.Section("Settings", FN.V(FN.S3,
            KV("Device", $"{p.Device} ({p.TunnelIP})"),
            KV("Server", p.Endpoint),
            FN.Label("Endpoint override"), field, caption,
            FN.H(FN.S2,
                Busy(FN.Button("Reinstall helper", FNButton.Kind.Secondary, () => _ = M.InstallHelper(), compact: true)),
                FN.Button("Remove profile…", FNButton.Kind.Danger, ConfirmRemove, compact: true))));
    }

    private async void ConfirmRemove()
    {
        var dlg = new Window
        {
            Title = "Remove profile", Width = 440, SizeToContent = SizeToContent.Height, CanResize = false,
            Background = FN.Bg, WindowStartupLocation = WindowStartupLocation.CenterOwner, ShowInTaskbar = false,
        };
        bool ok = false;
        dlg.Content = new Border
        {
            Padding = new Thickness(FN.S5),
            Child = FN.V(FN.S3,
                FN.T("Remove the FloydNet profile and device key from this PC?", 14, FN.Fg, wrap: true),
                Muted("You'll need a new profile from the admin to connect again."),
                FN.H(FN.S2,
                    FN.Button("Remove", FNButton.Kind.Danger, () => { ok = true; dlg.Close(); }),
                    FN.Button("Cancel", FNButton.Kind.Secondary, dlg.Close))),
        };
        await dlg.ShowDialog(this);
        if (ok) await M.RemoveProfile();
    }
}

/// <summary>Draws a QR code as crisp black squares on a white quiet zone.</summary>
public sealed class QRControl(string text) : Control
{
    private readonly bool[,] _m = QR.Encode(text);

    public override void Render(DrawingContext ctx)
    {
        int n = _m.GetLength(0), quiet = 4;
        double cell = Math.Floor(Math.Min(Bounds.Width, Bounds.Height) / (n + quiet * 2));
        double size = cell * (n + quiet * 2);
        ctx.FillRectangle(Brushes.White, new Rect(0, 0, size, size));
        for (int y = 0; y < n; y++)
            for (int x = 0; x < n; x++)
                if (_m[y, x]) ctx.FillRectangle(Brushes.Black, new Rect((x + quiet) * cell, (y + quiet) * cell, cell, cell));
    }
}

public static class Tray
{
    private static TrayIcon? _icon;

    public static void Install(Application app, AppModel m, MainWindow window)
    {
        var menu = new NativeMenu();
        var status = new NativeMenuItem("Disconnected") { IsEnabled = false };
        var open = new NativeMenuItem("Open FloydNet VPN");
        open.Click += (_, _) => window.ShowAndActivate();
        var toggle = new NativeMenuItem("Connect");
        toggle.Click += async (_, _) =>
        {
            if (m.Phase.Kind is PhaseKind.Idle or PhaseKind.OnFloydNet)
            {
                await m.Connect();
                if (m.Phase.Kind == PhaseKind.SignIn) window.ShowAndActivate();
            }
            else await m.Disconnect();
        };
        var quit = new NativeMenuItem("Quit FloydNet VPN");
        quit.Click += async (_, _) => { await m.Disconnect(); window.Quit(); };
        menu.Items.Add(status);
        menu.Items.Add(new NativeMenuItemSeparator());
        menu.Items.Add(open);
        menu.Items.Add(toggle);
        menu.Items.Add(new NativeMenuItemSeparator());
        menu.Items.Add(quit);

        _icon = new TrayIcon { ToolTipText = "FloydNet VPN", Menu = menu };
        try { _icon.Icon = new WindowIcon(Avalonia.Platform.AssetLoader.Open(new Uri("avares://FloydNetVPN/Assets/FloydNetVPN.ico"))); } catch { }
        _icon.Clicked += (_, _) => window.ShowAndActivate();
        TrayIcon.SetIcons(app, [_icon]);

        m.Changed += () =>
        {
            var p = m.Phase;
            status.Header = p.Kind switch
            {
                PhaseKind.Connected => $"Connected as {p.Session!.User}",
                PhaseKind.SignIn or PhaseKind.Enrolling => "Tunnel up — sign-in needed",
                PhaseKind.Connecting => p.Step ?? "Connecting",
                PhaseKind.OnFloydNet => "On FloydNet",
                PhaseKind.NeedsHelper or PhaseKind.Setup => "Setup needed",
                PhaseKind.NoProfile => "No profile",
                _ => "Disconnected",
            };
            toggle.Header = p.Kind is PhaseKind.Idle or PhaseKind.OnFloydNet ? "Connect" : "Disconnect";
            toggle.IsEnabled = !m.Busy && p.Kind is not (PhaseKind.NoProfile or PhaseKind.NeedsHelper or PhaseKind.Setup or PhaseKind.Connecting);
            _icon.ToolTipText = "FloydNet VPN — " + status.Header;
        };
    }
}
