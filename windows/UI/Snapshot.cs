using Avalonia;
using Avalonia.Controls;
using Avalonia.Media.Imaging;
using Avalonia.Threading;
using Avalonia.VisualTree;
using FloydNetVPN.Core;

namespace FloydNetVPN.UI;

/// <summary>FNVPN_SNAPSHOT=&lt;dir&gt;: render every screen with canned data to PNGs, then quit. No helper, no network.</summary>
public static class Snapshot
{
    public static void Start(MainWindow w, AppModel m, string dir) =>
        _ = Run(w, m, dir).ContinueWith(t =>
        {
            if (t.Exception != null) Console.Error.WriteLine("SNAPSHOT FAILED: " + t.Exception);
            Dispatcher.UIThread.Post(w.Quit);
        });

    private static async Task Run(MainWindow w, AppModel m, string dir)
    {
        Directory.CreateDirectory(dir);
        var p = Profile.Parse(SelfTest.SampleProfileJson(null));
        var now = DateTimeOffset.Now;
        var up = new TunnelStatus
        {
            Up = true, Interface = "FloydNet", Address = "10.99.0.3", Endpoint = "24.220.157.160:51820",
            LastHandshake = now.ToUnixTimeSeconds() - 14, RxBytes = 48_300_000, TxBytes = 3_900_000, Routes = ["192.168.0.0/24"],
        };
        var shots = new (string, Action)[]
        {
            ("1-setup", () => m.Preview(Phase.Setup, null)),
            ("2-helper", () => m.Preview(new Phase(PhaseKind.NeedsHelper), p)),
            ("3-idle", () => m.Preview(Phase.Idle, p)),
            ("4-connecting", () => m.Preview(new Phase(PhaseKind.Connecting, "Reaching FloydNet"), p)),
            ("5-signin", () => m.Preview(Phase.SignIn, p, up, "Username, password or code is incorrect.")),
            ("6-enroll", () => m.Preview(new Phase(PhaseKind.Enrolling, Enroll: new Enrollment("t", "JBSWY3DPEHPK3PXPJBSWY3DPEHPK3PXP",
                "otpauth://totp/FloydNet%20VPN:cwatt-da?secret=JBSWY3DPEHPK3PXPJBSWY3DPEHPK3PXP&issuer=FloydNet%20VPN&algorithm=SHA1&digits=6&period=30")), p, up)),
            ("7-connected", () => m.Preview(new Phase(PhaseKind.Connected, Session: new Session("cwatt-da", "carter-pc", now.AddHours(11.6))), p, up)),
            ("8-onfloydnet", () => m.Preview(Phase.OnFloydNet, p)),
        };
        await Task.Delay(800);
        foreach (var (name, set) in shots)
        {
            await Dispatcher.UIThread.InvokeAsync(set);
            await Task.Delay(500);
            Capture(w, dir, name);
        }
    }

    private static void Capture(Window w, string dir, string name) => Dispatcher.UIThread.Invoke(() =>
    {
        Dispatcher.UIThread.RunJobs();
        var size = new PixelSize((int)w.Bounds.Width, (int)w.Bounds.Height);
        using var bmp = new RenderTargetBitmap(size);
        bmp.Render(w.GetVisualChildren().OfType<Visual>().FirstOrDefault() ?? w);
        bmp.Save(Path.Join(dir, name + ".png"));
        Console.WriteLine("wrote " + name);
    });
}
