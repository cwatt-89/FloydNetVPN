using Avalonia;
using FloydNetVPN.Core;

namespace FloydNetVPN;

internal static class Program
{
    [STAThread]
    public static int Main(string[] args)
    {
        // Privileged modes first: these never start the UI.
        switch (args.FirstOrDefault())
        {
            case "--selftest": return SelfTest.Run() ? 0 : 1;
            case "--service" when OperatingSystem.IsWindows(): return HelperService.RunService();
            case "--install-service" when OperatingSystem.IsWindows() && args.Length == 2:
                return Guard(() => HelperService.Install(args[1]));
            case "--uninstall-service" when OperatingSystem.IsWindows(): return Guard(HelperService.Uninstall);
            case "--uninstall" when OperatingSystem.IsWindows(): return HelperClient.UninstallFromUser();
            case "--helper-console" when OperatingSystem.IsWindows():
                // Debug: run the helper in the foreground of an elevated console.
                using (var cts = new CancellationTokenSource())
                {
                    Console.CancelKeyPress += (_, e) => { e.Cancel = true; cts.Cancel(); };
                    HelperService.Serve(cts.Token);
                }
                return 0;
        }
        // --after-install: the downloaded copy is still exiting; wait for its lock.
        if (!SingleInstance.Claim(args.Contains("--after-install") ? 10000 : 0)) return 0;
        AppDomain.CurrentDomain.UnhandledException += (_, e) => Log("UNHANDLED: " + e.ExceptionObject);
        TaskScheduler.UnobservedTaskException += (_, e) => { Log("UNOBSERVED: " + e.Exception); e.SetObserved(); };
        BuildAvaloniaApp().StartWithClassicDesktopLifetime(args, Avalonia.Controls.ShutdownMode.OnExplicitShutdown);
        return 0;
    }

    private static int Guard(Func<int> f)
    {
        try { return f(); }
        catch (Exception e)
        {
            Console.Error.WriteLine(e);
            try { Directory.CreateDirectory(FNVPN.DataDir); File.AppendAllText(Path.Join(FNVPN.DataDir, "helper.log"), $"{DateTime.Now:O} install: {e}\n"); } catch { }
            return 1;
        }
    }

    /// <summary>Crashes go to %LOCALAPPDATA%\FloydNetVPN\crash.log (Windows apps have no console).</summary>
    private static void Log(string s)
    {
        Console.Error.WriteLine(s);
        try { Directory.CreateDirectory(FNVPN.UserDir); File.AppendAllText(Path.Join(FNVPN.UserDir, "crash.log"), $"{DateTime.Now:O} {s}\n"); } catch { }
    }

    public static AppBuilder BuildAvaloniaApp() => AppBuilder.Configure<App>().UsePlatformDetect().LogToTrace();
}

public static class SingleInstance
{
    private static Mutex? _mutex;
    private static EventWaitHandle? _show;

    public static bool Claim(int waitMs = 0)
    {
        if (!OperatingSystem.IsWindows()) return true;
        _mutex = new Mutex(false, @"Local\FloydNetVPN.SingleInstance");
        _show = new EventWaitHandle(false, EventResetMode.AutoReset, @"Local\FloydNetVPN.Show");
        bool owned;
        try { owned = _mutex.WaitOne(waitMs); } catch (AbandonedMutexException) { owned = true; }
        if (!owned) { _show.Set(); return false; }
        return true;
    }

    public static void Release()
    {
        try { _mutex?.ReleaseMutex(); } catch { }
    }

    public static void Listen(Action onShow)
    {
        if (_show == null) return;
        new Thread(() => { while (true) { _show.WaitOne(); onShow(); } }) { IsBackground = true }.Start();
    }
}
