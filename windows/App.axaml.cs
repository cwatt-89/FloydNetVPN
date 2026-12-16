using Avalonia;
using Avalonia.Controls.ApplicationLifetimes;
using Avalonia.Markup.Xaml;
using Avalonia.Threading;
using FloydNetVPN.Core;
using FloydNetVPN.UI;

namespace FloydNetVPN;

public partial class App : Application
{
    public override void Initialize() => AvaloniaXamlLoader.Load(this);

    public override void OnFrameworkInitializationCompleted()
    {
        AppModel.Ui = a => { if (Dispatcher.UIThread.CheckAccess()) a(); else Dispatcher.UIThread.Post(a); };
        if (ApplicationLifetime is IClassicDesktopStyleApplicationLifetime desktop)
        {
            var model = new AppModel();
            var window = new MainWindow(model);
            desktop.MainWindow = window;
            if (Environment.GetEnvironmentVariable("FNVPN_SNAPSHOT") is { } dir)
            {
                // Render-only: keep the window off-screen and unfocused.
                window.ShowActivated = false;
                window.WindowStartupLocation = Avalonia.Controls.WindowStartupLocation.Manual;
                window.Position = new Avalonia.PixelPoint(-20000, -20000);
                Snapshot.Start(window, model, dir);
            }
            else
            {
                Tray.Install(this, model, window);
                SingleInstance.Listen(() => Dispatcher.UIThread.Post(window.ShowAndActivate));
                model.RelaunchInstalled += () =>
                {
                    SingleInstance.Release();
                    System.Diagnostics.Process.Start(new System.Diagnostics.ProcessStartInfo(FNVPN.InstalledExe, ["--after-install"]) { UseShellExecute = false });
                    window.Quit();
                };
                if (HelperClient.RunningInstalledCopy) Autostart.Set(true);
                bool tray = Environment.GetCommandLineArgs().Contains("--tray") && ProfileStore.Load() != null;
                _ = model.Start();
                if (tray) { base.OnFrameworkInitializationCompleted(); return; }   // signed-in start: stay in the tray
            }
            window.Show();
        }
        base.OnFrameworkInitializationCompleted();
    }
}
