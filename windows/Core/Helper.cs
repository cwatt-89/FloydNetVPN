using System.Diagnostics;
using System.IO.Pipes;
using System.Runtime.InteropServices;
using System.Security.AccessControl;
using System.Security.Principal;
using System.Text;
using System.Text.Json;

namespace FloydNetVPN.Core;

/// <summary>
/// The privileged half: a Windows service (LocalSystem) running this same exe with --service from
/// C:\Program Files\FloydNet VPN (admin-only writable). It listens on a named pipe that only
/// SYSTEM and the user recorded at install time can open; network clients are denied outright.
/// </summary>
public static unsafe class HelperService
{
    private static readonly Tunnel Tunnel = new();
    private static nint _statusHandle;
    private static readonly ManualResetEventSlim Stop = new();

    // MARK: request handling (shared by the service and --helper-console)

    public static HelperResponse Handle(HelperRequest req)
    {
        try
        {
            return req.Cmd switch
            {
                "version" => new HelperResponse { Ok = true, Version = FNVPN.HelperVersion, ProtocolVersion = FNVPN.ProtocolVersion, HasKey = Tunnel.HasKey(), DevicePublicKey = Tunnel.PublicKeyOfStored() },
                "genKey" => GenKey(req.Fresh == true),
                "status" => new HelperResponse { Ok = true, Status = Tunnel.Status() },
                "up" => new HelperResponse { Ok = true, Status = Tunnel.Up((req.Config ?? throw new FNException("missing config")).Validated()) },
                "down" => new HelperResponse { Ok = true, Status = Tunnel.Down() },
                "setKey" => SetKey(req.Key),
                "clearKey" => ClearKey(),
                _ => throw new FNException("unknown command"),
            };
        }
        catch (Exception e)
        {
            Tunnel.Log("error: " + e.Message);
            return new HelperResponse { Ok = false, Error = e is FNException ? e.Message : e.GetType().Name + ": " + e.Message, Status = Tunnel.Status() };
        }
    }

    private static HelperResponse SetKey(string? k)
    {
        Tunnel.StoreKey(k ?? throw new FNException("missing key"));
        return new HelperResponse { Ok = true, HasKey = true };
    }

    private static HelperResponse GenKey(bool fresh)
    {
        if (fresh) Tunnel.Down();   // the running tunnel uses the old key
        var pub = Tunnel.EnsureKey(fresh);
        return new HelperResponse { Ok = true, HasKey = true, DevicePublicKey = pub };
    }

    private static HelperResponse ClearKey()
    {
        Tunnel.Down();
        Tunnel.ClearKey();
        return new HelperResponse { Ok = true, HasKey = false };
    }

    // MARK: pipe server

    private static PipeSecurity PipeAcl()
    {
        var ps = new PipeSecurity();
        ps.AddAccessRule(new PipeAccessRule(new SecurityIdentifier(WellKnownSidType.NetworkSid, null), PipeAccessRights.FullControl, AccessControlType.Deny));
        ps.AddAccessRule(new PipeAccessRule(new SecurityIdentifier(WellKnownSidType.LocalSystemSid, null), PipeAccessRights.FullControl, AccessControlType.Allow));
        if (File.Exists(FNVPN.OwnerFile))
        {
            var owner = new SecurityIdentifier(File.ReadAllText(FNVPN.OwnerFile).Trim());
            ps.AddAccessRule(new PipeAccessRule(owner, PipeAccessRights.ReadWrite, AccessControlType.Allow));
        }
        return ps;
    }

    public static void Serve(CancellationToken ct)
    {
        var acl = PipeAcl();
        while (!ct.IsCancellationRequested)
        {
            using var pipe = NamedPipeServerStreamAcl.Create(FNVPN.PipeName, PipeDirection.InOut, 1, PipeTransmissionMode.Byte,
                PipeOptions.Asynchronous | PipeOptions.FirstPipeInstance, 0, 0, acl);
            try { pipe.WaitForConnectionAsync(ct).GetAwaiter().GetResult(); }
            catch (OperationCanceledException) { break; }
            try
            {
                var line = ReadLine(pipe, 64 * 1024);
                var req = JsonSerializer.Deserialize<HelperRequest>(line, FNVPN.Json) ?? new HelperRequest();
                var resp = Handle(req);
                var bytes = Encoding.UTF8.GetBytes(JsonSerializer.Serialize(resp, FNVPN.Json) + "\n");
                pipe.Write(bytes);
                pipe.Flush();
                pipe.WaitForPipeDrain();
            }
            catch (Exception e) { Tunnel.Log("pipe: " + e.Message); }
        }
    }

    public static string ReadLine(Stream s, int max)
    {
        var buf = new List<byte>();
        int b;
        while (buf.Count < max && (b = s.ReadByte()) >= 0 && b != '\n') buf.Add((byte)b);
        return Encoding.UTF8.GetString(buf.ToArray());
    }

    // MARK: Windows service plumbing (no ServiceController package needed)

    public static int RunService()
    {
        Tunnel.Log = s => { try { File.AppendAllText(Path.Join(FNVPN.DataDir, "helper.log"), $"{DateTime.Now:O} {s}\n"); } catch { } };
        fixed (char* name = FNVPN.ServiceName)
        {
            var table = stackalloc ServiceTableEntry[2];
            table[0] = new ServiceTableEntry { Name = name, Proc = &ServiceMain };
            table[1] = default;
            if (!StartServiceCtrlDispatcherW(table)) return Marshal.GetLastWin32Error();
        }
        return 0;
    }

    [UnmanagedCallersOnly]
    private static void ServiceMain(uint argc, char** argv)
    {
        fixed (char* name = FNVPN.ServiceName)
            _statusHandle = RegisterServiceCtrlHandlerExW(name, &Control, 0);
        SetStatus(4 /* RUNNING */);
        Tunnel.Log($"started, version {FNVPN.HelperVersion}");
        using var cts = new CancellationTokenSource();
        var server = new Thread(() => Serve(cts.Token)) { IsBackground = true };
        server.Start();
        Stop.Wait();
        cts.Cancel();
        Tunnel.Down();
        Tunnel.Log("stopped");
        SetStatus(1 /* STOPPED */);
    }

    [UnmanagedCallersOnly]
    private static uint Control(uint control, uint eventType, nint eventData, nint context)
    {
        if (control is 1 /* STOP */ or 5 /* SHUTDOWN */)
        {
            SetStatus(3 /* STOP_PENDING */);
            Stop.Set();
        }
        return 0;
    }

    private static void SetStatus(uint state)
    {
        var st = new ServiceStatus
        {
            ServiceType = 0x10, // SERVICE_WIN32_OWN_PROCESS
            CurrentState = state,
            ControlsAccepted = state == 4 ? 0x1u | 0x4u : 0,  // STOP | SHUTDOWN
            WaitHint = state == 3 ? 10000u : 0,
        };
        SetServiceStatus(_statusHandle, &st);
    }

    [StructLayout(LayoutKind.Sequential)]
    private struct ServiceTableEntry { public char* Name; public delegate* unmanaged<uint, char**, void> Proc; }

    [StructLayout(LayoutKind.Sequential)]
    private struct ServiceStatus
    {
        public uint ServiceType, CurrentState, ControlsAccepted, Win32ExitCode, ServiceSpecificExitCode, CheckPoint, WaitHint;
    }

    [DllImport("advapi32", SetLastError = true)]
    private static extern bool StartServiceCtrlDispatcherW(ServiceTableEntry* table);
    [DllImport("advapi32", SetLastError = true)]
    private static extern nint RegisterServiceCtrlHandlerExW(char* name, delegate* unmanaged<uint, uint, nint, nint, uint> handler, nint ctx);
    [DllImport("advapi32", SetLastError = true)]
    private static extern bool SetServiceStatus(nint handle, ServiceStatus* status);

    // MARK: install / uninstall (run elevated: the app relaunches itself with Verb=runas)

    public static int Install(string ownerSid)
    {
        var owner = new SecurityIdentifier(ownerSid);   // throws on junk
        var exe = Environment.ProcessPath ?? throw new FNException("no process path");
        Sc("stop", FNVPN.ServiceName);
        WaitStopped();

        Directory.CreateDirectory(FNVPN.ProgramDir);
        var dstExe = FNVPN.InstalledExe;
        if (!Path.GetFullPath(exe).Equals(Path.GetFullPath(dstExe), StringComparison.OrdinalIgnoreCase))
        {
            StopInstalledApps();   // an older copy running from Program Files holds the file open
            File.Copy(exe, dstExe, true);
        }
        using (var dll = typeof(HelperService).Assembly.GetManifestResourceStream("wireguard.dll")
                         ?? throw new FNException("wireguard.dll is not embedded in this build"))
        using (var dllOut = File.Create(Path.Join(FNVPN.ProgramDir, "wireguard.dll")))
            dll.CopyTo(dllOut);
        RegisterApp(dstExe);

        Tunnel.SecureDataDir();
        File.WriteAllText(FNVPN.OwnerFile, owner.Value);

        var bin = $"\"{dstExe}\" --service";
        var (qrc, _) = Tunnel.Run("sc.exe", ["query", FNVPN.ServiceName]);
        if (qrc == 0) Sc("config", FNVPN.ServiceName, "binPath=", bin, "start=", "auto");
        else Sc("create", FNVPN.ServiceName, "binPath=", bin, "start=", "auto", "DisplayName=", FNVPN.ServiceDisplay);
        Sc("description", FNVPN.ServiceName, "Runs the FloydNet VPN WireGuard tunnel for the FloydNet VPN app.");
        Sc("failure", FNVPN.ServiceName, "reset=", "86400", "actions=", "restart/2000/restart/5000/restart/30000");
        var (rc, outp) = Tunnel.Run("sc.exe", ["start", FNVPN.ServiceName]);
        if (rc != 0 && !outp.Contains("1056")) { Console.Error.WriteLine(outp); return 1; }   // 1056 = already running
        Console.WriteLine("installed");
        return 0;
    }

    public static int Uninstall()
    {
        Sc("stop", FNVPN.ServiceName);
        WaitStopped();
        Sc("delete", FNVPN.ServiceName);
        Tunnel.RemoveNrpt();
        StopInstalledApps();
        try { File.Delete(ShortcutPath); } catch { }
        try { Microsoft.Win32.Registry.LocalMachine.DeleteSubKeyTree(UninstallKey, false); } catch { }
        try { Directory.Delete(FNVPN.DataDir, true); } catch { }
        foreach (var f in new[] { "wireguard.dll", "FloydNetVPN.exe" })
            try { File.Delete(Path.Join(FNVPN.ProgramDir, f)); } catch { }
        try { Directory.Delete(FNVPN.ProgramDir); } catch { }
        if (Directory.Exists(FNVPN.ProgramDir))
        {
            // This process is the installed exe: remove the folder once it has exited.
            var cmd = $"/c ping -n 3 127.0.0.1 >nul & rmdir /s /q \"{FNVPN.ProgramDir}\"";
            Process.Start(new ProcessStartInfo(Path.Join(Environment.SystemDirectory, "cmd.exe"), cmd) { CreateNoWindow = true, UseShellExecute = false });
        }
        Console.WriteLine("uninstalled");
        return 0;
    }

    // MARK: Start menu, Apps & features, running copies

    private const string UninstallKey = @"SOFTWARE\Microsoft\Windows\CurrentVersion\Uninstall\FloydNetVPN";
    private static string ShortcutPath => Path.Join(Environment.GetFolderPath(Environment.SpecialFolder.CommonPrograms), "FloydNet VPN.lnk");

    private static void RegisterApp(string exe)
    {
        // Paths below are our own constants; no user input reaches the script.
        var lnk = ShortcutPath.Replace("'", "''");
        var target = exe.Replace("'", "''");
        Tunnel.Run(Tunnel.PowerShellPath, ["-NoProfile", "-NonInteractive", "-Command",
            $"$s = (New-Object -ComObject WScript.Shell).CreateShortcut('{lnk}'); $s.TargetPath = '{target}'; $s.IconLocation = '{target},0'; $s.Description = 'FloydNet VPN'; $s.Save()"]);
        using var k = Microsoft.Win32.Registry.LocalMachine.CreateSubKey(UninstallKey);
        k.SetValue("DisplayName", "FloydNet VPN");
        k.SetValue("DisplayVersion", FNVPN.HelperVersion);
        k.SetValue("Publisher", "FloydNet");
        k.SetValue("DisplayIcon", exe + ",0");
        k.SetValue("InstallLocation", FNVPN.ProgramDir);
        k.SetValue("UninstallString", $"\"{exe}\" --uninstall");
        k.SetValue("NoModify", 1, Microsoft.Win32.RegistryValueKind.DWord);
        k.SetValue("NoRepair", 1, Microsoft.Win32.RegistryValueKind.DWord);
        k.SetValue("EstimatedSize", (int)(new FileInfo(exe).Length / 1024), Microsoft.Win32.RegistryValueKind.DWord);
    }

    private static void StopInstalledApps()
    {
        foreach (var p in Process.GetProcessesByName("FloydNetVPN"))
        {
            try
            {
                if (p.Id != Environment.ProcessId && p.MainModule?.FileName is { } f
                    && f.Equals(FNVPN.InstalledExe, StringComparison.OrdinalIgnoreCase))
                { p.Kill(); p.WaitForExit(5000); }
            }
            catch { }
        }
    }

    private static void Sc(params string[] args) => Tunnel.Run("sc.exe", args);

    private static void WaitStopped()
    {
        for (int i = 0; i < 50; i++)
        {
            var (rc, o) = Tunnel.Run("sc.exe", ["query", FNVPN.ServiceName]);
            if (rc != 0 || o.Contains("STOPPED")) return;
            Thread.Sleep(200);
        }
    }
}

/// <summary>App side: one request/response per pipe connection.</summary>
public static class HelperClient
{
    public static async Task<HelperResponse> Call(HelperRequest req, int timeoutMs = 20000)
    {
        using var pipe = new NamedPipeClientStream(".", FNVPN.PipeName, PipeDirection.InOut, PipeOptions.Asynchronous);
        using var cts = new CancellationTokenSource(timeoutMs);
        try { await pipe.ConnectAsync(Math.Min(timeoutMs, 3000), cts.Token); }
        catch (Exception e) when (e is TimeoutException or OperationCanceledException) { throw new FNException("helper not running"); }
        catch (UnauthorizedAccessException) { throw new FNException("helper was installed for another Windows user"); }
        var bytes = Encoding.UTF8.GetBytes(JsonSerializer.Serialize(req, FNVPN.Json) + "\n");
        await pipe.WriteAsync(bytes, cts.Token);
        await pipe.FlushAsync(cts.Token);
        var line = await Task.Run(() => HelperService.ReadLine(pipe, 1 << 20), cts.Token);
        return JsonSerializer.Deserialize<HelperResponse>(line, FNVPN.Json) ?? throw new FNException("empty reply");
    }

    public static async Task<HelperResponse?> Info()
    {
        try { var r = await Call(new HelperRequest { Cmd = "version" }, 3000); return r.Ok ? r : null; }
        catch { return null; }
    }

    /// <summary>Install/update the service: relaunch this exe elevated (one UAC prompt).</summary>
    public static async Task Install()
    {
        var sid = WindowsIdentity.GetCurrent().User?.Value ?? throw new FNException("no user SID");
        var psi = new ProcessStartInfo(Environment.ProcessPath!, ["--install-service", sid]) { UseShellExecute = true, Verb = "runas" };
        Process? p;
        try { p = Process.Start(psi); }
        catch (System.ComponentModel.Win32Exception e) when (e.NativeErrorCode == 1223) { throw new FNException("Install cancelled."); }
        if (p == null) throw new FNException("Couldn't start the installer.");
        await p.WaitForExitAsync();
        if (p.ExitCode != 0) throw new FNException($"Helper install failed (exit {p.ExitCode}). See {FNVPN.DataDir}\\helper.log.");
        for (int i = 0; i < 30; i++)
        {
            if (await Info() != null) return;
            await Task.Delay(200);
        }
        throw new FNException("The helper was installed but isn't answering.");
    }

    public static bool RunningInstalledCopy =>
        string.Equals(Path.GetFullPath(Environment.ProcessPath ?? ""), FNVPN.InstalledExe, StringComparison.OrdinalIgnoreCase);

    /// <summary>Settings → Apps → Uninstall runs "--uninstall" as the user: drop the sign-in
    /// autostart here, then elevate for the rest.</summary>
    public static int UninstallFromUser()
    {
        Autostart.Set(false);
        try
        {
            var p = Process.Start(new ProcessStartInfo(Environment.ProcessPath!, ["--uninstall-service"]) { UseShellExecute = true, Verb = "runas" });
            p?.WaitForExit();
            return p?.ExitCode ?? 1;
        }
        catch (System.ComponentModel.Win32Exception) { return 1; }   // UAC declined
    }
}

/// <summary>Start the tray app at sign-in (HKCU Run), pointing at the installed copy.</summary>
public static class Autostart
{
    private const string RunKey = @"Software\Microsoft\Windows\CurrentVersion\Run";

    public static void Set(bool on)
    {
        if (!OperatingSystem.IsWindows()) return;
        try
        {
            using var k = Microsoft.Win32.Registry.CurrentUser.CreateSubKey(RunKey);
            if (on) k.SetValue("FloydNet VPN", $"\"{FNVPN.InstalledExe}\" --tray");
            else k.DeleteValue("FloydNet VPN", false);
        }
        catch { }
    }
}
