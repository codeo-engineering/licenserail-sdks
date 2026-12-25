using System.Net;
using System.Security.Cryptography;
using System.Text;
using System.Text.Json.Nodes;
using LicenseRail;

namespace LicenseRail.Tests;

/// <summary>License rules (license-rules.md): matching strategies, app versions, expiry flags, VM detection and the new requests.</summary>
public class RuleTests
{
    private static JsonNode Load(string name)
    {
        string dir = AppContext.BaseDirectory;
        while (!Directory.Exists(Path.Combine(dir, "test-vectors"))) dir = Path.GetDirectoryName(dir)!;
        return JsonNode.Parse(File.ReadAllText(Path.Combine(dir, "test-vectors", name)))!;
    }

    private static MachineFingerprint Fp(JsonNode n) =>
        new(n["machineId"]!.GetValue<string>(), n["diskId"]!.GetValue<string>(), n["hostName"]!.GetValue<string>(), n["boardId"]!.GetValue<string>(),
            n["os"]?.GetValue<string>());

    private static readonly MachineFingerprint Machine = new("m", "d", "h", "b", "windows");
    private static readonly DateTimeOffset T0 = new(2026, 12, 1, 10, 0, 0, TimeSpan.Zero);

    private static LicensePayload Payload(Func<LicensePayload, LicensePayload>? change = null)
    {
        var p = new LicensePayload
        {
            LicenseId = Guid.NewGuid(), ActivationId = Guid.NewGuid(), LicenseKey = "K", Product = "app", Customer = "Acme", Kind = LicenseKinds.Full,
            IssuedAt = T0, RefreshAfter = T0.AddDays(1), OfflineUntil = T0.AddDays(30), Fingerprint = Machine,
        };
        return change is null ? p : change(p);
    }

    [Fact]
    public void MatchStrategies()
    {
        foreach (JsonNode c in Load("match-strategies.json")["cases"]!.AsArray()!)
            Assert.True(Fp(c["registered"]!).Matches(Fp(c["presented"]!), c["strategy"]?.GetValue<string>()) == c["matches"]!.GetValue<bool>(),
                c["name"]!.GetValue<string>());
    }

    [Fact]
    public void TokenMatchingIsAppliedOffline()
    {
        var hostChanged = Machine with { MachineId = "x", DiskId = "y" }; // board + host name still match
        Assert.Equal(LicenseStatus.Valid, LicenseEvaluator.Evaluate(Payload(), "app", hostChanged, T0, T0).Status);
        Assert.Equal(LicenseStatus.WrongMachine, LicenseEvaluator.Evaluate(Payload(p => p with { Matching = "strict" }), "app", hostChanged, T0, T0).Status);
        var mostlyNew = new MachineFingerprint("x", "y", "h", "z", "windows");
        Assert.Equal(LicenseStatus.Valid, LicenseEvaluator.Evaluate(Payload(p => p with { Matching = "loose" }), "app", mostlyNew, T0, T0).Status);
    }

    [Theory]
    [InlineData("1.10.2", "1.9", 1)]
    [InlineData("2.0", "2.0.0", 0)]
    [InlineData("v3.1-beta", "3.1", 0)]
    [InlineData("3.1.0+build5", "3.2", -1)]
    public void CompareVersions(string a, string b, int sign) => Assert.Equal(sign, Math.Sign(LicenseEvaluator.CompareVersions(a, b)));

    [Fact]
    public void MaxAppVersion()
    {
        LicensePayload p = Payload(x => x with { MaxAppVersion = "2.3" });
        Assert.Equal(LicenseStatus.Valid, LicenseEvaluator.Evaluate(p, "app", Machine, T0, T0, "2.3.0").Status);
        Assert.Equal(LicenseStatus.Valid, LicenseEvaluator.Evaluate(p, "app", Machine, T0, T0, "2.2.9").Status);
        Assert.Equal(LicenseStatus.AppVersionNotAllowed, LicenseEvaluator.Evaluate(p, "app", Machine, T0, T0, "2.10").Status);
        Assert.Equal(LicenseStatus.Valid, LicenseEvaluator.Evaluate(p, "app", Machine, T0, T0, null).Status);       // not checked
        Assert.Equal(LicenseStatus.Valid, LicenseEvaluator.Evaluate(p, "app", Machine, T0, T0, "nightly").Status);  // not a version
    }

    [Fact]
    public void ExpiredGraceBorrowAndUses()
    {
        // expired: true has no expiresAt, so it stays valid; the flag is exposed.
        LicensePayload kept = Payload(x => x with { Expired = true, MaxAppVersion = "1.4" });
        Assert.Equal(LicenseStatus.Valid, LicenseEvaluator.Evaluate(kept, "app", Machine, T0.AddDays(10), T0, "1.4").Status);
        Assert.True(new License(kept).IsExpired);

        // grace: expiresAt equals graceUntil; valid until then.
        LicensePayload grace = Payload(x => x with { ExpiresAt = T0.AddDays(5), GraceUntil = T0.AddDays(5) });
        Assert.Equal(LicenseStatus.Valid, LicenseEvaluator.Evaluate(grace, "app", Machine, T0.AddDays(4), T0).Status);
        Assert.Equal(LicenseStatus.Expired, LicenseEvaluator.Evaluate(grace, "app", Machine, T0.AddDays(5), T0).Status);
        Assert.True(new License(grace).IsInGrace);

        var l = new License(Payload(x => x with { BorrowedUntil = T0.AddHours(48), MaxUses = 100, Uses = 7, Overage = true, Matching = "loose" }));
        Assert.Equal(T0.AddHours(48), l.BorrowedUntil);
        Assert.True(l.IsBorrowed);
        Assert.Equal((100, 7), (l.MaxUses!.Value, l.Uses!.Value));
        Assert.True(l.IsOverage);
        Assert.Equal("loose", l.Matching);
        Assert.Equal("default", new License(Payload()).Matching);
        Assert.False(new License(Payload()).IsExpired || new License(Payload()).IsInGrace);
    }

    [Theory]
    [InlineData("VMware, Inc.", "VMware Virtual Platform", true)]
    [InlineData("innotek GmbH", "VirtualBox", true)]
    [InlineData("QEMU", "Standard PC (Q35 + ICH9, 2009)", true)]
    [InlineData("Red Hat", "KVM", true)]
    [InlineData("Xen", "HVM domU", true)]
    [InlineData("Parallels International GmbH.", "Parallels ARM Virtual Machine", true)]
    [InlineData("Microsoft Corporation", "Virtual Machine", true)]
    [InlineData("QEMU", "KVM Virtual Machine", true)]
    [InlineData("Bochs", "Bochs", true)]
    [InlineData("FreeBSD", "BHYVE", true)]
    [InlineData("Amazon EC2", "m5.large", false)]       // cloud vendors also sell bare metal
    [InlineData("Amazon EC2", "m5.metal", false)]
    [InlineData("Google", "Google Compute Engine", false)]
    [InlineData("DigitalOcean", "Droplet", false)]
    [InlineData("Hetzner", "vServer", false)]
    [InlineData("Microsoft Corporation", "Surface Laptop 5", false)] // Hyper-V/VBS host
    [InlineData("Dell Inc.", "Virtual Machine", false)]              // "Virtual Machine" only from Microsoft Corporation
    [InlineData("Xenon Systems", "Kvmax 3", false)]                  // whole words only
    [InlineData("QEMUtech", "VMwareless", false)]
    [InlineData("LENOVO", "20KVM00XUS", false)]
    [InlineData("Dell Inc.", "XPS 15 9520", false)]
    [InlineData(null, null, false)]
    public void VirtualHardware(string? manufacturer, string? model, bool expected) =>
        Assert.Equal(expected, VirtualMachines.IsVirtualHardware(manufacturer, model));

    [Fact]
    public void VirtualMachineParsers()
    {
        Assert.True(VirtualMachines.CpuInfoHasHypervisor("processor\t: 0\nflags\t\t: fpu vme de pse tsc msr hypervisor lahf_lm\n"));
        Assert.False(VirtualMachines.CpuInfoHasHypervisor("processor\t: 0\nflags\t\t: fpu vme de pse tsc msr lahf_lm\nmodel name\t: hypervisor-free\n"));
        Assert.False(VirtualMachines.CpuInfoHasHypervisor(null));
        Assert.True(VirtualMachines.CgroupIsContainer("12:pids:/docker/3f1b2c\n0::/system.slice/containerd.service\n"));
        Assert.True(VirtualMachines.CgroupIsContainer("11:cpuset:/kubepods/besteffort/pod1234\n"));
        Assert.False(VirtualMachines.CgroupIsContainer("0::/init.scope\n"));
        Assert.True(VirtualMachines.SysctlSaysVirtual("1\n"));
        Assert.False(VirtualMachines.SysctlSaysVirtual("0\n"));
        Assert.False(VirtualMachines.SysctlSaysVirtual(null));
        Assert.True(VirtualMachines.CgroupIsContainer("1:name=systemd:/lxc/ct101\n"));
    }

    private const string HypervisorCpu = "processor\t: 0\nflags\t\t: fpu vme hypervisor lahf_lm\n";

    [Fact]
    public void LinuxRule()
    {
        // WSL2 and WSL1: the CPU has the hypervisor flag, but WSL is not a virtual machine.
        Assert.True(VirtualMachines.IsWsl("5.15.167.4-microsoft-standard-WSL2\n"));
        Assert.True(VirtualMachines.IsWsl("4.4.0-19041-Microsoft"));
        Assert.False(VirtualMachines.IsWsl("6.8.0-45-generic"));
        Assert.False(VirtualMachines.IsWsl(null));
        Assert.False(VirtualMachines.LinuxIsVirtual("5.15.167.4-microsoft-standard-WSL2", "Microsoft Corporation", "Virtual Machine", HypervisorCpu, false, "0::/"));
        // a container on a WSL2 kernel (Docker Desktop) is a container
        Assert.True(VirtualMachines.LinuxIsVirtual("5.15.167.4-microsoft-standard-WSL2", null, null, HypervisorCpu, true, null));
        Assert.True(VirtualMachines.LinuxIsVirtual("5.15.167.4-microsoft-standard-WSL2", null, null, HypervisorCpu, false, "0::/docker/x"));
        Assert.False(VirtualMachines.LinuxIsVirtual("4.4.0-19041-Microsoft", null, null, HypervisorCpu, false, null));

        Assert.True(VirtualMachines.LinuxIsVirtual("6.8.0-45-generic", null, null, HypervisorCpu, false, null));
        Assert.True(VirtualMachines.LinuxIsVirtual("6.8.0-45-generic", "QEMU", "Standard PC", null, false, null));
        Assert.True(VirtualMachines.LinuxIsVirtual("6.8.0-45-generic", "Dell Inc.", "PowerEdge R650", null, true, null));       // /.dockerenv
        Assert.True(VirtualMachines.LinuxIsVirtual("6.8.0-45-generic", "Dell Inc.", "PowerEdge R650", null, false, "0::/kubepods/pod1"));
        Assert.False(VirtualMachines.LinuxIsVirtual("6.8.0-45-generic", "Dell Inc.", "PowerEdge R650", "flags\t: fpu vme\n", false, "0::/init.scope\n"));
        Assert.False(VirtualMachines.LinuxIsVirtual("6.8.0-1015-aws", "Amazon EC2", "m5.metal", "flags\t: fpu vme\n", false, "0::/\n")); // bare metal
    }

    [Fact]
    public void WindowsRule()
    {
        Assert.True(VirtualMachines.ParseWindowsComputerSystem("Microsoft Corporation\r\nVirtual Machine\r\n"));        // Hyper-V guest
        Assert.True(VirtualMachines.ParseWindowsComputerSystem("VMware, Inc.\r\nVMware7,1\r\n"));
        Assert.False(VirtualMachines.ParseWindowsComputerSystem("Microsoft Corporation\r\nSurface Pro 9\r\n"));         // Hyper-V host
        Assert.False(VirtualMachines.ParseWindowsComputerSystem("LENOVO\r\n21CBCTO1WW\r\n"));                         // VBS host
        Assert.Null(VirtualMachines.ParseWindowsComputerSystem(""));                                                  // probe failed
        Assert.Null(VirtualMachines.ParseWindowsComputerSystem(null));
    }

    [Fact]
    public async Task DetectionRunsOnceAndFinishes()
    {
        Task<bool?> first = VirtualMachines.DetectAsync();
        Assert.Same(first, VirtualMachines.DetectAsync()); // cached for the process
        Task done = await Task.WhenAny(first, Task.Delay(TimeSpan.FromSeconds(15)));
        Assert.Same(first, done); // the 5-second probe limit holds
    }

    [Fact]
    public void Versions()
    {
        JsonNode v = Load("versions.json");
        foreach (JsonNode c in v["isVersion"]!.AsArray()!)
            Assert.True(LicenseEvaluator.IsVersion(c["version"]!.GetValue<string>()) == c["valid"]!.GetValue<bool>(), $"isVersion {c["version"]}");
        foreach (JsonNode c in v["compare"]!.AsArray()!)
            Assert.True(Math.Sign(LicenseEvaluator.CompareVersions(c["a"]!.GetValue<string>(), c["b"]!.GetValue<string>())) == c["sign"]!.GetValue<int>(),
                $"compare {c["a"]} {c["b"]}");
    }

    // ------------------------------------------------------------------ requests

    private sealed class FakeServer : HttpMessageHandler
    {
        public readonly List<(string Path, JsonObject Body)> Requests = [];
        public readonly Queue<(HttpStatusCode Status, string Body)> Replies = new();
        /// <summary>A Retry-After header for the next reply only.</summary>
        public string? RetryAfter;

        protected override async Task<HttpResponseMessage> SendAsync(HttpRequestMessage request, CancellationToken ct)
        {
            Requests.Add((request.RequestUri!.AbsolutePath, JsonNode.Parse(await request.Content!.ReadAsStringAsync(ct))!.AsObject()));
            var (status, body) = Replies.Dequeue();
            if (status == 0)
                throw new HttpRequestException("No connection."); // status 0: the server can't be reached
            var response = new HttpResponseMessage(status) { Content = new StringContent(body, Encoding.UTF8, "application/json") };
            if (RetryAfter is { } retry)
                response.Headers.TryAddWithoutValidation("Retry-After", retry);
            RetryAfter = null;
            return response;
        }
    }

    private sealed class FixedClock(DateTimeOffset now) : TimeProvider
    {
        public DateTimeOffset Now { get; set; } = now;
        public override DateTimeOffset GetUtcNow() => Now;
    }

    private sealed class Harness : IDisposable
    {
        public readonly ECDsa Key = ECDsa.Create(ECCurve.NamedCurves.nistP256);
        public readonly FakeServer Server = new();
        public readonly FixedClock Clock = new(T0);
        public readonly string Dir = Path.Combine(Path.GetTempPath(), "lr-dotnet-" + Guid.NewGuid().ToString("N"));
        public readonly LicenseClient Client;
        public int Probes;

        public Harness(bool? vmOverride = null, bool detect = true, bool detected = true, string? keyId = "kid-1", string? machineName = "PC",
            bool sendMachineName = true, bool includeDiskId = true, bool includeBoardId = true,
            Func<string, string, bool, bool, MachineFingerprint>? collect = null)
        {
            Client = NewClient(vmOverride, detect, detected, keyId, machineName, sendMachineName, includeDiskId, includeBoardId, collect);
        }

        /// <summary>
        /// Another client on the same storage, server and clock: the app started again. With <paramref name="collect"/> the client
        /// collects its own fingerprint through it (as with no fingerprint given); otherwise it uses the fixed <see cref="Machine"/>.
        /// </summary>
        public LicenseClient NewClient(bool? vmOverride = null, bool detect = true, bool detected = true, string? keyId = "kid-1",
            string? machineName = "PC", bool sendMachineName = true, bool includeDiskId = true, bool includeBoardId = true,
            Func<string, string, bool, bool, MachineFingerprint>? collect = null)
        {
            return new LicenseClient(new LicenseClientOptions
            {
                ServerUrl = new Uri("https://api.example/"), Vendor = "ten_x", Product = "app", PublicKeyPem = Key.ExportSubjectPublicKeyInfoPem(),
                KeyId = keyId, StorageDirectory = Dir, AppVersion = "2.0.0", MachineName = machineName, VirtualMachine = vmOverride, DetectVirtualMachine = detect,
                SendMachineName = sendMachineName, IncludeDiskId = includeDiskId, IncludeBoardId = includeBoardId,
            }, collect is null ? () => Machine : null, Clock, Server, () => { Probes++; return detected; },
                collect ?? ((_, _, _, _) => throw new InvalidOperationException("the fixed machine is used")));
        }

        public string Token(LicensePayload p) => LicenseToken.Sign(p, Key);
        public void Reply(LicensePayload p) => Server.Replies.Enqueue((HttpStatusCode.OK, $"{{\"token\":\"{Token(p)}\"}}"));
        public void Reply(HttpStatusCode status, string body) => Server.Replies.Enqueue((status, body));

        public void Dispose()
        {
            Client.Dispose();
            Key.Dispose();
            try { Directory.Delete(Dir, true); } catch (IOException) { }
        }
    }

    [Fact]
    public async Task ActivateSendsVirtualMachineAndClientTime()
    {
        using var h = new Harness();
        h.Reply(Payload());
        Assert.True((await h.Client.ActivateAsync("KEY")).Success);
        var (path, body) = h.Server.Requests[0];
        Assert.Equal("/api/client/v2/activate", path);
        Assert.True(body["virtualMachine"]!.GetValue<bool>());
        Assert.Equal(T0, DateTimeOffset.Parse(body["clientTime"]!.GetValue<string>()));
        Assert.Equal(Convert.ToBase64String(h.Key.ExportSubjectPublicKeyInfo()), body["publicKey"]!.GetValue<string>());
        Assert.Equal("2.0.0", body["appVersion"]!.GetValue<string>());
        Assert.True(h.Client.IsVirtualMachine());

        // refresh carries clientTime too
        h.Reply(Payload());
        await h.Client.RefreshAsync();
        Assert.Equal("/api/client/v2/refresh", h.Server.Requests[1].Path);
        Assert.NotNull(h.Server.Requests[1].Body["clientTime"]);
    }

    [Fact]
    public async Task VirtualMachineOverrideAndOff()
    {
        using var overridden = new Harness(vmOverride: false, detected: true);
        overridden.Reply(Payload());
        await overridden.Client.ActivateAsync("KEY");
        Assert.False(overridden.Server.Requests[0].Body["virtualMachine"]!.GetValue<bool>());
        Assert.False(overridden.Client.IsVirtualMachine());

        using var off = new Harness(detect: false, detected: true);
        off.Reply(Payload());
        await off.Client.ActivateAsync("KEY");
        Assert.Null(off.Server.Requests[0].Body["virtualMachine"]);
        Assert.False(off.Client.IsVirtualMachine());
    }

    [Fact]
    public async Task SendMachineNameOff()
    {
        using var off = new Harness(machineName: null, sendMachineName: false);
        off.Reply(Payload());
        await off.Client.ActivateAsync("KEY");
        // .NET sends the field as an explicit null (no host name), not a missing property
        Assert.True(off.Server.Requests[0].Body.TryGetPropertyValue("machineName", out JsonNode? activateName));
        Assert.Null(activateName);
        off.Reply(Payload(p => p with { Kind = LicenseKinds.Trial, Trial = true, LicenseKey = "", ExpiresAt = T0.AddDays(14), RefreshAfter = T0.AddDays(14), OfflineUntil = T0.AddDays(14) }));
        await off.Client.StartTrialAsync();
        Assert.True(off.Server.Requests[1].Body.TryGetPropertyValue("machineName", out JsonNode? trialName));
        Assert.Null(trialName);

        off.Reply(Payload());
        await off.Client.ActivateAsync("KEY", "Desk"); // a name the app passes is still sent
        Assert.Equal("Desk", off.Server.Requests[2].Body["machineName"]!.GetValue<string>());

        using var option = new Harness(machineName: "PC", sendMachineName: false);
        option.Reply(Payload());
        await option.Client.ActivateAsync("KEY");
        Assert.Equal("PC", option.Server.Requests[0].Body["machineName"]!.GetValue<string>());

        using var on = new Harness(machineName: null);
        on.Reply(Payload());
        await on.Client.ActivateAsync("KEY");
        Assert.Equal(Environment.MachineName, on.Server.Requests[0].Body["machineName"]!.GetValue<string>());
    }

    private static readonly string[] DiskCommands = ["cmd", "diskutil", "blkid"];
    private const string BoardFile = "/sys/class/dmi/id/product_uuid";

    private static (MachineFingerprint Fp, List<string> Commands, List<string> Files) CollectWithFakes(bool disk, bool board)
    {
        var commands = new List<string>();
        var files = new List<string>();
        string? Run(string file, string args)
        {
            commands.Add(file);
            return file switch
            {
                "reg" => "    MachineGuid    REG_SZ    abc-123",
                "cmd" => " Volume Serial Number is ABCD-1234",
                "powershell" => "4C4C4544-0031-3510-8052-B4C04F333232",
                "ioreg" => "\"IOPlatformSerialNumber\" = \"C02X\"\n\"IOPlatformUUID\" = \"4C4C4544-0031-3510-8052-B4C04F333232\"",
                "diskutil" => "Volume UUID: 1234ABCD-0000-1111-2222-333344445555",
                "scutil" => "mac",
                "blkid" => "1234abcd-0000",
                _ => null,
            };
        }
        string? Read(string[] paths)
        {
            files.AddRange(paths);
            return paths[0] switch
            {
                "/etc/machine-id" => "mid",
                "/proc/self/mountinfo" => "36 35 98:0 / / rw - ext4 /dev/sda1 rw",
                BoardFile => "4C4C4544-0031-3510-8052-B4C04F333232",
                _ => null,
            };
        }
        return (Fingerprints.Collect("ten_x", "app", disk, board, Run, Read), commands, files);
    }

    [Fact]
    public void DiskAndBoardIdsCanBeLeftOut()
    {
        var (all, _, _) = CollectWithFakes(true, true);
        Assert.NotEqual(MachineFingerprint.Unavailable, all.DiskId);
        Assert.NotEqual(MachineFingerprint.Unavailable, all.BoardId);

        var (none, commands, files) = CollectWithFakes(false, false);
        Assert.Equal(MachineFingerprint.Unavailable, none.DiskId);
        Assert.Equal(MachineFingerprint.Unavailable, none.BoardId);
        Assert.Equal(all.MachineId, none.MachineId);
        Assert.Equal(all.HostName, none.HostName);
        Assert.DoesNotContain(commands, c => DiskCommands.Contains(c) || c == "powershell"); // nothing run or read just for them
        Assert.DoesNotContain(files, f => f is "/proc/self/mountinfo" or BoardFile);

        var (noDisk, _, _) = CollectWithFakes(false, true);
        Assert.Equal((MachineFingerprint.Unavailable, all.BoardId), (noDisk.DiskId, noDisk.BoardId));
        var (noBoard, _, _) = CollectWithFakes(true, false);
        Assert.Equal((all.DiskId, MachineFingerprint.Unavailable), (noBoard.DiskId, noBoard.BoardId));
    }

    [Theory]
    [InlineData(true, true)]
    [InlineData(false, true)]
    [InlineData(true, false)]
    [InlineData(false, false)]
    public async Task ClientPassesDiskAndBoardOptionsToTheCollector(bool includeDisk, bool includeBoard)
    {
        var calls = new List<(string Vendor, string Product, bool Disk, bool Board)>();
        MachineFingerprint Collect(string vendor, string product, bool disk, bool board)
        {
            calls.Add((vendor, product, disk, board));
            return Machine;
        }
        using var h = new Harness(includeDiskId: includeDisk, includeBoardId: includeBoard, collect: Collect);
        h.Reply(Payload());
        await h.Client.ActivateAsync("KEY");
        Assert.Equal([("ten_x", "app", includeDisk, includeBoard)], calls); // collected once, with the options
    }

    [Fact]
    public async Task VirtualMachineProbeStartsOnlyWhenNeededOrWarmedUp()
    {
        using var lazy = new Harness();
        Assert.Equal(0, lazy.Probes); // never in the constructor
        lazy.Client.EvaluateLocal();
        await lazy.Client.CheckAsync();
        Assert.Equal(0, lazy.Probes); // nor at app start
        lazy.Reply(Payload());
        await lazy.Client.ActivateAsync("KEY");
        Assert.Equal(1, lazy.Probes);

        using var warm = new Harness();
        warm.Client.WarmUpVirtualMachineDetection();
        Assert.Equal(1, warm.Probes);

        using var off = new Harness(detect: false);
        off.Client.WarmUpVirtualMachineDetection();
        using var fixedAnswer = new Harness(vmOverride: true);
        fixedAnswer.Client.WarmUpVirtualMachineDetection();
        Assert.Equal(0, off.Probes + fixedAnswer.Probes);
    }

    [Fact]
    public async Task StartTrial()
    {
        using var h = new Harness();
        h.Reply(Payload(p => p with { Kind = LicenseKinds.Trial, Trial = true, LicenseKey = "", ExpiresAt = T0.AddDays(14), RefreshAfter = T0.AddDays(14), OfflineUntil = T0.AddDays(14) }));
        ActivationResult r = await h.Client.StartTrialAsync();
        Assert.True(r.Success, r.Message);
        if (!OperatingSystem.IsWindows()) // the license file: this user only (26007-312)
        {
            Assert.Equal(UnixFileMode.UserRead | UnixFileMode.UserWrite | UnixFileMode.UserExecute, File.GetUnixFileMode(h.Dir));
            Assert.Equal(UnixFileMode.UserRead | UnixFileMode.UserWrite, File.GetUnixFileMode(Path.Combine(h.Dir, "license.lic")));
            Assert.Empty(Directory.GetFiles(h.Dir, "*.tmp"));
        }
        var (path, body) = h.Server.Requests[0];
        Assert.Equal("/api/client/v2/trial", path);
        Assert.Equal("kid-1", body["keyId"]!.GetValue<string>());
        Assert.Equal("app", body["product"]!.GetValue<string>());
        Assert.Equal("PC", body["machineName"]!.GetValue<string>());
        Assert.Equal("2.0.0", body["appVersion"]!.GetValue<string>());
        Assert.True(body["virtualMachine"]!.GetValue<bool>());
        Assert.NotNull(body["clientTime"]);
        Assert.Equal("m", body["fingerprint"]!["machineId"]!.GetValue<string>());

        LicenseState state = await h.Client.CheckAsync();
        Assert.True(state.IsValid);
        Assert.True(state.License!.IsTrial);
        Assert.Single(h.Server.Requests); // trials are never refreshed

        h.Clock.Now = T0.AddDays(15);
        Assert.Equal(LicenseStatus.Expired, (await h.Client.CheckAsync()).Status);
        Assert.Single(h.Server.Requests);
    }

    [Fact]
    public async Task StartTrialNeedsKeyIdAndSurfacesErrors()
    {
        using var noKey = new Harness(keyId: null);
        Assert.Equal(ErrorCodes.BadRequest, (await noKey.Client.StartTrialAsync()).ErrorCode);
        Assert.Empty(noKey.Server.Requests);

        using var h = new Harness();
        h.Reply(HttpStatusCode.Forbidden, "{\"code\":\"virtual_machine_not_allowed\",\"message\":\"No trials on virtual machines.\"}");
        ActivationResult r = await h.Client.StartTrialAsync();
        Assert.Equal(ErrorCodes.VirtualMachineNotAllowed, r.ErrorCode);
        Assert.Equal("No trials on virtual machines.", r.Message);
    }

    [Fact]
    public async Task FloatingCheckoutHeartbeatBorrowAndRelease()
    {
        using var h = new Harness();
        LicensePayload lease = Payload(p => p with { Floating = true, OfflineUntil = T0.AddHours(1), LeaseExpiresAt = T0.AddHours(1) });
        h.Reply(HttpStatusCode.BadRequest, "{\"code\":\"bad_request\",\"message\":\"This license is floating; check out a lease.\"}");
        h.Reply(lease);
        Assert.True((await h.Client.ActivateAsync("KEY")).Success);
        Assert.Equal("/api/client/v2/floating/checkout", h.Server.Requests[1].Path);
        Assert.True(h.Server.Requests[1].Body["virtualMachine"]!.GetValue<bool>());
        Assert.NotNull(h.Server.Requests[1].Body["clientTime"]);

        h.Reply(lease);
        await h.Client.RefreshAsync();
        Assert.Equal("/api/client/v2/floating/heartbeat", h.Server.Requests[2].Path);
        Assert.NotNull(h.Server.Requests[2].Body["clientTime"]);

        h.Reply(lease with { BorrowedUntil = T0.AddHours(72), OfflineUntil = T0.AddHours(72), LeaseExpiresAt = T0.AddHours(72) });
        ActivationResult borrowed = await h.Client.BorrowAsync(72);
        Assert.True(borrowed.Success, borrowed.Message);
        var (path, body) = h.Server.Requests[3];
        Assert.Equal("/api/client/v2/floating/borrow", path);
        Assert.Equal(72, body["hours"]!.GetValue<int>());
        Assert.Equal("2.0.0", body["appVersion"]!.GetValue<string>());
        Assert.NotNull(body["token"]);
        Assert.NotNull(body["fingerprint"]);
        Assert.Equal(T0, DateTimeOffset.Parse(body["clientTime"]!.GetValue<string>()));
        Assert.Equal(T0.AddHours(72), h.Client.EvaluateLocal().License!.BorrowedUntil);

        h.Clock.Now = T0.AddHours(48); // offline, still borrowed
        Assert.True(h.Client.EvaluateLocal().IsValid);

        h.Reply(HttpStatusCode.NoContent, "");
        Assert.True((await h.Client.ReleaseAsync()).Success); // returning early = release
        Assert.Equal("/api/client/v2/floating/release", h.Server.Requests[4].Path);
    }

    [Fact]
    public async Task BorrowRefusals()
    {
        using var h = new Harness();
        Assert.Equal(ErrorCodes.NoLicense, (await h.Client.BorrowAsync(8)).ErrorCode); // nothing checked out
        h.Reply(Payload(p => p with { Floating = true }));
        await h.Client.ActivateAsync("KEY");
        h.Reply(HttpStatusCode.BadRequest, "{\"code\":\"borrow_not_allowed\",\"message\":\"Up to 24 hours.\"}");
        ActivationResult r = await h.Client.BorrowAsync(48);
        Assert.Equal(ErrorCodes.BorrowNotAllowed, r.ErrorCode);
        Assert.True(h.Client.EvaluateLocal().IsValid); // the lease stays
    }

    [Fact]
    public async Task Consume()
    {
        using var h = new Harness();
        h.Reply(Payload(p => p with { MaxUses = 10, Uses = 0 }));
        await h.Client.ActivateAsync("KEY");
        h.Reply(HttpStatusCode.OK, "{\"uses\":3,\"maxUses\":10}");
        UseResult used = await h.Client.ConsumeAsync(3);
        Assert.True(used.Success);
        Assert.Equal((3, 10), (used.Uses!.Value, used.MaxUses!.Value));
        var (path, body) = h.Server.Requests[1];
        Assert.Equal("/api/client/v2/use", path);
        Assert.Equal(3, body["count"]!.GetValue<int>());
        Assert.NotNull(body["token"]);
        Assert.Equal("m", body["fingerprint"]!["machineId"]!.GetValue<string>());

        h.Reply(HttpStatusCode.Forbidden, "{\"code\":\"use_limit_reached\",\"message\":\"All uses of this license are used up.\"}");
        UseResult refused = await h.Client.ConsumeAsync();
        Assert.False(refused.Success);
        Assert.Equal(ErrorCodes.UseLimitReached, refused.ErrorCode);
        Assert.Equal(1, h.Server.Requests[2].Body["count"]!.GetValue<int>());
        Assert.True(h.Client.EvaluateLocal().IsValid); // the license stays
    }

    [Fact]
    public async Task ConsumeAndBorrowWithoutALicenseOrCount()
    {
        using var h = new Harness();
        Assert.Equal(ErrorCodes.NoLicense, (await h.Client.ConsumeAsync()).ErrorCode);
        Assert.Equal(ErrorCodes.NoLicense, (await h.Client.BorrowAsync(8)).ErrorCode);
        h.Reply(Payload());
        await h.Client.ActivateAsync("KEY");
        Assert.Equal(ErrorCodes.BadRequest, (await h.Client.ConsumeAsync(0)).ErrorCode);
        Assert.Equal(ErrorCodes.BadRequest, (await h.Client.ConsumeAsync(-3)).ErrorCode);
        Assert.Equal(ErrorCodes.BorrowNotAllowed, (await h.Client.BorrowAsync(8)).ErrorCode); // not floating
        Assert.Single(h.Server.Requests); // none of these reached the server
    }

    [Fact]
    public async Task ConsumeRevokingCodeRemovesTheLicense()
    {
        using var h = new Harness();
        h.Reply(Payload(p => p with { MaxUses = 10 }));
        await h.Client.ActivateAsync("KEY");
        h.Reply(HttpStatusCode.Forbidden, "{\"code\":\"rate_limited\",\"message\":\"Slow down.\"}");
        await h.Client.ConsumeAsync();
        Assert.True(h.Client.EvaluateLocal().IsValid); // non-revoking: kept
        h.Reply(HttpStatusCode.Forbidden, "{\"code\":\"license_revoked\",\"message\":\"Revoked.\"}");
        UseResult r = await h.Client.ConsumeAsync();
        Assert.Equal(ErrorCodes.LicenseRevoked, r.ErrorCode);
        Assert.Equal(LicenseStatus.Missing, h.Client.EvaluateLocal().Status);
    }

    [Fact]
    public async Task ReturnBorrowReleasesTheSeat()
    {
        using var h = new Harness();
        h.Reply(Payload(p => p with { Floating = true, BorrowedUntil = T0.AddHours(24), OfflineUntil = T0.AddHours(24) }));
        await h.Client.ActivateAsync("KEY");
        h.Reply(HttpStatusCode.NoContent, "");
        Assert.True((await h.Client.ReturnBorrowAsync()).Success);
        Assert.Equal("/api/client/v2/floating/release", h.Server.Requests[^1].Path);
        Assert.Equal(LicenseStatus.Missing, h.Client.EvaluateLocal().Status);
    }

    [Fact]
    public async Task KeylessTrialIsNeverSentToTheServer()
    {
        using var h = new Harness();
        h.Reply(Payload(p => p with { Kind = LicenseKinds.Trial, Trial = true, LicenseKey = "", ExpiresAt = T0.AddDays(14), RefreshAfter = T0.AddDays(14), OfflineUntil = T0.AddDays(14) }));
        Assert.True((await h.Client.StartTrialAsync()).Success);
        Assert.Equal(ErrorCodes.BadRequest, (await h.Client.ConsumeAsync()).ErrorCode);
        Assert.Equal(ErrorCodes.BadRequest, (await h.Client.BorrowAsync(8)).ErrorCode);
        await h.Client.RefreshAsync();
        Assert.Single(h.Server.Requests); // only the trial request
        LicenseState state = h.Client.EvaluateLocal();
        Assert.True(state.IsValid); // the trial is unchanged
        Assert.True(state.License!.IsTrial);
    }

    [Fact]
    public async Task BorrowRevokingCodeRemovesTheLicenseOthersKeepIt()
    {
        using var h = new Harness();
        h.Reply(Payload(p => p with { Floating = true }));
        await h.Client.ActivateAsync("KEY");
        h.Reply(HttpStatusCode.Forbidden, "{\"code\":\"borrow_not_allowed\",\"message\":\"No.\"}");
        await h.Client.BorrowAsync(8);
        Assert.True(h.Client.EvaluateLocal().IsValid); // non-revoking: kept
        h.Reply(HttpStatusCode.Gone, "{\"code\":\"lease_expired\",\"message\":\"Expired.\"}");
        await h.Client.BorrowAsync(8);
        Assert.Equal(LicenseStatus.Missing, h.Client.EvaluateLocal().Status); // lease_expired removes it, as in refresh
        Assert.Equal(ErrorCodes.BadRequest, (await h.Client.BorrowAsync(0)).ErrorCode);
        Assert.Equal(3, h.Server.Requests.Count);

        using var c = new Harness();
        c.Reply(Payload(p => p with { MaxUses = 10 }));
        await c.Client.ActivateAsync("KEY");
        c.Reply(HttpStatusCode.Gone, "{\"code\":\"lease_expired\",\"message\":\"Expired.\"}");
        await c.Client.ConsumeAsync();
        Assert.Equal(LicenseStatus.Missing, c.Client.EvaluateLocal().Status);
    }

    [Fact]
    public async Task ReturnBorrowOnlyForFloating()
    {
        using var h = new Harness();
        Assert.True((await h.Client.ReturnBorrowAsync()).Success); // no license: nothing to return
        h.Reply(Payload()); // node-locked
        await h.Client.ActivateAsync("KEY");
        Assert.Equal(ErrorCodes.BorrowNotAllowed, (await h.Client.ReturnBorrowAsync()).ErrorCode);
        Assert.True(h.Client.EvaluateLocal().IsValid);

        using var t = new Harness();
        t.Reply(Payload(p => p with { Kind = LicenseKinds.Trial, Trial = true, LicenseKey = "", ExpiresAt = T0.AddDays(14), RefreshAfter = T0.AddDays(14), OfflineUntil = T0.AddDays(14) }));
        await t.Client.StartTrialAsync();
        Assert.Equal(ErrorCodes.BorrowNotAllowed, (await t.Client.ReturnBorrowAsync()).ErrorCode);
        Assert.True(t.Client.EvaluateLocal().IsValid);
        Assert.Single(h.Server.Requests);
        Assert.Single(t.Server.Requests);
    }

    [Fact]
    public void LicenseExpiresAtIsForDisplayOnly()
    {
        // allow strategy after expiry: no expiresAt (offline check keeps working), licenseExpiresAt shows the real date
        LicensePayload p = Payload(x => x with { Expired = true, LicenseExpiresAt = T0.AddDays(-3) });
        var l = new License(p);
        Assert.Null(l.ExpiresAt);
        Assert.Equal(T0.AddDays(-3), l.LicenseExpiresAt);
        Assert.Equal(LicenseStatus.Valid, LicenseEvaluator.Evaluate(p, "app", Machine, T0, T0).Status);
        Assert.Contains("\"licenseExpiresAt\"", System.Text.Json.JsonSerializer.Serialize(p, LicenseToken.JsonOptions));
        Assert.Null(new License(Payload()).LicenseExpiresAt);
    }

    [Fact]
    public async Task KeyedTrialLicenseIsAnOrdinaryLicense()
    {
        using var h = new Harness();
        LicensePayload keyed = Payload(p => p with { Kind = LicenseKinds.Trial, ExpiresAt = T0.AddDays(30) }); // no trial: true
        h.Reply(keyed);
        await h.Client.ActivateAsync("KEY");
        Assert.False(h.Client.EvaluateLocal().License!.IsTrial);

        h.Clock.Now = T0.AddDays(2); // refresh is due
        h.Reply(keyed);
        await h.Client.CheckAsync();
        Assert.Equal("/api/client/v2/refresh", h.Server.Requests[^1].Path);

        h.Reply(HttpStatusCode.NoContent, "");
        Assert.True((await h.Client.DeactivateAsync()).Success);
        Assert.Equal("/api/client/v2/deactivate", h.Server.Requests[^1].Path);
    }

    [Fact]
    public async Task AppVersionNewerThanTheLicense()
    {
        using var h = new Harness(); // app 2.0.0
        h.Reply(Payload(p => p with { MaxAppVersion = "1.9" }));
        ActivationResult r = await h.Client.ActivateAsync("KEY");
        Assert.False(r.Success);
        Assert.Equal(nameof(LicenseStatus.AppVersionNotAllowed), r.ErrorCode);

        // an app updated before expiry: check() refreshes online at once (refreshAfter isn't due) and gets a new cap
        h.Reply(Payload(p => p with { MaxAppVersion = "2.0.0" }));
        LicenseState state = await h.Client.CheckAsync();
        Assert.Equal("/api/client/v2/refresh", h.Server.Requests[^1].Path);
        Assert.Equal(LicenseStatus.Valid, state.Status);
    }

    [Theory]
    [InlineData("deactivation_limit_reached", ErrorCodes.DeactivationLimitReached)]
    [InlineData("device_banned", ErrorCodes.DeviceBanned)]
    [InlineData("license_locked", ErrorCodes.LicenseLocked)]
    [InlineData("clock_offset", ErrorCodes.ClockOffset)]
    [InlineData("app_version_not_allowed", ErrorCodes.AppVersionNotAllowed)]
    [InlineData("location_not_allowed", ErrorCodes.LocationNotAllowed)]
    [InlineData("seat_cooling_down", ErrorCodes.SeatCoolingDown)]
    [InlineData("virtual_machine_not_allowed", ErrorCodes.VirtualMachineNotAllowed)]
    [InlineData("ip_blocked", ErrorCodes.IpBlocked)]
    public async Task NewErrorCodesReachTheApp(string code, string constant)
    {
        Assert.Equal(code, constant);
        using var h = new Harness();
        h.Reply(HttpStatusCode.Forbidden, $"{{\"code\":\"{code}\",\"message\":\"Refused.\"}}");
        ActivationResult r = await h.Client.ActivateAsync("KEY");
        Assert.Equal((false, code, "Refused."), (r.Success, r.ErrorCode, r.Message));
    }

    [Fact]
    public async Task ClockOffsetOnRefreshKeepsTheLicense()
    {
        using var h = new Harness();
        h.Reply(Payload());
        await h.Client.ActivateAsync("KEY");
        h.Reply(HttpStatusCode.Forbidden, "{\"code\":\"clock_offset\",\"message\":\"This computer's date or time is wrong.\"}");
        await h.Client.RefreshAsync();
        Assert.True(h.Client.EvaluateLocal().IsValid);
        Assert.Equal("This computer's date or time is wrong.", h.Client.LastServerMessage);
    }

    private const string LicenseExpiredReply = "{\"code\":\"license_expired\",\"message\":\"The license has expired.\"}";

    [Fact]
    public async Task LicenseExpiredKeepsTheLicenseAndARenewalIsPickedUp()
    {
        using var h = new Harness();
        h.Reply(Payload(p => p with { ExpiresAt = T0.AddDays(1) }));
        await h.Client.ActivateAsync("KEY");
        h.Clock.Now = T0.AddDays(2); // expired offline and due for a refresh
        h.Reply(HttpStatusCode.Forbidden, LicenseExpiredReply);
        LicenseState state = await h.Client.CheckAsync();
        Assert.Equal("/api/client/v2/refresh", h.Server.Requests[^1].Path);
        Assert.Equal(LicenseStatus.Expired, state.Status);
        Assert.NotNull(state.License); // kept: the device is still activated on the server
        Assert.Equal("The license has expired.", h.Client.LastServerMessage);

        // the vendor renews: the next check (an hour later) refreshes again and is valid, without the key
        h.Clock.Now = T0.AddDays(2).AddHours(1);
        h.Reply(Payload(p => p with { IssuedAt = T0.AddDays(2), ExpiresAt = T0.AddDays(400), RefreshAfter = T0.AddDays(3), OfflineUntil = T0.AddDays(32) }));
        state = await h.Client.CheckAsync();
        Assert.True(state.IsValid);
        Assert.Equal(3, h.Server.Requests.Count);
    }

    [Fact]
    public async Task LicenseExpiredOnALocallyValidTokenIsReportedAndRetried()
    {
        using var h = new Harness();
        h.Reply(Payload());
        await h.Client.ActivateAsync("KEY");
        h.Clock.Now = T0.AddDays(2); // refreshAfter has passed; the token itself hasn't expired
        h.Reply(HttpStatusCode.Forbidden, LicenseExpiredReply);
        Assert.Equal(LicenseStatus.Expired, (await h.Client.CheckAsync()).Status);
        Assert.Equal(LicenseStatus.Expired, h.Client.EvaluateLocal().Status);
        h.Clock.Now = T0.AddDays(2).AddHours(1);
        h.Reply(HttpStatusCode.Forbidden, LicenseExpiredReply);
        Assert.Equal(LicenseStatus.Expired, (await h.Client.CheckAsync()).Status); // asked again an hour later
        Assert.Equal(3, h.Server.Requests.Count);
        h.Clock.Now = T0.AddDays(2).AddHours(2);
        h.Reply(Payload(p => p with { IssuedAt = T0.AddDays(2), RefreshAfter = T0.AddDays(3), OfflineUntil = T0.AddDays(32) }));
        Assert.True((await h.Client.CheckAsync()).IsValid);

        // consume and borrow keep it on license_expired too
        h.Reply(HttpStatusCode.Forbidden, LicenseExpiredReply);
        Assert.Equal(ErrorCodes.LicenseExpired, (await h.Client.ConsumeAsync()).ErrorCode);
        Assert.Equal(LicenseStatus.Expired, h.Client.EvaluateLocal().Status);
    }

    [Fact]
    public async Task A_restarted_app_keeps_heartbeating_its_floating_seat()
    {
        // The heartbeat used to start only in ActivateAsync, so after a restart the lease ran out while the app was running.
        using var h = new Harness();
        h.Reply(Payload(p => p with { Floating = true, OfflineUntil = T0.AddMinutes(5), LeaseExpiresAt = T0.AddMinutes(5) }));
        await h.Client.ActivateAsync("KEY");
        using var restarted = h.NewClient();
        Assert.True((await restarted.CheckAsync()).IsValid);
        var timer = typeof(LicenseClient).GetField("_heartbeat", System.Reflection.BindingFlags.NonPublic | System.Reflection.BindingFlags.Instance)!;
        Assert.NotNull(timer.GetValue(restarted));
    }

    [Fact]
    public async Task A_suspension_is_named_and_cleared_when_resumed()
    {
        using var h = new Harness();
        h.Reply(Payload());
        await h.Client.ActivateAsync("KEY");
        h.Reply(Payload(p => p with { Suspended = true }));
        await h.Client.RefreshAsync();
        Assert.Equal(LicenseStatus.Suspended, h.Client.EvaluateLocal().Status);
        Assert.Equal(ErrorCodes.LicenseSuspended, h.Client.LastErrorCode);
        Assert.Equal(ErrorCodes.Message(ErrorCodes.LicenseSuspended), h.Client.LastServerMessage);
        h.Reply(Payload());
        await h.Client.RefreshAsync();
        Assert.True(h.Client.EvaluateLocal().IsValid);
        Assert.Null(h.Client.LastErrorCode);
        Assert.Null(h.Client.LastServerMessage);
    }

    [Fact]
    public async Task LicenseExpiredSurvivesARestart()
    {
        // The refused token is still locally valid: a restart used to turn it Valid again until refreshAfter.
        using var h = new Harness();
        h.Reply(Payload());
        await h.Client.ActivateAsync("KEY");
        h.Clock.Now = T0.AddDays(2);
        h.Reply(HttpStatusCode.Forbidden, LicenseExpiredReply);
        Assert.Equal(LicenseStatus.Expired, (await h.Client.CheckAsync()).Status);
        h.Reply(HttpStatusCode.Forbidden, LicenseExpiredReply);
        h.Reply(Payload(p => p with { IssuedAt = T0.AddDays(2), RefreshAfter = T0.AddDays(3), OfflineUntil = T0.AddDays(32) }));
        using (var restarted = h.NewClient())
        {
            Assert.Equal(LicenseStatus.Expired, restarted.EvaluateLocal().Status);
            Assert.Equal(LicenseStatus.Expired, (await restarted.CheckAsync()).Status);
            Assert.Equal(2, h.Server.Requests.Count); // within the hour: no request from the new process either
            h.Clock.Now = T0.AddDays(2).AddHours(1);
            Assert.Equal(LicenseStatus.Expired, (await restarted.CheckAsync()).Status); // asked again
            h.Clock.Now = T0.AddDays(2).AddHours(2);
            Assert.True((await restarted.CheckAsync()).IsValid); // renewed: the fresh token ends it
        }
        using var again = h.NewClient();
        Assert.True(again.EvaluateLocal().IsValid);
    }

    [Fact]
    public async Task AfterLicenseExpiredCheckAsksTheServerAtMostHourly()
    {
        using var h = new Harness();
        h.Reply(Payload(p => p with { ExpiresAt = T0.AddDays(1) }));
        await h.Client.ActivateAsync("KEY");
        h.Clock.Now = T0.AddDays(2);
        h.Reply(HttpStatusCode.Forbidden, LicenseExpiredReply);
        Assert.Equal(LicenseStatus.Expired, (await h.Client.CheckAsync()).Status);
        Assert.Equal(2, h.Server.Requests.Count);
        h.Clock.Now = T0.AddDays(2).AddMinutes(59);
        Assert.Equal(LicenseStatus.Expired, (await h.Client.CheckAsync()).Status);
        Assert.Equal(2, h.Server.Requests.Count); // within the hour: no request
        h.Clock.Now = T0.AddDays(2).AddHours(1);
        h.Reply(HttpStatusCode.Forbidden, LicenseExpiredReply);
        Assert.Equal(LicenseStatus.Expired, (await h.Client.CheckAsync()).Status);
        Assert.Equal(3, h.Server.Requests.Count); // an hour later: asked again
        h.Reply(HttpStatusCode.Forbidden, LicenseExpiredReply);
        await h.Client.RefreshAsync(); // an explicit refresh is never held back
        Assert.Equal(4, h.Server.Requests.Count);
        h.Reply(Payload(p => p with { IssuedAt = h.Clock.Now, ExpiresAt = T0.AddDays(400), RefreshAfter = T0.AddDays(5), OfflineUntil = T0.AddDays(32) }));
        Assert.True((await h.Client.ActivateAsync("KEY")).Success); // activation is never held back and ends the wait
        Assert.True((await h.Client.CheckAsync()).IsValid);
    }

    [Fact]
    public async Task CheckThatCantReachTheServerSaysNetworkUntilARefreshSucceeds()
    {
        using var h = new Harness();
        h.Reply(Payload());
        await h.Client.ActivateAsync("KEY");
        h.Clock.Now = T0.AddDays(2); // due
        h.Reply(0, "");
        LicenseState offline = await h.Client.CheckAsync();
        Assert.True(offline.IsValid); // the result itself doesn't change
        Assert.Equal(ErrorCodes.Network, h.Client.LastErrorCode);
        h.Reply(HttpStatusCode.Forbidden, "{\"code\":\"clock_offset\",\"message\":\"Wrong time.\"}");
        await h.Client.CheckAsync();
        Assert.Equal(ErrorCodes.ClockOffset, h.Client.LastErrorCode);
        h.Reply(Payload(p => p with { IssuedAt = T0.AddDays(2), RefreshAfter = T0.AddDays(3), OfflineUntil = T0.AddDays(32) }));
        Assert.True((await h.Client.CheckAsync()).IsValid);
        Assert.Null(h.Client.LastErrorCode);
    }

    // ------------------------------------------------------------------ error codes

    [Fact]
    public void ErrorMessagesMatchTheSharedTable()
    {
        JsonNode v = Load("error-messages.json");
        var expected = v["serverCodes"]!.AsObject().Concat(v["clientCodes"]!.AsObject())
            .ToDictionary(e => e.Key, e => e.Value!.GetValue<string>());
        Assert.Equal(expected.OrderBy(e => e.Key), ErrorCodes.Messages.OrderBy(e => e.Key));

        var constants = typeof(ErrorCodes).GetFields().Where(f => f.IsLiteral).Select(f => (string)f.GetRawConstantValue()!).ToHashSet();
        foreach (var (code, text) in expected)
        {
            Assert.Contains(code, constants);
            Assert.Equal(text, ErrorCodes.Message(code));
            Assert.Equal(text, ErrorCodes.Message(code, ""));
            Assert.Equal("From the server.", ErrorCodes.Message(code, "From the server."));
        }
        Assert.Equal(v["unknownMessage"]!.GetValue<string>(), ErrorCodes.Message("no_such_code"));
        Assert.Equal(v["unknownMessage"]!.GetValue<string>(), ErrorCodes.Message(null));
    }

    [Fact]
    public async Task RefusalWithoutMessageGetsTheFallbackText()
    {
        using var h = new Harness();
        h.Reply(HttpStatusCode.Forbidden, "{\"code\":\"host_user_limit_exceeded\"}");
        ActivationResult r = await h.Client.ActivateAsync("KEY");
        Assert.Equal(ErrorCodes.HostUserLimitExceeded, r.ErrorCode);
        Assert.Equal(ErrorCodes.Messages[ErrorCodes.HostUserLimitExceeded], r.Message);
        Assert.Null(r.RetryAfterSeconds);
    }

    [Fact]
    public async Task RateLimitedCarriesRetryAfter()
    {
        using var h = new Harness();
        h.Server.RetryAfter = "42";
        h.Reply(HttpStatusCode.TooManyRequests, "{\"code\":\"rate_limited\",\"message\":\"Too many requests. Try again in a minute.\"}");
        ActivationResult r = await h.Client.ActivateAsync("KEY");
        Assert.Equal(ErrorCodes.RateLimited, r.ErrorCode);
        Assert.Equal("Too many requests. Try again in a minute.", r.Message);
        Assert.Equal(42, r.RetryAfterSeconds);

        h.Server.RetryAfter = "7";
        h.Reply(HttpStatusCode.TooManyRequests, "");
        ActivationResult empty = await h.Client.StartTrialAsync();
        Assert.Equal(ErrorCodes.RateLimited, empty.ErrorCode);
        Assert.Equal(ErrorCodes.Messages[ErrorCodes.RateLimited], empty.Message);
        Assert.Equal(7, empty.RetryAfterSeconds);
    }
}
