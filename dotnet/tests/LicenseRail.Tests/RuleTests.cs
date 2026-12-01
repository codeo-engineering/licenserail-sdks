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
            Assert.True(Fp(c["registered"]!).Matches(Fp(c["presented"]!), c["strategy"]!.GetValue<string>()) == c["matches"]!.GetValue<bool>(),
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
    [InlineData("Amazon EC2", "m5.large", true)]
    [InlineData("Google", "Google Compute Engine", true)]
    [InlineData("Microsoft Corporation", "Surface Laptop 5", false)]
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
    }

    // ------------------------------------------------------------------ requests

    private sealed class FakeServer : HttpMessageHandler
    {
        public readonly List<(string Path, JsonObject Body)> Requests = [];
        public readonly Queue<(HttpStatusCode Status, string Body)> Replies = new();

        protected override async Task<HttpResponseMessage> SendAsync(HttpRequestMessage request, CancellationToken ct)
        {
            Requests.Add((request.RequestUri!.AbsolutePath, JsonNode.Parse(await request.Content!.ReadAsStringAsync(ct))!.AsObject()));
            var (status, body) = Replies.Dequeue();
            return new HttpResponseMessage(status) { Content = new StringContent(body, Encoding.UTF8, "application/json") };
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

        public Harness(bool? vmOverride = null, bool detect = true, bool detected = true, string? keyId = "kid-1")
        {
            Client = new LicenseClient(new LicenseClientOptions
            {
                ServerUrl = new Uri("https://api.example/"), Vendor = "ten_x", Product = "app", PublicKeyPem = Key.ExportSubjectPublicKeyInfoPem(),
                KeyId = keyId, StorageDirectory = Dir, AppVersion = "2.0.0", MachineName = "PC", VirtualMachine = vmOverride, DetectVirtualMachine = detect,
            }, () => Machine, Clock, Server, () => detected);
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
    public async Task StartTrial()
    {
        using var h = new Harness();
        h.Reply(Payload(p => p with { Kind = LicenseKinds.Trial, Trial = true, LicenseKey = "", ExpiresAt = T0.AddDays(14), RefreshAfter = T0.AddDays(14), OfflineUntil = T0.AddDays(14) }));
        ActivationResult r = await h.Client.StartTrialAsync();
        Assert.True(r.Success, r.Message);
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
        Assert.Equal(ErrorCodes.BorrowNotAllowed, (await h.Client.BorrowAsync(8)).ErrorCode); // nothing checked out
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
    public async Task AppVersionNewerThanTheLicense()
    {
        using var h = new Harness(); // app 2.0.0
        h.Reply(Payload(p => p with { MaxAppVersion = "1.9" }));
        ActivationResult r = await h.Client.ActivateAsync("KEY");
        Assert.False(r.Success);
        Assert.Equal(nameof(LicenseStatus.AppVersionNotAllowed), r.ErrorCode);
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
}
