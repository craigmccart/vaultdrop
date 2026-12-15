using System.ComponentModel;
using System.IO.Pipes;
using System.Runtime.InteropServices;
using System.Runtime.Versioning;
using System.Security.AccessControl;
using System.Security.Principal;
using Microsoft.Win32.SafeHandles;
using VaultDrop.Core.Broker;

namespace VaultDrop.Core.Tests.Broker;

[SupportedOSPlatform("windows")]
public sealed class BrokerClientSecurityTests
{
    private sealed class AllowingVerifier : IBrokerServerVerifier
    {
        public int Calls { get; private set; }

        public void Verify(NamedPipeClientStream pipe)
        {
            Assert.True(pipe.IsConnected);
            Calls++;
        }
    }

    private sealed class RejectingVerifier : IBrokerServerVerifier
    {
        public int Calls { get; private set; }

        public void Verify(NamedPipeClientStream pipe)
        {
            Assert.True(pipe.IsConnected);
            Calls++;
            throw new UnauthorizedAccessException("simulated untrusted broker");
        }
    }

    [Fact]
    public async Task RejectingServerVerifier_PreventsAnyRequestBytesBeingSent()
    {
        var pipeName = UniquePipeName();
        await using var server = new NamedPipeServerStream(pipeName, PipeDirection.InOut, 1,
            PipeTransmissionMode.Byte, PipeOptions.Asynchronous);
        var accepted = server.WaitForConnectionAsync();
        var verifier = new RejectingVerifier();
        var client = new BrokerClient(pipeName, verifier);
        using var cancellation = new CancellationTokenSource(TimeSpan.FromSeconds(2));

        var clientCall = Record.ExceptionAsync(() => client.PingAsync(cancellation.Token));
        await accepted.WaitAsync(TimeSpan.FromSeconds(5));
        var bytesRead = await server.ReadAsync(new byte[1]).AsTask().WaitAsync(TimeSpan.FromSeconds(5));
        var exception = Assert.IsType<BrokerClientException>(await clientCall);

        Assert.Equal(BrokerErrorCodes.OperationFailed, exception.Code);
        Assert.Equal(1, verifier.Calls);
        Assert.Equal(0, bytesRead);
    }

    [Fact]
    public async Task ConnectedClient_OffersOnlyIdentificationLevelToTheBroker()
    {
        // WindowsIdentity derives from ClaimsIdentity. Load that managed identity
        // stack before RunAsClient applies the client's identification-only token;
        // such a token cannot service a first-time assembly load from disk.
        using var processIdentity = WindowsIdentity.GetCurrent();
        Assert.Equal(TokenImpersonationLevel.None, processIdentity.ImpersonationLevel);

        var pipeName = UniquePipeName();
        var server = new NamedPipeServerStream(pipeName, PipeDirection.InOut, 1,
            PipeTransmissionMode.Byte, PipeOptions.Asynchronous);
        using var cancellation = new CancellationTokenSource(TimeSpan.FromSeconds(5));
        var serverCall = Task.Run(async () =>
        {
            await using (server)
            {
                await server.WaitForConnectionAsync(cancellation.Token);
                TokenImpersonationLevel? offeredLevel = null;
                server.RunAsClient(() =>
                    offeredLevel = WindowsIdentity.GetCurrent(true)?.ImpersonationLevel);
                using var restoredIdentity = WindowsIdentity.GetCurrent(true);
                Assert.Null(restoredIdentity);
                var request = await PipeJsonProtocol.ReadAsync<BrokerRequest>(server, cancellation.Token);
                await PipeJsonProtocol.WriteAsync(
                    server, BrokerResponse.Ok(request.RequestId), cancellation.Token);
                return offeredLevel;
            }
        });
        var verifier = new AllowingVerifier();
        var client = new BrokerClient(pipeName, verifier);

        var clientCall = client.PingAsync(cancellation.Token);
        await Task.WhenAll(clientCall, serverCall);

        Assert.Equal(TokenImpersonationLevel.Identification, await serverCall);
        Assert.Equal(1, verifier.Calls);
    }

    [Fact]
    public void FirstServerInstance_RefusesAnAlreadyClaimedPipeName()
    {
        var pipeName = UniquePipeName();
        var ownerSid = WindowsIdentity.GetCurrent().User?.Value
            ?? throw new InvalidOperationException("The test process has no Windows SID.");
        var security = new PipeSecurity();
        security.SetAccessRuleProtection(isProtected: true, preserveInheritance: false);
        security.AddAccessRule(new PipeAccessRule(new SecurityIdentifier(ownerSid),
            PipeAccessRights.FullControl, AccessControlType.Allow));
        using var existing = NamedPipeServerStreamAcl.Create(pipeName, PipeDirection.InOut, 4,
            PipeTransmissionMode.Byte, PipeOptions.Asynchronous | PipeOptions.WriteThrough,
            PipeJsonProtocol.MaximumPayloadBytes + 4, PipeJsonProtocol.MaximumPayloadBytes + 4,
            security, HandleInheritability.None, (PipeAccessRights)0);

        // Prove the test setup permits a normal additional instance. The next
        // assertion therefore fails only if FirstPipeInstance is missing.
        using (BrokerPipeServerStreamFactory.Create(
                   pipeName, ownerSid, maximumInstances: 4, firstInstance: false)) { }

        var exception = Record.Exception(() => BrokerPipeServerStreamFactory.Create(
            pipeName, ownerSid, maximumInstances: 4, firstInstance: true));

        Assert.True(exception is IOException or UnauthorizedAccessException or Win32Exception,
            $"Expected the claimed name to be rejected, got {exception?.GetType().Name ?? "no exception"}.");
    }

    [Fact]
    public void BrokerPipe_RejectsRemoteClientsAtTheKernelBoundary()
    {
        var pipeName = UniquePipeName();
        var ownerSid = WindowsIdentity.GetCurrent().User?.Value
            ?? throw new InvalidOperationException("The test process has no Windows SID.");
        using var pipe = BrokerPipeServerStreamFactory.Create(
            pipeName, ownerSid, maximumInstances: 1, firstInstance: true);

        Assert.True(GetNamedPipeInfo(pipe.SafePipeHandle, out var flags, out _, out _, out _));
        Assert.True((flags & PipeRejectRemoteClients) != 0,
            $"Expected PIPE_REJECT_REMOTE_CLIENTS, actual pipe flags were 0x{flags:X8}.");
    }

    [Fact]
    public void TrustPolicy_AcceptsOnlyTheLocalSystemServiceAtTheInstalledPath()
    {
        const string expected = @"C:\Program Files\VaultDrop\Broker\VaultDrop.Broker.exe";
        var identity = new BrokerServerIdentity(
            PipeProcessId: 4242,
            ServiceProcessId: 4242,
            UserSid: "S-1-5-18",
            ImagePath: expected);

        BrokerServerTrustPolicy.Verify(identity, expected);
    }

    [Fact]
    public void ServiceRegistrationIdentity_UsesProtectedServiceConfigurationWithoutProcessAccess()
    {
        const string expected = @"C:\Program Files\VaultDrop\Broker\VaultDrop.Broker.exe";

        var identity = WindowsBrokerServerVerifier.CreateIdentityFromServiceRegistration(
            pipeProcessId: 4242,
            serviceProcessId: 4242,
            serviceAccountName: "LocalSystem",
            configuredBinaryPath: $"\"{expected}\"");

        BrokerServerTrustPolicy.Verify(identity, expected);
    }

    [Theory]
    [InlineData(@"C:\Program Files\VaultDrop\Broker\VaultDrop.Broker.exe")]
    [InlineData("\"C:\\Program Files\\VaultDrop\\Broker\\VaultDrop.Broker.exe\" --unexpected")]
    [InlineData("\"C:\\Program Files\\VaultDrop\\Broker\\VaultDrop.Broker.exe")]
    public void ServiceRegistrationIdentity_RejectsUnsafeBinaryPathSyntax(string configuredBinaryPath)
    {
        Assert.Throws<UnauthorizedAccessException>(() =>
            WindowsBrokerServerVerifier.CreateIdentityFromServiceRegistration(
                pipeProcessId: 4242,
                serviceProcessId: 4242,
                serviceAccountName: "LocalSystem",
                configuredBinaryPath: configuredBinaryPath));
    }

    [Theory]
    [InlineData(4242, 4243, "S-1-5-18", @"C:\Program Files\VaultDrop\Broker\VaultDrop.Broker.exe")]
    [InlineData(4242, 4242, "S-1-5-21-1000", @"C:\Program Files\VaultDrop\Broker\VaultDrop.Broker.exe")]
    [InlineData(4242, 4242, "S-1-5-18", @"C:\Users\Example\VaultDrop.Broker.exe")]
    [InlineData(0, 0, "S-1-5-18", @"C:\Program Files\VaultDrop\Broker\VaultDrop.Broker.exe")]
    public void TrustPolicy_RejectsAnyIdentityMismatch(int pipeProcessId, int serviceProcessId,
        string userSid, string imagePath)
    {
        const string expected = @"C:\Program Files\VaultDrop\Broker\VaultDrop.Broker.exe";
        var identity = new BrokerServerIdentity(pipeProcessId, serviceProcessId, userSid, imagePath);

        Assert.Throws<UnauthorizedAccessException>(() =>
            BrokerServerTrustPolicy.Verify(identity, expected));
    }

    private static string UniquePipeName() => $"VaultDrop.Tests.{Guid.NewGuid():N}";

    private const uint PipeRejectRemoteClients = 0x00000008;

    [DllImport("kernel32.dll", SetLastError = true)]
    [return: MarshalAs(UnmanagedType.Bool)]
    private static extern bool GetNamedPipeInfo(
        SafePipeHandle pipe, out uint flags, out uint outBufferSize,
        out uint inBufferSize, out uint maximumInstances);
}
