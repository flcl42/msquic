# Nethermind.Network.Quic

This package includes the `Nethermind.Network.Quic` managed wrapper for .NET 10
and the fork's native MsQuic binaries. The builds statically link OpenSSL
on every platform, including Windows.

Download the `.nupkg` from a [fork release](https://github.com/flcl42/msquic/releases)
or from the `Nethermind.Network.Quic` artifact of a successful **Build Nethermind.Network.Quic** run.
Place the `.nupkg` in a local NuGet source and add a package reference to the executable
project. Use the version in the package filename.

```xml
<PackageReference Include="Nethermind.Network.Quic" Version="2.7.0.5" />
```

The native library accepts both the five ECH parameter IDs shipped in 2.7.0.2
and the [preview API IDs](https://github.com/flcl42/msquic/blob/main/docs/PreviewFeatures.md#encrypted-clienthello).
New native integrations should use the preview constants from `msquic.h`.
The original IDs still work for existing clients and listeners.

The package and native libraries share a `major.minor.patch.revision` version.
The first three components track upstream MsQuic. Increment `VER_FORK_REVISION`
in `src/inc/msquic.ver` for each fork release of the same upstream version.

```sh
dotnet nuget add source /path/to/packages --name nethermind-network-quic
dotnet build
dotnet publish -r linux-x64 --self-contained
dotnet publish -r linux-x64 -p:PublishAot=true
```

Windows supports `win-x86`, `win-x64`, and `win-arm64` on .NET 10 and newer.
The package enables app-local MsQuic and copies `msquic.dll` beside the app.
For a Windows single-file publish, ship `msquic.dll` alongside the executable.
Set an explicit RID when deploying to a different Windows architecture.
[Microsoft's app-local MsQuic setting](https://learn.microsoft.com/dotnet/core/runtime-config/networking#app-local-msquic-windows)

Linux uses the package's native assets for glibc (x86, x64, Arm, and Arm64) and
musl (x64 and Arm64). The macOS assets are for x64 and Arm64. For a Linux or macOS
single-file publish, set `IncludeNativeLibrariesForSelfExtract=true` to bundle
the MsQuic library and extract it when the app starts.

The workflow also uploads native Android (Arm, Arm64 and x64) and iOS builds for
direct integration. The iOS libraries are static archives for Arm64 devices and
Arm64 and x64 simulators. The .NET package supplies the desktop RIDs listed above.

## Using the managed wrapper

Starting with 2.7.0.5, import `Nethermind.Network.Quic` for `QuicConnection`,
`QuicListener`, `QuicStream` and their options. The wrapper checks the native
four-part version. Existing `System.Net.Quic` and `HttpClient` code keeps its
framework API and uses the packaged native library where supported. The two
sets of QUIC types have distinct identities. To use these options, create
connections with the Nethermind types directly.

```csharp
using System.Net;
using System.Net.Security;
using Nethermind.Network.Quic;

var options = new QuicClientConnectionOptions
{
    RemoteEndPoint = new DnsEndPoint("quic.example.org", 443),
    DefaultCloseErrorCode = 0,
    DefaultStreamErrorCode = 0,
    EnableX25519MLKEM768 = true,
    ClientAuthenticationOptions = new()
    {
        TargetHost = "quic.example.org",
        ApplicationProtocols = [new SslApplicationProtocol("example/1")]
    }
};
await using QuicConnection connection = await QuicConnection.ConnectAsync(options);
if (connection.NegotiatedTlsGroup != QuicTlsGroup.X25519MLKEM768)
{
    throw new InvalidOperationException("This application requires hybrid key exchange.");
}
```

See [the loopback example](https://github.com/flcl42/msquic/blob/main/src/distribution/Nethermind.Network.Quic/SmokeTest/ManagedQuic.cs)
for both endpoints. Its public test keys and certificate pins are for testing only.

- Set `EnableX25519MLKEM768` on both endpoints. This permits fallback, so check
  `NegotiatedTlsGroup` before using the connection if the group is mandatory.
  On a server requiring client certificates, `ClientSignatureAlgorithms` selects
  OpenSSL schemes such as `mldsa44`. Either endpoint can load a certificate chain
  and private key with `PemCertificate = new QuicPemCertificate(chainPath, keyPath)`.
  Keep private keys protected. Peer validation uses the .NET certificate policy
  or your validation callback. If the OS cannot build a chain for a key that
  bundled OpenSSL supports, validation fails by default. An explicit callback
  can receive a null chain with `RemoteCertificateChainErrors`. Accept the
  connection only after independently authenticating the peer.
- Supply a binary `EchConfigList` and the private DNS `TargetHost` on clients.
  Set `EchOuterAlpn` to a TLS length-prefixed public protocol list to conceal
  the inner protocols. Without it OpenSSL sends the application list in both
  hellos. Set `EnableEch` on the listener and supply server `EchKeys` as PEM
  bytes. The callback sees only routing hints in the host name and
  `ClientHelloApplicationProtocols`. Check the accepted `EchInnerServerName`
  and `NegotiatedApplicationProtocol` after the handshake before admitting traffic.
  A configured client requires ECH acceptance. A server may also accept ordinary
  handshakes. See the [native preview](https://github.com/flcl42/msquic/blob/main/docs/PreviewFeatures.md#encrypted-clienthello).
- Set `EnableDatagramReceive` on client or server options to advertise QUIC
  DATAGRAM support during the handshake. This is off by default. It lets
  stream-only applications interoperate with WebTransport peers that require
  this transport parameter. The wrapper discards incoming datagrams.
- Register cleanup on `QuicConnection.ConnectionShutdownToken` in the
  listener's connection options callback to release resources even if the
  handshake fails. Reading this property keeps the connection alive until
  shutdown. The token remains readable after disposal. Callbacks run on the
  transport thread and must return promptly. Do not wait for `CloseAsync` or
  `DisposeAsync` in a callback. Shutdown cannot complete until callbacks return.
- Use `ExportKeyingMaterial(label, context, output)` after the handshake for
  TLS 1.3 channel binding. Both sides must agree on label, context and length.
- For resumption, reuse one `QuicServerConnectionOptions` instance
  per authentication policy. Provide `ValidateResumption` and issue a ticket
  with `SendResumptionTicket` after authenticating the peer. The callback
  validates the previously bound application state, up to 1000 bytes. A resumed
  handshake can omit the certificate exchange. Callbacks run on a transport
  thread and must return promptly. Keep the options unchanged after use and replace them when keys or policy change.
  On the client, protect the opaque `ResumptionTicketReceived` bytes and reuse
  them via `ResumptionTicket` only with the same server identity, credentials,
  protocol and policy. Check `IsResumed`. Early data is disabled.
- Choose `CongestionControlAlgorithm` for CUBIC, BBR or BBRv3. `MinimumMtu`
  and `MaximumMtu` include IP and UDP headers. A 1200-byte UDP payload needs
  1228 bytes on IPv4 or 1248 on IPv6 with standard headers. Set
  `EnableReliableReset` on both sides, check `IsReliableResetNegotiated`, then
  call `QuicStream.SetReliableOffset` before aborting the write side to require
  delivery of a prefix. A receiver can drain buffered bytes with `ReadAsync`
  even if `ReadsClosed` already reports the peer's reset. The next read after
  those bytes throws `QuicException` with the peer's application error code.

## Source and licenses

The managed code is adapted from [System.Net.Quic in dotnet/runtime v10.0.16](https://github.com/dotnet/runtime/tree/e90aefe1c96f1632dd6892fb72fc179ef60d64a6/src/libraries/System.Net.Quic)
and its shared helpers under `src/libraries/Common/src`. Changes include the
namespace, English resources, native loading, public .NET APIs for addresses
and certificate checks, and bindings for the fork. The runtime MIT license
and notices are in `Managed/licenses` and in `licenses/dotnet-runtime` in the
package. The bundled build uses OpenSSL 4.1.1 with the ECH ciphertext limit
raised from 1500 to 8192 bytes in the build tree for large mutual TLS tickets.
Both peers need sufficient capacity when resuming with large credentials.
