// Licensed under the MIT License.

using System.Net;
using System.Net.Security;
using System.Security.Authentication;
using System.Security.Cryptography;
using System.Security.Cryptography.X509Certificates;
using Nethermind.Network.Quic;

internal static class ManagedQuic
{
    internal static async Task TestAsync(QuicLog log)
    {
        if (!QuicListener.IsSupported || !QuicConnection.IsSupported)
        {
            throw new PlatformNotSupportedException("The packaged QUIC wrapper could not load its native library.");
        }

        await TestEndpointAsync(IPAddress.Loopback, ech: false, datagrams: false);
        if (log.DatagramSendEnabled)
        {
            throw new InvalidOperationException("Datagram receive was enabled by default.");
        }
        await TestEndpointAsync(System.Net.Sockets.Socket.OSSupportsIPv6 ? IPAddress.IPv6Loopback : IPAddress.Loopback, ech: true, datagrams: true);
        if (!log.DatagramSendEnabled)
        {
            throw new InvalidOperationException("The peer did not advertise datagram support.");
        }
        Console.WriteLine("Managed QUIC, hybrid mTLS, ECH, exporter, stream and resumption checks passed.");
    }

    private static async Task TestEndpointAsync(IPAddress address, bool ech, bool datagrams)
    {
        // Public RFC 7748 test vector and cover.test ECH configuration from HandshakeTest.cpp.
        const string echConfig = "AD3+DQA5MwAgACCFIPAJiTCnVHSLfdy0PvdaDb86DSY4GvTrpKmOqptOagAEAAEAAUAKY292ZXIudGVzdAAA";
        const string echKeys = $"""
            -----BEGIN PRIVATE KEY-----
            MC4CAQAwBQYDK2VuBCIEIHcHbQpzGKV9PBbBclGyZkXfTC+H68CZKrF3+6UduSwq
            -----END PRIVATE KEY-----
            -----BEGIN ECHCONFIG-----
            {echConfig}
            -----END ECHCONFIG-----

            """;
        using var timeout = new CancellationTokenSource(TimeSpan.FromSeconds(30));
        CancellationToken token = timeout.Token;
        using RSA rsa = RSA.Create(2048);
        var request = new CertificateRequest("CN=localhost", rsa, HashAlgorithmName.SHA256, RSASignaturePadding.Pkcs1);
        var names = new SubjectAlternativeNameBuilder();
        names.AddDnsName("localhost");
        request.CertificateExtensions.Add(names.Build());
        using X509Certificate2 certificate = request.CreateSelfSigned(DateTimeOffset.UtcNow.AddMinutes(-5), DateTimeOffset.UtcNow.AddDays(1));
        var protocol = new SslApplicationProtocol("nethermind-test");
        var identity = new SslApplicationProtocol("test-metadata");
        var ticket = new TaskCompletionSource<ReadOnlyMemory<byte>>(TaskCreationOptions.RunContinuationsAsynchronously);
        // A maximum-length application state plus the client certificate grows
        // the encrypted ClientHello past OpenSSL 4.1.1's default 1500-byte limit.
        byte[] ticketState = RandomNumberGenerator.GetBytes(1000);
        bool acceptTicket = true;
        int validations = 0;
        QuicServerConnectionOptions CreateServerOptions(bool resumption = true) => new()
        {
            DefaultStreamErrorCode = 1,
            DefaultCloseErrorCode = 2,
            EnableX25519MLKEM768 = true,
            EnableReliableReset = true,
            EnableDatagramReceive = datagrams,
            MinimumMtu = (ushort)(address.AddressFamily == System.Net.Sockets.AddressFamily.InterNetwork ? 1228 : 1248),
            MaximumMtu = 1248,
            EchKeys = ech ? System.Text.Encoding.ASCII.GetBytes(echKeys) : default,
            ClientSignatureAlgorithms = "rsa_pss_rsae_sha256",
            ValidateResumption = !resumption ? null : (_, state) =>
            {
                Interlocked.Increment(ref validations);
                return acceptTicket && state.Span.SequenceEqual(ticketState);
            },
            ServerAuthenticationOptions = new()
            {
                ApplicationProtocols = [protocol],
                ServerCertificate = certificate,
                ClientCertificateRequired = true,
                RemoteCertificateValidationCallback = (_, peer, _, _) => certificate.Equals(peer),
            },
        };

        bool rejectHandshake = true;
        bool disposeBeforeReject = false;
        CancellationToken shutdown = default;
        QuicServerConnectionOptions serverOptions = CreateServerOptions();
        await using QuicListener listener = await QuicListener.ListenAsync(new()
        {
            EnableEch = ech,
            ListenEndPoint = new IPEndPoint(address, 0),
            ApplicationProtocols = [protocol],
            ConnectionOptionsCallback = async (connection, hello, _) =>
            {
                if (hello.ServerName != (ech ? "cover.test" : "localhost") ||
                    !connection.ClientHelloApplicationProtocols.Contains(ech ? SslApplicationProtocol.Http3 : identity) ||
                    (ech && connection.ClientHelloApplicationProtocols.Contains(identity)))
                {
                    throw new InvalidOperationException("Missing ClientHello metadata.");
                }
                shutdown = connection.ConnectionShutdownToken;
                if (rejectHandshake)
                {
                    if (disposeBeforeReject)
                    {
                        await connection.DisposeAsync();
                    }
                    throw new InvalidOperationException("Test handshake rejection.");
                }
                return serverOptions;
            },
        }, token);

        var clientOptions = new QuicClientConnectionOptions
        {
            DefaultStreamErrorCode = 1,
            DefaultCloseErrorCode = 2,
            RemoteEndPoint = listener.LocalEndPoint,
            EnableX25519MLKEM768 = true,
            EnableReliableReset = true,
            MinimumMtu = (ushort)(address.AddressFamily == System.Net.Sockets.AddressFamily.InterNetwork ? 1228 : 1248),
            MaximumMtu = 1248,
            CongestionControlAlgorithm = QuicCongestionControlAlgorithm.BbrV3,
            ResumptionTicketReceived = value => ticket.TrySetResult(value),
            ClientAuthenticationOptions = new()
            {
                TargetHost = "localhost",
                ApplicationProtocols = [protocol, identity],
                ClientCertificates = [certificate],
                RemoteCertificateValidationCallback = (_, peer, _, errors) =>
                    certificate.Equals(peer) && (errors & SslPolicyErrors.RemoteCertificateNameMismatch) == 0,
            },
        };

        async Task ConnectAsync(bool resumed, bool issueTicket = false)
        {
            Task<QuicConnection> inbound = listener.AcceptConnectionAsync(token).AsTask();
            Task<QuicConnection> outbound = QuicConnection.ConnectAsync(clientOptions, token).AsTask();
            await Task.WhenAll(inbound, outbound);
            await using QuicConnection server = await inbound;
            await using QuicConnection client = await outbound;
            if (!client.IsReliableResetNegotiated || !server.IsReliableResetNegotiated ||
                server.EchInnerServerName != (ech ? "localhost" : null) ||
                client.NegotiatedApplicationProtocol != protocol || server.NegotiatedApplicationProtocol != protocol ||
                server.IsResumed != resumed || client.IsResumed != resumed ||
                server.NegotiatedTlsGroup != QuicTlsGroup.X25519MLKEM768 ||
                client.NegotiatedTlsGroup != server.NegotiatedTlsGroup ||
                (!resumed && (server.RemoteCertificate == null || client.RemoteCertificate == null)))
            {
                throw new InvalidOperationException($"Unexpected handshake. Resumed {server.IsResumed}/{client.IsResumed}, groups {server.NegotiatedTlsGroup}/{client.NegotiatedTlsGroup}.");
            }

            byte[] expected = new byte[32], actual = new byte[32];
            server.ExportKeyingMaterial("EXPORTER-test", "binding"u8, expected);
            client.ExportKeyingMaterial("EXPORTER-test", "binding"u8, actual);
            if (!actual.SequenceEqual(expected) || actual.All(b => b == 0))
            {
                throw new InvalidOperationException("TLS exporter mismatch.");
            }

            await using QuicStream sender = await client.OpenOutboundStreamAsync(QuicStreamType.Bidirectional, token);
            byte[] message = "test message"u8.ToArray();
            await sender.WriteAsync(message, token);
            await using QuicStream receiver = await server.AcceptInboundStreamAsync(token);
            byte[] received = new byte[message.Length];
            await receiver.ReadExactlyAsync(received, token);
            if (!received.SequenceEqual(message))
            {
                throw new InvalidOperationException("QUIC stream transfer failed.");
            }
            byte[] prefix = "prefix"u8.ToArray();
            await sender.WriteAsync(prefix, token);
            sender.SetReliableOffset(message.Length + prefix.Length);
            sender.Abort(QuicAbortDirection.Write, 42);

            // Wait for the reset to reach the receiver before consuming the buffered prefix.
            await ExpectResetAsync(receiver.ReadsClosed.WaitAsync(token));
            _ = await receiver.ReadAsync(Memory<byte>.Empty, token);
            await receiver.ReadExactlyAsync(received.AsMemory(0, 1), token);
            await receiver.ReadExactlyAsync(received.AsMemory(1, prefix.Length - 1), token);
            if (!received.AsSpan(0, prefix.Length).SequenceEqual(prefix))
            {
                throw new InvalidOperationException("Missing reliable stream prefix.");
            }
            await ExpectResetAsync(receiver.ReadAsync(received, token).AsTask());
            await ExpectResetAsync(receiver.ReadAsync(Memory<byte>.Empty, token).AsTask());

            if (issueTicket)
            {
                server.SendResumptionTicket(ticketState);
                clientOptions.ResumptionTicket = await ticket.Task.WaitAsync(token);
            }

            if (shutdown != server.ConnectionShutdownToken || shutdown.IsCancellationRequested)
            {
                throw new InvalidOperationException("Expected a live connection shutdown token.");
            }
            using var registration = shutdown.Register(() => throw new InvalidOperationException("Test callback failure."));
            await server.CloseAsync(2, token);
            if (!shutdown.IsCancellationRequested)
            {
                throw new InvalidOperationException("Missing connection shutdown notification.");
            }
        }

        clientOptions.EchOuterAlpn = "\u0002h3"u8.ToArray();
        try
        {
            await using var unexpected = await QuicConnection.ConnectAsync(clientOptions, token);
            throw new InvalidOperationException("Accepted outer ALPN without an ECH configuration.");
        }
        catch (ArgumentException e) when (e.ParamName == "options")
        {
        }
        clientOptions.EchConfigList = ech ? Convert.FromBase64String(echConfig) : default;
        clientOptions.EchOuterAlpn = ech ? "\u0002h3"u8.ToArray() : default;

        async Task ExpectRejectionAsync()
        {
            try
            {
                await using var unexpected = await QuicConnection.ConnectAsync(clientOptions, token);
                throw new InvalidOperationException("Connected despite a rejected handshake.");
            }
            catch (AuthenticationException)
            {
            }
            try
            {
                await using var unexpected = await listener.AcceptConnectionAsync(token);
                throw new InvalidOperationException("Accepted a rejected handshake.");
            }
            catch (QuicException e) when (!disposeBeforeReject && e.QuicError == QuicError.CallbackError && shutdown.IsCancellationRequested)
            {
            }
            catch (ObjectDisposedException) when (disposeBeforeReject && shutdown.IsCancellationRequested)
            {
            }
        }

        await ExpectRejectionAsync();
        disposeBeforeReject = true;
        await ExpectRejectionAsync();
        rejectHandshake = false;
        await ConnectAsync(resumed: false, issueTicket: true);
        await ConnectAsync(resumed: true);
        acceptTicket = false;
        await ConnectAsync(resumed: false);
        // A server without a resumption policy still exports keying material.
        serverOptions = CreateServerOptions(resumption: false);
        await ConnectAsync(resumed: false);
        serverOptions = CreateServerOptions();
        await ConnectAsync(resumed: false);
        if (validations != 2)
        {
            throw new InvalidOperationException($"Expected two ticket validations within the original policy, got {validations}.");
        }

        var closed = new TaskCompletionSource<QuicConnection>(TaskCreationOptions.RunContinuationsAsynchronously);
        async Task RegisterForShutdownAsync()
        {
            QuicConnection server = await listener.AcceptConnectionAsync(token);
            server.ConnectionShutdownToken.Register(() => closed.SetResult(server));
        }

        clientOptions.ResumptionTicket = default;
        QuicConnection peer = await QuicConnection.ConnectAsync(clientOptions, token);
        QuicConnection closedServer;
        await using (peer)
        {
            await RegisterForShutdownAsync();
            // Drop the listener's copy of the token and leave the accept continuation
            // so that only the shutdown registration retains the server connection.
            shutdown = default;
            await Task.Yield();
            GC.Collect();
            GC.WaitForPendingFinalizers();
            await peer.CloseAsync(2, token);
            closedServer = await closed.Task.WaitAsync(token);
        }
        await closedServer.DisposeAsync();
        if (!closedServer.ConnectionShutdownToken.IsCancellationRequested || !peer.ConnectionShutdownToken.IsCancellationRequested)
        {
            throw new InvalidOperationException("Disposed connections must still report shutdown.");
        }
    }

    private static async Task ExpectResetAsync(Task operation)
    {
        try
        {
            await operation;
            throw new InvalidOperationException("Expected a stream reset.");
        }
        catch (QuicException e) when (e.QuicError == QuicError.StreamAborted && e.ApplicationErrorCode == 42)
        {
        }
    }
}
