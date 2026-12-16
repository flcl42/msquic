// Licensed under the MIT License.

using System.Collections.Generic;
using System.Net.Security;
using System.Text;
using Microsoft.Quic;
using static Microsoft.Quic.MsQuic;

namespace Nethermind.Network.Quic;

/// <summary>TLS named groups reported by MsQuic, using the IANA registry values.</summary>
public enum QuicTlsGroup
{
    Unknown = 0,
    Secp256r1 = 23,
    Secp384r1 = 24,
    X25519 = 29,
    MLKEM512 = 512,
    MLKEM768 = 513,
    MLKEM1024 = 514,
    Secp256r1MLKEM768 = 4587,
    X25519MLKEM768 = 4588,
    Secp384r1MLKEM1024 = 4589,
}

public sealed partial class QuicConnection
{
    private Action<ReadOnlyMemory<byte>>? _ticketReceived;
    private Func<QuicConnection, ReadOnlyMemory<byte>, bool>? _validateResumption;
    private bool _hasEchKeys;

    /// <summary>The group selected in the TLS handshake.</summary>
    public QuicTlsGroup NegotiatedTlsGroup { get; private set; }

    /// <summary>Whether TLS resumed an earlier session.</summary>
    public bool IsResumed { get; private set; }

    /// <summary>On the server, the accepted inner DNS name, or null for a handshake without accepted ECH.</summary>
    public string? EchInnerServerName { get; private set; }

    /// <summary>The incoming ALPN offers available for routing. With ECH these are unauthenticated outer hints.</summary>
    public IReadOnlyList<SslApplicationProtocol> ClientHelloApplicationProtocols { get; } = Array.Empty<SslApplicationProtocol>();

    private static IReadOnlyList<SslApplicationProtocol> ReadApplicationProtocols(ReadOnlySpan<byte> wire)
    {
        List<SslApplicationProtocol> protocols = new();
        while (!wire.IsEmpty)
        {
            int length = wire[0];
            if (length == 0 || length >= wire.Length)
            {
                return Array.Empty<SslApplicationProtocol>();
            }
            protocols.Add(new SslApplicationProtocol(wire.Slice(1, length).ToArray()));
            wire = wire[(length + 1)..];
        }
        return protocols;
    }

    private unsafe string? GetEchInnerServerName()
    {
        // This parameter is available only in the server's CONNECTED callback.
        byte* name = stackalloc byte[256];
        uint length = 256;
        int status = MsQuicApi.Api.GetParam(_handle, QUIC_PARAM_TLS_ECH_INNER_SERVER_NAME, &length, name);
        if (status == QUIC_STATUS_INVALID_STATE)
        {
            return null;
        }
        ThrowHelper.ThrowIfMsQuicError(status, "Reading ECH inner name failed");
        return Encoding.UTF8.GetString(name, checked((int)length));
    }

    private unsafe int HandleResumption(ref QUIC_CONNECTION_EVENT evt)
    {
        ref var data = ref evt.RESUMED;
        return _validateResumption?.Invoke(this,
            new ReadOnlySpan<byte>(data.ResumptionState, data.ResumptionStateLength).ToArray()) == true
            ? QUIC_STATUS_SUCCESS : QUIC_STATUS_ABORTED;
    }

    private unsafe int HandleTicket(ref QUIC_CONNECTION_EVENT evt)
    {
        ref var data = ref evt.RESUMPTION_TICKET_RECEIVED;
        _ticketReceived?.Invoke(new ReadOnlySpan<byte>(data.ResumptionTicket, checked((int)data.ResumptionTicketLength)).ToArray());
        return QUIC_STATUS_SUCCESS;
    }

    /// <summary>Send a server ticket with up to 1000 bytes of application state, keeping TLS available for exporters.</summary>
    public unsafe void SendResumptionTicket(ReadOnlySpan<byte> applicationState = default)
    {
        ObjectDisposedException.ThrowIf(_disposed, this);
        if (_validateResumption == null)
        {
            throw new InvalidOperationException("Set ValidateResumption on the server before issuing tickets.");
        }
        ArgumentOutOfRangeException.ThrowIfGreaterThan(applicationState.Length, 1000, nameof(applicationState));

        bool added = false;
        try
        {
            _handle.DangerousAddRef(ref added);
            fixed (byte* state = applicationState)
            {
                ThrowHelper.ThrowIfMsQuicError(MsQuicApi.Api.ApiTable->ConnectionSendResumptionTicket(
                    _handle.QuicHandle, 0, (ushort)applicationState.Length, state), "Sending a resumption ticket failed");
            }
        }
        finally
        {
            if (added)
            {
                _handle.DangerousRelease();
            }
        }
    }

    /// <summary>Derive connection-bound bytes using the TLS 1.3 exporter (RFC 8446 section 7.5).</summary>
    public unsafe void ExportKeyingMaterial(string label, ReadOnlySpan<byte> context, Span<byte> output)
    {
        ObjectDisposedException.ThrowIf(_disposed, this);
        ArgumentException.ThrowIfNullOrEmpty(label);
        if (!Ascii.IsValid(label) || label.Contains('\0'))
        {
            throw new ArgumentException("Use an ASCII label without NUL characters.", nameof(label));
        }
        ArgumentOutOfRangeException.ThrowIfZero(output.Length, nameof(output));

        bool added = false;
        try
        {
            _handle.DangerousAddRef(ref added);
            fixed (byte* labelPtr = Encoding.ASCII.GetBytes(label + "\0"))
            fixed (byte* contextPtr = context)
            fixed (byte* outputPtr = output)
            {
                QUIC_KEYING_MATERIAL_CONFIG config = new()
                {
                    Label = labelPtr,
                    ContextLength = (uint)context.Length,
                    Context = contextPtr,
                    OutputLength = (uint)output.Length
                };
                ThrowHelper.ThrowIfMsQuicError(MsQuicApi.Api.ApiTable->ConnectionExportKeyingMaterial(
                    _handle.QuicHandle, &config, outputPtr), "TLS keying material export failed");
            }
        }
        finally
        {
            if (added)
            {
                _handle.DangerousRelease();
            }
        }
    }
}
