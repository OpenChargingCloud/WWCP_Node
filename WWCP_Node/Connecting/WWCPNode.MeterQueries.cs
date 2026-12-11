/*
 * Copyright (c) 2014-2026 GraphDefined GmbH <achim.friedland@graphdefined.com>
 * This file is part of WWCP_Node <https://github.com/OpenChargingCloud/WWCP_Node>
 *
 * Licensed under the Affero GPL license, Version 3.0 (the "License");
 * you may not use this file except in compliance with the License.
 * You may obtain a copy of the License at
 *
 *     http://www.gnu.org/licenses/agpl.html
 *
 * Unless required by applicable law or agreed to in writing, software
 * distributed under the License is distributed on an "AS IS" BASIS,
 * WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
 * See the License for the specific language governing permissions and
 * limitations under the License.
 */

#region Usings

using System.Diagnostics;
using System.Formats.Asn1;
using System.Net.Security;
using System.Net.Sockets;
using System.Security.Authentication;
using System.Security.Cryptography;
using System.Security.Cryptography.X509Certificates;

using org.GraphDefined.Vanaheimr.Illias;
using org.GraphDefined.Vanaheimr.Hermod;
using org.GraphDefined.Vanaheimr.Hermod.HTTP;
using org.GraphDefined.Vanaheimr.Hermod.SSH;
using org.GraphDefined.Vanaheimr.Hermod.WebSocket;
using org.GraphDefined.Vanaheimr.Hermod.SSH.Client;
using org.GraphDefined.Vanaheimr.Hermod.SunSpecModbusTLS.Common;

using cloud.charging.open.protocols.WWCP.Node.Modbus;
using cloud.charging.open.protocols.WWCP.Node.Streams;
using cloud.charging.open.protocols.WWCP.Node.Certificates;
using cloud.charging.open.protocols.WWCP.Node.Connections;

using ModbusTCPClient = org.GraphDefined.Vanaheimr.Hermod.SunSpecModbusTLS.Common.ModbusTCPClient;

#endregion

namespace cloud.charging.open.protocols.WWCP.Node
{

    #region (enum) MeterQuerySignIn

    /// <summary>
    /// How a node signs in to a meter for one query: as it signs in for itself,
    /// with a TLS identity named for it, with a secret nobody knows, or with
    /// nothing (white paper "QueryModbus", section 2).
    /// </summary>
    public enum MeterQuerySignIn
    {
        Configured,
        Named,
        Ephemeral,
        None
    }

    #endregion

    #region (record) MeterQueryAnswer

    /// <summary>
    /// What one query of a meter over a connection of the node came to.
    /// </summary>
    /// <param name="Transport">ws, wss or ssh.</param>
    /// <param name="Connection">Existing or New.</param>
    /// <param name="Outcome">Answered (ResponsePDU is set), Untrusted, Refused, Unreachable, TimedOut, Failed - or NotConnected and NotApplicable, where nothing was sent.</param>
    /// <param name="ResponsePDU">The PDU the meter answered with, an exception PDU included.</param>
    /// <param name="SignedInAs">Configured, Named, Ephemeral or None.</param>
    /// <param name="Method">Certificate, Password, TOTP, SSHKey or None.</param>
    /// <param name="Login">The login signed in with.</param>
    /// <param name="Identity">The id of the TLS identity shown.</param>
    /// <param name="Fingerprint">The SHA-256 fingerprint of the certificate or SSH key shown.</param>
    /// <param name="NotAfter">The end of the validity of the certificate shown.</param>
    /// <param name="MeterAccepted">Whether the node went ahead with the meter; null where it was not reached.</param>
    /// <param name="MeterStatus">The verdict on the meter.</param>
    /// <param name="CertificateFingerprint">The certificate the meter showed.</param>
    /// <param name="RootFingerprint">The root its chain ended at.</param>
    /// <param name="HostKeyFingerprint">The SSH host key the meter showed.</param>
    /// <param name="Error">What went wrong, in words.</param>
    public sealed record MeterQueryAnswer(String           Transport,
                                          String           Connection,
                                          String           Outcome,
                                          Byte[]?          ResponsePDU             = null,
                                          String?          SignedInAs              = null,
                                          String?          Method                  = null,
                                          String?          Login                   = null,
                                          String?          Identity                = null,
                                          String?          Fingerprint             = null,
                                          DateTimeOffset?  NotAfter                = null,
                                          Boolean?         MeterAccepted           = null,
                                          String?          MeterStatus             = null,
                                          String?          CertificateFingerprint  = null,
                                          String?          RootFingerprint         = null,
                                          String?          HostKeyFingerprint      = null,
                                          String?          Error                   = null);

    #endregion


    /// <summary>
    /// QueryModbus over a connection of the node (white paper "QueryModbus"):
    /// one Modbus request to the meter of a WebSocket or SSH connection, over
    /// the connection that is up, or over one of its own, signed in as the
    /// query says.
    /// </summary>
    /// <remarks>
    /// <para>
    /// The meter is held to exactly what its connection holds it to - pins,
    /// roots, host keys -, and nothing a query says relaxes that. But a query
    /// learns nothing and writes nothing down: no pin on first use, no host
    /// key waiting for an admin, no evidence, no security event. Its answer is
    /// the report.
    /// </para>
    /// <para>
    /// A connection of its own is closed after the one request. It is a client
    /// of its own and not one of the node's links, so that the connection the
    /// node reads the meter over is never shown another identity.
    /// </para>
    /// </remarks>
    public partial class WWCPNode
    {

        #region (static) MakeEphemeralClientCertificate(SunSpecRole = null)

        /// <summary>
        /// A key and a self-signed TLS client certificate made for one query and
        /// thrown away: one no meter can have been given. Carrying the given
        /// SunSpec role, where one is given, so that only the CA - and not a
        /// missing role - is what a meter refuses it for.
        /// </summary>
        /// <param name="SunSpecRole">The SunSpec role to carry, or null for none.</param>
        public static X509Certificate2 MakeEphemeralClientCertificate(String? SunSpecRole = null)
        {

            using var key      = ECDsa.Create(ECCurve.NamedCurves.nistP256);
            var       request  = new CertificateRequest("CN=Ephemeral QueryModbus client", key, HashAlgorithmName.SHA256);

            request.CertificateExtensions.Add(new X509KeyUsageExtension(X509KeyUsageFlags.DigitalSignature, critical: true));
            request.CertificateExtensions.Add(new X509EnhancedKeyUsageExtension([ new Oid("1.3.6.1.5.5.7.3.2") ], critical: false));

            if (SunSpecRole is not null)
            {
                var writer = new AsnWriter(AsnEncodingRules.DER);
                writer.WriteCharacterString(UniversalTagNumber.UTF8String, SunSpecRole);
                request.CertificateExtensions.Add(new X509Extension(new Oid(SunSpecRoles.RoleOid), writer.Encode(), critical: false));
            }

            var now        = DateTimeOffset.UtcNow;
            using var made = request.CreateSelfSigned(now.AddMinutes(-5), now.AddHours(1));

            // On Windows into a key store of the user's: SChannel will not show
            // a certificate whose key is in no store.
            return X509CertificateLoader.LoadPkcs12(
                       made.Export(X509ContentType.Pkcs12),
                       null,
                       OperatingSystem.IsWindows()
                           ? X509KeyStorageFlags.UserKeySet | X509KeyStorageFlags.Exportable
                           : X509KeyStorageFlags.EphemeralKeySet
                   );

        }

        #endregion

        #region (static) MeterQueryOutcomeOf(Error, TimedOut, Untrusted)

        /// <summary>
        /// What a failed query of a meter came to: not believed, refused by the
        /// meter, not reached, too slow - or anything else.
        /// </summary>
        /// <param name="Error">What was thrown.</param>
        /// <param name="TimedOut">Whether the query's own timeout ended it.</param>
        /// <param name="Untrusted">Whether the node did not believe the meter.</param>
        public static String MeterQueryOutcomeOf(Exception  Error,
                                                 Boolean    TimedOut,
                                                 Boolean    Untrusted)
        {

            if (Untrusted)
                return "Untrusted";

            if (TimedOut)
                return "TimedOut";

            for (var e = Error; e is not null; e = e.InnerException)
            {

                switch (e)
                {

                    case TimeoutException:
                        return "TimedOut";

                    case SocketException socket when socket.SocketErrorCode is SocketError.ConnectionRefused
                                                                            or SocketError.HostUnreachable
                                                                            or SocketError.NetworkUnreachable
                                                                            or SocketError.HostNotFound
                                                                            or SocketError.NoData
                                                                            or SocketError.AddressNotAvailable:
                        return "Unreachable";

                    case SocketException socket when socket.SocketErrorCode == SocketError.TimedOut:
                        return "TimedOut";

                    // A refused client certificate is an alert of the handshake,
                    // or - in TLS 1.3 - one that comes after it.
                    case AuthenticationException:
                    case SshAuthenticationException:
                        return "Refused";

                }

            }

            return "Failed";

        }

        #endregion


        #region QueryMeterAsync(ConnectionId, Unit, RequestPDU, SignIn, IdentityId, NewConnection, Timeout, CancellationToken = default)

        /// <summary>
        /// Send one Modbus request to the meter of the given connection, signed
        /// in as asked, and say what came of it.
        /// </summary>
        /// <param name="ConnectionId">The connection to the meter.</param>
        /// <param name="Unit">The unit address.</param>
        /// <param name="RequestPDU">The request PDU.</param>
        /// <param name="SignIn">How to sign in.</param>
        /// <param name="IdentityId">With Named: the TLS identity of the store to show.</param>
        /// <param name="NewConnection">With Configured: a connection of its own, not the one that is up.</param>
        /// <param name="Timeout">For opening the connection and for the exchange, each.</param>
        /// <param name="CancellationToken">To give up.</param>
        public async Task<MeterQueryAnswer> QueryMeterAsync(String             ConnectionId,
                                                            Byte               Unit,
                                                            Byte[]             RequestPDU,
                                                            MeterQuerySignIn   SignIn,
                                                            String?            IdentityId,
                                                            Boolean            NewConnection,
                                                            TimeSpan           Timeout,
                                                            CancellationToken  CancellationToken   = default)
        {

            var connection = Connections.CopyOf(ConnectionId);
            if (connection is null)
                return new MeterQueryAnswer("", "", "NotConnected", Error: $"There is no connection '{ConnectionId}'.");

            var transport  = connection.IsSSH
                                 ? "ssh"
                                 : connection.IsSecure ? "wss" : "ws";

            if (SignIn == MeterQuerySignIn.Configured && !NewConnection)
                return await QueryOverTheLink(connection, transport, Unit, RequestPDU, Timeout, CancellationToken);

            return connection.IsSSH
                       ? await QueryOverSSH      (connection,            Unit, RequestPDU, SignIn,             Timeout, CancellationToken)
                       : await QueryOverWebSocket(connection, transport, Unit, RequestPDU, SignIn, IdentityId, Timeout, CancellationToken);

        }

        #endregion


        #region (private) QueryOverTheLink(Connection, Transport, Unit, RequestPDU, Timeout, CancellationToken)

        /// <summary>
        /// Over the connection that is up: between the node's own reads, the
        /// answer the node would get.
        /// </summary>
        private async Task<MeterQueryAnswer> QueryOverTheLink(ConnectionEntry    Connection,
                                                              String             Transport,
                                                              Byte               Unit,
                                                              Byte[]             RequestPDU,
                                                              TimeSpan           Timeout,
                                                              CancellationToken  CancellationToken)
        {

            if (!meterLinks.TryGetValue(Connection.Id, out var link))
                return new MeterQueryAnswer(Transport, "Existing", "NotConnected",
                                            Error: $"The connection '{Connection.Id}' to the meter is not up.");

            var (method, login) = SignedInWith(Connection);
            var meter           = Connection.IsSSH
                                      ? HostKeyFactsOf(Connection, sshTrusts.TryGetValue(Connection.Id, out var trust) ? trust : null, null)
                                      : CertificateFactsOf(Connection.IsSecure ? LastJudgementOf(CertificateUsageOf(Connection), Connection.URL.Host.ToString()) : null);

            using var timeout   = CancellationTokenSource.CreateLinkedTokenSource(CancellationToken);
            timeout.CancelAfter(Timeout);

            try
            {

                var response = await link.Client.ExchangeAsync(Unit, RequestPDU, timeout.Token);

                return new MeterQueryAnswer(Transport, "Existing", "Answered",
                                            ResponsePDU:             response,
                                            SignedInAs:              "Configured",
                                            Method:                  method,
                                            Login:                   login,
                                            MeterAccepted:           meter.Accepted,
                                            MeterStatus:             meter.Status,
                                            CertificateFingerprint:  meter.Certificate,
                                            RootFingerprint:         meter.Root,
                                            HostKeyFingerprint:      meter.HostKey);

            }
            catch (Exception e) when (!CancellationToken.IsCancellationRequested)
            {
                return new MeterQueryAnswer(Transport, "Existing",
                                            MeterQueryOutcomeOf(e, timeout.IsCancellationRequested, false),
                                            SignedInAs:     "Configured",
                                            Method:         method,
                                            Login:          login,
                                            MeterAccepted:  meter.Accepted,
                                            MeterStatus:    meter.Status,
                                            Error:          e.GetBaseException().Message);
            }

        }

        #endregion

        #region (private) QueryOverWebSocket(Connection, Transport, Unit, RequestPDU, SignIn, IdentityId, Timeout, CancellationToken)

        private async Task<MeterQueryAnswer> QueryOverWebSocket(ConnectionEntry    Connection,
                                                                String             Transport,
                                                                Byte               Unit,
                                                                Byte[]             RequestPDU,
                                                                MeterQuerySignIn   SignIn,
                                                                String?            IdentityId,
                                                                TimeSpan           Timeout,
                                                                CancellationToken  CancellationToken)
        {

            MeterQueryAnswer NotApplicable(String Why)
                => new (Transport, "New", "NotApplicable", SignedInAs: SignIn.ToString(), Error: Why);

            IHTTPAuthentication?  basic         = null;
            TOTPConfig?           totp          = null;
            User_Id?              totpLogin     = null;
            X509Certificate2[]?   certificates  = null;
            String?               identityId    = null;

            if (SignIn != MeterQuerySignIn.None)
            {

                if (!WhatItProvesItselfWith(Connection, out basic, out totp, out totpLogin, out certificates, out _, out var wrong))
                    return NotApplicable($"The connection '{Connection.Id}' cannot sign in: {wrong}.");

                identityId = certificates is not null ? Connection.CertificateId : null;

                switch (SignIn)
                {

                    case MeterQuerySignIn.Named:
                        if (!Connection.IsSecure)
                            return NotApplicable("Over ws:// there is no TLS handshake to show a client certificate in.");
                        var named = IdentityId is null ? null : Certificates.Get(IdentityId, CertificateKind.TLSIdentity);
                        if (named is null || !Certificates.TryLoadForHandshake(named, out var shown, out var above, out var unreadable))
                            return NotApplicable($"The TLS identity '{IdentityId}' cannot be shown.");
                        certificates  = [ shown, .. above ];
                        identityId    = named.Id;
                        break;

                    case MeterQuerySignIn.Ephemeral:
                        if (basic is null && totp is null && certificates is null)
                            return NotApplicable($"The connection '{Connection.Id}' signs in with nothing, so there is no secret to replace by one nobody knows.");
                        var nobodyKnows = Convert.ToBase64String(RandomNumberGenerator.GetBytes(24));
                        if (basic is HTTPBasicAuthentication withLogin)
                            basic = HTTPBasicAuthentication.Create(withLogin.Username, nobodyKnows);
                        else if (basic is not null)
                            basic = HTTPBasicAuthentication.Create(Connection.URL.Login?.ToString() ?? "query", nobodyKnows);
                        if (totp is not null)
                            totp  = new TOTPConfig(Convert.ToBase64String(RandomNumberGenerator.GetBytes(20)), totp.ValidityTime, totp.Length, totp.Alphabet, totp.HashAlgorithm);
                        if (certificates is not null)
                            certificates = [ MakeEphemeralClientCertificate() ];
                        identityId = null;
                        break;

                }

            }

            var method = certificates is not null && basic is null && totp is null
                             ? "Certificate"
                             : totp  is not null ? "TOTP"
                             : basic is not null ? "Password"
                             : "None";

            // Judged as the node judges the connection, but nothing learned,
            // remembered or written down as evidence.
            ServerJudgement? judgement = null;
            var keyPins    = Connection.IsKeyPinned ? KeyPinTrustFor(Connection, out _) : null;
            RemoteTLSServerCertificateValidationHandler<IWebSocketClient>? validator =
                keyPins is not null
                    ? keyPins.Validator
                    : Connection.IsSecure
                          ? (sender, certificate, chain, client, policyErrors) => {
                                judgement = JudgeServer(CertificateUsageOf(Connection),
                                                        Connection.URL.Host.ToString(),
                                                        Connection.Pins,
                                                        certificate,
                                                        chain,
                                                        policyErrors,
                                                        Evidence:  false,
                                                        Learn:     null,
                                                        Remember:  false);
                                return judgement.Accepted
                                           ? TLSValidationResult.Success()
                                           : TLSValidationResult.Failed(WhyRefused(judgement));
                            }
                          : null;

            var shownCertificate = certificates?.FirstOrDefault();

            MeterQueryAnswer Answer(String Outcome, Byte[]? Response = null, String? Error = null)
                => new (Transport, "New", Outcome,
                        ResponsePDU:             Response,
                        SignedInAs:              SignIn.ToString(),
                        Method:                  method,
                        Login:                   (basic as HTTPBasicAuthentication)?.Username ?? totpLogin?.ToString(),
                        Identity:                identityId,
                        Fingerprint:             shownCertificate is null ? null : Convert.ToHexString(SHA256.HashData(shownCertificate.RawData)),
                        NotAfter:                shownCertificate?.NotAfter.ToUniversalTime(),
                        MeterAccepted:           keyPins is not null ? !keyPins.Refused : judgement?.Accepted,
                        MeterStatus:             keyPins is not null ? (keyPins.Refused ? "PinMismatch" : "Accepted") : judgement is null ? null : Capitalized(judgement.Outcome),
                        CertificateFingerprint:  judgement?.CertificateFingerprint,
                        RootFingerprint:         judgement?.RootFingerprint,
                        Error:                   Error);

            var client = new StreamWebSocketClient(
                             Connection.URL,
                             ModbusWireNames.Subprotocol,
                             basic,
                             validator,
                             CertificateShownAlone  (certificates),
                             CertificateWithItsChain(certificates),
                             totp,
                             totpLogin?.ToString(),
                             NameResolver
                         );

            using var timeout = CancellationTokenSource.CreateLinkedTokenSource(CancellationToken);
            timeout.CancelAfter(Timeout);

            try
            {

                var (_, response) = await client.Connect(CancellationToken: timeout.Token);

                if (response.HTTPStatusCode != HTTPStatusCode.SwitchingProtocols)
                {

                    var untrusted = keyPins?.Refused == true || judgement is { Accepted: false };

                    return Answer(untrusted
                                      ? "Untrusted"
                                      : response.HTTPRequest is null
                                            ? timeout.IsCancellationRequested ? "TimedOut" : "Unreachable"
                                            : response.HTTPStatusCode == HTTPStatusCode.Unauthorized || response.HTTPStatusCode == HTTPStatusCode.Forbidden
                                                  ? "Refused"
                                                  : "Failed",
                                  Error: untrusted
                                             ? $"The meter at {Connection.URL} is not believed: {(keyPins is not null ? keyPins.WhyRefused() : WhyRefused(judgement!))}"
                                             : response.HTTPRequest is null
                                                   ? $"The meter at {Connection.URL} could not be reached."
                                                   : $"The meter at {Connection.URL} answered {response.HTTPStatusCode}.");

                }

                var modbus = ModbusTCPClient.Over(client.Stream);

                return Answer("Answered", await modbus.ExchangeAsync(Unit, RequestPDU, timeout.Token));

            }
            catch (Exception e) when (!CancellationToken.IsCancellationRequested)
            {
                return Answer(MeterQueryOutcomeOf(e, timeout.IsCancellationRequested, keyPins?.Refused == true || judgement is { Accepted: false }),
                              Error: e.GetBaseException().Message);
            }
            finally
            {
                client.Stream.End();
                await DisposeQuietly(client);
                if (SignIn == MeterQuerySignIn.Ephemeral)
                    foreach (var certificate in certificates ?? [])
                        certificate.Dispose();
            }

        }

        #endregion

        #region (private) QueryOverSSH(Connection, Unit, RequestPDU, SignIn, Timeout, CancellationToken)

        private async Task<MeterQueryAnswer> QueryOverSSH(ConnectionEntry    Connection,
                                                          Byte               Unit,
                                                          Byte[]             RequestPDU,
                                                          MeterQuerySignIn   SignIn,
                                                          TimeSpan           Timeout,
                                                          CancellationToken  CancellationToken)
        {

            if (SignIn == MeterQuerySignIn.Named)
                return new MeterQueryAnswer("ssh", "New", "NotApplicable", SignedInAs: "Named",
                                            Error: "Over SSH there is no TLS handshake to show a client certificate in.");

            var key = await SshKey.MakeIfNeeded(CancellationToken);

            if (!SshLoginOf(Connection, key, out var login, out var trust, out _, out var wrong))
                return new MeterQueryAnswer("ssh", "New", "NotApplicable", SignedInAs: SignIn.ToString(),
                                            Error: $"The connection '{Connection.Id}' cannot sign in: {wrong}.");

            await SSHFPBeforeConnecting(Connection, trust, CancellationToken);

            var hadPassword = login.Password is not null || login.KeyboardInteractive is not null || login.SessionBoundTOTP is not null;
            var keys        = login.Credentials ?? [];

            switch (SignIn)
            {

                case MeterQuerySignIn.Ephemeral:
                    var nobodyKnows = Convert.ToBase64String(RandomNumberGenerator.GetBytes(24));
                    keys  = [ Ed25519KeyPair.Generate() ];
                    login = login with {
                                Credentials          = keys,
                                Password             = hadPassword ? nobodyKnows : null,
                                KeyboardInteractive  = hadPassword
                                                           ? (challenge, cancellationToken) => ValueTask.FromResult(challenge.Prompts.Select(prompt => nobodyKnows).ToArray())
                                                           : null,
                                SessionBoundTOTP     = null
                            };
                    break;

                case MeterQuerySignIn.None:
                    keys  = [];
                    login = login with {
                                Credentials          = [],
                                Password             = null,
                                KeyboardInteractive  = null,
                                SessionBoundTOTP     = null
                            };
                    break;

            }

            var tolerated = false;
            trust.OnMismatchTolerated += why => tolerated = true;

            var shownKey  = keys.FirstOrDefault();
            var method    = SignIn == MeterQuerySignIn.None
                                ? "None"
                                : shownKey is not null
                                      ? "SSHKey"
                                      : login.SessionBoundTOTP is not null || (login.KeyboardInteractive is not null && login.Password is null) ? "TOTP" : "Password";

            Exception? failed = null;

            MeterQueryAnswer Answer(String Outcome, Byte[]? Response = null, String? Error = null)
            {
                var meter = HostKeyFactsOf(Connection, trust, failed, tolerated);
                return new ("ssh", "New", Outcome,
                            ResponsePDU:         Response,
                            SignedInAs:          SignIn.ToString(),
                            Method:              method,
                            Login:               login.Username.ToString(),
                            Fingerprint:         shownKey is null ? null : SshFingerprint.Sha256(shownKey.PublicKeyBlob),
                            MeterAccepted:       meter.Accepted,
                            MeterStatus:         meter.Status,
                            HostKeyFingerprint:  meter.HostKey,
                            Error:               Error);
            }

            using var timeout = CancellationTokenSource.CreateLinkedTokenSource(CancellationToken);
            timeout.CancelAfter(Timeout);

            SSHClient? sshClient = null;

            try
            {

                sshClient = await SSHClient.Connect(
                                      Connection.URL.Host.ToString(),
                                      Connection.URL.Port ?? IPPort.SSH,
                                      login with { DNSClient = login.DNSClient ?? NameResolver, ConnectTimeout = Timeout },
                                      timeout.Token
                                  );

                AdoptSSHFPHostKey(Connection, Connection.URL, trust);

                var channel  = await sshClient.OpenSubsystem(ModbusWireNames.SshSubsystem, timeout.Token);
                var modbus   = ModbusTCPClient.Over(channel.AsStream());

                try
                {
                    return Answer("Answered", await modbus.ExchangeAsync(Unit, RequestPDU, timeout.Token));
                }
                finally
                {
                    try { await channel.CloseAsync(); } catch { }
                }

            }
            catch (Exception e) when (!CancellationToken.IsCancellationRequested)
            {
                failed = e;
                var untrusted = trust.Refused || trust.IsAwaiting || FinalOrNot(e) is SshStrictKexRequiredException;
                return Answer(MeterQueryOutcomeOf(e, timeout.IsCancellationRequested, untrusted),
                              Error: trust.IsAwaiting
                                         ? $"The meter showed the host key {trust.Awaiting}, which is not believed until an admin confirmed it."
                                         : untrusted && trust.Refused
                                               ? $"The meter's host key {trust.Shown} is refused: {trust.WhyRefused()}"
                                               : e.GetBaseException().Message);
            }
            finally
            {
                if (sshClient is not null)
                    await DisposeQuietly(sshClient);
            }

        }

        #endregion


        #region (private) SignedInWith(Connection)

        /// <summary>
        /// How the connection signs in as it is configured, for the answer:
        /// never a secret.
        /// </summary>
        private (String Method, String? Login) SignedInWith(ConnectionEntry Connection)
        {

            var credentials = Connection.AuthenticationId is null
                                  ? null
                                  : Connections.Authentications.FirstOrDefault(entry => entry.Id == Connection.AuthenticationId);

            if (Connection.IsSSH)
                return (credentials is null
                            ? "SSHKey"
                            : credentials.Kind == AuthenticationKind.TOTP ? "TOTP" : "Password",
                        Connection.URL.Login?.ToString() ?? credentials?.Login?.ToString());

            return (credentials is null
                        ? Connection.CertificateId is not null ? "Certificate" : "None"
                        : credentials.Kind == AuthenticationKind.TOTP ? "TOTP" : "Password",
                    credentials?.Login?.ToString());

        }

        #endregion

        #region (private) CertificateFactsOf(Judgement) / HostKeyFactsOf(Connection, Trust, Error, Tolerated = false)

        private static (Boolean? Accepted, String? Status, String? Certificate, String? Root, String? HostKey) CertificateFactsOf(ServerJudgement? Judgement)

            => Judgement is null
                   ? (null, null, null, null, null)
                   : (Judgement.Accepted, Capitalized(Judgement.Outcome), Judgement.CertificateFingerprint, Judgement.RootFingerprint, null);

        private static (Boolean? Accepted, String? Status, String? Certificate, String? Root, String? HostKey) HostKeyFactsOf(ConnectionEntry   Connection,
                                                                                                                             SshHostKeyTrust?  Trust,
                                                                                                                             Exception?        Error,
                                                                                                                             Boolean           Tolerated = false)
        {

            if (Trust?.Shown is not String shown)
                return Error is not null && FinalOrNot(Error) is SshStrictKexRequiredException
                           ? (false, "WeakAlgorithms", null, null, null)
                           : (null, null, null, null, null);

            if (Error is not null && FinalOrNot(Error) is SshStrictKexRequiredException)
                return (false, "WeakAlgorithms", null, null, shown);

            if (Trust.IsAwaiting)
                return (false, "Awaiting", null, null, shown);

            if (Trust.Refused)
                return (false, "PinMismatch", null, null, shown);

            if (Tolerated || Trust.Mismatched)
                return (true, Connection.SshOnPinMismatch == SshOnPinMismatch.Record ? "Recorded" : "Tolerated", null, null, shown);

            if (Trust.OnProbation && Trust.Learned is not null)
                return (true, "Learned", null, null, shown);

            return (true, "Accepted", null, null, shown);

        }

        private static String Capitalized(String Word)
            => Word.Length > 0 ? Char.ToUpperInvariant(Word[0]) + Word[1..] : Word;

        #endregion

    }

}
