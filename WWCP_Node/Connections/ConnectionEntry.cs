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

using cloud.charging.open.protocols.WWCP.WebSockets;
using System.Diagnostics.CodeAnalysis;

using Newtonsoft.Json.Linq;

using org.GraphDefined.Vanaheimr.Illias;
using org.GraphDefined.Vanaheimr.Hermod;
using org.GraphDefined.Vanaheimr.Hermod.HTTP;
using org.GraphDefined.Vanaheimr.Hermod.SSH;
using org.GraphDefined.Vanaheimr.Hermod.WebSocket;

using WWCPSignatureFormats = cloud.charging.open.protocols.WWCP.SignatureFormats;

using cloud.charging.open.protocols.WWCP.Node.Configuration;

using cloud.charging.open.protocols.WWCP.Node.KeyPins;
using cloud.charging.open.protocols.WWCP.Node.Logins;

using cloud.charging.open.protocols.WWCP.Node.SecureShell;

#endregion

namespace cloud.charging.open.protocols.WWCP.Node.Connections
{

    /// <summary>
    /// What is at the other end of a connection.
    /// </summary>
    /// <remarks>
    /// A label, and deliberately no more than one. Nothing in this station
    /// reads it to decide anything: every connection is made on its own
    /// merits. Whether a spare should wait for its main one to fail is a real
    /// question with a real answer, and it is not answered here - a guess at
    /// it now is something that would have to be unpicked when somebody
    /// decides properly.
    /// </remarks>
    public enum ConnectionType
    {

        /// <summary>
        /// The charging station management system this station reports to.
        /// </summary>
        CSMS,

        /// <summary>
        /// A second management system, for when the first cannot be reached.
        /// </summary>
        CSMSBackup,

        /// <summary>
        /// A local controller, normally in the same installation.
        /// </summary>
        LocalController,

        /// <summary>
        /// A charging station: what a node above the stations connects to, a CSMS
        /// that reaches one that cannot connect to it.
        /// </summary>
        ChargingStation,

        /// <summary>
        /// A gateway: between charging stations and local controllers below
        /// it and the CSMS above - what a station, a local controller or
        /// another gateway connects to as its back end, and what a node above it, a
        /// CSMS, connects to downwards: there it is spoken to as a local controller
        /// is, over the overlay network.
        /// </summary>
        Gateway,

        /// <summary>
        /// An e-mobility service provider: the other end of a roaming agreement
        /// of a charge point operator, which a CSMS connects to. Spoken to in OCPI,
        /// not in OCPP - see <see cref="ConnectionUse.OCPI"/>.
        /// </summary>
        EMSP,

        /// <summary>
        /// A charge point operator - a CSMS - as an EMSP has it at the other end
        /// of a roaming agreement: what connects to an EMSP. Spoken to in OCPI,
        /// not in OCPP - see <see cref="ConnectionUse.OCPI"/>.
        /// </summary>
        CPO,

        /// <summary>
        /// An energy meter: what a charging station or a local controller
        /// connects to, to read it and to command it. Spoken to in Modbus, not in
        /// OCPP - see <see cref="ConnectionUse.Modbus"/>.
        /// </summary>
        EnergyMeter,

        /// <summary>
        /// What reads an energy meter - a charging station, a local controller -
        /// as the meter has it at the other end: what connects to a meter. Spoken
        /// to in Modbus, not in OCPP - see <see cref="ConnectionUse.Modbus"/>.
        /// </summary>
        MeterReader,

        /// <summary>
        /// A grid operator: the VTN of OpenADR 3 a local controller connects to,
        /// to read the limits of its grid connection point and to report on
        /// them. Spoken to in OpenADR, not in OCPP - see
        /// <see cref="ConnectionUse.OpenADR"/>.
        /// </summary>
        GridOperator,

        /// <summary>
        /// A VEN of OpenADR 3 - a local controller - as the grid operator has it
        /// at the other end: what connects to a grid operator. Spoken to in
        /// OpenADR, not in OCPP - see <see cref="ConnectionUse.OpenADR"/>.
        /// </summary>
        VEN,

        /// <summary>
        /// A public key infrastructure: what a CSMS - or any other node - connects
        /// to, to have the CSR of a charging station signed, to read its CA
        /// certificates and its CRLs, to ask whether a certificate is revoked,
        /// and to revoke one it had signed. Spoken to in the messages of the PKI,
        /// not in OCPP - see <see cref="ConnectionUse.PKI"/>.
        /// </summary>
        PKI,

        /// <summary>
        /// A registration authority - a CSMS, say - as the PKI has it at the other
        /// end: what connects to a PKI, and asks it to sign. Spoken to in the
        /// messages of the PKI, not in OCPP - see <see cref="ConnectionUse.PKI"/>.
        /// </summary>
        RegistrationAuthority

    }


    /// <summary>
    /// Which OCPP this station speaks on a connection.
    /// </summary>
    /// <remarks>
    /// Written down rather than worked out, because there is nothing to work
    /// it out from. This station is two nodes - an OCPP 1.6 charge point and
    /// an OCPP 2.1 charging station - and which of them connects is not something
    /// a URL says. The version is negotiated in the WebSocket sub-protocol
    /// during the handshake, and by then the node has already been chosen.
    /// </remarks>
    public enum OCPPVersion
    {

        /// <summary>
        /// OCPP 1.6, still what most of the installed base speaks.
        /// </summary>
        OCPP1_6,

        /// <summary>
        /// OCPP 2.1.
        /// </summary>
        OCPP2_1

    }


    /// <summary>
    /// Which protocol a connection carries: OCPP, or OCPI.
    /// </summary>
    /// <remarks>
    /// <para>
    /// Not written down, but read off what is at the other end (see
    /// <see cref="ConnectionEntry.UseOf"/>): a CSMS, a local controller, a
    /// gateway and a charging station are spoken to in OCPP, an EMSP and a
    /// CPO in OCPI. A kind of node at the other end that speaks either is
    /// not there yet, and the day it is, this is what it writes down.
    /// </para>
    /// <para>
    /// The smallest form of what a connection is used for: the transport -
    /// the URL, how the server is believed, what a node signs in with - is
    /// the same for every one of them, and so is the connecting. What is a
    /// matter of the protocol - its subprotocols, its SSH subsystem, the
    /// networking node that makes the connection - is asked of the
    /// <see cref="ConnectingProtocol"/> a node has for it, see
    /// <see cref="WWCPNode.ConnectingOf(ConnectionEntry)"/>.
    /// </para>
    /// </remarks>
    public enum ConnectionUse
    {

        /// <summary>
        /// OCPP, in the version of <see cref="ConnectionEntry.OCPPVersion"/>.
        /// </summary>
        OCPP,

        /// <summary>
        /// OCPI, in the version of <see cref="ConnectionEntry.OCPIVersion"/>.
        /// </summary>
        OCPI,

        /// <summary>
        /// Modbus: the frames of Modbus/TCP over a WebSocket of the subprotocol
        /// "modbus" or over the SSH subsystem "modbus@open.charging.cloud" -
        /// see <c>Modbus.ModbusWireNames</c>. It has no version.
        /// </summary>
        Modbus,

        /// <summary>
        /// OpenADR 3, between a VEN and a VTN: in the binding of
        /// <see cref="ConnectionEntry.OpenADRBinding"/> - its JSON messages, or
        /// its REST API in a tunnel - see <c>OpenADR.OpenADRWireNames</c>.
        /// </summary>
        OpenADR,

        /// <summary>
        /// The messages of a PKI, between a registration authority and the PKI:
        /// requests and responses as OCPP-J frames them, over a WebSocket of the
        /// subprotocol "pki" or over the SSH subsystem "pki@open.charging.cloud"
        /// - see <c>PKI.PKIWireNames</c>. It has no version.
        /// </summary>
        PKI

    }


    /// <summary>
    /// How OpenADR 3 goes over a connection of <see cref="ConnectionUse.OpenADR"/>.
    /// </summary>
    /// <remarks>
    /// Written down, as the version of OCPP is, because nothing else says it: the
    /// URL is the same either way, and the binding is offered in the WebSocket
    /// handshake as a subprotocol, or over SSH as the subsystem asked for.
    /// </remarks>
    public enum OpenADRBinding
    {

        /// <summary>
        /// The JSON messages that carry OpenADR 3 as OCPP-J carries OCPP: a
        /// request, a response or an error in one text message - "messages".
        /// </summary>
        Messages,

        /// <summary>
        /// The REST API of OpenADR 3, unchanged, as HTTP/1.1 in the stream of the
        /// connection - "rest".
        /// </summary>
        REST

    }


    /// <summary>
    /// One place this charging station connects to, and what it proves itself with
    /// when it gets there.
    /// </summary>
    /// <remarks>
    /// The credentials are referred to rather than repeated. A station that
    /// reaches its management system twice - once normally and once through a
    /// spare address - proves itself the same way both times, and a password
    /// written down twice is a password that gets changed once.
    ///
    /// At most one way of proving itself, because that is one decision and a
    /// connection that carried two would leave somebody guessing which one
    /// was actually used. None at all is allowed and is what a test back end
    /// on the bench wants; the page says plainly what that means.
    /// </remarks>
    public sealed class ConnectionEntry : IPinnedTLSEndpoint
    {

        #region Data

        /// <summary>
        /// The longest a description may be written.
        /// </summary>
        public const Int32 MaxDescriptionLength  = 120;

        /// <summary>
        /// The longest a URL may be written.
        /// </summary>
        public const Int32 MaxURLLength          = 500;

        /// <summary>
        /// The schemes a charging station may be told to connect over.
        /// </summary>
        /// <remarks>
        /// OCPP is a WebSocket protocol, so ws and wss are what this is for.
        /// http and https are here because a URL is frequently written down
        /// that way and means the same endpoint - refusing it would be
        /// pedantry, and taking it silently would hide which one is meant, so
        /// it is taken and said out loud on the page.
        ///
        /// And ssh: the same OCPP over the SSH subsystem
        /// "ocpp@open.charging.cloud", signed in with this station's own key -
        /// "ssh://cs001@csms.example.org:2222".
        /// </remarks>
        public static readonly URIScheme[] AllowedSchemes = [
                                                                URIScheme.ws,
                                                                URIScheme.wss,
                                                                URIScheme.http,
                                                                URIScheme.https,
                                                                URIScheme.ssh
                                                            ];

        /// <summary>
        /// The longest a host key may be written: a public-key line of an RSA
        /// key of 4096 bits, and room to spare.
        /// </summary>
        public const Int32 MaxHostKeyLength      = 1000;

        /// <summary>
        /// The most host keys one connection pins: the current ones of its
        /// server and room for a change, as HostKeyPins of the white paper
        /// "OCPP-over-SSH" allows.
        /// </summary>
        public const Int32 MaxHostKeys           = 16;

        /// <summary>
        /// How long a host key learned on first use waits for a signed pin set
        /// that confirms it, where the connection does not say: 10 minutes.
        /// </summary>
        public static readonly TimeSpan DefaultSshProbationTime  = TimeSpan.FromMinutes(10);

        /// <summary>
        /// The shortest probation a connection may give a learned host key. A
        /// short one is the stricter one - an unconfirmed key is held for less
        /// time - so it is limited only by what a CSMS can answer in.
        /// </summary>
        public static readonly TimeSpan MinSshProbationTime      = TimeSpan.FromSeconds(1);

        /// <summary>
        /// The longest probation a connection may give a key learned on first
        /// use, a host key or a key pin.
        /// </summary>
        public static readonly TimeSpan MaxProbationTime         = TimeSpan.FromDays(7);

        /// <summary>
        /// The most key pins one wss:// connection holds: the current key of its
        /// server, the announced next one, and room for a transition ("Key Pins
        /// and Raw Public Keys", section 5.5).
        /// </summary>
        public const Int32 MaxServerKeyPins      = KeyPinPolicy.MaxPins;

        /// <summary>
        /// How long a key pin learned on first use waits for a signed pin set
        /// that confirms it, where the connection does not say: 10 minutes, as
        /// for a host key.
        /// </summary>
        public static readonly TimeSpan DefaultServerKeyPinProbationTime  = TimeSpan.FromMinutes(10);

        /// <summary>
        /// What the servers of the OCPP connections are to the node, where it
        /// judges their certificates: the usage a TLS root of the store is
        /// kept for, and the mark of a group of roots - "ocppca-&lt;group&gt;".
        /// </summary>
        public const String PinsService          = "ocpp";

        /// <summary>
        /// Where a connection says what its server is held to, in the file and
        /// as a page sends it: under the keys every server of this node is
        /// held to something with - see <see cref="ServerPins"/>.
        /// </summary>
        public const String PinsKey              = "pins";

        /// <summary>
        /// Where a connection the other end makes said which keys the client
        /// certificate of the other end may hold, before the other end signed
        /// in with its WebSocket login: refused where it is still said.
        /// </summary>
        public const String ClientKeyPinsKey     = "clientKeyPins";

        /// <summary>
        /// Where a connection the other end makes said what the client
        /// certificate of the other end is held to, before the other end
        /// signed in with its WebSocket login: refused where it is still said.
        /// </summary>
        public const String ClientPinsKey        = "clientPins";

        /// <summary>
        /// The key the version of HTTP the WebSocket of a ws:// or wss://
        /// connection is opened over stands under: "auto", "1.1", "2" or "3".
        /// </summary>
        public const String HTTPVersionKey       = "httpVersion";

        /// <summary>
        /// The key the way the messages of a connection are written stands
        /// under: "json", "cbor" or "auto".
        /// </summary>
        public const String EncodingKey          = "encoding";

        /// <summary>
        /// The key the signatures a connection writes stand under: "jws",
        /// "cose", "both" - or "policy", which is saying nothing.
        /// </summary>
        public const String SignatureFormatsKey  = "signatureFormats";

        /// <summary>
        /// What a connection says where it leaves its signatures to the policy.
        /// </summary>
        public const String SignaturesAsThePolicySays = "policy";

        /// <summary>
        /// Where a page says what it showed the server held to.
        /// </summary>
        public const String PinsAsShownKey       = ServerPins.AsShownKey;

        /// <summary>
        /// The key that says the other end connects: true for a connection this
        /// node waits for, on its own OCPP server.
        /// </summary>
        public const String InboundKey           = "inbound";

        /// <summary>
        /// The key a connection says under which node is at its other end:
        /// the name it is routed by, where this node connects downwards.
        /// </summary>
        public const String RemoteNodeIdKey      = "remoteNodeId";

        /// <summary>
        /// The key the OCPI version of a connection of OCPI stands under:
        /// "2.1.1", "2.2.1" or "2.3.0". A connection of OCPP has none.
        /// </summary>
        public const String OCPIVersionKey       = "ocpiVersion";

        /// <summary>
        /// The key the protocol of a connection and its version stand under, as
        /// <see cref="ProtocolVersion.AsText"/> writes them: "OCPP 2.1",
        /// "OCPI 2.2.1". Written beside "ocppVersion", "ocpiVersion" and
        /// "openADRBinding", which a node of before reads; where those are not
        /// there, it says what they would.
        /// </summary>
        public const String ProtocolKey          = "protocol";

        /// <summary>
        /// The key the binding of a connection of OpenADR stands under:
        /// "messages" or "rest". A connection of anything else has none.
        /// </summary>
        public const String OpenADRBindingKey    = "openADRBinding";

        /// <summary>
        /// The key a connection a VEN makes to a grid operator names its VEN
        /// under: the VEN name its requests are taken as.
        /// </summary>
        public const String VENKey               = "ven";

        /// <summary>
        /// The longest a VEN name may be written, as a grid operator keeps it.
        /// </summary>
        public const Int32  MaxVENLength         = 64;

        /// <summary>
        /// The longest the name of the node at the other end may be written.
        /// </summary>
        public const Int32  MaxRemoteNodeIdLength = 128;

        #endregion

        #region Properties

        /// <summary>
        /// What this connection is called here.
        /// </summary>
        public String          Id                   { get; }

        /// <summary>
        /// What somebody wrote down that it is, e.g. "CSMS, main" - in as many
        /// languages as it is said in.
        /// </summary>
        public I18NString      Description          { get; internal set; }

        /// <summary>
        /// What it is, as an endpoint with pins says it: in the first language
        /// it is said in.
        /// </summary>
        String IPinnedTLSEndpoint.Description
            => Description.FirstText();

        /// <summary>
        /// Where it goes.
        /// </summary>
        public URL             URL                  { get; internal set; }

        /// <summary>
        /// What is at the other end.
        /// </summary>
        public ConnectionType  ConnectionType       { get; internal set; }

        /// <summary>
        /// Which OCPP this station speaks here, and so which of its two nodes
        /// does the connecting.
        /// </summary>
        public OCPPVersion     OCPPVersion          { get; internal set; }

        /// <summary>
        /// Which protocol the connection carries, as what is at the other end
        /// says: OCPI to an EMSP or a CPO, Modbus to an energy meter and to what
        /// reads one, OCPP to everything else.
        /// </summary>
        public ConnectionUse   Use
            => UseOf(ConnectionType);

        /// <summary>
        /// Which OCPI the connection carries - "2.1.1", "2.2.1" or "2.3.0" -
        /// where it carries OCPI, and null where it carries OCPP.
        /// </summary>
        /// <remarks>
        /// Written down as the OCPP version is, and for the same reason: which
        /// version is spoken is offered in the WebSocket handshake or the HELLO
        /// of SSH, and not something the URL says. <see cref="OCPPVersion"/>
        /// says nothing of a connection of OCPI.
        /// </remarks>
        public String?         OCPIVersion          { get; internal set; }

        /// <summary>
        /// How OpenADR goes over the connection, where it carries OpenADR: its
        /// JSON messages, or its REST API in a tunnel. Messages where nothing
        /// says otherwise; said of nothing else.
        /// </summary>
        public OpenADRBinding  OpenADRBinding       { get; internal set; }

        /// <summary>
        /// The VEN a connection that a VEN makes to this grid operator is taken
        /// as: every request that comes over it is a request of this VEN, as one
        /// with a bearer token of it is over HTTPS. Null for every other
        /// connection.
        /// </summary>
        /// <remarks>
        /// Who signs in - the login - says which connection it is; the connection
        /// says which VEN. Two logins of one local controller - its password and
        /// its key, say - are two connections of the same VEN.
        /// </remarks>
        public String?         VEN                  { get; internal set; }

        /// <summary>
        /// The protocol the connection carries, and its version: "OCPP2.1",
        /// "OCPI 2.2.1".
        /// </summary>
        public ProtocolVersion Protocol

            => Use switch {
                   ConnectionUse.OCPI     => ProtocolVersion.OCPI(OCPIVersion ?? ""),
                   ConnectionUse.Modbus   => ProtocolVersion.Modbus,
                   ConnectionUse.OpenADR  => ProtocolVersion.OpenADR(OpenADRBinding),
                   ConnectionUse.PKI      => ProtocolVersion.PKI,
                   _                      => OCPPVersion
               };

        /// <summary>
        /// Whether this station connects here by itself - at start, and again
        /// after the connection drops.
        /// </summary>
        /// <remarks>
        /// This is what decides whether a connection is used at all. Off, it
        /// stays written down and nothing happens: an address kept ready for a
        /// day somebody needs it, which can still be tried by hand from the
        /// page. On, the station connects when it starts and keeps coming
        /// back.
        ///
        /// Off by default, which is the quieter of the two wrong answers. A
        /// station that was never told to connect is noticed by whoever
        /// configured it; a station that connects somewhere nobody meant it to
        /// is noticed by whatever is at the other end, later.
        /// </remarks>
        public Boolean         AutoConnect          { get; internal set; }

        /// <summary>
        /// Whether the other end connects: a connection this node waits for on
        /// its own OCPP server, rather than one it makes.
        /// </summary>
        /// <remarks>
        /// The roles of OCPP stay as they are - what connects is a CSMS or a
        /// local controller, and this node tells it that it started, as it
        /// tells one it connected to; only who opens the WebSocket - or the SSH
        /// channel - is the other way round. Its URL is the one the other end
        /// connects to, and the last segment of its path - or, over SSH, its login -
        /// the name it comes under (<see cref="InboundName"/>): the name of the
        /// WebSocket login of this node the other end signs in with - its
        /// password, its one-time password, its key pin or a certificate
        /// issued to that name, as for whoever else signs in at the station
        /// port, or its SSH key over SSH. The connection names no credentials
        /// of its own. <see cref="AutoConnect"/> says whether it is let in at
        /// all.
        /// </remarks>
        public Boolean         Inbound              { get; internal set; }

        /// <summary>
        /// The name the other end of an inbound connection comes under: the
        /// last segment of the path of its URL, or its login over SSH. Null
        /// for a connection this node makes.
        /// </summary>
        public String?         InboundName
            => Inbound
                   ? InboundNameOf(URL)
                   : null;

        /// <summary>
        /// The node at the other end of a connection this node makes, by the
        /// name it has in the routing table of the OCPP node - or null.
        /// </summary>
        /// <remarks>
        /// A node that connects to its back end needs none: whatever it connects to is
        /// its CSMS, and is spoken to as that. A node that connects downwards -
        /// a CSMS connecting to a charging station or a local controller - speaks
        /// to each by its name, and nothing in the URL says it: the URL ends
        /// with the name the connecting node comes under, as it always does.
        /// </remarks>
        public String?         RemoteNodeId         { get; internal set; }

        /// <summary>
        /// The credentials this connection proves itself with, by their
        /// identification - or null.
        /// </summary>
        public String?         AuthenticationId     { get; internal set; }

        /// <summary>
        /// The identities this connection proves itself with, in the order
        /// they were written: TLS identities of the certificate store on a
        /// wss:// connection, SSH keys on an ssh:// one - each from when on.
        /// None, on an ssh:// connection, is the node's own SSH key.
        /// </summary>
        /// <remarks>
        /// Several, so that a key is changed at a time its server was told,
        /// and so that the one before is fallen back on while the one after
        /// cannot be shown - see <see cref="ConnectionIdentity"/>.
        /// </remarks>
        public IReadOnlyList<ConnectionIdentity>  Identities  { get; internal set; } = [];

        /// <summary>
        /// The client certificate this connection proves itself with, by its
        /// identification - the first it names, where it names several - or
        /// null. Always null on an ssh:// connection, which shows none.
        /// </summary>
        public String?         CertificateId
        {

            get => IsSSH
                       ? null
                       : Identities.Count > 0 ? Identities[0].Id : null;

            internal set
            {
                if (!IsSSH)
                    Identities = value is null ? [] : [ new ConnectionIdentity(value) ];
            }

        }

        /// <summary>
        /// The identities whose time has come, the one to try first first.
        /// </summary>
        public IEnumerable<ConnectionIdentity> IdentitiesAt(DateTimeOffset Now)

            => ConnectionIdentity.InOrder(Identities, Now);

        /// <summary>
        /// The host keys the server of an ssh:// connection may show, separated
        /// by commas: SHA-256 fingerprints ("SHA256:...") or public-key lines,
        /// at most <see cref="MaxHostKeys"/> - or null for none.
        /// </summary>
        /// <remarks>
        /// A set, so that a server that is about to change its host key can be
        /// pinned with both for the time of the change. Without one, the
        /// connection is made only where it trusts on first use (see
        /// <see cref="SshTrustOnFirstUse"/>). Written as HostKeyPins of the white
        /// paper "OCPP-over-SSH" is.
        /// </remarks>
        public String?         SshHostKey           { get; internal set; }

        /// <summary>
        /// The host keys pinned, one by one, without the CAs among them; none
        /// where nothing is.
        /// </summary>
        public IReadOnlyList<String>  SshHostKeys

            => KeysOf(SshHostKey);

        /// <summary>
        /// The SSH CAs whose host certificates for the connection's host its
        /// server is believed by, as their SHA-256 fingerprints; none where it
        /// is held to none.
        /// </summary>
        /// <remarks>
        /// Written among the host keys as OpenSSH writes one in known_hosts:
        /// "@cert-authority SHA256:..." - so that a signed pin set carries them
        /// as it carries the host keys, under the same version (Achim,
        /// 2026-12-09).
        /// </remarks>
        public IReadOnlyList<String>  SshHostCAs

            => CAsOf(SshHostKey);

        /// <summary>
        /// What marks a CA among the host keys of a connection, as OpenSSH
        /// marks one in known_hosts.
        /// </summary>
        public const String CertAuthorityMarker = "@cert-authority";

        /// <summary>
        /// Whether the entry of a set of host keys is a CA.
        /// </summary>
        public static Boolean IsCertAuthority(String Entry)

            => Entry.StartsWith(CertAuthorityMarker, StringComparison.OrdinalIgnoreCase) &&
               (Entry.Length == CertAuthorityMarker.Length || Char.IsWhiteSpace(Entry[CertAuthorityMarker.Length]));

        /// <summary>
        /// The host keys of a set as it is written, without its CAs.
        /// </summary>
        public static IReadOnlyList<String> KeysOf(String? Text)

            => [.. SplitHostKeys(Text).Where(entry => !IsCertAuthority(entry))];

        /// <summary>
        /// The CAs of a set of host keys as it is written, without their
        /// marker.
        /// </summary>
        public static IReadOnlyList<String> CAsOf(String? Text)

            => [.. SplitHostKeys(Text).Where(IsCertAuthority).Select(entry => entry[CertAuthorityMarker.Length..].Trim())];

        /// <summary>
        /// Whether an ssh:// connection that pins no host key learns the one
        /// its server shows at the first handshake - on probation until a signed
        /// pin set confirms it. Never, unless it says so.
        /// </summary>
        public SshTrustOnFirstUse  SshTrustOnFirstUse   { get; internal set; }

        /// <summary>
        /// What a host key that matches none of the pins leads to: refused,
        /// unless the connection says to record or accept it.
        /// </summary>
        public SshOnPinMismatch    SshOnPinMismatch     { get; internal set; }

        /// <summary>
        /// How long a host key learned on first use waits for a signed pin set
        /// that confirms it.
        /// </summary>
        public TimeSpan        SshProbationTime     { get; internal set; } = DefaultSshProbationTime;

        /// <summary>
        /// Which SSHFP answers may pin the host key of an ssh:// connection's
        /// server, where it pins none somebody configured (white paper "SSH
        /// Host Key Fingerprints in the DNS"): DNSSEC where it says nothing.
        /// </summary>
        public SSHFPLevel      SshFPLevel           { get; internal set; } = SSHFPExtensions.DefaultLevel;

        /// <summary>
        /// What changed SSHFP records do to the host keys adopted from them:
        /// followed where it says nothing.
        /// </summary>
        public SSHFPUpdates    SshFPUpdates         { get; internal set; } = SSHFPExtensions.DefaultUpdates;

        /// <summary>
        /// The host keys adopted from SSHFP records, as SHA-256 fingerprints:
        /// believed like those pinned, but only where none is, and replaced
        /// only by the SSHFP rules - never by a signed pin set (Q4).
        /// </summary>
        public IReadOnlyList<String>  SshFPHostKeyPins  { get; internal set; } = [];

        /// <summary>
        /// The version of the signed pin set the host keys came from; 0 where
        /// none did. A signed pin set is taken only with a higher one, so that
        /// an older one cannot be brought back.
        /// </summary>
        public UInt64          SshHostKeysVersion   { get; internal set; }

        /// <summary>
        /// The SHA-256 fingerprint of the host key learned on first use, while
        /// it is on probation - or null.
        /// </summary>
        public String?         SshLearnedHostKey    { get; internal set; }

        /// <summary>
        /// When <see cref="SshLearnedHostKey"/> was learned.
        /// </summary>
        public DateTimeOffset? SshLearnedAt         { get; internal set; }

        /// <summary>
        /// The SHA-256 fingerprint of the host key shown to a connection that
        /// trusts on first use by asking, while it waits for an admin to
        /// confirm it - or null (mDNS-Concept.md, B.4).
        /// </summary>
        public String?         SshAwaitingHostKey   { get; internal set; }

        /// <summary>
        /// When <see cref="SshAwaitingHostKey"/> was shown.
        /// </summary>
        public DateTimeOffset? SshAwaitingSince     { get; internal set; }

        /// <summary>
        /// Who confirmed the host key or the key pin of this connection's server
        /// that it was asked about, and when: the account (Q6) - or null where
        /// nobody did.
        /// </summary>
        public String?         KeyConfirmedBy       { get; internal set; }

        /// <summary>
        /// When <see cref="KeyConfirmedBy"/> confirmed it.
        /// </summary>
        public DateTimeOffset? KeyConfirmedAt       { get; internal set; }

        /// <summary>
        /// The host key or key pin an admin turned down - or null: while it is
        /// set, the connection is not made, until somebody saves it again or
        /// confirms a key (mDNS-Concept.md, B.4).
        /// </summary>
        public String?         KeyRejected          { get; internal set; }

        /// <summary>
        /// Who turned <see cref="KeyRejected"/> down.
        /// </summary>
        public String?         KeyRejectedBy        { get; internal set; }

        /// <summary>
        /// When <see cref="KeyRejected"/> was turned down.
        /// </summary>
        public DateTimeOffset? KeyRejectedAt        { get; internal set; }

        /// <summary>
        /// The host key or key pin that waits for an admin to confirm it, as a
        /// text - or null.
        /// </summary>
        public String?         KeyAwaiting

            => SshAwaitingHostKey ?? ServerKeyPinAwaiting?.ToString();

        /// <summary>
        /// Whether this connection goes to a host under ".local": found by
        /// Multicast DNS, which says nothing of who answered.
        /// </summary>
        public Boolean         IsLocalHost

            => org.GraphDefined.Vanaheimr.Hermod.DNS.MulticastDNS.IsLocalName(URL.Host.ToString());

        /// <summary>
        /// How an ssh:// connection trusts on first use in effect: as it says,
        /// or "Ask" where it goes to a host under ".local", pins no host key and
        /// says nothing (mDNS-Concept.md, Q2).
        /// </summary>
        public SshTrustOnFirstUse  EffectiveSshTrustOnFirstUse

            => SshTrustOnFirstUse == SshTrustOnFirstUse.None && SshHostKey is null && IsLocalHost
                   ? SshTrustOnFirstUse.Ask
                   : SshTrustOnFirstUse;

        /// <summary>
        /// The key pins of the keys the server of a wss:// connection may show,
        /// at most <see cref="MaxServerKeyPins"/>; none where nothing is pinned.
        /// </summary>
        /// <remarks>
        /// SHA-256 over the DER encoded SubjectPublicKeyInfo of a key, as a DANE
        /// record "3 1 1" holds it ("Key Pins and Raw Public Keys", section
        /// 5.1). Set, they are the whole check of the server: no chain, no name,
        /// no validity period - which is what lets a station believe its Local
        /// Controller, which no CA issues a certificate for, and before its
        /// clock is set. A set, so that a server about to change its key can be
        /// pinned with both for the time of the change.
        ///
        /// None on a connection the other end makes (<see cref="Inbound"/>):
        /// this node is its server, and the key of the client certificate of
        /// the other end is pinned on its WebSocket login.
        /// </remarks>
        public IReadOnlyList<KeyPin>  ServerKeyPins            { get; internal set; } = [];

        /// <summary>
        /// The version of the signed pin set the key pins came from; 0 where
        /// none did. A signed pin set is taken only with a higher one, so that
        /// an older one cannot be brought back.
        /// </summary>
        public UInt64                 ServerKeyPinsVersion     { get; internal set; }

        /// <summary>
        /// Whether the key pins are those of a signed pin set that confirmed a
        /// key pin learned on first use.
        /// </summary>
        public Boolean                ServerKeyPinsConfirmed   { get; internal set; }

        /// <summary>
        /// Whether a key-pinned wss:// connection offers raw public keys (RFC
        /// 7250). Off unless it says so.
        /// </summary>
        /// <remarks>
        /// Prefer offers them, and takes the key of a server that knows none
        /// in its certificate, checked by the same pins. Require offers them
        /// alone: a server that shows a certificate is turned away, whatever
        /// key is in it. The key pin rules do not ask how the key came.
        /// </remarks>
        public RawPublicKeyMode       RawPublicKeys            { get; internal set; }

        /// <summary>
        /// Whether a wss:// connection that pins no key learns the key pin of the
        /// one its server shows at the first handshake - on probation until a
        /// signed pin set confirms it. Never, unless it says so.
        /// </summary>
        public KeyTrustOnFirstUse     TrustOnFirstUse          { get; internal set; }

        /// <summary>
        /// The key pin learned on first use, while it is on probation - or null.
        /// </summary>
        public KeyPin?                ServerKeyPinLearned      { get; internal set; }

        /// <summary>
        /// When <see cref="ServerKeyPinLearned"/> was learned.
        /// </summary>
        public DateTimeOffset?        ServerKeyPinLearnedAt    { get; internal set; }

        /// <summary>
        /// The key pin of the key shown to a wss:// connection that trusts on
        /// first use by asking, while it waits for an admin to confirm it - or
        /// null (mDNS-Concept.md, B.4).
        /// </summary>
        public KeyPin?                ServerKeyPinAwaiting     { get; internal set; }

        /// <summary>
        /// When <see cref="ServerKeyPinAwaiting"/> was shown.
        /// </summary>
        public DateTimeOffset?        ServerKeyPinAwaitingSince  { get; internal set; }

        /// <summary>
        /// How a wss:// connection trusts on first use in effect: as it says,
        /// or "Ask" where it goes to a host under ".local", pins no key and says
        /// nothing - such a host is never believed by a CA alone (Q2).
        /// </summary>
        public KeyTrustOnFirstUse     EffectiveTrustOnFirstUse

            => TrustOnFirstUse == KeyTrustOnFirstUse.None && ServerKeyPins.Count == 0 && IsSecure && !Inbound && IsLocalHost
                   ? KeyTrustOnFirstUse.Ask
                   : TrustOnFirstUse;

        /// <summary>
        /// How long a key pin learned on first use waits for a signed pin set
        /// that confirms it.
        /// </summary>
        public TimeSpan               ServerKeyPinProbationTime { get; internal set; } = DefaultServerKeyPinProbationTime;

        /// <summary>
        /// Where the key pins come from: configured - by somebody, or by a
        /// signed pin set -, learned on first use and on probation, or learned
        /// and confirmed since.
        /// </summary>
        public KeyPinState            ServerKeyPinState

            => ServerKeyPins.Count == 0 && ServerKeyPinLearned is not null
                   ? KeyPinState.Learned
                   : ServerKeyPins.Count > 0 && ServerKeyPinsConfirmed
                         ? KeyPinState.Confirmed
                         : KeyPinState.Configured;

        /// <summary>
        /// Whether the server of this connection is known by the key pin of its
        /// key rather than by a CA: a wss:// connection with key pins, or one
        /// that trusts on first use ("Key Pins and Raw Public Keys", section
        /// 5.4).
        /// </summary>
        /// <remarks>
        /// One or the other, never both, and never whichever fits: a key-pinned
        /// connection checks no chain, no name and no validity period, and does
        /// not fall back to the CA where the key matches no pin. One that is not
        /// key-pinned is checked by the CA as it always was.
        ///
        /// Never one the other end makes: this node is its server, and shows
        /// the certificate.
        /// </remarks>
        public Boolean                IsKeyPinned

            => IsSecure && !Inbound &&
               (ServerKeyPins.Count > 0 || EffectiveTrustOnFirstUse != KeyTrustOnFirstUse.None);

        /// <summary>
        /// What the server of a wss:// connection checked by its CA is held to
        /// beside that: the certificates it may show, the roots its chain may
        /// end at - each by the fingerprint of the certificate or by the pin of
        /// its key -, the group of roots that may vouch for it at all, what a
        /// mismatch comes to, and what is learned on first use. Null for
        /// nothing.
        /// </summary>
        /// <remarks>
        /// What a time server, a name server and a meter of this station are
        /// held to, under the same names and judged by the same judgement: a
        /// pin narrows what the CA check believes and never widens it, and a
        /// CA of the operator's own comes in through a group of roots, not
        /// through a pin.
        ///
        /// Never beside key pins: a connection is checked by its CA or known
        /// by its key - see <see cref="CheckOneWay"/>.
        ///
        /// None on a connection the other end makes (<see cref="Inbound"/>):
        /// what the client certificate of the other end is held to is said by
        /// its WebSocket login and the chains the station port accepts.
        /// </remarks>
        public ServerPins?            Pins                     { get; internal set; }

        /// <summary>
        /// The version of the signed pin set the roots came from; 0 where none
        /// did. A signed pin set is taken only with a higher one.
        /// </summary>
        public UInt64                 PinsVersion              { get; internal set; }

        /// <summary>
        /// The version of HTTP the WebSocket of this connection is opened
        /// over: one of them and nothing else, or whichever the server chooses.
        /// </summary>
        /// <remarks>
        /// "auto", and what a connection that says nothing gets: with TLS the
        /// station offers HTTP/2 and HTTP/1.1 and the server chooses; without,
        /// there is nothing to agree with, and it is HTTP/1.1. "1.1" opens the
        /// WebSocket by the Upgrade of HTTP/1.1 (RFC 6455), "2" by the extended
        /// CONNECT of HTTP/2 (RFC 8441) - and a server that does not take that
        /// is not connected to some other way. Who the station is, what it
        /// shows for it and what its server is held to are the same over all
        /// of them. Not said of an ssh:// connection, which has no HTTP.
        /// </remarks>
        public WebSocketHTTPVersion   HTTPVersion              { get; internal set; } = WebSocketHTTPVersion.Auto;

        /// <summary>
        /// How the OCPP messages of this connection are written: JSON in text
        /// frames, as OCPP defines it, or CBOR in binary frames.
        /// </summary>
        /// <remarks>
        /// "json", and what a connection that says nothing gets. "cbor"
        /// offers the CBOR subprotocol of its OCPP version and nothing else
        /// ("ocpp2.1cbor") - a back end that does not speak it is not
        /// connected to some other way. "auto" offers the CBOR subprotocol
        /// first and the JSON ones after it, and takes what the back end
        /// chooses. The same over a WebSocket and over ssh://, which agree on
        /// the same subprotocols, and for OCPP 1.6 ("ocpp1.6cbor") as for OCPP 2.1.
        /// </remarks>
        public MessageEncodings       Encoding                 { get; internal set; } = MessageEncodings.JSON;

        /// <summary>
        /// Which signatures the messages this station signs for this connection
        /// get: the JWS over their JSON, the COSE_Sign1 over their CBOR, or
        /// both - or null, where the signature policy of the station decides.
        /// </summary>
        /// <remarks>
        /// What a message is signed with is a matter of who reads it, and so of
        /// the connection: a back end that verifies COSE signatures gets them,
        /// another one beside it the JWS. It says nothing of what the station
        /// verifies - every signature it can read. A COSE signature signs the
        /// CBOR of a message whatever the connection carries, JSON or CBOR.
        /// </remarks>
        public WWCPSignatureFormats?  SignatureFormats         { get; internal set; }

        /// <summary>
        /// When this was written down.
        /// </summary>
        public DateTimeOffset  CreatedAt            { get; }

        /// <summary>
        /// Whether the connection is made over TLS, which decides what a TLS
        /// client certificate and a channel-bound password can mean here.
        /// </summary>
        public Boolean         IsSecure

            => URL.Scheme == URIScheme.wss ||
               URL.Scheme == URIScheme.https;

        /// <summary>
        /// Whether the connection is made over SSH rather than as an HTTP
        /// WebSocket - encrypted, and the server known by its host key rather
        /// than by a TLS certificate.
        /// </summary>
        public Boolean         IsSSH

            => URL.Scheme == URIScheme.ssh;

        /// <summary>
        /// What is worth saying about this connection that is not an error:
        /// something configured that cannot do what it looks like it does.
        /// </summary>
        /// <remarks>
        /// Worked out rather than remembered, because most of it depends on
        /// something other than this record - whether the credentials it
        /// names still exist, and whether the URL it was given can carry them.
        /// </remarks>
        public IReadOnlyList<String>  Warnings      { get; internal set; } = [];

        #endregion

        #region Constructor(s)

        /// <summary>
        /// One connection.
        /// </summary>
        public ConnectionEntry(String          Id,
                               I18NString      Description,
                               URL             URL,
                               ConnectionType  ConnectionType,
                               DateTimeOffset  CreatedAt)
        {

            this.Id              = Id;
            this.Description     = Description;
            this.URL             = URL;
            this.ConnectionType  = ConnectionType;
            this.CreatedAt       = CreatedAt;

        }

        #endregion


        #region (static) Named(Text)

        /// <summary>
        /// The text with the spaces taken off, or null when there was nothing
        /// but spaces.
        /// </summary>
        /// <remarks>
        /// "No credentials" and "credentials whose identification is the empty
        /// string" are the same thing arriving from a form, and only one of
        /// them is worth storing.
        /// </remarks>
        public static String? Named(String? Text)
        {
            var text = Text?.Trim();
            return String.IsNullOrEmpty(text) ? null : text;
        }

        #endregion

        #region (static) TryParseVersion(Text, out Version)

        /// <summary>
        /// Which OCPP, written the way the API writes it.
        /// </summary>
        public static Boolean TryParseVersion(String? Text, out OCPPVersion Version)
        {

            switch (Text?.Trim().ToLowerInvariant().Replace(".", "").Replace("_", ""))
            {

                case "ocpp16":
                case "16":
                    Version = OCPPVersion.OCPP1_6;
                    return true;

                case "ocpp21":
                case "21":
                    Version = OCPPVersion.OCPP2_1;
                    return true;

                default:
                    Version = OCPPVersion.OCPP2_1;
                    return false;

            }

        }

        /// <summary>
        /// How a version is written in the API and in the file.
        /// </summary>
        public static String AsText(OCPPVersion Version)

            => Version == OCPPVersion.OCPP1_6
                   ? "OCPP1.6"
                   : "OCPP2.1";

        #endregion

        #region (static) UseOf(Type)

        /// <summary>
        /// Which protocol a connection to what is at the given end carries:
        /// OCPI to an EMSP or a CPO, Modbus to an energy meter and to what reads
        /// one, OpenADR to a grid operator and to a VEN, OCPP to everything else.
        /// </summary>
        public static ConnectionUse UseOf(ConnectionType Type)

            => Type switch {
                   ConnectionType.EMSP         or ConnectionType.CPO          => ConnectionUse.OCPI,
                   ConnectionType.EnergyMeter  or ConnectionType.MeterReader  => ConnectionUse.Modbus,
                   ConnectionType.GridOperator or ConnectionType.VEN          => ConnectionUse.OpenADR,
                   ConnectionType.PKI          or ConnectionType.RegistrationAuthority
                                                                              => ConnectionUse.PKI,
                   _                                                          => ConnectionUse.OCPP
               };

        #endregion

        #region (static) AsText(Binding) / ValidateOpenADR(Type, Inbound, BindingText, VENText, out Binding, out VEN, out Error)

        /// <summary>
        /// How a binding of OpenADR is written in the API and in the file:
        /// "messages" or "rest".
        /// </summary>
        public static String AsText(OpenADRBinding Binding)

            => Binding == OpenADRBinding.REST
                   ? "rest"
                   : "messages";

        /// <summary>
        /// The binding of OpenADR and the VEN of a connection to what is at the
        /// given end: a binding - messages where none is said - for a connection
        /// of OpenADR, and a VEN for one a VEN makes to this grid operator, which
        /// has to say it; neither for anything else, which may not.
        /// </summary>
        /// <param name="Type">What is at the other end.</param>
        /// <param name="Inbound">Whether the other end connects.</param>
        /// <param name="BindingText">The binding as it was written, if at all.</param>
        /// <param name="VENText">The VEN as it was written, if at all.</param>
        /// <param name="Binding">The binding; messages for a connection of anything else.</param>
        /// <param name="VEN">The VEN, or null.</param>
        /// <param name="Error">What is wrong.</param>
        public static Boolean ValidateOpenADR(ConnectionType                    Type,
                                              Boolean                           Inbound,
                                              String?                           BindingText,
                                              String?                           VENText,
                                              out OpenADRBinding                Binding,
                                              out String?                       VEN,
                                              [NotNullWhen(false)] out String?  Error)
        {

            Binding  = OpenADRBinding.Messages;
            VEN      = null;
            Error    = null;

            var bindingText  = BindingText?.Trim();
            var venText      = VENText?.    Trim();

            if (UseOf(Type) != ConnectionUse.OpenADR)
            {

                if (!String.IsNullOrEmpty(bindingText))
                {
                    Error = $"A connection to a {Type} carries {UseOf(Type)}, and no binding of OpenADR: leave '{OpenADRBindingKey}' out.";
                    return false;
                }

                if (!String.IsNullOrEmpty(venText))
                {
                    Error = $"A connection to a {Type} carries {UseOf(Type)}, and is taken as no VEN: leave '{VENKey}' out.";
                    return false;
                }

                return true;

            }

            switch (bindingText?.ToLowerInvariant())
            {

                case null:
                case "":
                case "messages":
                    Binding = OpenADRBinding.Messages;
                    break;

                case "rest":
                    Binding = OpenADRBinding.REST;
                    break;

                default:
                    Error = $"'{bindingText}' is no binding of OpenADR. It is 'messages' - its JSON messages, which it is where nothing is said - or 'rest' - its REST API in a tunnel.";
                    return false;

            }

            // A VEN is named where one connects to this grid operator, and
            // nowhere else: a local controller that connects is no VEN of itself.
            if (Type == ConnectionType.VEN && Inbound)
            {

                if (String.IsNullOrEmpty(venText))
                {
                    Error = $"Say which VEN connects here, under '{VENKey}': the VEN name of a local controller of this grid operator, which its requests are taken as.";
                    return false;
                }

                if (venText.Length > MaxVENLength || venText.Any(Char.IsWhiteSpace))
                {
                    Error = $"'{venText}' is no VEN name: one word of at most {MaxVENLength} characters.";
                    return false;
                }

                VEN = venText;
                return true;

            }

            if (!String.IsNullOrEmpty(venText))
            {
                Error = $"Only a connection a VEN makes to a grid operator names its VEN: leave '{VENKey}' out.";
                return false;
            }

            return true;

        }

        #endregion

        #region (static) TryParseOCPIVersion(Text, out Version) / ValidateOCPIVersion(Type, Text, out Version, out Error)

        /// <summary>
        /// The versions of OCPI a connection may carry, as they are written:
        /// the labels OCPI gives them.
        /// </summary>
        public static readonly IReadOnlyList<String> OCPIVersions = [ "2.1.1", "2.2.1", "2.3.0" ];

        /// <summary>
        /// Which OCPI, written the way OCPI labels it - "2.2.1" - or with "v"
        /// or "ocpi" in front of it, as the API writes it.
        /// </summary>
        public static Boolean TryParseOCPIVersion(String?                               Text,
                                                  [NotNullWhen(true)] out String?       Version)
        {

            var text = Text?.Trim().ToLowerInvariant() ?? "";

            if (text.StartsWith("ocpi", StringComparison.Ordinal))
                text = text[4..].TrimStart();

            if (text.StartsWith('v'))
                text = text[1..];

            Version = OCPIVersions.FirstOrDefault(version => version == text);

            return Version is not null;

        }

        /// <summary>
        /// The OCPI version of a connection to what is at the given end: one
        /// of <see cref="OCPIVersions"/> for a connection of OCPI, which has to
        /// say it, and none for a connection of OCPP, which may not.
        /// </summary>
        /// <param name="Type">What is at the other end.</param>
        /// <param name="Text">The OCPI version as it was written, if at all.</param>
        /// <param name="Version">The OCPI version, or null for a connection of OCPP.</param>
        /// <param name="Error">What is wrong.</param>
        public static Boolean ValidateOCPIVersion(ConnectionType                    Type,
                                                  String?                           Text,
                                                  out String?                       Version,
                                                  [NotNullWhen(false)] out String?  Error,
                                                  String?                           NodeNoun   = null)
        {

            Version  = null;
            Error    = null;

            if (UseOf(Type) != ConnectionUse.OCPI)
            {

                if (!String.IsNullOrWhiteSpace(Text))
                {
                    Error = $"A connection to a {Type} carries {UseOf(Type)}, and no OCPI version: leave '{OCPIVersionKey}' out.";
                    return false;
                }

                return true;

            }

            if (String.IsNullOrWhiteSpace(Text))
            {
                Error = $"What is at the other end, '{Type}', is spoken to in OCPI: say which version, {String.Join(", ", OCPIVersions)}.";
                return false;
            }

            if (!TryParseOCPIVersion(Text, out Version))
            {
                Error = $"'{Text}' is not an OCPI version this {NodeNoun ?? NodeWording.Noun} speaks. It speaks {String.Join(", ", OCPIVersions)}.";
                return false;
            }

            return true;

        }

        #endregion

        #region (static) TryParseType(Text, out Type)

        /// <summary>
        /// What is at the other end, written the way the API writes it.
        /// </summary>
        public static Boolean TryParseType(String? Text, out ConnectionType Type)
        {

            switch (Text?.Trim().ToLowerInvariant())
            {

                case "csms":
                    Type = ConnectionType.CSMS;
                    return true;

                case "csmsbackup":
                    Type = ConnectionType.CSMSBackup;
                    return true;

                case "localcontroller":
                    Type = ConnectionType.LocalController;
                    return true;

                case "chargingstation":
                    Type = ConnectionType.ChargingStation;
                    return true;

                case "gateway":
                    Type = ConnectionType.Gateway;
                    return true;

                case "emsp":
                    Type = ConnectionType.EMSP;
                    return true;

                case "cpo":
                    Type = ConnectionType.CPO;
                    return true;

                case "energymeter":
                    Type = ConnectionType.EnergyMeter;
                    return true;

                case "meterreader":
                    Type = ConnectionType.MeterReader;
                    return true;

                case "gridoperator":
                    Type = ConnectionType.GridOperator;
                    return true;

                case "ven":
                    Type = ConnectionType.VEN;
                    return true;

                case "pki":
                    Type = ConnectionType.PKI;
                    return true;

                case "registrationauthority":
                    Type = ConnectionType.RegistrationAuthority;
                    return true;

                default:
                    Type = ConnectionType.CSMS;
                    return false;

            }

        }

        #endregion

        #region (static) TryParseURL(URLText, out URL, out Error)

        /// <summary>
        /// Read the URL of a connection as somebody typed it, and say in a
        /// sentence what is wrong with it where it cannot be read.
        /// </summary>
        /// <remarks>
        /// A scheme is insisted on before parsing, because Hermod's parser
        /// puts "https://" in front of anything that has no scheme. Everywhere
        /// else that is a convenience; here the scheme is the whole question
        /// of whether there is TLS at all, and everything this node says about
        /// a connection - whether a client certificate can be shown, whether a
        /// password goes out in the clear - is read off it. A guessed scheme
        /// would have the node quietly claiming to be secure because somebody
        /// left four characters out.
        ///
        /// Whether the scheme is one a connection may use is not asked here,
        /// but by <see cref="Validate(String?, URL?, String?, String?, out URL, out ConnectionType, out OCPPVersion, out String?, String?)"/>.
        /// </remarks>
        /// <param name="URLText">The URL as text.</param>
        /// <param name="URL">The URL read.</param>
        /// <param name="Error">What is wrong with the text, where it cannot be read.</param>
        public static Boolean TryParseURL(String?                          URLText,
                                          out URL                          URL,
                                          [NotNullWhen(false)] out String? Error)
        {

            URL    = default;
            Error  = null;

            var urlText = (URLText ?? "").Trim();

            if (urlText.Length == 0)
            {
                Error = "A connection needs somewhere to go.";
                return false;
            }

            if (urlText.Length > MaxURLLength)
            {
                Error = $"A URL may be at most {MaxURLLength} characters.";
                return false;
            }

            if (!urlText.Contains("://", StringComparison.Ordinal))
            {
                Error = "The URL says no scheme - write ws://, wss:// or ssh:// in front of it. " +
                        "Which one it is decides whether this connection is encrypted, so it is not guessed at here.";
                return false;
            }

            if (!org.GraphDefined.Vanaheimr.Hermod.HTTP.URL.TryParse(urlText, out URL))
            {
                Error = $"'{urlText}' cannot be read as a URL.";
                return false;
            }

            return true;

        }

        #endregion

        #region (static) Validate(Description, URLText, TypeText, VersionText, out URL, out Type, out Version, out Error)

        /// <summary>
        /// Everything that can be said to be wrong with a connection before it
        /// is written down, in the words somebody typing it should read - with
        /// its URL as text, read by <see cref="TryParseURL"/>.
        /// </summary>
        /// <remarks>
        /// One place rather than two, so that adding one and changing one
        /// cannot come to disagree about what is allowed.
        ///
        /// Whether the credentials it names exist is not asked here: this
        /// record does not know what else is configured, and the store that
        /// does asks that question.
        /// </remarks>
        public static Boolean Validate(I18NString?                      Description,
                                       String?                          URLText,
                                       String?                          TypeText,
                                       String?                          VersionText,
                                       out URL                          URL,
                                       out ConnectionType               Type,
                                       out OCPPVersion                  Version,
                                       [NotNullWhen(false)] out String? Error,
                                       String?                          NodeNoun   = null)
        {

            URL      = default;
            Type     = ConnectionType.CSMS;
            Version  = OCPPVersion.OCPP2_1;

            // The description first, as it is when the URL is one already.
            if (!ValidateDescription(Description, out Error))
                return false;

            if (!TryParseURL(URLText, out var url, out Error))
                return false;

            return Validate(Description, url, TypeText, VersionText,
                            out URL, out Type, out Version, out Error, NodeNoun);

        }

        #endregion

        #region (static) Validate(Description, URL,     TypeText, VersionText, out Checked, out Type, out Version, out Error)

        /// <summary>
        /// Everything that can be said to be wrong with a connection before it
        /// is written down, in the words somebody typing it should read.
        /// </summary>
        /// <remarks>
        /// One place rather than two, so that adding one and changing one
        /// cannot come to disagree about what is allowed.
        ///
        /// Whether the credentials it names exist is not asked here: this
        /// record does not know what else is configured, and the store that
        /// does asks that question.
        /// </remarks>
        /// <param name="URL">Where the connection goes; none for nowhere, which is refused.</param>
        /// <param name="Checked">The URL, where it is one a connection may go to.</param>
        public static Boolean Validate(I18NString?                      Description,
                                       URL?                             URL,
                                       String?                          TypeText,
                                       String?                          VersionText,
                                       out URL                          Checked,
                                       out ConnectionType               Type,
                                       out OCPPVersion                  Version,
                                       [NotNullWhen(false)] out String? Error,
                                       String?                          NodeNoun   = null)
        {

            Checked  = default;
            Type     = ConnectionType.CSMS;
            Version  = OCPPVersion.OCPP2_1;

            if (!ValidateDescription(Description, out Error))
                return false;

            if (URL is not URL url || url.IsNullOrEmpty)
            {
                Error = "A connection needs somewhere to go.";
                return false;
            }

            if (url.ToString().Length > MaxURLLength)
            {
                Error = $"A URL may be at most {MaxURLLength} characters.";
                return false;
            }

            if (url.Scheme is null)
            {
                Error = "The URL says no scheme - write ws://, wss:// or ssh:// in front of it.";
                return false;
            }

            if (!AllowedSchemes.Contains(url.Scheme))
            {
                Error = $"'{url.Scheme}' is not something this {NodeNoun ?? NodeWording.Noun} connects over. OCPP goes over ws, wss or ssh.";
                return false;
            }

            if (!TryParseType(TypeText, out var type))
            {
                Error = $"'{TypeText}' is not a kind of connection this {NodeNoun ?? NodeWording.Noun} knows.";
                return false;
            }

            // Left out, it is the newer one. A station configured by somebody
            // who did not think about it should not quietly be speaking the
            // older protocol.
            if (!String.IsNullOrWhiteSpace(VersionText) && !TryParseVersion(VersionText, out Version))
            {
                Error = $"'{VersionText}' is not an OCPP version this {NodeNoun ?? NodeWording.Noun} speaks. It speaks OCPP1.6 and OCPP2.1.";
                return false;
            }

            Checked  = url;
            Type     = type;

            return true;

        }

        #endregion

        #region (static) ValidateDescription(Description, out Error)

        /// <summary>
        /// Whether a connection is said to be something, in no more words than
        /// fit in each language it is said in; and if not, a sentence saying so.
        /// </summary>
        private static Boolean ValidateDescription(I18NString?                      Description,
                                                   [NotNullWhen(false)] out String? Error)

            => Descriptions.TryCheckRequired(
                   Description,
                   MaxDescriptionLength,
                   "Say what this connection is - that is what tells it from the others.",
                   out _,
                   out Error
               );

        #endregion

        #region (static) Kept(Description) / DescriptionOf(JSON)

        /// <summary>
        /// A description as it is kept: its texts trimmed, those that say
        /// nothing left out. Asked after it was validated.
        /// </summary>
        public static I18NString Kept(I18NString Description)

            => Descriptions.Normalized(Description) ?? Description;

        /// <summary>
        /// What the given JSON says under "description": an object of texts by
        /// language - or nothing.
        /// </summary>
        public static I18NString? DescriptionOf(JObject JSON)

            => JSON["description"] is JObject descriptionJSON &&
               I18NString.TryParse(descriptionJSON, out I18NString? description, out _)
                   ? description
                   : null;

        #endregion

        #region (static) WhatAnInboundConnectionSaidBefore(JSON)

        /// <summary>
        /// What a connection the other end makes says of what the other end
        /// signs in with, which it said itself before the other end signed in
        /// with its WebSocket login - credentials of this node, the key pins
        /// or the CA of its client certificate, a certificate of this node's
        /// own - in one sentence, with what to do instead; or null.
        /// </summary>
        /// <param name="JSON">The connection, as the file or a page says it.</param>
        public static String? WhatAnInboundConnectionSaidBefore(JObject JSON)
        {

            var said = new List<String>();

            if (JSON["authenticationId"] is JToken { Type: not JTokenType.Null })
                said.Add("'authenticationId'");

            if (JSON[ClientKeyPinsKey] is JToken { Type: not JTokenType.Null } ||
                JSON["serverKeyPins"]  is JToken { Type: not JTokenType.Null })
                said.Add($"'{ClientKeyPinsKey}'");

            if (JSON[ClientPinsKey] is JToken { Type: not JTokenType.Null } ||
                JSON[PinsKey]       is JToken { Type: not JTokenType.Null })
                said.Add($"'{ClientPinsKey}'");

            if (JSON["certificateId"] is JToken { Type: not JTokenType.Null } ||
                JSON["identities"]    is JToken { Type: not JTokenType.Null })
                said.Add("a client certificate of this node");

            return said.Count == 0
                       ? null
                       : $"the other end connects to it, and signs in with the WebSocket login of the name it comes under - its password, " +
                          "one-time password, key pin or SSH key are said there, and the chains its certificate may lead to under " +
                         $"Accepted chains. {String.Join(", ", said)} of the connection itself {(said.Count == 1 ? "is" : "are")} no more: " +
                          "take it out, and give the WebSocket login what the other end signs in with.";

        }

        #endregion

        #region (static) InboundNameOf(URL) / ValidateInbound(URL, out Name, out Error)

        /// <summary>
        /// The name the other end of an inbound connection comes under: the
        /// last segment of the path of the given URL - or, over SSH, the login
        /// it signs in to the SSH server with. Null where there is none.
        /// </summary>
        public static String? InboundNameOf(URL URL)
        {

            if (URL.Scheme == URIScheme.ssh)
                return URL.Login is User_Id login
                           ? Uri.UnescapeDataString(login.ToString())
                           : null;

            var path = URL.Path.ToString();
            var cut  = path.IndexOfAny([ '?', '#' ]);

            if (cut >= 0)
                path = path[..cut];

            var name = path.TrimEnd('/');
            var last = name.LastIndexOf('/');

            name = Uri.UnescapeDataString(last >= 0 ? name[(last + 1)..] : name).Trim();

            return name.Length > 0
                       ? name
                       : null;

        }

        /// <summary>
        /// What can be said to be wrong with the URL of a connection the other
        /// end makes: the last segment of the path of a WebSocket one, or the
        /// login of an SSH one, names the other end.
        /// </summary>
        public static Boolean ValidateInbound(URL                               URL,
                                              [NotNullWhen(true)]  out String?  Name,
                                              [NotNullWhen(false)] out String?  Error,
                                              String?                           NodeNoun   = null)
        {

            Name   = null;
            Error  = null;

            Name = InboundNameOf(URL);

            if (Name is null && URL.Scheme == URIScheme.ssh)
            {
                Error = "The URL of a connection the other end makes over SSH names the login the other end signs in with - " +
                        "ssh://csms-01@this-station.example.org:22. It says none.";
                return false;
            }

            if (Name is null)
            {
                Error = "The URL of a connection the other end makes ends with the name the other end comes under - " +
                        "wss://this-station.example.org:9443/csms-01. It says none.";
                return false;
            }

            if (!cloud.charging.open.protocols.WWCP.NetworkingNode.NetworkingNode_Id.TryParse(Name, out var node))
            {
                Error = $"'{Name}' can not name a networking node, and so nothing can come under it.";
                Name  = null;
                return false;
            }

            // The names a node says what it has to say by. What comes in under
            // one of them would be told all of it, whichever connection is in
            // charge: the one in charge is reached under them, and by nothing
            // it says of itself.
            if (node == cloud.charging.open.protocols.WWCP.NetworkingNode.NetworkingNode_Id.CSMS          ||
                node == cloud.charging.open.protocols.WWCP.NetworkingNode.NetworkingNode_Id.CentralSystem ||
                node == cloud.charging.open.protocols.WWCP.NetworkingNode.NetworkingNode_Id.Broadcast     ||
                node == cloud.charging.open.protocols.WWCP.NetworkingNode.NetworkingNode_Id.Zero          ||
                Name.StartsWith("connection-", StringComparison.Ordinal))
            {
                Error = $"'{Name}' is a name this {NodeNoun ?? NodeWording.Noun} keeps for itself. Whatever connects comes under a name of its own - csms-01, say; " +
                        "the one in charge is spoken to as the CSMS all the same.";
                Name  = null;
                return false;
            }

            return true;

        }

        #endregion

        #region (static) ValidateRemoteNodeId(Text, out Name, out Error)

        /// <summary>
        /// What can be said to be wrong with the name of the node at the
        /// other end of a connection: it names a networking node, and none
        /// of the names an OCPP node keeps for itself.
        /// </summary>
        /// <param name="Text">The name as written; nothing for none.</param>
        /// <param name="Name">The name, or null where none is written.</param>
        public static Boolean ValidateRemoteNodeId(String?                           Text,
                                                   out String?                       Name,
                                                   [NotNullWhen(false)] out String?  Error,
                                                   String?                           NodeNoun   = null)
        {

            Name   = Named(Text);
            Error  = null;

            if (Name is null)
                return true;

            if (Name.Length > MaxRemoteNodeIdLength)
            {
                Error = $"The name of the node at the other end may be at most {MaxRemoteNodeIdLength} characters.";
                Name  = null;
                return false;
            }

            if (Name.Any(Char.IsWhiteSpace) ||
                !cloud.charging.open.protocols.WWCP.NetworkingNode.NetworkingNode_Id.TryParse(Name, out var node))
            {
                Error = $"'{Name}' can not name a networking node, and so nothing can be reached under it.";
                Name  = null;
                return false;
            }

            if (node == cloud.charging.open.protocols.WWCP.NetworkingNode.NetworkingNode_Id.CSMS          ||
                node == cloud.charging.open.protocols.WWCP.NetworkingNode.NetworkingNode_Id.CentralSystem ||
                node == cloud.charging.open.protocols.WWCP.NetworkingNode.NetworkingNode_Id.Broadcast     ||
                node == cloud.charging.open.protocols.WWCP.NetworkingNode.NetworkingNode_Id.Zero          ||
                Name.StartsWith("connection-", StringComparison.Ordinal))
            {
                Error = $"'{Name}' is a name this {NodeNoun ?? NodeWording.Noun} keeps for itself. The node at the other end has a name of its own - " +
                        "the one a charging station connects to its CSMS under, say.";
                Name  = null;
                return false;
            }

            return true;

        }

        #endregion

        #region (static) SplitHostKeys(Text)

        /// <summary>
        /// The host keys of a set as it is written: separated by commas or line
        /// breaks, trimmed, the empty ones left out.
        /// </summary>
        public static IReadOnlyList<String> SplitHostKeys(String? Text)

            => (Text ?? "").Split([ ',', '\n', '\r' ], StringSplitOptions.RemoveEmptyEntries | StringSplitOptions.TrimEntries);

        #endregion

        #region (static) ValidateHostKey(URL, Text, out HostKey, out Error, MD5Kept = false)

        /// <summary>
        /// The host keys a connection pins, as they are written down - or the
        /// one sentence that says what is wrong with them.
        /// </summary>
        /// <remarks>
        /// Read as the SSH client reads them, so that what is taken here is what
        /// is checked when the station connects: SHA-256 fingerprints, or
        /// public-key lines, at most <see cref="MaxHostKeys"/> of them. An MD5
        /// fingerprint is refused with the way to its SHA-256 one (white paper
        /// "OCPP-over-SSH", decision 3); one already in the file is kept, so
        /// that the connection is not lost, and it is not connected to until it is
        /// replaced (see <see cref="PinsMD5"/>). Only for ssh://: the server of
        /// a WebSocket is known by its TLS certificate, and a host key written
        /// down beside it would look like a check nothing makes.
        /// </remarks>
        /// <param name="URL">Where the connection goes.</param>
        /// <param name="Text">The host keys as written, separated by commas; nothing for none.</param>
        /// <param name="HostKey">The host keys, trimmed and separated by ", "; null for none.</param>
        /// <param name="Error">What is wrong with them.</param>
        /// <param name="MD5Kept">Whether an MD5 fingerprint is kept rather than refused: as read from the file.</param>
        public static Boolean ValidateHostKey(URL                              URL,
                                              String?                          Text,
                                              out String?                      HostKey,
                                              [NotNullWhen(false)] out String? Error,
                                              Boolean                          MD5Kept   = false)
        {

            var keys  = SplitHostKeys(Text);

            HostKey   = null;
            Error     = null;

            if (keys.Count == 0)
                return true;

            if (URL.Scheme != URIScheme.ssh)
            {
                Error    = "A host key is what an ssh:// connection checks its server by. This one goes over a WebSocket, " +
                           "whose server is known by its TLS certificate.";
                return false;
            }

            if (keys.Count > MaxHostKeys)
            {
                Error    = $"A connection pins at most {MaxHostKeys} host keys, and these are {keys.Count}.";
                return false;
            }

            var written = new List<String>();

            foreach (var key in keys)
            {

                if (key.Length > MaxHostKeyLength)
                {
                    Error    = $"A host key may be written in at most {MaxHostKeyLength} characters.";
                    return false;
                }

                // A CA: its SHA-256 fingerprint, or its public-key line, which
                // is kept as its fingerprint - what a host certificate names
                // its CA by.
                if (IsCertAuthority(key))
                {

                    var ca = key[CertAuthorityMarker.Length..].Trim();

                    if (ca.StartsWith("SHA256:", StringComparison.Ordinal) && ca.Length > 7 && !ca.Contains(' '))
                        written.Add($"{CertAuthorityMarker} {ca}");

                    else if (SshPublicKey.TryParse(ca, out var caKey) && caKey is not null)
                        written.Add($"{CertAuthorityMarker} {SshFingerprint.Sha256(caKey.Blob)}");

                    else
                    {
                        Error    = $"'{key}' names no CA: write '{CertAuthorityMarker}' and the SHA-256 fingerprint of the CA's public key (SHA256:...) " +
                                    "or its public-key line, as 'ssh-keygen -l -f' prints it for the CA's key.";
                        return false;
                    }

                    continue;

                }

                written.Add(key);

                if (!MD5Kept && key.StartsWith("MD5:", StringComparison.OrdinalIgnoreCase))
                {
                    Error    = $"'{key}' is an MD5 fingerprint, and MD5 fingerprints are no longer taken: write its SHA-256 one, " +
                               "which 'ssh-keygen -l -f' prints for the server's public host key, or the public-key line itself.";
                    return false;
                }

                try
                {
                    HostKeyPolicy.Pin(key);
                }
                catch (ArgumentException)
                {
                    Error    = $"'{key}' is neither a fingerprint (SHA256:...) nor a public-key line (ssh-ed25519 AAAA...), " +
                               $"nor a CA ({CertAuthorityMarker} SHA256:...).";
                    return false;
                }

            }

            HostKey = String.Join(", ", written.Distinct(StringComparer.Ordinal));

            return true;

        }

        /// <summary>
        /// Whether one of the host keys pinned is an MD5 fingerprint, which is
        /// no longer taken: one kept from the file, which is not connected with.
        /// </summary>
        public Boolean PinsMD5

            => SshHostKeys.Any(key => key.StartsWith("MD5:", StringComparison.OrdinalIgnoreCase));

        #endregion

        #region (static) TryParseTrustOnFirstUse(Text, out Value) / TryParseOnPinMismatch(Text, out Value)

        /// <summary>
        /// "None", "HostKey" or "Ask", in any case; nothing for "None".
        /// </summary>
        public static Boolean TryParseTrustOnFirstUse(String? Text, out SshTrustOnFirstUse Value)
        {

            Value = SshTrustOnFirstUse.None;

            if (String.IsNullOrWhiteSpace(Text))
                return true;

            return Enum.TryParse(Text.Trim(), ignoreCase: true, out Value) && Enum.IsDefined(Value);

        }

        /// <summary>
        /// "Refuse", "Record" or "Accept", in any case; nothing for "Refuse".
        /// </summary>
        public static Boolean TryParseOnPinMismatch(String? Text, out SshOnPinMismatch Value)
        {

            Value = SshOnPinMismatch.Refuse;

            if (String.IsNullOrWhiteSpace(Text))
                return true;

            return Enum.TryParse(Text.Trim(), ignoreCase: true, out Value) && Enum.IsDefined(Value);

        }

        #endregion

        #region (static) ValidateSshTrust(TrustText, MismatchText, ProbationSeconds, out Trust, out Mismatch, out Probation, out Error)

        /// <summary>
        /// How an ssh:// connection believes its server where nothing or
        /// something else is pinned, as it is written - or the one sentence that
        /// says what is wrong with it.
        /// </summary>
        public static Boolean ValidateSshTrust(String?                          TrustText,
                                               String?                          MismatchText,
                                               Int64?                           ProbationSeconds,
                                               out SshTrustOnFirstUse           Trust,
                                               out SshOnPinMismatch             Mismatch,
                                               out TimeSpan                     Probation,
                                               [NotNullWhen(false)] out String? Error)
        {

            Mismatch   = SshOnPinMismatch.Refuse;
            Probation  = DefaultSshProbationTime;
            Error      = null;

            if (!TryParseTrustOnFirstUse(TrustText, out Trust))
            {
                Error = $"'{TrustText}' says nothing of trust on first use: it is 'None', 'HostKey' or 'Ask'.";
                return false;
            }

            if (!TryParseOnPinMismatch(MismatchText, out Mismatch))
            {
                Error = $"'{MismatchText}' says nothing of a host key that matches no pin: it is 'Refuse', 'Record' or 'Accept'.";
                return false;
            }

            if (ProbationSeconds is Int64 seconds)
            {

                if (seconds < MinSshProbationTime.TotalSeconds || seconds > TimeSpan.FromDays(7).TotalSeconds)
                {
                    Error = $"A probation of {seconds} s is not one: it lasts from {MinSshProbationTime.TotalSeconds:0} s to 7 days.";
                    return false;
                }

                Probation = TimeSpan.FromSeconds(seconds);

            }

            return true;

        }

        #endregion

        #region (static) ValidateSshFP(Settings, Level, Updates, AdoptedPins, out ...Level, out ...Updates, out ...AdoptedPins, out Error)

        /// <summary>
        /// How an ssh:// connection takes SSHFP records from now on: what the
        /// settings say, and what they do not say as it was - or the one
        /// sentence that says what is wrong with them.
        /// </summary>
        public static Boolean ValidateSshFP(SshFPSettings?                    Settings,
                                            SSHFPLevel                        Level,
                                            SSHFPUpdates                      Updates,
                                            IReadOnlyList<String>             AdoptedPins,
                                            out SSHFPLevel                    NewLevel,
                                            out SSHFPUpdates                  NewUpdates,
                                            out IReadOnlyList<String>         NewAdoptedPins,
                                            [NotNullWhen(false)] out String?  Error)
        {

            NewLevel        = Level;
            NewUpdates      = Updates;
            NewAdoptedPins  = AdoptedPins;
            Error           = null;

            if (Settings is null)
                return true;

            if (Settings.Level is String level && !SSHFPExtensions.TryParse(level, out NewLevel))
            {
                Error = $"'{level}' says nothing of SSHFP records: it is \"off\", \"any\", \"resolver\" or \"dnssec\".";
                return false;
            }

            if (Settings.Updates is String updates && !SSHFPExtensions.TryParse(updates, out NewUpdates))
            {
                Error = $"'{updates}' says nothing of changed SSHFP records: it is \"keep\", \"follow\" or \"followAndReport\".";
                return false;
            }

            if (Settings.SaysAdoptedPins &&
                !SSHFPRules.TryParsePins(Settings.AdoptedPins, "sshfpHostKeyPins", out NewAdoptedPins, out Error))
                return false;

            return true;

        }

        #endregion

        #region (static) ValidateServerKeyPins(URL, Text, out Pins, out Error)

        /// <summary>
        /// The key pins a wss:// connection pins, as they are written down - or
        /// the one sentence that says what is wrong with them.
        /// </summary>
        /// <remarks>
        /// Separated by commas, spaces or line breaks; each one 64 hexadecimal
        /// digits, with or without colons between the bytes, or curl's
        /// "sha256//" and base64 - read as KeyPin reads them, and kept as 64
        /// lowercase hexadecimal digits. At most <see cref="MaxServerKeyPins"/>.
        /// Only for wss:// and https://: a ws:// connection makes no TLS
        /// handshake whose key could be checked, and the server of an ssh:// one
        /// is known by its host key - a key pin written down beside either
        /// would look like a check nothing makes.
        /// </remarks>
        /// <param name="URL">Where the connection goes.</param>
        /// <param name="Text">The key pins as written; nothing for none.</param>
        /// <param name="Pins">The key pins, each once, in the order written.</param>
        /// <param name="Error">What is wrong with them.</param>
        public static Boolean ValidateServerKeyPins(URL                              URL,
                                                    String?                          Text,
                                                    out IReadOnlyList<KeyPin>        Pins,
                                                    [NotNullWhen(false)] out String? Error)
        {

            Pins   = [];
            Error  = null;

            var written = SplitServerKeyPins(Text);

            if (written.Count == 0)
                return true;

            if (URL.Scheme != URIScheme.wss && URL.Scheme != URIScheme.https)
            {
                Error = URL.Scheme == URIScheme.ssh
                            ? "A key pin is what a wss:// connection checks the key of its server by. This one goes over SSH, " +
                              "whose server is known by its host key."
                            : "A key pin is what a wss:// connection checks the key of its server by. This one makes no TLS " +
                              "handshake, so there is no key to check.";
                return false;
            }

            var pins = new List<KeyPin>();

            foreach (var one in written)
            {

                if (!KeyPin.TryParse(one, out var pin))
                {
                    Error = $"'{one}' is not a key pin: that is 64 hexadecimal digits - SHA-256 over the key's SubjectPublicKeyInfo, " +
                             "with or without colons - or 'sha256//' and the base64 of the same.";
                    return false;
                }

                if (!pins.Contains(pin))
                    pins.Add(pin);

            }

            if (pins.Count > MaxServerKeyPins)
            {
                Error = $"A connection pins at most {MaxServerKeyPins} keys - the current one, the next one and room for a change - " +
                        $"and these are {pins.Count}.";
                return false;
            }

            Pins = pins;
            return true;

        }

        /// <summary>
        /// The key pins of a set as it is written: separated by commas,
        /// semicolons, spaces or line breaks, the empty ones left out.
        /// </summary>
        public static IReadOnlyList<String> SplitServerKeyPins(String? Text)

            => (Text ?? "").Split([ ',', ';', ' ', '\t', '\n', '\r' ], StringSplitOptions.RemoveEmptyEntries | StringSplitOptions.TrimEntries);

        /// <summary>
        /// The key pins as one text, as the page and the log write them.
        /// </summary>
        public static String AsText(IEnumerable<KeyPin> Pins)

            => KeyPinText.Of(Pins);

        #endregion

        #region (static) ValidateKeyPinTrust(URL, RawText, TrustText, ProbationSeconds, out Raw, out Trust, out Probation, out Error)

        /// <summary>
        /// Whether a wss:// connection offers raw public keys, whether it learns
        /// the key pin of the first key shown, and how long that waits for a
        /// signed pin set - or the one sentence that says what is wrong.
        /// </summary>
        /// <remarks>
        /// "Off" and "None" are what every connection says, and are taken of
        /// every URL; anything else only of a wss:// or https:// one. Whether
        /// raw public keys go with the key pins there are is asked by
        /// <see cref="CheckKeyPinned"/>, once those are known.
        /// </remarks>
        public static Boolean ValidateKeyPinTrust(URL                              URL,
                                                  String?                          RawText,
                                                  String?                          TrustText,
                                                  Int64?                           ProbationSeconds,
                                                  out RawPublicKeyMode             Raw,
                                                  out KeyTrustOnFirstUse           Trust,
                                                  out TimeSpan                     Probation,
                                                  [NotNullWhen(false)] out String? Error)
        {

            Raw        = RawPublicKeyMode.Off;
            Trust      = KeyTrustOnFirstUse.None;
            Probation  = DefaultServerKeyPinProbationTime;
            Error      = null;

            if (!String.IsNullOrWhiteSpace(RawText) &&
                !(Enum.TryParse(RawText.Trim(), ignoreCase: true, out Raw) && Enum.IsDefined(Raw)))
            {
                Raw    = RawPublicKeyMode.Off;
                Error  = $"'{RawText}' says nothing of raw public keys: it is 'Off', 'Prefer' or 'Require'.";
                return false;
            }

            if (!String.IsNullOrWhiteSpace(TrustText) &&
                !(Enum.TryParse(TrustText.Trim(), ignoreCase: true, out Trust) && Enum.IsDefined(Trust)))
            {
                Trust  = KeyTrustOnFirstUse.None;
                Error  = $"'{TrustText}' says nothing of trust on first use: it is 'None', 'Key' or 'Ask'.";
                return false;
            }

            var tls = URL.Scheme == URIScheme.wss || URL.Scheme == URIScheme.https;

            if (!tls && Raw != RawPublicKeyMode.Off)
            {
                Error  = "Raw public keys are a way of a TLS handshake, and this connection makes none.";
                return false;
            }

            if (!tls && Trust != KeyTrustOnFirstUse.None)
            {
                Error  = URL.Scheme == URIScheme.ssh
                             ? "Trust on first use of a key pin is for a wss:// connection; one over SSH learns a host key, as its own field says."
                             : "Trust on first use of a key pin is for a wss:// connection, and this one makes no TLS handshake to learn a key from.";
                return false;
            }

            if (ProbationSeconds is Int64 seconds)
            {

                if (seconds < MinSshProbationTime.TotalSeconds || seconds > MaxProbationTime.TotalSeconds)
                {
                    Error = $"A probation of {seconds} s is not one: it lasts from {MinSshProbationTime.TotalSeconds:0} s to 7 days.";
                    return false;
                }

                Probation = TimeSpan.FromSeconds(seconds);

            }

            return true;

        }

        /// <summary>
        /// What the entry of a connection says its server is held to, under
        /// <see cref="PinsKey"/> - or the one sentence that says what is wrong.
        /// </summary>
        /// <param name="URL">Where the connection goes.</param>
        /// <param name="JSON">What stands under "pins", or under "pinsAsShown"; null or JSON null for nothing.</param>
        /// <param name="Path">Where it is, to say which one is wrong.</param>
        /// <param name="Pins">What the server is held to; null for nothing.</param>
        /// <param name="Error">What is wrong.</param>
        public static Boolean ValidatePins(URL                              URL,
                                           JToken?                          JSON,
                                           String                           Path,
                                           out ServerPins?                  Pins,
                                           [NotNullWhen(false)] out String? Error)
        {

            Pins   = null;
            Error  = null;

            if (JSON is null || JSON.Type == JTokenType.Null)
                return true;

            if (JSON is not JObject entry)
            {
                Error = $"'{Path}' is no object: it holds what the server is held to under 'certificateFingerprints', 'rootFingerprints', 'rootGroup', 'onMismatch' and 'trustOnFirstUse'.";
                return false;
            }

            if (!ServerPins.TryParse(entry, Path, out Pins, out Error))
                return false;

            if (Pins is not null && URL.Scheme != URIScheme.wss && URL.Scheme != URIScheme.https)
            {
                Pins   = null;
                Error  = $"'{URL}' makes no TLS handshake, so its server shows no certificate to hold it to.";
                return false;
            }

            return true;

        }

        /// <summary>
        /// One way or the other: a connection whose server is known by its key
        /// is not held to a certificate, a root or a group of roots as well -
        /// its key is the whole check, and nothing a CA says is asked.
        /// </summary>
        public static Boolean CheckOneWay(IReadOnlyList<KeyPin>            KeyPins,
                                          KeyTrustOnFirstUse               Trust,
                                          ServerPins?                      Pins,
                                          [NotNullWhen(false)] out String? Error)
        {

            Error = null;

            if (Pins is not null && Pins.SaysAnything && (KeyPins.Count > 0 || Trust != KeyTrustOnFirstUse.None))
            {
                Error = "A connection is checked by its CA or known by the key of its server, not both: one with key pins, or learning " +
                        "the key on first use, checks no chain, so a certificate, a root or a group of roots it is held to would never be asked. " +
                        "Take the key pins away, or what it is held to.";
                return false;
            }

            return true;

        }

        /// <summary>
        /// Raw public keys only where the connection is key-pinned: by key pins,
        /// or by trust on first use ("Key Pins and Raw Public Keys", section
        /// 7.2). A connection checked by its CA never accepts a raw key.
        /// </summary>
        public static Boolean CheckKeyPinned(IReadOnlyList<KeyPin>            Pins,
                                             RawPublicKeyMode                 Raw,
                                             KeyTrustOnFirstUse               Trust,
                                             [NotNullWhen(false)] out String? Error)
        {

            Error = null;

            if (Raw != RawPublicKeyMode.Off && Pins.Count == 0 && Trust == KeyTrustOnFirstUse.None)
            {
                Error = "Raw public keys are offered only where the server is known by its key: pin its key, or let it learn the " +
                        "first one on probation. A connection checked by its CA never accepts a raw key.";
                return false;
            }

            return true;

        }

        #endregion

        #region (static) WrittenAt(Token)

        /// <summary>
        /// The time written in a file, or null where there is none to read.
        /// </summary>
        /// <remarks>
        /// Read in no culture: a file parsed by Newtonsoft has its timestamps
        /// as dates already, and one of those asked for as text comes back
        /// month first, which the culture of the machine reads day first -
        /// the 13th of a month as no date at all, and the 3rd as the month.
        /// </remarks>
        public static DateTimeOffset? WrittenAt(JToken? Token)

            => Token is JValue { Value: not null } value
                   ? value.Type == JTokenType.Date
                         ? value.Value is DateTimeOffset withOffset
                               ? withOffset.ToUniversalTime()
                               : new DateTimeOffset(value.Value<DateTime>().ToUniversalTime())
                         : DateTimeOffset.TryParse(value.Value<String>(),
                                                   System.Globalization.CultureInfo.InvariantCulture,
                                                   System.Globalization.DateTimeStyles.AssumeUniversal |
                                                   System.Globalization.DateTimeStyles.AdjustToUniversal,
                                                   out var written)
                               ? written
                               : null
                   : null;

        #endregion

        #region (static) TryParse(JSON, out Entry, out Error)

        /// <summary>
        /// One connection as it stands in the file, or the one sentence that
        /// says what is wrong with it.
        /// </summary>
        public static Boolean TryParse(JObject                                JSON,
                                       [NotNullWhen(true)]  out ConnectionEntry?  Entry,
                                       [NotNullWhen(false)] out String?           Error,
                                       String?                                    NodeNoun   = null)
        {

            Entry = null;

            var id = JSON.Value<String>("id")?.Trim();

            if (String.IsNullOrEmpty(id))
            {
                Error = "A connection without an identification.";
                return false;
            }

            // What "protocol" says, where it is there: what the fields of
            // before say where they are not, and has to agree with them where
            // they are - checked once the connection is read.
            ProtocolVersion? said = null;

            if (JSON[ProtocolKey] is JToken protocolJSON && protocolJSON.Type != JTokenType.Null)
            {

                if (protocolJSON.Type != JTokenType.String || !ProtocolVersion.TryParse(protocolJSON.Value<String>(), out var protocol))
                {
                    Error = $"connection '{id}': '{protocolJSON}' is no protocol known here, as '{ProtocolKey}' says it: \"OCPP 2.1\", \"OCPI 2.2.1\", \"Modbus\".";
                    return false;
                }

                said = protocol;

            }

            // Only for what the connection carries by its type: "protocol"
            // saying another one is said so below, and not as a version it
            // may not have.
            String? SaidOr(String Key, ConnectionUse Use, ConnectionType? Type = null)
                => JSON.Value<String>(Key) ?? (said is { } protocol && protocol.Use == Use && (Type is null || UseOf(Type.Value) == Use) ? protocol.Version : null);

            if (!Validate(DescriptionOf(JSON),
                          JSON.Value<String>("url"),
                          JSON.Value<String>("connectionType"),
                          SaidOr("ocppVersion", ConnectionUse.OCPP),
                          out var url,
                          out var type,
                          out var version,
                          out Error))
            {
                return false;
            }

            if (!ValidateHostKey(url, JSON.Value<String>("sshHostKey"), out var hostKey, out Error, MD5Kept: true))
                return false;

            if (!ValidateSshTrust(JSON.Value<String>("sshTrustOnFirstUse"),
                                  JSON.Value<String>("sshOnPinMismatch"),
                                  JSON.Value<Int64?>("sshProbationTime"),
                                  out var trustOnFirstUse,
                                  out var onPinMismatch,
                                  out var probationTime,
                                  out Error))
                return false;

            var learnedAt = WrittenAt(JSON["sshLearnedAt"]);

            var sshfpLevel    = SSHFPExtensions.DefaultLevel;
            var sshfpUpdates  = SSHFPExtensions.DefaultUpdates;

            if (JSON.Value<String>("sshfp") is String sshfpText && !SSHFPExtensions.TryParse(sshfpText, out sshfpLevel))
            {
                Error = $"connection '{id}': 'sshfp' is '{sshfpText}', none of \"off\", \"any\", \"resolver\" and \"dnssec\".";
                return false;
            }

            if (JSON.Value<String>("sshfpUpdates") is String updatesText && !SSHFPExtensions.TryParse(updatesText, out sshfpUpdates))
            {
                Error = $"connection '{id}': 'sshfpUpdates' is '{updatesText}', none of \"keep\", \"follow\" and \"followAndReport\".";
                return false;
            }

            if (!SSHFPRules.TryParsePins(JSON["sshfpHostKeyPins"] is JArray adoptedArray ? adoptedArray.Values<String>().OfType<String>() : null,
                                         $"connection '{id}'.sshfpHostKeyPins",
                                         out var sshfpPins,
                                         out Error))
                return false;

            var inbound = JSON.Value<Boolean?>(InboundKey) ?? false;

            // What the other end of an inbound connection signed in with, when
            // the connection said it itself: what reads it now would believe
            // it was obeyed. Said once, where it is found, and the connection
            // is not read.
            if (inbound &&
                WhatAnInboundConnectionSaidBefore(JSON) is String before)
            {
                Error = $"connection '{id}': {before}";
                return false;
            }

            if (JSON[ClientKeyPinsKey] is JToken { Type: not JTokenType.Null } ||
                JSON[ClientPinsKey]    is JToken { Type: not JTokenType.Null })
            {
                Error = $"connection '{id}': this node connects to it, so what its server is held to stands under 'serverKeyPins' and '{PinsKey}', " +
                        $"and not under '{ClientKeyPinsKey}' and '{ClientPinsKey}'.";
                return false;
            }

            var keyPinsKey  = "serverKeyPins";
            var pinsKey     = PinsKey;

            // The key pins of a wss:// connection: a list, as they are written,
            // or one text of them, as somebody may write them by hand.
            var pinsText = JSON[keyPinsKey] switch {
                               JArray list  => String.Join(",", list.Select(pin => pin.Type == JTokenType.String ? pin.Value<String>() : pin.ToString())),
                               JValue value => value.Type == JTokenType.Null ? null : value.ToString(),
                               _            => null
                           };

            if (!ValidateServerKeyPins(url, pinsText, out var serverKeyPins, out Error))
                return false;

            if (!ValidateKeyPinTrust(url,
                                     JSON.Value<String>("rawPublicKeys"),
                                     JSON.Value<String>("trustOnFirstUse"),
                                     JSON.Value<Int64?>("serverKeyPinProbationTime"),
                                     out var rawPublicKeys,
                                     out var keyTrustOnFirstUse,
                                     out var keyPinProbationTime,
                                     out Error))
                return false;

            if (!CheckKeyPinned(serverKeyPins, rawPublicKeys, keyTrustOnFirstUse, out Error))
                return false;

            if (!ValidatePins(url, JSON[pinsKey], $"connection '{id}'.{pinsKey}", out var pins, out Error) ||
                !CheckOneWay(serverKeyPins, keyTrustOnFirstUse, pins, out Error))
            {
                return false;
            }

            if (!TryParseHTTPVersion(url, JSON.Value<String>(HTTPVersionKey), out var httpVersion, out Error))
                return false;

            if (!TryParseEncoding(version, JSON.Value<String>(EncodingKey), out var encoding, out Error))
                return false;

            if (!TryParseSignatureFormats(version, JSON.Value<String>(SignatureFormatsKey), out _, out var signatureFormats, out Error))
                return false;

            // A key pin learned on first use is on probation only where nothing
            // is pinned, and only where the connection still learns.
            var learnsKeyPin       = serverKeyPins.Count == 0 && keyTrustOnFirstUse == KeyTrustOnFirstUse.Key;

            var keyPinLearned      = learnsKeyPin && KeyPin.TryParse(JSON.Value<String>("serverKeyPinLearned"), out var learnedPin)
                                         ? learnedPin
                                         : null;

            var keyPinLearnedAt    = keyPinLearned is not null
                                         ? WrittenAt(JSON["serverKeyPinLearnedAt"])
                                         : null;

            // What waits for an admin, only where nothing is pinned.
            var keyPinAwaiting     = serverKeyPins.Count == 0 && KeyPin.TryParse(JSON.Value<String>("serverKeyPinAwaiting"), out var awaitingPin)
                                         ? awaitingPin
                                         : null;

            if (!ConnectionIdentity.TryParse(JSON["identities"], out var identities, out var wrongIdentities))
            {
                Error = $"connection '{id}': {wrongIdentities}";
                return false;
            }

            if (inbound && !ValidateInbound(url, out _, out var wrongInbound, NodeNoun))
            {
                Error = $"connection '{id}': {wrongInbound}";
                return false;
            }

            if (!ValidateRemoteNodeId(JSON.Value<String>(RemoteNodeIdKey), out var remoteNodeId, out var wrongRemoteNodeId, NodeNoun))
            {
                Error = $"connection '{id}': {wrongRemoteNodeId}";
                return false;
            }

            if (!ValidateOCPIVersion(type, SaidOr(OCPIVersionKey, ConnectionUse.OCPI, type), out var ocpiVersion, out var wrongOCPIVersion, NodeNoun))
            {
                Error = $"connection '{id}': {wrongOCPIVersion}";
                return false;
            }

            if (!ValidateOpenADR(type, inbound, SaidOr(OpenADRBindingKey, ConnectionUse.OpenADR, type), JSON.Value<String>(VENKey), out var openADRBinding, out var ven, out var wrongOpenADR))
            {
                Error = $"connection '{id}': {wrongOpenADR}";
                return false;
            }

            Entry = new ConnectionEntry(
                        id,
                        Kept(DescriptionOf(JSON)!),
                        url,
                        type,
                        AuthenticationEntry.Written(JSON.Value<String>("createdAt"))
                    ) {
                        OCPPVersion         = version,
                        OCPIVersion         = ocpiVersion,
                        OpenADRBinding      = openADRBinding,
                        VEN                 = ven,
                        AutoConnect  = JSON.Value<Boolean?>("autoConnect") ?? false,
                        Inbound             = inbound,
                        RemoteNodeId        = inbound ? null : remoteNodeId,
                        AuthenticationId    = Named(JSON.Value<String>("authenticationId")),
                        CertificateId       = Named(JSON.Value<String>("certificateId")),
                        SshHostKey          = hostKey,
                        SshTrustOnFirstUse  = trustOnFirstUse,
                        SshOnPinMismatch    = onPinMismatch,
                        SshProbationTime    = probationTime,
                        SshFPLevel          = sshfpLevel,
                        SshFPUpdates        = sshfpUpdates,
                        SshFPHostKeyPins    = sshfpPins,
                        SshHostKeysVersion  = JSON.Value<UInt64?>("sshHostKeysVersion") ?? 0,
                        SshLearnedHostKey   = hostKey is null ? Named(JSON.Value<String>("sshLearnedHostKey")) : null,
                        SshLearnedAt        = hostKey is null ? learnedAt : null,
                        SshAwaitingHostKey  = hostKey is null ? Named(JSON.Value<String>("sshAwaitingHostKey")) : null,
                        SshAwaitingSince    = hostKey is null ? WrittenAt(JSON["sshAwaitingSince"]) : null,
                        KeyConfirmedBy      = Named(JSON.Value<String>("keyConfirmedBy")),
                        KeyConfirmedAt      = WrittenAt(JSON["keyConfirmedAt"]),
                        KeyRejected         = Named(JSON.Value<String>("keyRejected")),
                        KeyRejectedBy       = Named(JSON.Value<String>("keyRejectedBy")),
                        KeyRejectedAt       = WrittenAt(JSON["keyRejectedAt"]),
                        ServerKeyPins              = serverKeyPins,
                        ServerKeyPinsVersion       = serverKeyPins.Count > 0 ? JSON.Value<UInt64?>("serverKeyPinsVersion") ?? 0 : 0,
                        ServerKeyPinsConfirmed     = serverKeyPins.Count > 0 && JSON.Value<String>("serverKeyPinState") == nameof(KeyPinState.Confirmed),
                        RawPublicKeys              = rawPublicKeys,
                        TrustOnFirstUse            = keyTrustOnFirstUse,
                        ServerKeyPinProbationTime  = keyPinProbationTime,
                        ServerKeyPinLearned        = keyPinLearned,
                        ServerKeyPinLearnedAt      = keyPinLearnedAt,
                        ServerKeyPinAwaiting       = keyPinAwaiting,
                        ServerKeyPinAwaitingSince  = keyPinAwaiting is not null ? WrittenAt(JSON["serverKeyPinAwaitingSince"]) : null,
                        Pins                       = pins,
                        PinsVersion                = pins is { Roots.Count: > 0 } ? JSON.Value<UInt64?>("pinsVersion") ?? 0 : 0,
                        HTTPVersion                = httpVersion ?? WebSocketHTTPVersion.Auto,
                        Encoding                   = encoding    ?? MessageEncodings.JSON,
                        SignatureFormats           = signatureFormats
                    };

            // What it names as a list goes before the one certificate a file
            // of before named.
            if (JSON["identities"] is not null)
                Entry.Identities = identities;

            if (said is { } saidProtocol && saidProtocol != Entry.Protocol)
            {
                Error = $"connection '{id}' carries {saidProtocol.AsText()} as '{ProtocolKey}' says, and {Entry.Protocol.AsText()} as its type and its version say.";
                Entry = null;
                return false;
            }

            Error = null;
            return true;

        }

        #endregion

        #region ToJSON()

        /// <summary>
        /// What this connection looks like from outside.
        /// </summary>
        /// <remarks>
        /// The same shape on disk and in the web interface, because there is
        /// nothing secret here: a connection names its credentials, it does
        /// not hold them.
        /// </remarks>
        public JObject ToJSON()
        {

            var json = new JObject(
                           new JProperty("id",                  Id),
                           new JProperty("description",         Description.ToJSON()),
                           new JProperty("url",                 URL.ToString()),
                           new JProperty("connectionType",      ConnectionType.ToString()),
                           new JProperty(ProtocolKey,           Protocol.AsText()),
                           Use == ConnectionUse.OCPI
                               ? new JProperty(OCPIVersionKey,  OCPIVersion)
                               : new JProperty("ocppVersion",   AsText(OCPPVersion)),
                           new JProperty("autoConnect",  AutoConnect),
                           new JProperty("secure",              IsSecure),
                           new JProperty("transport",           IsSSH ? "ssh" : "websocket"),
                           new JProperty("createdAt",           CreatedAt.UtcDateTime.ToString("yyyy-MM-ddTHH:mm:ss.fffZ"))
                       );

            // Said only where it is so: a file of before says nothing of it.
            if (Inbound)
            {
                json.Add(new JProperty(InboundKey,    true));
                json.Add(new JProperty("inboundName", InboundName));
            }

            if (RemoteNodeId is not null)
                json.Add(new JProperty(RemoteNodeIdKey, RemoteNodeId));

            if (Use == ConnectionUse.OpenADR)
                json.Add(new JProperty(OpenADRBindingKey, AsText(OpenADRBinding)));

            if (VEN is not null)
                json.Add(new JProperty(VENKey, VEN));

            if (AuthenticationId is not null)  json.Add(new JProperty("authenticationId",  AuthenticationId));
            if (CertificateId    is not null)  json.Add(new JProperty("certificateId",     CertificateId));
            if (Identities.Count > 0)          json.Add(new JProperty("identities",        ConnectionIdentity.ToJSON(Identities)));
            if (SshHostKey       is not null)  json.Add(new JProperty("sshHostKey",        SshHostKey));
            if (KeyConfirmedBy   is not null)  json.Add(new JProperty("keyConfirmedBy",    KeyConfirmedBy));
            if (KeyConfirmedAt   is not null)  json.Add(new JProperty("keyConfirmedAt",    KeyConfirmedAt.Value.UtcDateTime.ToString("yyyy-MM-ddTHH:mm:ss.fffZ")));
            if (KeyRejected      is not null)  json.Add(new JProperty("keyRejected",       KeyRejected));
            if (KeyRejectedBy    is not null)  json.Add(new JProperty("keyRejectedBy",     KeyRejectedBy));
            if (KeyRejectedAt    is not null)  json.Add(new JProperty("keyRejectedAt",     KeyRejectedAt.Value.UtcDateTime.ToString("yyyy-MM-ddTHH:mm:ss.fffZ")));

            if (IsSSH)
            {

                json.Add(new JProperty("sshTrustOnFirstUse",  SshTrustOnFirstUse.ToString()));
                json.Add(new JProperty("sshOnPinMismatch",    SshOnPinMismatch.  ToString()));
                json.Add(new JProperty("sshProbationTime",    (Int64) SshProbationTime.TotalSeconds));

                if (SshFPLevel   != SSHFPExtensions.DefaultLevel)
                    json.Add(new JProperty("sshfp",             SshFPLevel.  AsText()));

                if (SshFPUpdates != SSHFPExtensions.DefaultUpdates)
                    json.Add(new JProperty("sshfpUpdates",      SshFPUpdates.AsText()));

                if (SshFPHostKeyPins.Count > 0)
                    json.Add(new JProperty("sshfpHostKeyPins",  new JArray(SshFPHostKeyPins)));

                if (SshHostKeysVersion > 0)
                    json.Add(new JProperty("sshHostKeysVersion",  SshHostKeysVersion));

                if (SshLearnedHostKey is not null)
                {
                    json.Add(new JProperty("sshLearnedHostKey",  SshLearnedHostKey));
                    json.Add(new JProperty("sshLearnedAt",       SshLearnedAt?.UtcDateTime.ToString("yyyy-MM-ddTHH:mm:ss.fffZ")));
                }

                if (SshAwaitingHostKey is not null)
                {
                    json.Add(new JProperty("sshAwaitingHostKey",  SshAwaitingHostKey));
                    json.Add(new JProperty("sshAwaitingSince",    SshAwaitingSince?.UtcDateTime.ToString("yyyy-MM-ddTHH:mm:ss.fffZ")));
                }

                if (EffectiveSshTrustOnFirstUse != SshTrustOnFirstUse)
                    json.Add(new JProperty("sshTrustOnFirstUseInEffect",  EffectiveSshTrustOnFirstUse.ToString()));

            }

            // How the server of a TLS connection is known: by its CA, or by
            // the key pin of its key ("Key Pins and Raw Public Keys", 7.1).
            // Nothing of the kind where the other end connects: this node is the
            // server.
            if (IsSecure && !Inbound)
            {

                json.Add(new JProperty("keyPinned",  IsKeyPinned));

                if (ServerKeyPins.Count > 0)
                    json.Add(new JProperty("serverKeyPins",         new JArray(ServerKeyPins.Select(pin => pin.ToHex()))));

                if (ServerKeyPinsVersion > 0)
                    json.Add(new JProperty("serverKeyPinsVersion",  ServerKeyPinsVersion));

                json.Add(new JProperty("serverKeyPinState",          ServerKeyPinState. ToString()));
                json.Add(new JProperty("rawPublicKeys",              RawPublicKeys.     ToString()));
                json.Add(new JProperty("trustOnFirstUse",            TrustOnFirstUse.   ToString()));
                json.Add(new JProperty("serverKeyPinProbationTime",  (Int64) ServerKeyPinProbationTime.TotalSeconds));

                if (ServerKeyPinLearned is not null)
                {
                    json.Add(new JProperty("serverKeyPinLearned",    ServerKeyPinLearned.ToHex()));
                    json.Add(new JProperty("serverKeyPinLearnedAt",  ServerKeyPinLearnedAt?.UtcDateTime.ToString("yyyy-MM-ddTHH:mm:ss.fffZ")));
                }

                if (ServerKeyPinAwaiting is not null)
                {
                    json.Add(new JProperty("serverKeyPinAwaiting",       ServerKeyPinAwaiting.ToHex()));
                    json.Add(new JProperty("serverKeyPinAwaitingSince",  ServerKeyPinAwaitingSince?.UtcDateTime.ToString("yyyy-MM-ddTHH:mm:ss.fffZ")));
                }

                if (EffectiveTrustOnFirstUse != TrustOnFirstUse)
                    json.Add(new JProperty("trustOnFirstUseInEffect",    EffectiveTrustOnFirstUse.ToString()));

                // What a connection checked by its CA is held to beside that,
                // as the entry of a time server, a name server or a meter
                // writes it.
                if (Pins is not null && Pins.SaysAnything)
                {

                    var pins = new JObject();

                    Pins.WriteInto(pins);

                    json.Add(new JProperty(PinsKey, pins));

                    if (PinsVersion > 0)
                        json.Add(new JProperty("pinsVersion", PinsVersion));

                }

            }

            // Said where it is not left to the server: "auto" is what a
            // connection that says nothing gets.
            if (!IsSSH && HTTPVersion != WebSocketHTTPVersion.Auto)
                json.Add(new JProperty(HTTPVersionKey, AsText(HTTPVersion)));

            // Said where it is not what OCPP defines: "json" is what a
            // connection that says nothing gets.
            if (Encoding != MessageEncodings.JSON)
                json.Add(new JProperty(EncodingKey, AsText(Encoding)));

            // Said where the connection says it: nothing is what the policy says.
            if (SignatureFormats.HasValue)
                json.Add(new JProperty(SignatureFormatsKey, AsText(SignatureFormats)));

            if (Warnings.Count > 0)
                json.Add(new JProperty("warnings", new JArray(Warnings)));

            return json;

        }

        #endregion

        #region BindsItsPassword

        /// <summary>
        /// Whether a one-time password is bound to the TLS session of this
        /// connection: over HTTP/3 alone, whose QUIC exports the keying
        /// material one is bound with, and so only where the connection
        /// names HTTP/3 and nothing else. Where the version is left to the
        /// server, it may come to a TLS stream that exports nothing.
        /// </summary>
        public Boolean BindsItsPassword

            => !IsSSH &&
                HTTPVersion == WebSocketHTTPVersion.HTTP3;

        #endregion

        #region (static) NotOfAStore(Description, URL, ConnectionType, CreatedAt, ...)

        /// <summary>
        /// A connection no store holds and nothing writes anywhere: what a
        /// connection test is given from a form, so that it reads one shape
        /// whether it tests a connection of the store or one that is still
        /// being filled in. Nothing of it is checked here.
        /// </summary>
        public static ConnectionEntry NotOfAStore(I18NString             Description,
                                                  URL                    URL,
                                                  ConnectionType         ConnectionType,
                                                  DateTimeOffset         CreatedAt,
                                                  OCPPVersion            OCPPVersion,
                                                  Boolean                AutoConnect,
                                                  String?                AuthenticationId,
                                                  String?                CertificateId,
                                                  String?                SshHostKey,
                                                  SshTrustOnFirstUse     SshTrustOnFirstUse,
                                                  SshOnPinMismatch       SshOnPinMismatch,
                                                  TimeSpan               SshProbationTime,
                                                  IReadOnlyList<KeyPin>  ServerKeyPins,
                                                  RawPublicKeyMode       RawPublicKeys,
                                                  KeyTrustOnFirstUse     TrustOnFirstUse,
                                                  TimeSpan               ServerKeyPinProbationTime,
                                                  ServerPins?            Pins,
                                                  WebSocketHTTPVersion   HTTPVersion,
                                                  MessageEncodings       Encoding,
                                                  String?                OCPIVersion   = null)

            => new (
                   "",
                   Description,
                   URL,
                   ConnectionType,
                   CreatedAt
               ) {
                   OCPPVersion                = OCPPVersion,
                   OCPIVersion                = OCPIVersion,
                   AutoConnect                = AutoConnect,
                   AuthenticationId           = Named(AuthenticationId),
                   CertificateId              = Named(CertificateId),
                   SshHostKey                 = SshHostKey,
                   SshTrustOnFirstUse         = SshTrustOnFirstUse,
                   SshOnPinMismatch           = SshOnPinMismatch,
                   SshProbationTime           = SshProbationTime,
                   ServerKeyPins              = ServerKeyPins,
                   RawPublicKeys              = RawPublicKeys,
                   TrustOnFirstUse            = TrustOnFirstUse,
                   ServerKeyPinProbationTime  = ServerKeyPinProbationTime,
                   Pins                       = Pins,
                   HTTPVersion                = HTTPVersion,
                   Encoding                   = Encoding
               };

        #endregion

        #region Copy()

        /// <summary>
        /// This connection as it is now, in an entry of its own: what the store
        /// puts back where a change of it could not be written. Its warnings
        /// are not copied; the store works them out whenever it is asked.
        /// </summary>
        public ConnectionEntry Copy()

            => new (Id, Description, URL, ConnectionType, CreatedAt) {
                   OCPPVersion       = OCPPVersion,
                   OCPIVersion       = OCPIVersion,
                   OpenADRBinding    = OpenADRBinding,
                   VEN               = VEN,
                   AutoConnect       = AutoConnect,
                   Inbound           = Inbound,
                   RemoteNodeId        = RemoteNodeId,
                   AuthenticationId  = AuthenticationId,
                   Identities          = Identities,
                   SshHostKey          = SshHostKey,
                   SshTrustOnFirstUse  = SshTrustOnFirstUse,
                   SshOnPinMismatch    = SshOnPinMismatch,
                   SshProbationTime    = SshProbationTime,
                   SshFPLevel          = SshFPLevel,
                   SshFPUpdates        = SshFPUpdates,
                   SshFPHostKeyPins    = SshFPHostKeyPins,
                   SshHostKeysVersion  = SshHostKeysVersion,
                   SshLearnedHostKey   = SshLearnedHostKey,
                   SshLearnedAt        = SshLearnedAt,
                   SshAwaitingHostKey  = SshAwaitingHostKey,
                   SshAwaitingSince    = SshAwaitingSince,
                   KeyConfirmedBy      = KeyConfirmedBy,
                   KeyConfirmedAt      = KeyConfirmedAt,
                   KeyRejected         = KeyRejected,
                   KeyRejectedBy       = KeyRejectedBy,
                   KeyRejectedAt       = KeyRejectedAt,
                   ServerKeyPins              = ServerKeyPins,
                   ServerKeyPinsVersion       = ServerKeyPinsVersion,
                   ServerKeyPinsConfirmed     = ServerKeyPinsConfirmed,
                   RawPublicKeys              = RawPublicKeys,
                   TrustOnFirstUse            = TrustOnFirstUse,
                   ServerKeyPinLearned        = ServerKeyPinLearned,
                   ServerKeyPinLearnedAt      = ServerKeyPinLearnedAt,
                   ServerKeyPinAwaiting       = ServerKeyPinAwaiting,
                   ServerKeyPinAwaitingSince  = ServerKeyPinAwaitingSince,
                   ServerKeyPinProbationTime  = ServerKeyPinProbationTime,
                   Pins                       = Pins,
                   PinsVersion                = PinsVersion,
                   HTTPVersion                = HTTPVersion,
                   Encoding                   = Encoding,
                   SignatureFormats           = SignatureFormats
               };

        #endregion

        #region TryParseHTTPVersion(URL, Text, out Version, out Error) / AsText(Version)

        /// <summary>
        /// The version of HTTP a connection names - "auto", "1.1", "2" or "3" -
        /// or the one sentence that says what is wrong. Nothing for nothing:
        /// a connection that does not say is not told what it said.
        /// </summary>
        /// <param name="URL">Where the connection goes: an ssh:// connection has no HTTP, and names no version of it.</param>
        /// <param name="Text">What stands under <see cref="HTTPVersionKey"/>.</param>
        /// <param name="Version">The version, or null where none is named.</param>
        /// <param name="Error">What is wrong.</param>
        public static Boolean TryParseHTTPVersion(URL                             URL,
                                                  String?                         Text,
                                                  out WebSocketHTTPVersion?       Version,
                                                  [NotNullWhen(false)] out String?  Error)
        {

            Version  = null;
            Error    = null;

            var text = Text?.Trim().ToLowerInvariant();

            if (text is null || text.Length == 0)
                return true;

            switch (text)
            {

                case "auto":  Version = WebSocketHTTPVersion.Auto;     break;
                case "1.1":   Version = WebSocketHTTPVersion.HTTP1_1;  break;
                case "2":     Version = WebSocketHTTPVersion.HTTP2;    break;
                case "3":     Version = WebSocketHTTPVersion.HTTP3;    break;

                default:
                    Error = $"'{Text}' is no version of HTTP a WebSocket is opened over: it is \"auto\", \"1.1\", \"2\" or \"3\".";
                    return false;

            }

            if (URL.Scheme == URIScheme.ssh && Version != WebSocketHTTPVersion.Auto)
            {
                Version  = null;
                Error    = "It names a version of HTTP, and an ssh:// connection speaks no HTTP to open a WebSocket over.";
                return false;
            }

            // HTTP/3 is HTTP over QUIC, and QUIC is TLS and nothing else.
            if (Version == WebSocketHTTPVersion.HTTP3 && URL.Scheme != URIScheme.wss && URL.Scheme != URIScheme.https)
            {
                Version  = null;
                Error    = "It names HTTP/3, which is HTTP over TLS and nothing else: a WebSocket over HTTP/3 needs a wss:// address.";
                return false;
            }

            return true;

        }

        /// <summary>
        /// A version of HTTP as a connection names it.
        /// </summary>
        public static String AsText(WebSocketHTTPVersion Version)

            => Version switch {
                   WebSocketHTTPVersion.HTTP1_1  => "1.1",
                   WebSocketHTTPVersion.HTTP2    => "2",
                   WebSocketHTTPVersion.HTTP3    => "3",
                   _                             => "auto"
               };

        /// <summary>
        /// A version of HTTP a WebSocket was opened over, as a connection names it.
        /// </summary>
        public static String AsText(HTTPVersion Version)

            => Version == org.GraphDefined.Vanaheimr.Hermod.HTTP.HTTPVersion.HTTP_3_0
                   ? "3"
                   : Version == org.GraphDefined.Vanaheimr.Hermod.HTTP.HTTPVersion.HTTP_2_0
                         ? "2"
                         : "1.1";

        #endregion

        #region TryParseEncoding(OCPPVersion, Text, out Encoding, out Error) / AsText(Encoding)

        /// <summary>
        /// How a connection says its messages are written - "json", "cbor" or
        /// "auto" - or the one sentence that says what is wrong. Nothing for
        /// nothing: a connection that does not say is not told what it said.
        /// </summary>
        /// <param name="OCPPVersion">Which OCPP the connection speaks: every version the station speaks has a CBOR form.</param>
        /// <param name="Text">What stands under <see cref="EncodingKey"/>.</param>
        /// <param name="Encoding">The encoding, or null where none is named.</param>
        /// <param name="Error">What is wrong.</param>
        public static Boolean TryParseEncoding(OCPPVersion                       OCPPVersion,
                                               String?                           Text,
                                               out MessageEncodings?             Encoding,
                                               [NotNullWhen(false)] out String?  Error)
        {

            Encoding  = null;
            Error     = null;

            var text  = Text?.Trim().ToLowerInvariant();

            if (text is null || text.Length == 0)
                return true;

            switch (text)
            {

                case "json":  Encoding = MessageEncodings.JSON;  break;
                case "cbor":  Encoding = MessageEncodings.CBOR;  break;
                case "auto":  Encoding = MessageEncodings.Auto;  break;

                default:
                    Error = $"'{Text}' is no way the messages of a connection are written: it is \"json\", \"cbor\" or \"auto\".";
                    return false;

            }

            return true;

        }

        /// <summary>
        /// The way messages are written as a connection names it.
        /// </summary>
        public static String AsText(MessageEncodings Encoding)

            => Encoding switch {
                   MessageEncodings.CBOR  => "cbor",
                   MessageEncodings.Auto  => "auto",
                   _                      => "json"
               };

        #endregion

        #region TryParseSignatureFormats(OCPPVersion, Text, out Said, out Formats, out Error) / AsText(Formats)

        /// <summary>
        /// Which signatures a connection says it writes - "jws", "cose" or
        /// "both", or "policy" for what the signature policy of the station
        /// says - or the one sentence that says what is wrong.
        /// </summary>
        /// <param name="OCPPVersion">Which OCPP the connection speaks: every version the station speaks has COSE signatures.</param>
        /// <param name="Text">What stands under <see cref="SignatureFormatsKey"/>.</param>
        /// <param name="Said">Whether anything was said: a change that says nothing keeps what there is.</param>
        /// <param name="Formats">The signatures, or null for what the policy says.</param>
        /// <param name="Error">What is wrong.</param>
        public static Boolean TryParseSignatureFormats(OCPPVersion                       OCPPVersion,
                                                       String?                           Text,
                                                       out Boolean                       Said,
                                                       out WWCPSignatureFormats?         Formats,
                                                       [NotNullWhen(false)] out String?  Error)
        {

            Said     = false;
            Formats  = null;
            Error    = null;

            var text = Text?.Trim().ToLowerInvariant();

            if (text is null || text.Length == 0)
                return true;

            switch (text)
            {

                case "jws":                      Formats = WWCPSignatureFormats.JWS;   break;
                case "cose":                     Formats = WWCPSignatureFormats.COSE;  break;
                case "both":                     Formats = WWCPSignatureFormats.Both;  break;
                case SignaturesAsThePolicySays:  Formats = null;                       break;

                default:
                    Error = $"'{Text}' names no signatures a connection writes: it is \"jws\", \"cose\", \"both\" or \"policy\".";
                    return false;

            }

            Said = true;
            return true;

        }

        /// <summary>
        /// The signatures a connection writes as it names them.
        /// </summary>
        public static String AsText(WWCPSignatureFormats? Formats)

            => Formats switch {
                   WWCPSignatureFormats.JWS   => "jws",
                   WWCPSignatureFormats.COSE  => "cose",
                   WWCPSignatureFormats.Both  => "both",
                   _                          => SignaturesAsThePolicySays
               };

        #endregion

        #region (override) ToString()

        public override String ToString()

            => $"{Description.FirstText()} ({ConnectionType} over {Protocol}, {URL})";

        #endregion

    }

}
