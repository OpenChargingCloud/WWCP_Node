/*
 * Copyright (c) 2014-2027 GraphDefined GmbH <achim.friedland@graphdefined.com>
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

using System.Net;
using System.Net.Security;
using System.Net.Sockets;
using System.Collections.Concurrent;
using System.Security.Authentication;
using System.Security.Cryptography.X509Certificates;

using Newtonsoft.Json.Linq;

using org.GraphDefined.Vanaheimr.Hermod;
using org.GraphDefined.Vanaheimr.Hermod.DNS;

using cloud.charging.open.protocols.WWCP.Node.Logins;
using cloud.charging.open.protocols.WWCP.Node.Certificates;
using cloud.charging.open.protocols.WWCP.Node.Configuration;

using HermodDNSServer = org.GraphDefined.Vanaheimr.Hermod.DNS.DNSServer;

#endregion

namespace cloud.charging.open.protocols.WWCP.Node
{

    /// <summary>
    /// DNS over TLS (RFC 7858) for the nodes below this one - a local controller's
    /// charging stations -: "dns.tls" of the configuration file (white paper "DNS
    /// Push for OCPP", section 7.5, decisions Q10 to Q12), off where it says nothing.
    /// </summary>
    /// <remarks>
    /// <para>
    /// <b>Names.</b> As "ssh.dns": this node answers no name itself, it passes every
    /// question on to its own name servers and hands back what they answer (<see
    /// cref="ForwardingDNSRequestHandler"/>), never authoritatively, the AD bit clear.
    /// </para>
    /// <para>
    /// <b>Who.</b> A client certificate names the login as at the node's WebSocket
    /// ports - by a key pin listed for a login, or by a certificate that leads to a
    /// chain a port accepts -, and its group has to give it "dns@open.charging.cloud",
    /// the right of "ssh.dns" (<see cref="WebSocketSignIns.TryNameByCertificate"/>).
    /// Where "clientCertificate" is "optional", a client without one resolves names
    /// and nothing else. A connection is asked again, as an SSH session is, whether
    /// what let it in still lets it in: every <see cref="SSHSessionRecheckEvery"/>,
    /// and at once where the logins change (<see cref="RecheckSSHSessions"/>).
    /// </para>
    /// <para>
    /// <b>Its certificate.</b> A TLS server identity of the node chosen for the
    /// listener "dns-tls", as at every handshake for HTTPS: one put in or running out
    /// is shown without a restart. Without one it is not served, and the node says
    /// why; it starts by itself once there is one.
    /// </para>
    /// </remarks>
    public partial class WWCPNode
    {

        #region Data

        /// <summary>
        /// The listener whose TLS server identity the service shows.
        /// </summary>
        public const String  DNSOverTLSListener          = "dns-tls";

        /// <summary>
        /// What DNS over TLS is called in the log and on the DNS page.
        /// </summary>
        public const String  DNSOverTLSLabel             = "DNS over TLS";

        /// <summary>
        /// The most connections the service holds at once; one more is closed at once.
        /// </summary>
        public const Int32   DNSOverTLSMaxConnections    = 1024;

        /// <summary>
        /// How long a client may take for its TLS handshake.
        /// </summary>
        public static readonly TimeSpan DNSOverTLSHandshakeTimeout = TimeSpan.FromSeconds(10);

        /// <summary>
        /// How long a client of this node may take for it: <see cref="DNSOverTLSHandshakeTimeout"/>,
        /// unless a test on a busy machine says otherwise.
        /// </summary>
        internal TimeSpan DNSOverTLSHandshakeWithin { get; set; } = DNSOverTLSHandshakeTimeout;

        private readonly SemaphoreSlim                                    dnsOverTLSLock          = new (1, 1);
        private          DNSOverTLSConfiguration                          dnsOverTLS              = new ();
        private volatile Boolean                                          dnsOverTLSStarted;
        private          DNSOverTLSService?                               dnsOverTLSService;
        private volatile String?                                          dnsOverTLSProblem;
        private          Boolean                                          dnsOverTLSWatchesItsCertificate;
        private readonly ConcurrentDictionary<String, Func<String?>>      dnsOverTLSRechecks      = new ();
        private readonly ConcurrentDictionary<String, Func<String, String>> dnsOverTLSLetGo       = new ();
        private          HermodDNSServer?                                 dnsOverTLSNameServer;

        #endregion

        #region Properties

        /// <summary>
        /// "dns.tls" as it is in effect.
        /// </summary>
        public DNSOverTLSConfiguration  DNSOverTLS
            => dnsOverTLS;

        /// <summary>
        /// The port DNS over TLS is served on now, or null where it is not served.
        /// </summary>
        public IPPort?                  DNSOverTLSServedOn
            => dnsOverTLSService?.Port;

        /// <summary>
        /// Why DNS over TLS is not served as the file says, or null where it is.
        /// </summary>
        public String?                  DNSOverTLSProblem
            => dnsOverTLSProblem;

        /// <summary>
        /// The connections of DNS over TLS now: who - a login, or null where none was
        /// named -, from where, and since when.
        /// </summary>
        public IReadOnlyList<DNSOverTLSConnection>  DNSOverTLSConnections
            => dnsOverTLSService?.Connections ?? [];

        #endregion


        #region (private) ApplyDNSOverTLS(Configuration)

        /// <summary>
        /// Put "dns.tls" into effect, and say what changed: served anew where the
        /// node runs, otherwise at its start.
        /// </summary>
        private IReadOnlyList<String> ApplyDNSOverTLS(DNSOverTLSConfiguration? Configuration)
        {

            if (Configuration is null)
                return [];

            var before = dnsOverTLS;

            if (JToken.DeepEquals(before.ToJSON(), Configuration.ToJSON()))
                return [];

            dnsOverTLS = Configuration;

            // A certificate required now ends the connections without one at once.
            if (before.ClientCertificateInEffect != Configuration.ClientCertificateInEffect)
                RecheckDNSOverTLSConnections();

            var changed = new List<String>();

            if (Configuration.IsEnabled)
                changed.Add($"serving DNS over TLS on port {Configuration.PortInEffect}, client certificate {DNSOverTLSConfiguration.ClientCertificateName(Configuration.ClientCertificateInEffect)}");

            else if (before.IsEnabled)
                changed.Add("serving no DNS over TLS");

            // Not waited for: the section is applied under the node's reconfiguration lock.
            if (dnsOverTLSStarted)
                _ = ServeDNSOverTLSAsConfigured();

            return changed;

        }

        #endregion

        #region (private) StartDNSOverTLS() / StopDNSOverTLS()

        /// <summary>
        /// Serve DNS over TLS as "dns.tls" says, from the start of the node on. A port
        /// that is taken, or a certificate that is missing, is said and does not keep
        /// the node from starting.
        /// </summary>
        private async Task StartDNSOverTLS()
        {

            dnsOverTLSStarted = true;

            if (!dnsOverTLSWatchesItsCertificate)
            {
                dnsOverTLSWatchesItsCertificate = true;
                ListenerCertificates.OnShownChanged += (listener, before, shown) => {
                    if (shown is not null && listener == DNSOverTLSListener && dnsOverTLSStarted && dnsOverTLSService is null && dnsOverTLS.IsEnabled)
                        _ = ServeDNSOverTLSAsConfigured();
                };
            }

            await ServeDNSOverTLSAsConfigured();

        }

        /// <summary>
        /// Let go of the port of DNS over TLS and of every connection: as the node stops.
        /// </summary>
        private async Task StopDNSOverTLS()
        {

            dnsOverTLSStarted = false;

            await ServeDNSOverTLSAsConfigured();

        }

        #endregion

        #region (private) ServeDNSOverTLSAsConfigured()

        /// <summary>
        /// Make what is served match "dns.tls" and whether the node runs: another port
        /// is another service, and the one there is goes first. Another rule for client
        /// certificates is not: every handshake asks the rule as it is, and a connection
        /// without a certificate ends where one is required now.
        /// </summary>
        private async Task ServeDNSOverTLSAsConfigured()
        {

            await dnsOverTLSLock.WaitAsync();

            try
            {

                var wanted = dnsOverTLSStarted && dnsOverTLS.IsEnabled
                                 ? dnsOverTLS
                                 : null;

                if (dnsOverTLSService is DNSOverTLSService running &&
                    (wanted is null ||
                     wanted.PortInEffect != running.Port))
                {

                    dnsOverTLSService = null;

                    await running.DisposeAsync();

                    // The name server of the logins with it, and the push proxy where
                    // neither the SSH logins nor the connections over OCPP have it.
                    await namesAndTimeLock.WaitAsync();

                    try
                    {
                        await StopServingDNSPushOverTLSAsync($"{DNSOverTLSLabel} is no longer served on port {running.Port}");
                    }
                    finally
                    {
                        namesAndTimeLock.Release();
                    }

                    Log.Notice(wanted is null
                                   ? $"{DNSOverTLSLabel} is no longer served on port {running.Port}."
                                   : $"{DNSOverTLSLabel} is no longer served on port {running.Port}, and is served anew as 'dns.tls' now says.",
                               "dns", "tls");

                }

                if (wanted is null)
                {
                    dnsOverTLSProblem = null;
                    return;
                }

                if (dnsOverTLSService is not null)
                    return;

                var shown = ListenerCertificates.For(DNSOverTLSListener, $"the {DNSOverTLSLabel} service");

                if (shown.Choose() is null)
                {
                    dnsOverTLSProblem = $"{DNSOverTLSLabel} is not served: this {Kind.Name} has no TLS server identity for the listener '{DNSOverTLSListener}'. " +
                                        $"It is served as soon as there is one.";
                    Log.Warning(dnsOverTLSProblem, "dns", "tls");
                    return;
                }

                var port      = wanted.PortInEffect;
                var listeners = new List<Socket>();

                try
                {

                    var handedOver = HandedOverSocketsFor(port, SocketType.Stream, $"The {DNSOverTLSLabel} service");

                    if (handedOver.Count > 0)
                        listeners.AddRange(handedOver);

                    else
                    {

                        var address = listenAddress.ToDotNet();
                        var socket  = new Socket(address.AddressFamily, SocketType.Stream, ProtocolType.Tcp);

                        if (address.AddressFamily == AddressFamily.InterNetworkV6 && address.Equals(System.Net.IPAddress.IPv6Any))
                            socket.DualMode = true;

                        // As the other ports of a node: nobody else on the same port.
                        if (OperatingSystem.IsWindows())
                            socket.ExclusiveAddressUse = true;

                        try
                        {
                            socket.Bind(new IPEndPoint(address, port.ToUInt16()));
                            socket.Listen(512);
                        }
                        catch
                        {
                            socket.Dispose();
                            throw;
                        }

                        listeners.Add(socket);

                    }

                }
                catch (SocketException problem)
                {

                    dnsOverTLSProblem = new PortUnavailableException(port, problem, NodePort.DNSOverTLS).Message + $". {DNSOverTLSLabel} is not served (dns.tls).";

                    Log.Error(dnsOverTLSProblem, "dns", "tls");

                    return;

                }

                var server = new HermodDNSServer(
                                 new ForwardingDNSRequestHandler(() => DNSClient),
                                 new DNSServerOptions {
                                     EnableDNSPush = false
                                 }
                             );

                dnsOverTLSService  = new DNSOverTLSService(this, wanted, server, shown, listeners);
                dnsOverTLSProblem  = null;

                Log.Notice($"{DNSOverTLSLabel} is served on port {dnsOverTLSService.Port}: names passed on to the name servers of this {Kind.Name}, {DNSClient}. " +
                           (wanted.ClientCertificateInEffect == DNSOverTLSClientCertificate.Required
                                ? "Every client shows a certificate that names a login whose group gives it "
                                : "A client without a certificate resolves names; one with a certificate names a login whose group gives it ") +
                           $"{WebSocketLoginGroup.DNS}.",
                           "dns", "tls");

            }
            catch (Exception e)
            {
                dnsOverTLSProblem = $"{DNSOverTLSLabel} could not be served: {e.Message}";
                Log.Error(dnsOverTLSProblem, "dns", "tls");
            }
            finally
            {
                dnsOverTLSLock.Release();
            }

        }

        #endregion

        #region (private) WhoIsDNSOverTLSClient(Certificate, out Login, out Why)

        /// <summary>
        /// The login a client certificate names at one of the doors of this node - the
        /// WebSocket ports and their logins -, where one lets it in for names; or why
        /// none does.
        /// </summary>
        private Boolean WhoIsDNSOverTLSClient(X509Certificate2  Certificate,
                                              out String?       Login,
                                              out String?       Why)
        {

            Login = null;

            var known    = new List<String>();
            var unknown  = new List<String>();

            foreach (var door in InboundServers.Select(server => server.SignIns).Distinct())
            {

                if (door.TryNameByCertificate(Certificate, WebSocketLoginGroup.DNS, out var login, out var why, out var knows))
                {
                    Login  = login;
                    Why    = null;
                    return true;
                }

                (knows ? known : unknown).Add(why);

            }

            Why = known.Count   > 0 ? String.Join("; ", known.Distinct())
                : unknown.Count > 0 ? String.Join("; ", unknown.Distinct())
                : $"this {Kind.Name} has no logins a certificate could name";

            return false;

        }

        #endregion

        #region (private) RecheckDNSOverTLSConnections()

        /// <summary>
        /// Ask every connection of DNS over TLS at once whether it may go on: how many
        /// were ended.
        /// </summary>
        private Int32 RecheckDNSOverTLSConnections()
        {

            var ended = 0;

            foreach (var recheck in dnsOverTLSRechecks.Values.ToArray())
                if (recheck() is not null)
                    ended++;

            return ended;

        }

        #endregion

        #region (private) NameServerForDNSOverTLSAsync(Asking)

        /// <summary>
        /// The name server of the connections whose certificate named a login: DNS Push
        /// as "dns.push" says, with the one push proxy that the SSH logins and the
        /// connections over OCPP share. Made with the first such connection, and anew
        /// with the first after "dns.push" changed. A connection without a certificate
        /// never has it: its SUBSCRIBE is answered DSOTYPENI (decision Q11). Null where
        /// the service that asks is stopping.
        /// </summary>
        private async Task<HermodDNSServer?> NameServerForDNSOverTLSAsync(DNSOverTLSService Asking)
        {

            await namesAndTimeLock.WaitAsync().ConfigureAwait(false);

            try
            {

                if (Asking.IsStopping)
                    return null;

                if (dnsOverTLSNameServer is HermodDNSServer known)
                    return known;

                var server = new HermodDNSServer(
                                 new ForwardingDNSRequestHandler(() => DNSClient),
                                 await WithoutOwnSubscriptionWatcherAsync(DNSPushServerOptions).ConfigureAwait(false)
                             );

                TellOfDNSPush(server);

                dnsOverTLSNameServer = server;

                Log.Notice(server.Options.EnableDNSPush
                               ? $"The logins of {DNSOverTLSLabel} may subscribe to names (DNS Push), at most {server.Options.DNSPushMaxSubscriptionsPerClient} per login, " +
                                 (dnsPushProxy is null
                                      ? "but nothing is pushed: this service has no zone of its own (dns.push.upstream: none)."
                                      : $"watched upwards once for them and the other logins ({DNSPushConfiguration.UpstreamName(dnsPush.UpstreamInEffect)}).")
                               : $"The logins of {DNSOverTLSLabel} subscribe to nothing: 'dns.push.enabled' is off.",
                           "dns", "tls", "push");

                return server;

            }
            finally
            {
                namesAndTimeLock.Release();
            }

        }

        #endregion

        #region (private) StopServingDNSPushOverTLSAsync(Why)

        /// <summary>
        /// Let go of the name server of the logins of DNS over TLS: their DSO sessions
        /// are told to go with a Retry Delay, and their connections end - those that
        /// only ask as well, which would otherwise keep a name server that knows
        /// "dns.push" as it was. They connect again and find it as it is now. The push
        /// proxy goes with it where the SSH logins and the connections over OCPP have
        /// no name server. Under the lock of the names of the SSH logins.
        /// </summary>
        private async Task StopServingDNSPushOverTLSAsync(String Why)
        {

            var server = dnsOverTLSNameServer;

            dnsOverTLSNameServer = null;

            if (server is not null)
            {
                try
                {
                    await server.EndDSOSessionsAsync().ConfigureAwait(false);
                }
                catch (Exception e)
                {
                    Log.Warning($"The DSO sessions of {DNSOverTLSLabel} could not all be ended: {e.Message}", "dns", "tls", "push");
                }
            }

            foreach (var letGo in dnsOverTLSLetGo.Values.ToArray())
                letGo(Why);

            if (server is not null && loginNameServer is null && ocppPushNameServer is null)
                await StopDNSPushUpstream().ConfigureAwait(false);

        }

        #endregion

        #region (private) DNSOverTLSJSON()

        /// <summary>
        /// DNS over TLS as the DNS page shows it: what is served, on which port, with
        /// which certificate, and who is connected.
        /// </summary>
        private JObject DNSOverTLSJSON()
        {

            var service  = dnsOverTLSService;
            var shown    = ListenerCertificates.Listeners.Contains(DNSOverTLSListener)
                               ? ListenerCertificates.For(DNSOverTLSListener).Entry
                               : null;

            return new JObject(
                       new JProperty("enabled",            dnsOverTLS.IsEnabled),
                       new JProperty("served",             service is not null),
                       new JProperty("port",               (service?.Port ?? dnsOverTLS.PortInEffect).ToUInt16()),
                       new JProperty("clientCertificate",  DNSOverTLSConfiguration.ClientCertificateName(dnsOverTLS.ClientCertificateInEffect)),
                       new JProperty("listener",           DNSOverTLSListener),
                       new JProperty("certificate",        shown?.Id),
                       new JProperty("channel",            WebSocketLoginGroup.DNS),
                       new JProperty("upstream",           DNSClient.ToString()),
                       new JProperty("problem",            dnsOverTLSProblem),
                       // What a login may do with it: subscribe, where "dns.push" is on.
                       new JProperty("push",               dnsPush.IsEnabled),
                       new JProperty("connections",        new JArray(DNSOverTLSConnections.Select(connection => new JObject(
                                                                          new JProperty("login",          connection.Login),
                                                                          new JProperty("from",           connection.From.ToString()),
                                                                          new JProperty("since",          connection.Since.ToString("o")),
                                                                          // Those of its login over DNS over TLS, on all its connections.
                                                                          new JProperty("subscriptions",  connection.Login is String login
                                                                                                              ? dnsOverTLSNameServer?.DNSPushSubscriptionsOf(login) ?? 0
                                                                                                              : 0)
                                                                      ))))
                   );

        }

        #endregion


        #region (class) DNSOverTLSService

        /// <summary>
        /// The listening sockets of DNS over TLS, and its connections: made with what
        /// "dns.tls" said, and done with when it says something else.
        /// </summary>
        private sealed class DNSOverTLSService : IAsyncDisposable
        {

            #region Data

            private readonly WWCPNode                                         node;
            private readonly HermodDNSServer                                  withoutPush;
            private readonly ListenerCertificate                              shown;
            private readonly IReadOnlyList<Socket>                            listeners;
            private readonly CancellationTokenSource                          stopping     = new ();
            private readonly ConcurrentDictionary<String, DNSOverTLSConnection> connections = new ();
            private readonly List<Task>                                       accepting    = [];
            private          (ServerCertificateChain Chain, SslStreamCertificateContext Context)? context;
            private          Int32                                            count;

            #endregion

            #region Properties

            public DNSOverTLSConfiguration             Configuration  { get; }

            public IPPort                              Port           { get; }

            public IReadOnlyList<DNSOverTLSConnection>  Connections
                => [.. connections.Values.OrderBy(connection => connection.Since)];

            public Boolean                             IsStopping
                => stopping.IsCancellationRequested;

            #endregion

            #region Constructor(s)

            public DNSOverTLSService(WWCPNode                 Node,
                                     DNSOverTLSConfiguration  Configuration,
                                     HermodDNSServer          Server,
                                     ListenerCertificate      Shown,
                                     IReadOnlyList<Socket>    Listeners)
            {

                this.node           = Node;
                this.withoutPush    = Server;
                this.shown          = Shown;
                this.listeners      = Listeners;
                this.Configuration  = Configuration;
                this.Port           = IPPort.Parse((UInt16) ((IPEndPoint) Listeners[0].LocalEndPoint!).Port);

                foreach (var listener in Listeners)
                    accepting.Add(Task.Run(() => AcceptAsync(listener)));

            }

            #endregion


            #region (private) AcceptAsync(Listener)

            private async Task AcceptAsync(Socket Listener)
            {
                while (!stopping.IsCancellationRequested)
                {

                    Socket accepted;

                    try
                    {
                        accepted = await Listener.AcceptAsync(stopping.Token);
                    }
                    catch (Exception) when (stopping.IsCancellationRequested)
                    {
                        return;
                    }
                    catch (ObjectDisposedException)
                    {
                        return;
                    }
                    catch (SocketException problem)
                    {
                        node.Log.Warning($"{DNSOverTLSLabel}: a connection could not be accepted on port {Port}: {problem.SocketErrorCode}.", "dns", "tls");
                        continue;
                    }

                    if (Interlocked.Increment(ref count) > DNSOverTLSMaxConnections)
                    {
                        Interlocked.Decrement(ref count);
                        accepted.Dispose();
                        continue;
                    }

                    _ = Task.Run(async () => {
                        try
                        {
                            await ServeAsync(accepted);
                        }
                        finally
                        {
                            Interlocked.Decrement(ref count);
                        }
                    });

                }
            }

            #endregion

            #region (private) ServeAsync(Accepted)

            private async Task ServeAsync(Socket Accepted)
            {

                var id      = Guid.NewGuid().ToString("N");
                var remote  = Unmapped(Accepted.RemoteEndPoint) is IPEndPoint remoteEndPoint ? IPSocket.FromIPEndPoint(remoteEndPoint) : IPSocket.Parse("0.0.0.0:0");
                var local   = Unmapped(Accepted.LocalEndPoint)  is IPEndPoint localEndPoint  ? IPSocket.FromIPEndPoint(localEndPoint)  : IPSocket.Parse("0.0.0.0:0");
                var from    = remote.ToString();

                using var asked = CancellationTokenSource.CreateLinkedTokenSource(stopping.Token);

                String? signedOut = null;

                await using var stream = new NetworkStream(Accepted, ownsSocket: true);
                await using var tls    = new SslStream(stream,
                                                       leaveInnerStreamOpen: false,
                                                       // Every certificate through: whom it names is decided after the
                                                       // handshake, by the doors of the node - and a client without one
                                                       // where "optional" lets it in.
                                                       (_, certificate, _, _) => certificate is not null ||
                                                                                  node.dnsOverTLS.ClientCertificateInEffect == DNSOverTLSClientCertificate.Optional);

                #region The handshake

                try
                {

                    if (shown.Current is not ServerCertificateChain chain || ContextFor(chain) is not SslStreamCertificateContext certificateContext)
                        return;

                    using var handshake = CancellationTokenSource.CreateLinkedTokenSource(asked.Token);
                    handshake.CancelAfter(node.DNSOverTLSHandshakeWithin);

                    await tls.AuthenticateAsServerAsync(new SslServerAuthenticationOptions {
                                                            ServerCertificateContext        = certificateContext,
                                                            // Asked of every client: "optional" lets one in without.
                                                            ClientCertificateRequired       = true,
                                                            EnabledSslProtocols             = SslProtocols.Tls13 | SslProtocols.Tls12,
                                                            CertificateRevocationCheckMode  = X509RevocationMode.NoCheck,
                                                            EncryptionPolicy                = EncryptionPolicy.RequireEncryption
                                                        },
                                                        handshake.Token);

                }
                catch (Exception problem) when (!stopping.IsCancellationRequested)
                {
                    node.Log.Debug($"{DNSOverTLSLabel}: the TLS handshake of {from} failed: {problem.Message}", "dns", "tls");
                    return;
                }
                catch (Exception)
                {
                    return;
                }

                #endregion

                #region Who it is

                // Not disposed of as the connection ends: a recheck goes through the
                // connections as they were when it began, and may ask this one just then.
                // It found the certificate gone, and what had asked for the recheck - a key
                // pin put in by hand - ended in that exception. Its finalizer lets it go.
                var certificate = tls.RemoteCertificate is X509Certificate shownByClient
                                      ? new X509Certificate2(shownByClient)
                                      : null;

                String? login = null;

                if (certificate is not null)
                {
                    if (!node.WhoIsDNSOverTLSClient(certificate, out login, out var why))
                    {
                        node.Log.Warning($"{DNSOverTLSLabel}: {from} was turned away: {why}.", "dns", "tls", "security");
                        // Never listed, so nobody asks it again: let go of at once.
                        certificate.Dispose();
                        return;
                    }
                }

                else if (node.dnsOverTLS.ClientCertificateInEffect == DNSOverTLSClientCertificate.Required)
                    return;

                #endregion

                var who    = login is not null ? $"'{login}'" : "a client without a certificate";
                var since  = node.TimeProvider.GetUtcNow();

                // Asked again, as an SSH session is: a login taken away, switched off or
                // given another group, or a pin or chain no longer accepted, ends it.
                String? Recheck()
                {

                    if (Volatile.Read(ref signedOut) is String already)
                        return already;

                    String? why;

                    if (certificate is null)
                    {

                        if (node.dnsOverTLS.ClientCertificateInEffect != DNSOverTLSClientCertificate.Required)
                            return null;

                        why = "a client certificate is required now";

                    }

                    else if (!node.WhoIsDNSOverTLSClient(certificate, out var now, out why))
                    { }

                    else if (now != login)
                        why = $"its certificate names '{now}' now";

                    else
                        return null;

                    return LetGo(why ?? "it is no longer let in");

                }

                String LetGo(String Why)
                {

                    if (Interlocked.CompareExchange(ref signedOut, Why, null) is null)
                    {
                        try
                        {
                            asked.Cancel();
                        }
                        catch (ObjectDisposedException)
                        { }
                    }

                    return Volatile.Read(ref signedOut)!;

                }

                connections[id]               = new DNSOverTLSConnection(login, remote, since);
                node.dnsOverTLSRechecks[id]   = Recheck;

                // Before its name server is asked for: one made anew meanwhile lets it go.
                if (login is not null)
                    node.dnsOverTLSLetGo[id]  = LetGo;

                if (login is not null)
                    node.Log.Info($"{DNSOverTLSLabel}: {who} connected from {from}.", "dns", "tls");

                var watch = node.TimeProvider.CreateTimer(_ => Recheck(), null, node.SSHSessionRecheckEvery, node.SSHSessionRecheckEvery);

                try
                {

                    // DNS Push only on a session whose certificate named a login: one
                    // without is answered by a name server that knows no DNS Push.
                    var serving = login is not null
                                      ? await node.NameServerForDNSOverTLSAsync(this)
                                      : withoutPush;

                    if (serving is not null)
                        await serving.ServeFramedStreamAsync(tls,
                                                             local,
                                                             remote,
                                                             "TLS",
                                                             ClientIdentity:     login,
                                                             Secure:             login is not null,
                                                             CancellationToken:  asked.Token);

                }
                catch (Exception) when (asked.IsCancellationRequested)
                { }
                catch (Exception problem)
                {
                    node.Log.Debug($"{DNSOverTLSLabel}: the connection of {who} from {from} ended: {problem.Message}", "dns", "tls");
                }
                finally
                {

                    await watch.DisposeAsync();

                    node.dnsOverTLSRechecks.TryRemove(id, out _);
                    node.dnsOverTLSLetGo.   TryRemove(id, out _);
                    connections.            TryRemove(id, out _);

                    if (Volatile.Read(ref signedOut) is String why)
                        node.Log.Notice($"{DNSOverTLSLabel}: {who} from {from} was let go of: {why}.", "dns", "tls", "security");

                }

            }

            #endregion

            #region (private) ContextFor(Chain)

            /// <summary>
            /// What a handshake shows for the given chain, made once per chain: a
            /// certificate put in or running out is shown from the next handshake on.
            /// </summary>
            private SslStreamCertificateContext? ContextFor(ServerCertificateChain Chain)
            {

                if (context is { } known && ReferenceEquals(known.Chain, Chain))
                    return known.Context;

                if (!Chain.TryCreateContext(out var made, out var why))
                {
                    node.Log.Error($"{DNSOverTLSLabel}: the certificate of the listener '{DNSOverTLSListener}' cannot be served: {why}", "dns", "tls");
                    return null;
                }

                context = (Chain, made);

                return made;

            }

            #endregion

            #region (private static) Unmapped(EndPoint)

            private static IPEndPoint? Unmapped(EndPoint? EndPoint)

                => EndPoint is IPEndPoint ip && ip.Address.IsIPv4MappedToIPv6
                       ? new IPEndPoint(ip.Address.MapToIPv4(), ip.Port)
                       : EndPoint as IPEndPoint;

            #endregion


            #region DisposeAsync()

            /// <summary>
            /// Close the listening sockets - those systemd handed over as well, which the
            /// next start does not get back - and end every connection.
            /// </summary>
            public async ValueTask DisposeAsync()
            {

                stopping.Cancel();

                foreach (var listener in listeners)
                {
                    try { listener.Dispose(); } catch (Exception) { }
                }

                try
                {
                    await Task.WhenAll(accepting).WaitAsync(TimeSpan.FromSeconds(5));
                }
                catch (Exception)
                { }

                var deadline = DateTimeOffset.UtcNow + TimeSpan.FromSeconds(5);

                while (!connections.IsEmpty && DateTimeOffset.UtcNow < deadline)
                    await Task.Delay(TimeSpan.FromMilliseconds(20));


            }

            #endregion

        }

        #endregion

    }


    /// <summary>
    /// A connection of DNS over TLS: who - the login its certificate named, or null
    /// where it showed none -, from where, and since when.
    /// </summary>
    /// <param name="Login">The login, or null.</param>
    /// <param name="From">Where it connected from.</param>
    /// <param name="Since">When it was let in.</param>
    public sealed record DNSOverTLSConnection(String?         Login,
                                             IPSocket        From,
                                             DateTimeOffset  Since);

}
