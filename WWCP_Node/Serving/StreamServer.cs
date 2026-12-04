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

using System.Threading.Channels;
using System.Collections.Concurrent;

using org.GraphDefined.Vanaheimr.Illias;
using org.GraphDefined.Vanaheimr.Hermod;
using org.GraphDefined.Vanaheimr.Hermod.HTTP;
using org.GraphDefined.Vanaheimr.Hermod.SSH;
using org.GraphDefined.Vanaheimr.Hermod.WebSocket;

using cloud.charging.open.protocols.WWCP.Node.Streams;
using cloud.charging.open.protocols.WWCP.Node.Connections;
using cloud.charging.open.protocols.WWCP.Node.SecureShell;

#endregion

namespace cloud.charging.open.protocols.WWCP.Node.Serving
{

    /// <summary>
    /// One connection of a stream server: what came in, under which login,
    /// and the stream of bytes it speaks over - served until it ends.
    /// </summary>
    /// <param name="Connection">The connection of the node's store it came in as.</param>
    /// <param name="Login">The login it signed in with.</param>
    /// <param name="Stream">What it speaks over: the binary messages of its WebSocket - or its text messages, a line each -, or its SSH channel.</param>
    /// <param name="Peer">Where it came from.</param>
    /// <param name="Transport">How it came: "WebSocket", "WebSocket TLS" or "SSH".</param>
    public sealed record StreamConnection(ConnectionEntry  Connection,
                                          User_Id          Login,
                                          Stream           Stream,
                                          String           Peer,
                                          String           Transport);


    /// <summary>
    /// One connection of a stream server that speaks whole messages over its
    /// WebSocket: what came in, under which login, and the channel of its text
    /// messages - served until it ends.
    /// </summary>
    /// <param name="Connection">The connection of the node's store it came in as.</param>
    /// <param name="Login">The login it signed in with.</param>
    /// <param name="Channel">Its text messages, each whole, in the order they came - and what is sent back.</param>
    /// <param name="Peer">Where it came from.</param>
    /// <param name="Transport">How it came: "WebSocket" or "WebSocket TLS".</param>
    public sealed record MessageConnection(ConnectionEntry     Connection,
                                           User_Id             Login,
                                           TextMessageChannel  Channel,
                                           String              Peer,
                                           String              Transport);


    /// <summary>
    /// One session of the SSH subsystem of a stream server whose protocol
    /// frames its SSH channel itself: what came in, under which login, and the
    /// context of the subsystem - handed on once the node has let it in.
    /// </summary>
    /// <param name="Connection">The connection of the node's store it came in as.</param>
    /// <param name="Login">The login it signed in with.</param>
    /// <param name="Context">The session of the subsystem, its channel included.</param>
    /// <param name="Peer">Where it came from.</param>
    public sealed record SshConnection(ConnectionEntry      Connection,
                                       User_Id              Login,
                                       SshSubsystemContext  Context,
                                       String               Peer);


    /// <summary>
    /// The text messages of one WebSocket of a protocol of whole messages:
    /// what came, each whole and in order, and what is sent back.
    /// </summary>
    public sealed class TextMessageChannel
    {

        private readonly Channel<String>                                 received  = Channel.CreateUnbounded<String>(new UnboundedChannelOptions { SingleReader = true });
        private readonly Func<String, CancellationToken, Task<Boolean>>  send;
        private readonly Func<String, Task>                              close;

        /// <summary>
        /// The text messages that came, each whole, in the order they came;
        /// completed once the WebSocket ended.
        /// </summary>
        public ChannelReader<String> Received
            => received.Reader;

        internal TextMessageChannel(Func<String, CancellationToken, Task<Boolean>>  Send,
                                    Func<String, Task>                              Close)
        {
            send   = Send;
            close  = Close;
        }

        /// <summary>
        /// Send the given text message: true where it was sent.
        /// </summary>
        /// <param name="Text">The text message.</param>
        /// <param name="CancellationToken">An optional token to cancel the sending.</param>
        public Task<Boolean> Send(String Text, CancellationToken CancellationToken = default)
            => send(Text, CancellationToken);

        /// <summary>
        /// Close the WebSocket, saying why.
        /// </summary>
        /// <param name="Reason">Why, as the close frame says it.</param>
        public Task Close(String Reason)
            => close(Reason);

        internal void Deliver(String Text)
            => received.Writer.TryWrite(Text);

        internal void Complete()
            => received.Writer.TryComplete();

    }


    /// <summary>
    /// What a protocol that goes as a stream of bytes - or as whole messages -
    /// says of the stream server of a node that speaks it - Modbus, say, whose
    /// frames go over a WebSocket or an SSH channel as they go over Modbus/TCP:
    /// its subprotocol, its SSH subsystem, and what serves a connection.
    /// </summary>
    /// <remarks>
    /// A protocol of whole messages - OpenADR's messages - gives
    /// <paramref name="ServeMessages"/> instead of <paramref name="Serve"/>: each
    /// text message of its WebSockets is handed on whole. Over SSH it frames
    /// its channel itself where it gives <paramref name="ServeOverSSH"/>, called
    /// once the node has let the session in; without it, its SSH channel is the
    /// stream <paramref name="Serve"/> is handed, and with neither it is served
    /// over no SSH.
    /// </remarks>
    /// <param name="Name">What the protocol is called where something is said of it: "Modbus".</param>
    /// <param name="Version">The protocol and version a connection of it is written down with: <see cref="ProtocolVersion.Modbus"/>.</param>
    /// <param name="Subprotocols">The subprotocols of its WebSockets.</param>
    /// <param name="SshSubsystem">The SSH subsystem it goes over.</param>
    /// <param name="Serve">Serve one connection as a stream until it ends - or the token says it is let go of, or the server stops; null for a protocol of whole messages.</param>
    /// <param name="TextLines">Whether the stream of a WebSocket is one of lines, each a text message - the messages of a PKI - rather than of bytes in binary messages.</param>
    /// <param name="ServeMessages">Serve one WebSocket of whole text messages until its channel is completed - or the token says it is let go of, or the server stops; null for a protocol of a stream.</param>
    /// <param name="ServeOverSSH">Serve one session of the SSH subsystem, framed by the protocol itself, until it ends or the token says so; null where the SSH channel is a stream.</param>
    public sealed record StreamServerProtocol(String                                              Name,
                                              ProtocolVersion                                     Version,
                                              IReadOnlyList<String>                               Subprotocols,
                                              String                                              SshSubsystem,
                                              Func<StreamConnection,  CancellationToken, Task>?   Serve,
                                              Boolean                                             TextLines      = false,
                                              Func<MessageConnection, CancellationToken, Task>?   ServeMessages  = null,
                                              Func<SshConnection,     CancellationToken, Task>?   ServeOverSSH   = null);


    /// <summary>
    /// A WebSocket server of a node - and the SSH subsystem beside it - over
    /// which whoever is written down as a connection of a protocol speaks it as
    /// a stream of bytes: the kind of node is handed each connection as it
    /// is, and does not care over which transport it came.
    /// </summary>
    /// <remarks>
    /// <para>
    /// What every server others connect to has - who is written down, who
    /// signs in, the port and the SSH subsystem - is its <see cref="InboundServer"/>.
    /// What is its own: one WebSocket server whose binary messages are the
    /// stream (<see cref="StreamWebSocketServer"/>), the SSH channel as a
    /// stream, and the state of each connection - connected while it is in,
    /// waited for, or why nothing can come, as the connections page says it.
    /// </para>
    /// <para>
    /// The node makes no connections of the protocol by itself.
    /// Made by <see cref="WWCPNode.AddStreamServer"/>.
    /// </para>
    /// </remarks>
    public sealed class StreamServer : InboundServer
    {

        #region Data

        /// <summary>
        /// How many times each connection of the store is in now, by its id.
        /// </summary>
        private readonly ConcurrentDictionary<String, Int32>  in_      = new ();

        /// <summary>
        /// What is served now, each as it came in: to be let go of where it may
        /// no longer be (<see cref="LetGoOfWhatIsNoLongerLetIn"/>).
        /// </summary>
        private readonly ConcurrentDictionary<Object, Served>  served  = new ();

        private sealed record Served(ConnectionEntry          Entry,
                                     User_Id                  Login,
                                     Boolean                  OverSSH,
                                     Action                   Close,
                                     CancellationTokenSource  LetGo);

        /// <summary>
        /// The channels of the WebSockets of whole messages, by their connection.
        /// </summary>
        private readonly ConcurrentDictionary<WebSocketServerConnection, TextMessageChannel>  channels  = new ();

        private          CancellationTokenSource              stopping = new ();

        #endregion

        #region Properties

        /// <summary>
        /// The protocol it speaks.
        /// </summary>
        public StreamServerProtocol   Protocol    { get; }

        /// <summary>
        /// The WebSocket server of the port.
        /// </summary>
        public StreamWebSocketServer  Server      { get; }

        /// <summary>
        /// The logins in now, over a WebSocket or over SSH: who is served, until
        /// it is let go of - also while its connection, taken away, waits for
        /// that, as the change is followed only after the store's lock.
        /// </summary>
        public IReadOnlyList<String>  LoginsIn
            => [.. served.Values.
                        Select  (inNow => inNow.Login.ToString()).
                        Distinct(StringComparer.Ordinal).
                        Order   (StringComparer.Ordinal)];

        /// <inheritdoc/>
        protected override IEnumerable<String> InNow
            => LoginsIn;

        /// <inheritdoc/>
        protected override IReadOnlyList<WebSocketServer> WebSocketServers
            => [ Server ];

        /// <summary>
        /// The one version it serves: its binding, where its protocol has more
        /// than one.
        /// </summary>
        public override IReadOnlyList<ProtocolVersion> Versions
            => [ Protocol.Version ];

        #endregion

        #region Constructor(s)

        /// <summary>
        /// The stream server of the given protocol of the given node: its logins
        /// and accepted chains read, its WebSocket server made, and nothing
        /// listening yet.
        /// </summary>
        /// <param name="Node">The node it is a server of; it has its connection store already.</param>
        /// <param name="Protocol">The protocol it speaks.</param>
        /// <param name="Setup">What it is made with beside its protocol.</param>
        /// <param name="Host">The server on whose port it is hosted - handed its WebSockets by the host's listener by the subprotocol a client asks for -, or null for a port of its own.</param>
        internal StreamServer(WWCPNode              Node,
                              StreamServerProtocol  Protocol,
                              MessageServerSetup    Setup,
                              InboundServer?        Host   = null)

            : base(Node,
                   Protocol.Name,
                   Protocol.Version.Use,
                   Protocol.SshSubsystem,
                   Setup,
                   Host: Host)

        {

            if ((Protocol.Serve is null) == (Protocol.ServeMessages is null))
                throw new ArgumentException($"The stream server of {Protocol.Name} serves a stream or whole messages, one of the two.", nameof(Protocol));

            this.Protocol = Protocol;

            var ofMessages = Protocol.ServeMessages is not null;

            Server = new StreamWebSocketServer(
                         Settings.Address,
                         Settings.TCPPort ?? Setup.DefaultTCPPort,
                         ofMessages ? [] : Protocol.Subprotocols,
                         $"OpenChargingCloud {Node.Kind.Product} v{Node.Version}",
                         I18NString.Create($"The {Setup.LoginNoun}s of {Protocol.Name} of this {Node.NodeNoun}"),
                         null,
                         SignIns.ValidateCertificate,
                         true,
                         Settings.CheckCertificateRevocation,
                         TextLines:            Protocol.TextLines,
                         MessageSubprotocols:  ofMessages ? Protocol.Subprotocols : null
                     );

            // A UDP port is opened by nobody who did not ask for it.
            Server.AcceptHTTP3 = false;

            Server.OnValidateWebSocketConnection += SignIns.Validate;
            Server.OnValidateWebSocketConnection += RefuseOtherSubprotocols;
            SignIns.ApplyLogins(Server);

            Server.OnStreamConnection       += (connection, stream) => _ = ServeOverWebSocket(connection, stream);
            Server.OnMessageConnection      += ServeMessagesOverWebSocket;
            Server.OnMessageConnectionEnded += connection => {
                                                   if (channels.TryRemove(connection, out var channel))
                                                       channel.Complete();
                                               };
            Server.OnTextMessageOf           = (connection, text) => {
                                                   if (channels.TryGetValue(connection, out var channel))
                                                       channel.Deliver(text);
                                                   return Task.CompletedTask;
                                               };

            // Hosted, it does not listen: the host's listener hands it the
            // WebSockets of its subprotocols - and the listener of the host's
            // networking nodes after they are replaced (RouteOnto).
            Host?.Listener?.RouteBySubprotocol(Server);

            Node.Connections.OnConnectionsChanged += SayWhoIsWaitedFor;

            SayWhatItWillDo(Protocol.Subprotocols);

        }

        #endregion


        #region (protected) What the stream does

        /// <inheritdoc/>
        protected override ConnectionEntry? InboundConnectionOf(AWebSocketEndpoint  Server,
                                                                String              Name)

            => node.InboundConnectionOfMessageServer(Protocol.Version, Name);

        /// <inheritdoc/>
        protected override SSHSubsystem? SubsystemOverSSH()

            => Protocol.ServeOverSSH is null && Protocol.Serve is null
                   ? null
                   : new (Protocol.SshSubsystem,
                          Protocol.Name,
                          ServeOverSSH);

        /// <inheritdoc/>
        protected override void Listening()
        {
            if (stopping.IsCancellationRequested)
                stopping = new CancellationTokenSource();
        }

        /// <inheritdoc/>
        protected override void Started()
            => SayWhoIsWaitedFor();

        /// <inheritdoc/>
        protected override void Stopping(String Why)
            => stopping.Cancel();

        /// <inheritdoc/>
        protected override void LoginsChanged()
            => SayWhoIsWaitedFor();

        #endregion

        #region (private) RefuseOtherSubprotocols(Timestamp, Server, Connection, EventTrackingId, CancellationToken)

        /// <summary>
        /// A WebSocket that asks for none of the subprotocols of the protocol is
        /// refused: whatever else it speaks, it would be handed a stream of the
        /// protocol it did not ask for.
        /// </summary>
        private Task<HTTPResponse?> RefuseOtherSubprotocols(DateTimeOffset             Timestamp,
                                                            AWebSocketEndpoint         Server,
                                                            WebSocketServerConnection  Connection,
                                                            EventTracking_Id           EventTrackingId,
                                                            CancellationToken          CancellationToken)
        {

            if (Connection.HTTPRequest is not HTTPRequest request ||
                request.SecWebSocketProtocol.Any(Protocol.Subprotocols.Contains))
                return Task.FromResult<HTTPResponse?>(null);

            node.Log.Info($"A WebSocket from {Connection.RemoteSocket} asked the WebSocket port of {Protocol.Name} for " +
                          $"{(request.SecWebSocketProtocol.Any() ? String.Join(", ", request.SecWebSocketProtocol) : "no subprotocol")}, " +
                          $"not for {String.Join(", ", Protocol.Subprotocols)}, and is refused.",
                          [.. Setup.LogTags, "auth"]);

            return Task.FromResult<HTTPResponse?>(
                       new HTTPResponse.Builder(request) {
                           HTTPStatusCode  = HTTPStatusCode.BadRequest,
                           Server          = Server.HTTPServiceName,
                           Connection      = org.GraphDefined.Vanaheimr.Hermod.HTTP.ConnectionType.Close
                       }.AsImmutable
                   );

        }

        #endregion

        #region (private) ServeOverSSH(Context, CancellationToken)

        /// <summary>
        /// One session of the subsystem: let in where its login is written down
        /// as a connection over SSH, and served until it ends.
        /// </summary>
        private async ValueTask ServeOverSSH(SshSubsystemContext  Context,
                                             CancellationToken    CancellationToken)
        {

            var login  = Context.Session.Username;
            var peer   = Context.Session.Peer?.ToString() ?? "somewhere";

            if (node.InboundConnectionOfMessageServer(Protocol.Version, login.ToString()) is not ConnectionEntry entry)
            {
                node.Log.Warning($"'{login}' asked for {Protocol.Name} over SSH from {peer}, and is no {Setup.LoginNoun} of this {node.NodeNoun}: " +
                                  "no connection is written down that comes under that name.",
                                 [.. Setup.LogTags, "ssh", "auth"]);
                return;
            }

            if (!entry.IsSSH)
            {
                node.Log.Warning($"'{login}' connects over a WebSocket, and came over SSH from {peer}.", [.. Setup.LogTags, "ssh", "auth"]);
                return;
            }

            if (!entry.AutoConnect)
            {
                node.Log.Warning($"'{login}' is the name '{entry.Description.FirstText()}' comes under, a connection that is switched off.", [.. Setup.LogTags, "ssh", "auth"]);
                return;
            }

            using var both = CancellationTokenSource.CreateLinkedTokenSource(CancellationToken, stopping.Token);

            // Framed by the protocol itself - HELLO and WELCOME, say -, once
            // the node has let it in.
            if (Protocol.ServeOverSSH is Func<SshConnection, CancellationToken, Task> serveOverSSH)
            {
                await Serve(entry, login, peer, "SSH",
                            token => serveOverSSH(new SshConnection(entry, login, Context, peer), token),
                            () => _ = Context.Channel.CloseAsync().AsTask(),
                            both.Token);
                return;
            }

            var stream = Context.Channel.AsStream();

            await Serve(entry, login, peer, "SSH",
                        token => Protocol.Serve!(new StreamConnection(entry, login, stream, peer, "SSH"), token),
                        stream.Dispose,
                        both.Token);

        }

        #endregion

        #region (private) ServeOverWebSocket(Connection, Stream)

        /// <summary>
        /// One WebSocket, let in by the door as the connection it came under:
        /// served until it ends.
        /// </summary>
        private async Task ServeOverWebSocket(WebSocketServerConnection  Connection,
                                              WebSocketMessageStream     Stream)
        {

            var peer = Connection.RemoteSocket.ToString();

            if (Connection.TryGetCustomData(WWCPNode.InboundConnectionKey) is not String id ||
                node.Connections.Connections.FirstOrDefault(entry => entry.Id == id) is not ConnectionEntry entry ||
                entry.InboundName is not String name)
            {
                // The door lets in nothing else; should it ever, nothing is served.
                node.Log.Warning($"A WebSocket of {Protocol.Name} from {peer} came in as no {Setup.LoginNoun} of this {node.NodeNoun}, and is closed.",
                                 [.. Setup.LogTags, "auth"]);
                Stream.Dispose();
                return;
            }

            var login      = User_Id.Parse(name);
            var transport  = TLS ? "WebSocket TLS" : "WebSocket";

            await Serve(entry, login, peer, transport,
                        token => Protocol.Serve!(new StreamConnection(entry, login, Stream, peer, transport), token),
                        Stream.Dispose,
                        stopping.Token);

        }

        #endregion

        #region (private) ServeMessagesOverWebSocket(Connection)

        /// <summary>
        /// One WebSocket of whole messages, let in by the door as the connection
        /// it came under: its channel made at once - before its first message
        /// can come -, and served until it ends.
        /// </summary>
        private void ServeMessagesOverWebSocket(WebSocketServerConnection Connection)
        {

            var peer = Connection.RemoteSocket.ToString();

            if (Protocol.ServeMessages is not Func<MessageConnection, CancellationToken, Task> serveMessages ||
                Connection.TryGetCustomData(WWCPNode.InboundConnectionKey) is not String id ||
                node.Connections.Connections.FirstOrDefault(entry => entry.Id == id) is not ConnectionEntry entry ||
                entry.InboundName is not String name)
            {
                // The door lets in nothing else; should it ever, nothing is served.
                node.Log.Warning($"A WebSocket of {Protocol.Name} from {peer} came in as no {Setup.LoginNoun} of this {node.NodeNoun}, and is closed.",
                                 [.. Setup.LogTags, "auth"]);
                _ = Connection.Close(WebSocketFrame.ClosingStatusCode.PolicyViolation, "No connection of this node");
                return;
            }

            var channel = new TextMessageChannel(
                              async (text, cancellationToken) => await Server.SendTextMessage(Connection, text, CancellationToken: cancellationToken) == SentStatus.Success,
                              reason => Connection.Close(WebSocketFrame.ClosingStatusCode.NormalClosure, reason)
                          );

            channels[Connection] = channel;

            var login      = User_Id.Parse(name);
            var transport  = TLS ? "WebSocket TLS" : "WebSocket";

            _ = Serve(entry, login, peer, transport,
                      token => serveMessages(new MessageConnection(entry, login, channel, peer, transport), token),
                      () => {
                          if (channels.TryRemove(Connection, out var ended))
                              ended.Complete();
                          _ = Connection.Close(WebSocketFrame.ClosingStatusCode.NormalClosure, "Done.");
                      },
                      stopping.Token);

        }

        #endregion

        #region (private) Serve(Entry, Login, Peer, Transport, Run, Close, CancellationToken)

        /// <summary>
        /// Hand the given connection to the protocol - as a stream, as whole
        /// messages or as its own SSH session -, say while it is in that it is
        /// connected, and close what it came over once it ends.
        /// </summary>
        /// <param name="Run">What the protocol does with it, until it ends or the token says so.</param>
        /// <param name="Close">Close what it came over: once it ends, or once it is let go of.</param>
        private async Task Serve(ConnectionEntry                Entry,
                                 User_Id                        Login,
                                 String                         Peer,
                                 String                         Transport,
                                 Func<CancellationToken, Task>  Run,
                                 Action                         Close,
                                 CancellationToken              CancellationToken)
        {

            in_.AddOrUpdate(Entry.Id, 1, (_, count) => count + 1);

            var key    = new Object();
            var letGo  = CancellationTokenSource.CreateLinkedTokenSource(CancellationToken);

            served[key] = new Served(Entry, Login, Transport == "SSH", Close, letGo);

            node.RecordOfInboundServer(Entry, ConnectionStatus.Connected, $"'{Login}' is connected over {Transport}.");

            node.Log.Info($"'{Login}' connected from {Peer} over {Transport}, to speak {Protocol.Name}.",
                          [.. Setup.LogTags, "connections"]);

            try
            {
                await Run(letGo.Token);
            }
            catch (Exception e) when (e is not OperationCanceledException)
            {
                node.Log.Warning($"Serving {Protocol.Name} to '{Login}' over {Transport} ended with: {e.Message}", [.. Setup.LogTags, "connections"]);
            }
            catch (OperationCanceledException)
            { }
            finally
            {

                served.TryRemove(key, out _);

                try { Close(); } catch { }

                letGo.Dispose();

                var left = in_.AddOrUpdate(Entry.Id, 0, (_, count) => Math.Max(count - 1, 0));

                node.Log.Info($"'{Login}' is no longer connected over {Transport}.", [.. Setup.LogTags, "connections"]);

                if (left == 0)
                {
                    in_.TryRemove(KeyValuePair.Create(Entry.Id, 0));
                    SayWhoIsWaitedFor();
                }

            }

        }

        #endregion

        #region (private) SayWhoIsWaitedFor()

        /// <summary>
        /// Say of every inbound connection of the protocol that is not in now
        /// that it is waited for - or why nothing can come.
        /// </summary>
        private void SayWhoIsWaitedFor()
        {

            LetGoOfWhatIsNoLongerLetIn();

            foreach (var entry in node.Connections.Connections.Where(entry => entry.Inbound && Serves(entry)).ToArray())
                WaitFor(entry);

        }

        #endregion

        #region (private) LetGoOfWhatIsNoLongerLetIn()

        /// <summary>
        /// Let go of who is in and may no longer be: its connection no longer
        /// written down or switched off, of another binding of the protocol now
        /// - the other server's -, under another name, over the other
        /// transport, or its login no longer letting it in. Asked whenever the
        /// connections or the logins change.
        /// </summary>
        private void LetGoOfWhatIsNoLongerLetIn()
        {

            foreach (var (key, inNow) in served.ToArray())
            {

                var entry  = node.Connections.Connections.FirstOrDefault(connection => connection.Id == inNow.Entry.Id);

                var why    = entry is not { Inbound: true }                       ? "its connection is no longer written down"
                           : !entry.AutoConnect                                   ? "its connection is switched off"
                           : !Serves(entry)                                       ? $"its connection is one of {entry.Protocol.AsText()} now"
                           : entry.InboundName != inNow.Login.ToString()          ? $"its connection comes under '{entry.InboundName}' now"
                           : entry.IsSSH != inNow.OverSSH                         ? (entry.IsSSH
                                                                                         ? "its connection goes over SSH now"
                                                                                         : "its connection goes over a WebSocket now")
                           : !LoginLetsIn(entry)                                  ? "its login does not let it in"
                           : null;

                if (why is null || !served.TryRemove(key, out _))
                    continue;

                node.Log.Notice($"'{inNow.Login}' is let go of by the server of {Protocol.Name}: {why}.", [.. Setup.LogTags, "connections"]);

                try { inNow.LetGo.Cancel(); } catch (ObjectDisposedException) { }
                try { inNow.Close(); } catch { }

            }

        }

        #endregion

        #region (internal) WaitFor(Connection)

        /// <summary>
        /// Say of an inbound connection of the protocol that is not in now that
        /// it is waited for - or why nothing can come. Asked by the node as well,
        /// whenever it says it of every inbound connection.
        /// </summary>
        /// <param name="Connection">An inbound connection of this server's protocol.</param>
        internal void WaitFor(ConnectionEntry Connection)
        {

            if (in_.ContainsKey(Connection.Id))
                return;

            var name  = Connection.InboundName;

            var what  = !Connection.AutoConnect
                            ? $"'{name}' is not let in: this connection is switched off."
                            : Connection.IsSSH
                                  ? OverSSHServed && node.SSHEnabled
                                        ? $"Waiting for '{name}' to connect over SSH."
                                        : $"'{name}' can not connect: this {node.NodeNoun} serves no {Protocol.Name} over SSH."
                                  : Running
                                        ? $"Waiting for '{name}' to connect."
                                        : $"'{name}' can not connect: the WebSocket server of {Protocol.Name} of this {node.NodeNoun} is not listening.";

            if (node.ConnectionStates.TryGetValue(Connection.Id, out var state) && state.Status == ConnectionStatus.Waiting && state.Said == what)
                return;

            node.RecordOfInboundServer(Connection, ConnectionStatus.Waiting, what);

        }

        #endregion

    }

}
