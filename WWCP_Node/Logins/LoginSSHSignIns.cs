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

using System.Collections.Concurrent;

using org.GraphDefined.Vanaheimr.Illias;
using org.GraphDefined.Vanaheimr.Hermod.HTTP;
using org.GraphDefined.Vanaheimr.Hermod.SSH;

using cloud.charging.open.protocols.WWCP.Node.Logging;
using cloud.charging.open.protocols.WWCP.Node.SecureShell;

using cloud.charging.open.protocols.WWCP.Node.Connections;

#endregion

namespace cloud.charging.open.protocols.WWCP.Node.Logins
{

    /// <summary>
    /// The charging stations, as logins of this local controller's SSH server:
    /// a station signs in under its identification with one of its SSH keys,
    /// with a one-time password of its TOTP secret that is bound to the SSH
    /// session, or with its password, for OCPP-over-SSH and for what else a
    /// station has over its connection: its time and its names.
    /// </summary>
    /// <remarks>
    /// <b>The station logins decide, as over the WebSocket port.</b> A station
    /// that is listed, switched on, with a key of its own that is switched on
    /// and valid, in a group that is switched on and accepts SSH keys. The
    /// security profiles of the group are not asked: SSH is no OCPP security
    /// profile, see <see cref="AuthMethod.SSHKey"/>.
    ///
    /// <b>Or its one-time password, where its group accepts those.</b> The
    /// SSH method totp@open.charging.cloud (<see cref="SshSessionBoundTotp"/>):
    /// the token of the secret the station has here for HTTP TOTP, bound
    /// with exporter material of the SSH connection it is sent in, as over
    /// TLS, so that it is good in that connection and nowhere else. The group has to accept
    /// <see cref="AuthMethod.TOTP"/>, as it has to over the WebSocket port.
    /// What such a session may do is what a key's may, and no more.
    ///
    /// <b>Or its password, where its group accepts those.</b> The password the
    /// station has here for HTTP Basic, sent as the SSH method "password":
    /// through the encrypted connection, to the server whose host key the
    /// station checked, as a password over TLS goes. The group has to accept
    /// <see cref="AuthMethod.Basic"/>, as it has to over the WebSocket port. A
    /// one-time password that is not bound to the session is sent this way as
    /// well, and opens nothing: it is no password of the station. What such a
    /// session may do is what a key's may, and it lasts while the password is
    /// the one it came with.
    ///
    /// <b>OCPP - and its time and its names, where its group gives them.</b>
    /// The SSH connection is the station's, and OCPP one channel of it: NTS
    /// key establishment (<see cref="NTSKE"/>) and DNS (<see cref="DNS"/>) are
    /// further channels of the same connection, under the same key. They are
    /// a grant of their own, which the station's login group makes
    /// (<see cref="WebSocketLoginGroup.Channels"/>): a key admitted for OCPP does not
    /// obtain cookies or resolve names by itself. And only what the node
    /// serves now is named at all.
    ///
    /// <b>Nothing else, and nothing while OCPP is switched off.</b> The node
    /// confines every such login to the subsystems named here - no terminal,
    /// no command line, no SFTP, and no subsystem the node serves to its
    /// accounts - and none is named while OCPP-over-SSH is switched off, which
    /// is also when no station is let in at all. From where a station may
    /// have which of them is for the SSH access rules besides:
    /// "principal=station:* service=subsystem:...".
    ///
    /// <b>Asked again while a session lasts.</b> Every few seconds, and at once
    /// when the station logins change: a key taken away, a TOTP secret or a
    /// password taken away or changed, a station or its group switched off,
    /// ends the session it opened.
    ///
    /// Only stations with an SSH key, a TOTP secret or a password are logins
    /// here, so that a station that only ever signs in over the WebSocket port
    /// with a certificate does not take a name away from an account of the
    /// same name on the SSH server.
    /// </remarks>
    public sealed class LoginSSHSignIns : ISSHSignIns
    {

        #region Data

        /// <summary>
        /// What a charging station is to the SSH access rules: "station:cs001".
        /// </summary>
        public const String Station = "station";

        /// <summary>
        /// How seldom one refusal of one station is said again.
        /// </summary>
        public static readonly TimeSpan SayAgainAfter = TimeSpan.FromMinutes(1);

        /// <summary>
        /// NTS key establishment over SSH: see <see cref="WebSocketLoginGroup.NTSKE"/>.
        /// </summary>
        public const String NTSKE = WebSocketLoginGroup.NTSKE;

        /// <summary>
        /// DNS-over-SSH: see <see cref="WebSocketLoginGroup.DNS"/>.
        /// </summary>
        public const String DNS   = WebSocketLoginGroup.DNS;

        private readonly WebSocketLogins                         logins;
        private readonly Func<Boolean>                                 served;
        private readonly Func<IEnumerable<String>>                     servedBesides;
        private readonly Func<User_Id, String?>?                       subsystemOf;
        private readonly TimeProvider                                  timeProvider;
        private readonly ConcurrentDictionary<String, DateTimeOffset>  said = [];

        /// <summary>
        /// The TOTP settings that last let a station in: a session that came
        /// with a one-time password is held to them, as one that came with a
        /// key is held to its key.
        /// </summary>
        /// <remarks>
        /// By station, not by session: the node asks about a session by what
        /// it signed in as, and the settings of a station change for all its
        /// sessions at once. The station logins say so when they change, and
        /// every session is asked again then - before a new one can sign in
        /// with what they are now.
        /// </remarks>
        private readonly ConcurrentDictionary<User_Id, TOTPSettings>   letInWith = new ();

        /// <summary>
        /// The password that last let a station in: a session that came with
        /// it is held to it, as one that came with a one-time password is held
        /// to its secret.
        /// </summary>
        private readonly ConcurrentDictionary<User_Id, SecurePassword> letInWithPassword = new ();

        #endregion

        #region Properties

        /// <summary>
        /// "station".
        /// </summary>
        public String  PrincipalKind
            => Station;

        /// <summary>
        /// The subsystem the stations get.
        /// </summary>
        public String  Subsystem     { get; }

        #endregion

        #region Events

        /// <summary>
        /// A station's key was let in no further, for a reason somebody can put
        /// right - its group, its being switched off. An unknown key is not
        /// said here: the SSH server says every failed sign-in itself.
        /// </summary>
        public event Action<LogLevel, String>? OnNotice;

        #endregion

        #region Constructor(s)

        /// <summary>
        /// The charging stations of the given logins, as SSH logins for the
        /// given subsystem.
        /// </summary>
        /// <param name="Logins">The station logins.</param>
        /// <param name="Subsystem">The subsystem of OCPP-over-SSH.</param>
        /// <param name="Served">Whether OCPP-over-SSH is served now.</param>
        /// <param name="ServedBesides">The names of the subsystems the node serves now: of them a station gets those its login group gives it, and no other.</param>
        /// <param name="TimeProvider">The clock keys are held to.</param>
        /// <param name="SubsystemOf">The subsystem the given login connects over, where it is not <paramref name="Subsystem"/>: that of the protocol of the connection it is written down as - OCPI's, for an EMSP that connects to a CSMS. The one or the other, and never both; none where it returns null - a login that may come in over none of the protocols of the port.</param>
        public LoginSSHSignIns(WebSocketLogins  Logins,
                                 String                 Subsystem,
                                 Func<Boolean>          Served,
                                 TimeProvider?          TimeProvider = null,
                                 Func<IEnumerable<String>>? ServedBesides = null,
                                 Func<User_Id, String?>?    SubsystemOf   = null)
        {

            this.logins        = Logins;
            this.Subsystem     = Subsystem;
            this.served        = Served;
            this.servedBesides = ServedBesides ?? (() => []);
            this.subsystemOf   = SubsystemOf;
            this.timeProvider  = TimeProvider ?? System.TimeProvider.System;

        }

        #endregion


        #region Knows(Username)

        /// <summary>
        /// Whether the name is a charging station that has an SSH key, a TOTP
        /// secret or a password.
        /// </summary>
        public Boolean Knows(User_Id Username)

            => logins.TryGet(Username, out var login) &&
               (login.HasSSHKey || login.HasTOTP || login.HasPassword);

        #endregion

        #region AuthorizePublicKeyAsync(Request, CancellationToken)

        /// <summary>
        /// Whether the key lets the station in: see the remarks of this class.
        /// </summary>
        public ValueTask<Boolean> AuthorizePublicKeyAsync(SshPublicKeyAuthRequest  Request,
                                                          CancellationToken        CancellationToken = default)

            => ValueTask.FromResult(WhyNotLetIn(Request.Username, Request.PublicKeyBlob, Saying: true) is null);

        #endregion

        #region GetRestrictionsAsync(Request, CancellationToken)

        /// <summary>
        /// What the key's own line confines the session to - from= above all.
        /// The node confines it to OCPP besides, whatever this says.
        /// </summary>
        public ValueTask<SshSessionRestrictions> GetRestrictionsAsync(SshPublicKeyAuthRequest  Request,
                                                                      CancellationToken        CancellationToken = default)

            => ValueTask.FromResult(
                   logins.FindSSHKey(Request.Username, Request.PublicKeyBlob, timeProvider.GetUtcNow())?.Key.Key.Restrictions
                       ?? SshSessionRestrictions.None
               );

        #endregion

        #region TakesSessionBoundTotp / AuthorizeSessionBoundTotpAsync(Username, Totp, Binding, Client, CancellationToken)

        /// <summary>
        /// Whether a station can sign in with a one-time password bound to
        /// its SSH session now: while OCPP-over-SSH is served, and some
        /// station has a TOTP secret. The node offers the method then.
        /// </summary>
        public Boolean TakesSessionBoundTotp

            => served() &&
               logins.Logins.Any(login => login.HasTOTP);

        /// <summary>
        /// Whether the one-time password lets the station in, in the connection
        /// with the given exporter material: see the remarks of this class.
        /// </summary>
        /// <remarks>
        /// The token is checked first, and for a station that is not here as
        /// well (<see cref="WebSocketLogins.VerifyTOTP"/>), so that the
        /// answer takes the same shape of time whoever asks; why a station
        /// that showed the right one is turned away all the same is said in
        /// the log, as for a key.
        /// </remarks>
        public ValueTask<Boolean> AuthorizeSessionBoundTotpAsync(User_Id                Username,
                                                                 String                 Totp,
                                                                 ReadOnlyMemory<Byte>   Binding,
                                                                 System.Net.IPAddress?  Client,
                                                                 CancellationToken      CancellationToken = default)
        {

            // Bound with the exporter material of the SSH connection, as a TLS
            // connection binds it with its own: the same token, see SshSessionBoundTotp.
            if (Binding.IsEmpty ||
                !logins.VerifyTOTP(Username, Totp, Bound: true, TLSExporterMaterial: Binding.ToArray()))
            {
                return ValueTask.FromResult(false);
            }

            if (WhyNotLetInWithTotp(Username, Saying: true) is not null ||
                !logins.TryGet(Username, out var login) ||
                login.TOTP is not TOTPSettings settings)
            {
                return ValueTask.FromResult(false);
            }

            letInWith[Username] = settings;

            return ValueTask.FromResult(true);

        }

        #endregion

        #region TakesPasswords / AuthorizePasswordAsync(Username, Password, Client, CancellationToken)

        /// <summary>
        /// Whether a station can sign in with its password now: while OCPP
        /// over SSH is served, and some station has a password. The node
        /// offers the method then.
        /// </summary>
        public Boolean TakesPasswords

            => served() &&
               logins.Logins.Any(login => login.HasPassword);

        /// <summary>
        /// Whether the password lets the station in: see the remarks of this
        /// class.
        /// </summary>
        /// <remarks>
        /// The password is checked first, and for a station that is not here
        /// as well (<see cref="WebSocketLogins.Verify"/>), so that the answer
        /// takes the same shape of time whoever asks; why a station that showed
        /// the right one is turned away all the same is said in the log, as for
        /// a key.
        /// </remarks>
        public ValueTask<Boolean> AuthorizePasswordAsync(User_Id                Username,
                                                         String                 Password,
                                                         System.Net.IPAddress?  Client,
                                                         CancellationToken      CancellationToken = default)
        {

            if (!logins.Verify(Username, Password))
                return ValueTask.FromResult(false);

            if (WhyNotLetInWithPassword(Username, Saying: true) is not null ||
                !logins.TryGet(Username, out var login) ||
                login.Password is not SecurePassword password)
            {
                return ValueTask.FromResult(false);
            }

            letInWithPassword[Username] = password;

            return ValueTask.FromResult(true);

        }

        #endregion

        #region SubsystemsFor(Username) / GroupsOf(Username)

        /// <summary>
        /// OCPP-over-SSH while it is served - or the subsystem of the protocol
        /// the login connects over, where the node says another -, with what the
        /// station's login group gives it besides, where the node serves that;
        /// and nothing otherwise.
        /// </summary>
        public IReadOnlySet<String> SubsystemsFor(User_Id Username)
        {

            if (!served())
                return new HashSet<String>(StringComparer.Ordinal);

            var subsystems = new HashSet<String>(StringComparer.Ordinal);

            if (subsystemOf is null)
                subsystems.Add(Subsystem);

            else if (subsystemOf(Username) is String subsystem)
                subsystems.Add(subsystem);

            if (logins.TryGet(Username, out var login) &&
                logins.GroupOf(login) is WebSocketLoginGroup { Enabled: true, Channels.Count: > 0 } group)
            {

                var servedNow = new HashSet<String>(servedBesides(), StringComparer.Ordinal);

                // Only what a group may give at all, whatever a group says.
                foreach (var channel in group.Channels)
                    if (WebSocketLoginGroup.KnownSSHChannels.Contains(channel) && servedNow.Contains(channel))
                        subsystems.Add(channel);

            }

            return subsystems;

        }

        /// <summary>
        /// The login group of the station: what "group:..." in the SSH access
        /// rules means for a station.
        /// </summary>
        public IReadOnlyList<String> GroupsOf(User_Id Username)

            => logins.TryGet(Username, out var login)
                   ? [ login.GroupId ]
                   : [];

        #endregion

        #region WhyNoLongerIn(Session)

        /// <summary>
        /// Why the station of the given session may not go on, or null where it
        /// may: everything that let it in, asked again now.
        /// </summary>
        public String? WhyNoLongerIn(SshSessionInfo Session)
        {

            if (Session.PublicKeyBlob is Byte[] key)
                return WhyNotLetIn(Session.Username, key, Saying: false);

            if (Session.Method == UserAuthentication.PasswordMethod)
            {

                if (WhyNotLetInWithPassword(Session.Username, Saying: false) is String whyNot)
                    return whyNot;

                // Held to the password it came with, as a key's session to its key.
                if (!logins.TryGet(Session.Username, out var station) ||
                    station.Password is not SecurePassword password ||
                    !letInWithPassword.TryGetValue(Session.Username, out var cameWithPassword) ||
                    !password.Equals(cameWithPassword))
                {
                    return $"the password the {logins.LoginNoun} '{Session.Username}' signed in with is no longer the one it has here - changed or taken away";
                }

                return null;

            }

            if (Session.Method != SshSessionBoundTotp.MethodName)
                return $"the {logins.LoginNoun} '{Session.Username}' signed in with neither an SSH key, a one-time password of its session nor its password";

            if (WhyNotLetInWithTotp(Session.Username, Saying: false) is String why)
                return why;

            // Held to the secret it came with, as a key's session to its key.
            if (!logins.TryGet(Session.Username, out var login) ||
                !letInWith.TryGetValue(Session.Username, out var cameWith) ||
                login.TOTP != cameWith)
            {
                return $"the TOTP secret the {logins.LoginNoun} '{Session.Username}' signed in with is no longer the one it has here - changed or taken away";
            }

            return null;

        }

        #endregion

        #region (private) WhyNotLetInWithTotp(Login, Saying)

        /// <summary>
        /// Why the station may not sign in with a one-time password now, or
        /// null where it may - the password itself aside, which is checked
        /// where it is shown.
        /// </summary>
        private String? WhyNotLetInWithTotp(User_Id  Login,
                                            Boolean  Saying)
        {

            if (!served())
                return "OCPP-over-SSH is switched off";

            if (!logins.TryGet(Login, out var login))
                return $"there is no {logins.LoginNoun} '{Login}' any more";

            String? why = null;

            if (!login.HasTOTP)
                why = $"the {logins.LoginNoun} '{Login}' has no TOTP secret here any more";

            else if (!login.Enabled)
                why = $"the {logins.LoginNoun} '{Login}' is switched off here";

            else if (logins.GroupOf(login) is not WebSocketLoginGroup group)
                why = $"the {logins.LoginNoun} '{Login}' belongs to the login group '{login.GroupId}', which this {logins.NodeNoun} does not have";

            else if (!group.Enabled)
                why = $"the {logins.LoginNoun} '{Login}' is in the login group '{group.Id}', which is switched off";

            else if (!group.Allows(AuthMethod.TOTP))
                why = $"the {logins.LoginNoun} '{Login}' is in the login group '{group.Id}', which does not accept one-time passwords";

            if (why is not null && Saying)
                Say(Login, why, timeProvider.GetUtcNow());

            return why;

        }

        #endregion


        #region (private) WhyNotLetInWithPassword(Login, Saying)

        /// <summary>
        /// Why the station may not sign in with its password now, or null
        /// where it may - the password itself aside, which is checked where it
        /// is shown.
        /// </summary>
        private String? WhyNotLetInWithPassword(User_Id  Login,
                                                Boolean  Saying)
        {

            if (!served())
                return "OCPP-over-SSH is switched off";

            if (!logins.TryGet(Login, out var login))
                return $"there is no {logins.LoginNoun} '{Login}' any more";

            String? why = null;

            if (!login.HasPassword)
                why = $"the {logins.LoginNoun} '{Login}' has no password here any more";

            else if (!login.Enabled)
                why = $"the {logins.LoginNoun} '{Login}' is switched off here";

            else if (logins.GroupOf(login) is not WebSocketLoginGroup group)
                why = $"the {logins.LoginNoun} '{Login}' belongs to the login group '{login.GroupId}', which this {logins.NodeNoun} does not have";

            else if (!group.Enabled)
                why = $"the {logins.LoginNoun} '{Login}' is in the login group '{group.Id}', which is switched off";

            else if (!group.Allows(AuthMethod.Basic))
                why = $"the {logins.LoginNoun} '{Login}' is in the login group '{group.Id}', which does not accept passwords";

            if (why is not null && Saying)
                Say(Login, why, timeProvider.GetUtcNow());

            return why;

        }

        #endregion

        #region (private) WhyNotLetIn(Login, PublicKeyBlob, Saying)

        /// <summary>
        /// Why the station may not sign in with this key now, or null where it
        /// may.
        /// </summary>
        private String? WhyNotLetIn(User_Id  Login,
                                    Byte[]   PublicKeyBlob,
                                    Boolean  Saying)
        {

            if (!served())
                return "OCPP-over-SSH is switched off";

            if (!logins.TryGet(Login, out var login))
                return $"there is no {logins.LoginNoun} '{Login}' any more";

            var now = timeProvider.GetUtcNow();

            // An unknown key is a stranger's, and not worth more than the SSH
            // server's own line; a key of the station that is refused for what
            // somebody configured is worth saying why.
            if (login.FindSSHKey(PublicKeyBlob, now) is null)
                return $"the key {SshFingerprint.Sha256(PublicKeyBlob)} is no longer one the {logins.LoginNoun} '{Login}' signs in with - taken out, switched off or expired";

            String? why = null;

            if (!login.Enabled)
                why = $"the {logins.LoginNoun} '{Login}' is switched off here";

            else if (logins.GroupOf(login) is not WebSocketLoginGroup group)
                why = $"the {logins.LoginNoun} '{Login}' belongs to the login group '{login.GroupId}', which this {logins.NodeNoun} does not have";

            else if (!group.Enabled)
                why = $"the {logins.LoginNoun} '{Login}' is in the login group '{group.Id}', which is switched off";

            else if (!group.Allows(AuthMethod.SSHKey))
                why = $"the {logins.LoginNoun} '{Login}' is in the login group '{group.Id}', which does not accept SSH keys";

            if (why is not null && Saying)
                Say(Login, why, now);

            return why;

        }

        #endregion

        #region (private) Say(Login, Why, Now)

        /// <summary>
        /// Say why a station was refused - once a minute at most: an SSH
        /// client asks with the same key more than once per sign-in, and a
        /// station tries again and again.
        /// </summary>
        private void Say(User_Id Login, String Why, DateTimeOffset Now)
        {

            var key = $"{Login}\n{Why}";

            if (said.TryGetValue(key, out var last) && Now - last < SayAgainAfter)
                return;

            said[key] = Now;

            OnNotice?.Invoke(LogLevel.Warning, $"A {logins.LoginNoun} signing in over SSH was turned away: {Why}.");

        }

        #endregion

    }

}
