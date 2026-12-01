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

using System.Diagnostics.CodeAnalysis;
using System.Reflection;
using System.Runtime.InteropServices;

using org.GraphDefined.Vanaheimr.CLI;
using org.GraphDefined.Vanaheimr.Illias;

using cloud.charging.open.protocols.WWCP.Node.Web;
using cloud.charging.open.protocols.WWCP.Node.Systemd;

using org.GraphDefined.Vanaheimr.Hermod.HTTP;
using org.GraphDefined.Vanaheimr.Hermod.SSH;

#endregion

namespace cloud.charging.open.protocols.WWCP.Node.CommandLine
{

    /// <summary>
    /// The command line of a running node: what every kind of node can be told
    /// at its console, and the console itself, from the first prompt until
    /// 'quit', Ctrl+C or a service manager's SIGTERM.
    /// </summary>
    /// <remarks>
    /// <para>
    /// Everything a command needs is reachable from here: the node, and
    /// through it its configuration, its log and everything the JSON API can
    /// do. A command is a second way of asking for the same thing as the web
    /// interface - never an implementation of its own.
    /// </para>
    /// <para>
    /// Commands are not listed anywhere. The commands every node has are found
    /// in this library, as anything that implements ICLICommand and can be
    /// built from a NodeCLI; a kind of node derives its own command line from
    /// this one and registers its type as well, so that its commands - built
    /// from that type - are found in its assembly. A new command is a new file
    /// and nothing else.
    /// </para>
    /// <para>
    /// Every kind of node had a command line of its own, and all eight were
    /// this: a node, a prompt, and the same seven-and-forty lines of console
    /// in its Program.cs - and the command they all had, syncNTS, in a copy of
    /// its own, one of them older than the rest.
    /// </para>
    /// <para>
    /// Not in a namespace called CLI: Styx's command line class is called
    /// that, and a namespace of the same name nearer to a kind's code would be
    /// found first.
    /// </para>
    /// </remarks>
    public class NodeCLI : org.GraphDefined.Vanaheimr.CLI.CLI
    {

        #region Data

        /// <summary>
        /// The directory below the accounts' the histories are kept in, one file
        /// per account.
        /// </summary>
        public const String HistoryDirectory    = "history";

        /// <summary>
        /// The history of the node's console, beside the accounts'. No account's
        /// file is ever called this: an at sign in a name is written %40.
        /// </summary>
        public const String ConsoleHistoryFile  = "@console";

        /// <summary>
        /// The names Windows keeps for its devices, as they would be written
        /// unchanged - upper-case letters are written %XX anyway.
        /// </summary>
        private static readonly String[] WindowsDevices = [ "con", "prn", "aux", "nul",
                                                            .. Enumerable.Range(1, 9).Select(n => $"com{n}"),
                                                            .. Enumerable.Range(1, 9).Select(n => $"lpt{n}") ];

        #endregion

        #region Properties

        /// <summary>
        /// The node these commands are about.
        /// </summary>
        public WWCPNode     Node        { get; }

        /// <summary>
        /// Who is typing here: whoever is at the node's console, or an account
        /// signed in over SSH.
        /// </summary>
        public CLICaller    Caller      { get; }

        /// <summary>
        /// The log as this command line shows it, where it is a session of its
        /// own; null at the console, whose log is the node's console log.
        /// </summary>
        public SessionLog?  SessionLog  { get; set; }

        #endregion

        #region Constructor(s)

        /// <summary>
        /// Create the command line of the given node, with the commands every
        /// node has. A kind of node that derives its own registers its type
        /// for its own commands.
        /// </summary>
        /// <param name="Node">The running node.</param>
        /// <param name="AssembliesWithCLICommands">Further assemblies to search for commands.</param>
        public NodeCLI(WWCPNode           Node,
                       params Assembly[]  AssembliesWithCLICommands)

            : base(AssembliesWithCLICommands)

        {

            this.Node    = Node;
            this.Caller  = CLICaller.Console;

            RegisterCLIType(typeof(NodeCLI));
            KeepHistoryIn(new HistoryFile(HistoryPathOf(Node, Caller)));

        }

        /// <summary>
        /// Create the command line of the given node on the given terminal, for
        /// the given caller - a session over SSH. A kind of node that derives
        /// its own registers its type for its own commands.
        /// </summary>
        /// <param name="Node">The running node.</param>
        /// <param name="Terminal">What the command line is typed at and written on.</param>
        /// <param name="Caller">Who is typing at it.</param>
        /// <param name="AssembliesWithCLICommands">Further assemblies to search for commands.</param>
        public NodeCLI(WWCPNode           Node,
                       ICLITerminal       Terminal,
                       CLICaller          Caller,
                       params Assembly[]  AssembliesWithCLICommands)

            : base(Terminal, AssembliesWithCLICommands)

        {

            this.Node    = Node;
            this.Caller  = Caller;

            RegisterCLIType(typeof(NodeCLI));
            KeepHistoryIn(new HistoryFile(HistoryPathOf(Node, Caller)));

        }

        #endregion


        #region HistoryPathOf(Node, Caller) / HistoryPathOf(Node, Account)

        /// <summary>
        /// Where the history of whoever is typing is kept between sessions: one
        /// file per account below the accounts' directory, shared by every
        /// session of that account, and one for the console beside them.
        /// </summary>
        /// <remarks>
        /// <para>
        /// Below the accounts because it is theirs: what an account typed says
        /// what it did, and goes wherever the accounts go - a backup, a move to
        /// another machine - and nowhere else; deleted, the account takes it
        /// along (see WWCPNode.History.cs). It is the node owner's alone as
        /// everything below the accounts is: the directory is OwnerOnly's, and
        /// what is made in it inherits that on Windows, while HistoryFile makes
        /// its own 0600 and 0700 on Unix.
        /// </para>
        /// <para>
        /// A name is written as it is where it is lower-case letters, digits,
        /// '-' and '_', and every other character as %XX of its UTF-8 bytes: an
        /// account's name never climbs out of the directory, never names a
        /// device on Windows, and two names that differ only in case never
        /// share a file on a file system that cannot tell them apart.
        /// </para>
        /// </remarks>
        /// <param name="Node">The node.</param>
        /// <param name="Caller">Who is typing.</param>
        public static String HistoryPathOf(WWCPNode   Node,
                                           CLICaller  Caller)

            => Caller.Account is { } account
                   ? HistoryPathOf(Node, account.Id)
                   : Path.Combine(Node.AccountsPath, HistoryDirectory, ConsoleHistoryFile);

        /// <summary>
        /// Where the history of the given account is kept between sessions.
        /// </summary>
        /// <param name="Node">The node.</param>
        /// <param name="Account">The account.</param>
        public static String HistoryPathOf(WWCPNode  Node,
                                           User_Id   Account)

            => Path.Combine(Node.AccountsPath,
                            HistoryDirectory,
                            FileNameOf(Account.ToString()));

        /// <summary>
        /// The name of the history file of the given account.
        /// </summary>
        /// <param name="Account">The account's name.</param>
        public static String FileNameOf(String Account)
        {

            var name   = new System.Text.StringBuilder();
            var bytes  = System.Text.Encoding.UTF8.GetBytes(Account);

            // "con", "nul", "com1" ... are devices on Windows: their first letter
            // is written as %XX too. With anything after them - "con.x" - the
            // dot is written %2E, and what is left names no device.
            var device = WindowsDevices.Contains(Account);

            for (var i = 0; i < bytes.Length; i++)
            {

                var b = bytes[i];

                if (!(device && i == 0) &&
                    b is >= (Byte) 'a' and <= (Byte) 'z' or >= (Byte) '0' and <= (Byte) '9' or (Byte) '-' or (Byte) '_')
                {
                    name.Append((Char) b);
                }

                else
                    name.Append('%').Append(b.ToString("X2"));

            }

            return name.ToString();

        }

        #endregion


        #region (protected override) GetPrompt()

        /// <summary>
        /// What stands in front of the command being typed: the kind of node,
        /// unless it says better - so that the consoles of a bench full of
        /// nodes need not be told apart by what scrolls past on them.
        /// </summary>
        protected override String GetPrompt()

            => $"{Node.Kind.Name}> ";

        #endregion


        #region MayDo(Required, What, out Refused)

        /// <summary>
        /// Whether whoever is typing here may do what the given command needs -
        /// the same question the web interface asks of the same account, with the
        /// same answer - or the sentence that says why not.
        /// </summary>
        /// <remarks>
        /// The console may do everything: whoever is at it has the process. A
        /// refusal is written down as the web interface writes one, with the
        /// roles that would have been enough.
        /// </remarks>
        /// <param name="Required">What the command needs.</param>
        /// <param name="What">The command, as it was typed.</param>
        /// <param name="Refused">Why not.</param>
        public Boolean MayDo(Permission                        Required,
                             String                            What,
                             [NotNullWhen(false)] out String?  Refused)
        {

            Refused = null;

            if (SignedOut(out Refused))
                return false;

            if (Caller.Account is not { } account || Node.IsAllowed(account, [ Required ]))
                return true;

            var allowed = Node.Access.RolesAllowing([ Required ]).Select(role => role.Name);

            Node.Log.Warning(
                $"'{account.Id}' was refused {Required} on '{What}' at the command line over SSH; " +
                $"signed in as {String.Join(", ", Node.RolesOf(account).Select(role => role.Name))}.",
                "cli", "ssh", "auth"
            );

            Refused = $"'{account.Id}' may not do that here: it needs the {String.Join(" or ", allowed)} role.";
            return false;

        }

        #endregion


        #region MayActFor(Account, What, out Refused)

        /// <summary>
        /// Whether whoever is typing here may manage what belongs to the given
        /// account - its SSH keys, its API keys - or the sentence that says why
        /// not.
        /// </summary>
        /// <remarks>
        /// An account its own; every account for whoever has the node's
        /// systemadmin role, which may do everything there is here; and
        /// beyond that the HTTPExt API's answer, as its routes give it for the
        /// same keys: another account where it may impersonate it - an admin of
        /// the API's admin organization everybody but another such admin.
        /// The console may do everything: whoever is at it has the process.
        /// </remarks>
        /// <param name="Account">The account whose things are asked about.</param>
        /// <param name="What">The command, as it was typed.</param>
        /// <param name="Refused">Why not.</param>
        public Boolean MayActFor(IUser                             Account,
                                 String                            What,
                                 [NotNullWhen(false)] out String?  Refused)
        {

            Refused = null;

            if (SignedOut(out Refused))
                return false;

            if (Caller.Account is not { } caller ||
                caller.Id == Account.Id ||
                Node.RolesOf(caller).Any(role => role.IsSystemAdmin) ||
                Node.ExtAPI.CanImpersonate(caller, Account))
            {
                return true;
            }

            Node.Log.Warning(
                $"'{caller.Id}' was refused '{What}' for '{Account.Id}' at the command line over SSH: it may not act for that account.",
                "cli", "ssh", "auth"
            );

            Refused = $"'{caller.Id}' may not do that for '{Account.Id}': only the account itself, the {WWCPNode.AdminRole} role, or an account that may act for it in the accounts, may.";
            return false;

        }

        #endregion


        #region (private) SignedOut(out Refused)

        /// <summary>
        /// Whether the session over SSH whoever is typing here came with was just
        /// signed out - what let it in asked again, as before every command that
        /// needs a role. The session says why as it ends; the command only that
        /// it was not run.
        /// </summary>
        /// <param name="Refused">That the command was not run.</param>
        private Boolean SignedOut([NotNullWhen(true)] out String? Refused)
        {

            Refused = Caller.Session is SshSessionInfo session &&
                      Node.RecheckSSHSession(session) is not null
                          ? "Not run: this session is signed out."
                          : null;

            return Refused is not null;

        }

        #endregion


        #region RunUntilStopped(AlsoStoppedBy = null)

        /// <summary>
        /// The console, until 'quit', Ctrl+C, SIGTERM or the given task says
        /// the node is to stop: a prompt where somebody can type, and nothing
        /// but waiting where nobody can.
        /// </summary>
        /// <remarks>
        /// <para>
        /// Whether anybody can type here at all. Started from a script, from a
        /// service manager or in CI, the process has no terminal on its input
        /// and Console.ReadKey throws rather than waiting - and there would be
        /// nobody to type anyway. Then the node simply runs, and the web
        /// interface is how it is spoken to. The output counts too: the prompt
        /// is drawn by moving the cursor, and with the output going into
        /// "| tee" or a file there is no cursor to move. Measured on Windows
        /// with the vehicle, whose prompt then looked at its input only: the
        /// prompt threw while drawing itself, before a key was pressed, and the
        /// program was gone within 200 ms of its banner - with exit code 0.
        /// </para>
        /// <para>
        /// Ctrl+C means stop; the prompt adds a handler of its own for it,
        /// which cancels whatever command is running, and both fire. 'quit' is
        /// the same thing said politely. SIGTERM, what a service manager sends,
        /// means stop as well - the energy meter's, which runs as a service,
        /// was the first to listen for it.
        /// </para>
        /// </remarks>
        /// <param name="AlsoStoppedBy">A task whose end stops the node as well, as the energy meter's Modbus server's does.</param>
        public Task RunUntilStopped(Task? AlsoStoppedBy = null)

            => RunUntilStopped(SystemdEnvironment.Current, null, AlsoStoppedBy);


        /// <summary>
        /// The console, until 'quit', Ctrl+C, SIGTERM or the given task says
        /// the node is to stop - with what systemd told this process, and what
        /// tells systemd how the node is.
        /// </summary>
        /// <remarks>
        /// <para>
        /// Started by systemd, there is no prompt, even where the unit gave the
        /// process a terminal (StandardInput=tty): nobody is looking at it, and
        /// the command line is served over SSH. systemd is told READY=1 here,
        /// once the node listens - every program comes here after its start
        /// and its banner - and STOPPING=1 as soon as it is to stop; where the
        /// unit asks for a watchdog (WatchdogSec=), WATCHDOG=1 at half its
        /// interval until then.
        /// </para>
        /// <para>
        /// Without SSH a node under systemd has no command line anywhere, which
        /// is allowed - somebody may want exactly that - but said as a warning,
        /// in the journal and in 'systemctl status'.
        /// </para>
        /// </remarks>
        /// <param name="Systemd">What systemd told this process.</param>
        /// <param name="Notifier">What tells systemd how the node is; the socket systemd named by default.</param>
        /// <param name="AlsoStoppedBy">A task whose end stops the node as well, as the energy meter's Modbus server's does.</param>
        public async Task RunUntilStopped(SystemdEnvironment  Systemd,
                                          ISystemdNotifier?   Notifier,
                                          Task?               AlsoStoppedBy  = null)
        {

            var ownNotifier  = Notifier is null ? SystemdNotifier.For(Systemd) : null;
            Notifier       ??= ownNotifier!;

            var canBeTypedAt = !Console.IsInputRedirected  &&
                               !Console.IsOutputRedirected &&
                               !Systemd.IsService;

            if (Systemd.IsService)
            {

                if (Node.SSHURL is String sshURL)
                    Node.Log.Notice($"Started by systemd: no command line at the console; it is served over SSH alone, on {sshURL}.",
                                    Node.Kind.Tag, "systemd");

                else
                    Node.Log.Warning($"Started by systemd with SSH switched off: this {Node.Kind.Noun} has no command line at all, " +
                                      "only its web interface. Leave --no-ssh out, or say \"ssh\": { \"enabled\": true } in its configuration file, for one.",
                                     Node.Kind.Tag, "systemd");

            }

            else
            {
                Console.WriteLine(canBeTypedAt
                                      ? "Type 'help' for what can be typed here, 'quit' or Ctrl+C to stop."
                                      : "Press Ctrl+C to stop. (No terminal here, so nothing to type at.)");
                Console.WriteLine();
            }

            Notifier.Notify($"READY=1\nSTATUS={StatusOf(Node)}");

            // A timer let go of may still be running its callback: the gate
            // keeps a WATCHDOG=1 from following the STOPPING=1.
            var watchdogGate  = new Lock();
            var watching      = true;

            var watchdog      = Systemd.WatchdogInterval is TimeSpan interval
                                    ? new Timer(_ => { lock (watchdogGate) { if (watching) Notifier.Notify("WATCHDOG=1"); } },
                                                null, TimeSpan.Zero, interval / 2)
                                    : null;

            var stopped = new TaskCompletionSource(TaskCreationOptions.RunContinuationsAsynchronously);

            void OnCancelKeyPress(Object? Sender, ConsoleCancelEventArgs Event)
            {
                Event.Cancel = true;
                stopped.TrySetResult();
            }

            Console.CancelKeyPress += OnCancelKeyPress;

            PosixSignalRegistration? terminated = null;

            try
            {
                terminated = PosixSignalRegistration.Create(PosixSignal.SIGTERM, context => {
                                 context.Cancel = true;
                                 stopped.TrySetResult();
                             });
            }
            catch (PlatformNotSupportedException)
            {
                // Where there is no SIGTERM there is nothing that sends one.
            }

            // SIGHUP is 'systemctl reload' (ExecReload= of the unit) - under
            // systemd alone. Anywhere else it is the terminal going away,
            // which ends a program as it always did.
            PosixSignalRegistration? hungUp = null;

            if (Systemd.IsService)
            {
                try
                {
                    hungUp = PosixSignalRegistration.Create(PosixSignal.SIGHUP, context => {
                                 context.Cancel = true;
                                 _ = ReloadFor(Notifier);
                             });
                }
                catch (PlatformNotSupportedException)
                { }
            }

            _ = AlsoStoppedBy?.ContinueWith(_ => stopped.TrySetResult(), TaskScheduler.Default);

            var promptLeft = false;

            try
            {

                if (canBeTypedAt)
                    promptLeft = await Prompt(stopped.Task);

                else
                    await stopped.Task;

            }
            finally
            {

                // The moment the node is to stop, whoever said so: what comes
                // after it - closing the listeners and the connections - is the
                // stop, which systemd gives TimeoutStopSec= before it kills.
                lock (watchdogGate)
                    watching = false;

                watchdog?.Dispose();
                Notifier.Notify("STOPPING=1\nSTATUS=Stopping.");
                (ownNotifier as IDisposable)?.Dispose();

                // The console back to the log alone. A prompt left standing -
                // Ctrl+C, SIGTERM or the task stopped the node while somebody
                // was typing - would otherwise be put back under every entry
                // the shutdown writes, and stay the last line on the screen.
                // Its line is ended first, or the first of those entries would
                // start right behind what was typed. With a lock of its own,
                // as after a prompt that broke.
                var padlock = new Lock();

                lock (padlock)
                {

                    Node.ShareConsoleWith(write => { lock (padlock) { write(); } });

                    if (promptLeft)
                        Console.WriteLine();

                }

                Console.CancelKeyPress -= OnCancelKeyPress;
                terminated?.Dispose();
                hungUp?.Dispose();

            }

        }

        #endregion

        #region ReloadFor(Notifier)

        private readonly SemaphoreSlim reloading = new (1, 1);

        /// <summary>
        /// Reload the node (<see cref="WWCPNode.Reload"/>), telling systemd that
        /// it does - RELOADING=1, with the time of the monotonic clock that
        /// Type=notify-reload asks for - and that it is ready again once it
        /// has. One reload at a time: a SIGHUP during one waits for it.
        /// </summary>
        /// <param name="Notifier">What tells systemd how the node is.</param>
        public async Task ReloadFor(ISystemdNotifier Notifier)
        {

            await reloading.WaitAsync();

            try
            {

                Notifier.Notify($"RELOADING=1\nMONOTONIC_USEC={MonotonicMicroseconds()}\nSTATUS=Reloading.");

                try
                {
                    await Node.Reload();
                }
                catch (Exception e)
                {
                    Node.Log.Warning($"Reloading failed: {e.Message}", Node.Kind.Tag, "systemd");
                }

                Notifier.Notify($"READY=1\nSTATUS={StatusOf(Node)}");

            }
            finally
            {
                reloading.Release();
            }

        }

        /// <summary>
        /// CLOCK_MONOTONIC in microseconds, which the stopwatch reads on Linux.
        /// </summary>
        private static Int64 MonotonicMicroseconds()

            => (Int64) ((Int128) System.Diagnostics.Stopwatch.GetTimestamp() * 1_000_000 / System.Diagnostics.Stopwatch.Frequency);

        #endregion

        #region (static) StatusOf(Node)

        /// <summary>
        /// What 'systemctl status' says the node is doing, in one line: where
        /// its web interface is, and its command line over SSH.
        /// </summary>
        /// <param name="Node">The running node.</param>
        public static String StatusOf(WWCPNode Node)

            => (Node.SSHURL is String sshURL
                    ? $"{Node.Kind.CapitalisedName} on {Node.WebInterfaceURL}, command line on {sshURL}."
                    : $"{Node.Kind.CapitalisedName} on {Node.WebInterfaceURL}, no command line.").
               ReplaceLineEndings(" ");

        #endregion

        #region (private) Prompt(Stopped)

        /// <summary>
        /// The prompt, until it is quit or the node is to stop - and a new one
        /// where one broke. Says whether a prompt is still standing, with
        /// whatever was being typed at it when the node was told to stop.
        /// </summary>
        private async Task<Boolean> Prompt(Task Stopped)
        {

            var brokeAtOnce = false;

            while (true)
            {

                // From here two things write on one screen: this command line,
                // and the node's log from whichever thread did the thing it is
                // reporting. So the log stops writing of its own accord and
                // asks the command line for the screen instead - which takes
                // the half-typed command off it, writes the entry whole, and
                // puts the command back with the cursor where it was.
                Node.ShareConsoleWith(WriteBlock);

                // On a thread of its own, because Console.ReadKey blocks the one
                // it is called on: awaited directly, the command line would keep
                // this thread inside ReadKey and Ctrl+C would have nobody left
                // to wake.
                var since   = System.Diagnostics.Stopwatch.GetTimestamp();
                var typing  = Task.Run(Run);

                await Task.WhenAny(Stopped, typing);

                // Quit - or stopped, and then the prompt is still reading keys.
                if (!typing.IsFaulted)
                    return !typing.IsCompleted;

                // A command line that broke is not somebody asking for the node
                // to stop. What broke it first, in the vehicle and the charging
                // station, was a line typed wider than the window: until Styx
                // learned to show such a line through a window onto it, it
                // threw out of the line editor - measured in 80 columns,
                // "Parameter 'left', actual value was 80" - and a program that
                // took that for 'quit' shut down with exit code 0. That cause is
                // gone; this is for the next one.
                //
                // The console goes back to the log first, with a lock of its
                // own, because the command line's way of writing may be what
                // broke: a prompt that fails while drawing itself stays
                // registered as the line on the screen, and every entry after
                // that fails trying to take it off again.
                //
                // Then a new prompt - unless the last one was already a new one
                // and broke again the moment it started. That is a console a
                // prompt cannot be drawn on at all, and asking a third time
                // would only fail a third time. How fast the first one broke
                // says nothing: a line pasted in straight after the start is
                // still a line.
                var padlock = new Lock();

                Node.ShareConsoleWith(write => { lock (padlock) { write(); } });

                var atOnce = System.Diagnostics.Stopwatch.GetElapsedTime(since) < TimeSpan.FromSeconds(1);
                var giveUp = atOnce && brokeAtOnce;

                brokeAtOnce = atOnce;

                // On one line, as every entry is: the message of an exception
                // may carry line breaks of its own, and a second line of an
                // entry has no time, no level and no tags.
                var why = typing.Exception?.GetBaseException().Message.ReplaceLineEndings(" ");

                Node.Log.Warning(
                    $"The command line stopped working: {why} " +
                    (giveUp
                         ? $"A new one broke again as soon as it started, so there is none; the {Node.Kind.Name} keeps running, and Ctrl+C stops it."
                         : "A new one is started."),
                    "cli"
                );

                if (giveUp)
                {
                    await Stopped;
                    return false;
                }

            }

        }

        #endregion

    }

}
