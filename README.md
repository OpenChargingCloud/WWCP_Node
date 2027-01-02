# WWCP Node

[![CI](https://github.com/OpenChargingCloud/WWCP_Node/actions/workflows/ci.yml/badge.svg)](https://github.com/OpenChargingCloud/WWCP_Node/actions/workflows/ci.yml)
[![Nightly](https://github.com/OpenChargingCloud/WWCP_Node/actions/workflows/nightly.yml/badge.svg)](https://github.com/OpenChargingCloud/WWCP_Node/actions/workflows/nightly.yml)

What every one of these programs is before it is anything in particular: a
log, a configuration file, name resolution and the time, a certificate store,
accounts, and an HTTP server with a web interface behind it.

A simulated electric vehicle, a charging station and an energy meter differ
in what they do and agree on everything around it - where they read the time
from, who may sign in, what a day's log file is called. Each of them used to
grow that for itself, and the vehicle's version is the one that ended up here.
`WWCPNode` is that part, on its own; a kind of node is a class built on it
that adds its own sections to the same configuration file, its own routes to
the JSON API every node has below `/api`, and its own bundle to serve. [EV](https://github.com/OpenChargingCloud/EV)
is the first of them: one `WWCPNode` with a battery.
[ChargingStation](https://github.com/OpenChargingCloud/ChargingStation) is the
second: one with EVSEs, a display on a port of its own, and the roles of the
people who run it.
[LocalController](https://github.com/OpenChargingCloud/LocalController) is the
third: one between a CSMS above it and the charging stations below, which have
a port of their own to connect to.


## What is in it

| | |
|---|---|
| `WWCPNode.cs` | the node: its log, its clients, its store, its accounts and its web server, made in that order |
| `WWCPNode.Clock.cs` | what time it thinks it is, and what that is worth |
| `WWCPNode.Diagnostics.cs` | asking a name server or a time server something, step by step, for a page to show |
| `WWCPNode.TimeServerCertificates.cs` | which certificates of its time servers it believes: the machine's roots, its own, and the fingerprints a server is held to |
| `NodeKind.cs` | the five names a kind of node goes by |
| `BuiltFrom.cs` | what the node was built from: every assembly of ours it runs, and the commit each was built from - for the banner, the Configuration page and a bug report |
| `CommandLine/` | `NodeCLI`, the command line every kind of node has: its commands, `syncNTS` among them, and the console from the first prompt until 'quit', Ctrl+C, SIGTERM or the end of a task it is given, after which the log has the screen to itself again. And what a kind's program does before it: the switches every node has, the certificate store's among them, with the rest left for the kind (`NodeArguments`), what -h says of them (`NodeUsage`), why a node could not be set up or could not start and what the command line puts into the store (`NodeProgram`), and the banner, the kind's lines in their places (`NodeBanner`) |
| `WWCPNode.SSH.cs`, `WWCPNode.SSHConfiguration.cs`, `SecureShell/` | the command line over SSH: the server, its host key, who may sign in with which key (`NodeSSHAuthenticator`, asking the keys kept with the account; `AuthorizedKeysStore`, reading what is handed over), what the program says about it (`SSHSettings`), and the server as its page shows and changes it - see "The command line over SSH" below |
| `WWCPNode.Sftp.cs`, `SecureShell/SftpArea.cs`, `SecureShell/NodeSftpFileSystem.cs` | the node's files over SFTP: its areas, the log files for every node and what a kind adds (`SftpArea`), and what one account sees of them in one session (`NodeSftpFileSystem`) - see "Files over SFTP" below |
| `PortUnavailableException.cs` | a port the node has to have, and cannot get - which one, and what it was for, said in a sentence rather than in a stack trace |
| `Certificates/` | the store: what a certificate is for, what may go in, and what survives a restart |
| `Configuration/` | the file, and one record per section of it that every node has: `dns`, `nts`, `certificates`, `roles`, `ssh` |
| `Logging/` | one log for everything: in memory, on the console, in a file, what the libraries below say through it - and, signed, what bears on the time and the trust |
| `WWCPNode.Certificates.cs` | what the node says about its store, and what a kind of node adds to it or needs a certificate for |
| `Web/` | who may do what: the resources of a node, the three operations on them, and the roles that carry them - and `NodeHTTPAPI`, the JSON API every node has |
| `Frontend/` | what every kind of node's web interface shares: TypeScript and SCSS that each kind bundles into its own, imported as `@node/...` - see "The web interface" below |
| `WWCP_Node_TestKit/` | what every kind of node's test suite shares: `NodeConformanceTests`, the tests every node has to pass against its own JSON API, and the helpers they are written with - see "Testing a kind of node" below |
| `WWCP_Node_Tests/` | six hundred and twenty-seven tests, none of which constructs a vehicle, a station or a controller: the node's own code - its log, its clock, its file, its start - which the suites of the kinds each used to carry a copy of, the conformance suite asked of a node of no particular kind, and five over a real key exchange with a time server of Norn's own |


## A kind of node

`WWCPNode` is a class, not an abstract one. Constructed with nothing it is a
node of no particular kind - listening on port 2593, called "WWCP node" in
its own log, with no web interface - and that is what the tests construct.
A kind of node derives from it and says what it is:

```csharp
public class EV : WWCPNode
{
    public static new readonly IPPort DefaultHTTPPort = IPPort.Parse(2347);

    public EV(IPPort? HTTPPort = null, WWCPConfigFile? ConfigFile = null, ...)

        : base(Kind:      new NodeKind(Name:           "electric vehicle",
                                       Tag:            "vehicle",
                                       Product:        "EV",
                                       Organization:   "Vehicle",
                                       LogFilePrefix:  "ev"),
               Version:   typeof(EV).Assembly.GetName().Version?.ToString(3),
               HTTPPort:  HTTPPort ?? DefaultHTTPPort,
               Frontend:  new EmbeddedContentSource("cloud.charging.open.EV.HTTPRoot.", typeof(EV).Assembly),
               ...)
    { ... }
}
```

The five names are five because they are read in five places and spelt for
each. `Name` is read in a sentence - "The electric vehicle is shutting down." -
and is lower case for that reason; it is what the node calls itself in
everything it says, "the clock of this charging station" rather than "the
clock of this node". `Tag` is the word in square brackets on every entry
about the node itself. `Product` follows "OpenChargingCloud" in the name the
HTTP server and the accounts go by: what the Configuration page shows as the
server's name, and what the few answers Hermod gives by itself - the
accounts' refusals among them - carry as their `Server` header. The node's
own answers, the web interface and a kind's JSON API, carry none.
`LogFilePrefix` is what a day's log
file is called before its date. And `Organization` is the identifier of the
one organization the accounts are in, which is written into the accounts file
at the first start and read back at every start after it - so it is the one
of the five that must never change once a node has run.

The port is the kind's to give and to pass, not the node's to guess: a node
that took a default of its own for a kind that forgot to pass one would
listen somewhere nobody expects.

Beyond the names, a kind of node adds to the node in eight places:

* **Its own sections of the configuration file.** The node reads the file
  once and keeps the whole document as `ConfigurationDocument`; the kind
  takes its sections from there rather than reading the file a second time.
  See below for why one file carries both.
* **Its JSON API**, registered within `HTTPServer` below `HTTPRootPath` -
  `/api` under the base path unless the constructor was told otherwise: a
  class derived from `NodeHTTPAPI`, which has what every node answers, with
  the kind's own routes on top. See "The JSON API" below.
* **What it says once it is up, and what it ends before the server stops:**
  `OnStarted()` and `OnStopping()`. The event streams of its JSON API are not
  the kind's to end: `Stop()` ends them itself, before `OnStopping()`, because
  the server waits for every request it started and a request waiting for the
  next log entry is not woken by closing the sockets. A local controller hangs
  up on its CSMS there, and closes the port its stations connect to.
* **What it listens on beside the node's own port:** `OnListening()`, asked
  once the node's port is had and before the node calls itself started. A
  charging station takes its display's port there - a second server, so that
  the screen in the car park and the administration are two sockets bound to
  two addresses. A port it cannot have is a `PortUnavailableException` that
  names what the port was for, a `NodePort` of the kind's own; the start ends
  with it, and the node lets go of its own port again on the way out.
* **What it overhears:** `TraceTags`, the table the debug bridge tags a line
  by - a needle and the tag it stands for, in place of the default rather
  than on top of it. A local controller hears OCPP going past it in both
  directions, so its table says which side a line is about, the CSMS or a
  station; a kind that hands in none gets `TraceBridge.DefaultTags`, what a
  vehicle and a charging station overhear.
* **What it keeps certificates of:** `CertificateKinds`, the kinds of
  certificate its store keeps - all thirteen by default, a vehicle's seven and
  the four of TLS in general, `tlsServerIdentity` for a kind with
  listeners of its own, and `tlsIntermediate` for a kind that lets clients
  in by their certificates. A kind that hands in none has no store
  directory at all: a store holding a vehicle's seven empty directories
  beside a node that keeps none of them was a promise nobody was keeping. And `CertificateUsages`, what a TLS root or a server
  certificate is offered beside the node's `dns` and `nts` - a backend it
  connects to, say - and `CertificateListeners`, which of its listeners a TLS
  server identity is offered. A kind of its own is a `CertificateKind.Define` of its
  own.
* **Which keys it makes for itself:** `CertificateRequestKinds`, the kinds of
  identity whose key is made on the node rather than brought to it - none by
  default. A key made here waits below `<store>/requests/` with its signing
  request (`CertificateStore.TryCreateRequest`), made to a template -
  `tls-client`, `modbus-tls` with the role its holder may play, `tls-server`
  for the names it is reachable as - and asking for the key usages somebody
  ticked. The certificate that comes back is matched to its key
  (`TryAnswerRequest`) and the two are an identity of the store from then on,
  like one that was brought with its key. The pages of the store show it:
  a **New key** tab where a kind of the page is made keys for, the keys that
  wait among what the node presents, and an upload that takes a certificate
  without its key as the answer to a request - under
  `/api/v1/certificates/requests`.
* **Who may do what:** `Resources`, the names of what it adds for a role to
  read, edit or run, and `RoleDefinitions`, its roles and what each of them
  may do - see below.
* **What it is, for the Configuration page:** `ConfigurationJSON()` is
  virtual and answers with the node's cards - `http`, `web`, `log`, `time`,
  and `assemblies`, one line per repository with the commit it was built
  from, and its assembly only where two repositories share a name - and the
  kind adds its own on top.
* **Its command line:** a kind derives its own from `NodeCLI`, gives it the
  prompt it wants and registers its type, so that its own commands - built
  from that type - are found in its assembly beside the node's. It has a
  second constructor taking a terminal and a caller, and the program sets
  `CommandLines` to it before the start, so that a session over SSH gets the
  kind's commands and not only the node's; it hands its switches' `SSH` to
  the node, which is what serves the command line over SSH at all. Its
  Program.cs prints `BuiltFrom.BannerLines()` in its banner and ends in
  `RunUntilStopped()`: a prompt where somebody can type, waiting where
  nobody can, and the log sharing the screen with the prompt. What it
  refuses of its own switches it says through `NodeProgram.Say(Error, Line)`,
  as the node says its own: at 80 columns, a number with the word before it,
  and a line that begins with a space whole. A banner of its own says a name
  server through `NodeBanner.NameServer(Server)`, as the node's does. Both
  were the node's alone, and the electric vehicle and the energy meter kept
  copies (asked for by the EV and the meter). The node's banner says every
  name server on a line of its own, and a band of time servers on as many
  lines as 80 columns need, the rest below the first at the column: the
  PTB's four, which every node asks where its file names none, made one line
  of 83 (found by the CSMS). A band's priority has a line of its own where
  it would not fit beside the last server (found by the EMSP). Where the web
  interface comes from is broken between its words the same way - 100
  columns at the gateway (found by the gateway and the EV) - and where the
  accounts are is said in full, without a separator at the end, as the other
  files are (found by the EV).

And the bundle: a kind of node hands in an `IStaticContentSource` - the
files webpack built, embedded into its assembly - and the node serves it at
the base path as a single-page application. The page itself is the node's,
`Frontend/src/index.html`: the kind's webpack writes its title, what it is
and the version of its frontend into it, and the node fills in five
placeholders on the way out: `{{ServerVersion}}`, `{{NodeName}}`,
`{{BasePath}}`, `{{APIBase}}` and `{{ExtBase}}`. A bundle that reads where
it is and where its API is out of those, rather than assuming `/` and
`/api/v1`, is one that still works once somebody mounts it below a base
path. A node handed no bundle has no web interface, and says so once, in
an ordinary line.


## One file, and whoever reads it

Everything a node can be told in writing is in one file beside it,
`configuration.json` by default - one file rather than one per subject,
because these settings are read together, changed together and backed up
together, and because "what is this node configured as" should have one
answer that fits on a screen.

The file has sections, and `WWCPConfigFile` knows nothing about what they
mean: it reads and writes sections, and what a section says is the business
of whoever asked for it. `WWCPConfiguration` takes the sections every node
has - `dns`, `nts`, `certificates`, `roles`, `ssh`, `web` - and passes the
others over without a word; the kind of node takes its own from the same
document. That is what lets a vehicle keep its battery in the same file its
name servers are in, and what lets a file written by a newer node still start
an older one.

Every section is optional and so is every field inside it. A section that is
absent is not a section set to nothing: it means the file has no opinion, and
whatever the node was handed at construction stands - and a node handed
nothing falls back to the system default. So the order is: system default,
then what the constructor was given, then what the file says, each one only
where it actually speaks. Three rules hold for every field, wherever it is
read from: absent comes back as nothing and the caller leaves what it had;
present but of the wrong kind is an error and never a silent nothing, because
whoever wrote `"useCache": "yes"` deserves to be told; and an explicit `null`
counts as absent, so that a page may send a whole object with the fields it
does not touch left empty.

A save from a page goes through the same door. It merges the fields it was
sent into one section and leaves the rest of that section - and every other
section - exactly as it was, because what a page does not offer it must not
be able to delete: a form with six checkboxes sends six checkboxes, and a save
that replaced the whole section would take the name servers with it. The
document is read from disk for every save rather than kept in memory, so an
edit made by hand since the start is not undone by the next click, and it is
written through a temporary file moved into place, so that a process dying
mid-write leaves the old configuration behind rather than half of the new one.
Nothing in the file is secret. The one secret a node has, the password of its
account, stays where the HTTPExt API keeps it.


## Name resolution and the time

The two sections a vehicle, a charging station and an energy meter share, so
that one file can be written once and copied:

```json
{
  "dns": { "enabled": true, "servers": [ "192.168.1.1" ] },
  "nts": { "groups": {
    "legal": { "enabled": true,
               "servers": [ "ptbtime1.ptb.de", "ptbtime2.ptb.de",
                            "ptbtime3.ptb.de", "ptbtime4.ptb.de" ],
               "minServers": 2,
               "checkEverySeconds": 900,
               "legalTimeAuthority": "PTB" }
  } }
}
```

The `dns` block above is one name server, asked over UDP on port 53. An entry
of `servers` is an address or a host name, or an object saying more than
that, which is the form a page writes the list back in:

```json
{ "address": "192.168.1.1", "port": 53, "transport": "UDP", "queryTimeoutSeconds": 2 }
```

`udp://192.168.1.1:53` is how the log names a name server, not a form the
file takes; a file saying it is refused at the start, with the entry named.
Beside the servers the section may set `queryTimeoutSeconds`,
`recursionDesired`, `useCache`, `dnssecOK`, `followCNAMEs`, `maxCNAMEFollows`
and `maxRetries`; what it does not mention keeps what the DNS client was made
with. Without `servers` the node asks the servers its DNS client was made
with - the operating system's, for a client that looked for them - and a
save of `"servers": null` takes the file's list away and goes back to those,
held to nothing; `serversFrom` in `GET /api/v1/configuration/dns` says
`file` or `start`, and the DNS page has a button for going back. An empty
list is refused. Switching name resolution off
is done by taking the client's servers away, which is what being switched off
actually means for everything holding that client - and the list waits beside
it for being switched back on.

An entry may give its server an `"id"`, which is what a CSMS knows it by: the
instance of its `DNSServerController` (Secure DNS). It is written as a time
server's id is - lower-case letters, digits and hyphens, beginning with a
letter, at most 50 of them - and no two servers have the same one. A server
without one is `dns-<n>` for its place n, or the next number not taken, so
`GET /api/v1/configuration/dns` names every server with an id, and a page or
a CSMS sending the list back writes those ids into the file, where they stay
whatever is added or taken away around them. A change of the ids is part of
the change line: `server ids = dns-1, dns-2`.

All servers are asked at once, and the first answer wins: beside servers
reached over TLS or HTTPS, one asked in clear text - over UDP, TCP or plain
HTTP - is where whoever is on the path answers first, and the log warns of
such a list. `"encryptedOnly": true` asks the encrypted servers alone. Those
in clear text the node has already stay in the file and are not asked, so
switching it off asks them again; while it is on, a server in clear text the
node does not have yet - a new one, or one whose address, port or transport
changed - is refused, with its entry named, and so are a list with no
encrypted server and a save of `"servers": null` where the servers the node
was started with are in clear text, as the operating system's are. The
change line says what is no longer asked: `encrypted only = True, not asking
udp://192.168.1.1:53`. The pre-flight of a change (`ResolveWithAsync`) asks
as the change would, and refuses what it would refuse. It says apart which
names do not resolve and which no name server answered for in time: the
latter may well resolve, so whoever holds on to a name should not give it up
for one of them.

A name server reached over TLS or HTTPS shows a certificate, and is judged by
it at every handshake the way a time server is at its key exchange - see
below: issued for the address it is connected to at, chaining to a root this
machine trusts or to a TLS root of the node's store for `dns`, and, where its
entry says so, one it is held to:

```json
{ "address": "1.1.1.1", "transport": "TLS", "trustOnFirstUse": "root" }
```

The same keys as a time server's - `certificateFingerprint(s)`,
`rootFingerprint(s)`, `onMismatch`, `trustOnFirstUse` - and on an entry asked
over UDP, TCP or plain HTTP they are refused, because such a server shows no
certificate to hold it to. A name server does not bear on the time, so what is
news about one is tagged `security` and goes into the metrological log only
where its entry says `record`. Its connection is kept open between queries, so
a change to what it is held to closes the one it has, and the pin counts from
the next query. The DNS answer says per server what it is held to, what the
node made of its certificate last and what it was last believed with, and a
test of the name servers says what was made of every certificate it met.

The `nts` block above is what a node asks when the file says nothing at all:
the PTB's four, of which two have to answer, as its legal group. Every key of
a group, and what it is when absent:

| Key | Default | |
|---|---|---|
| `enabled` | `true` | whether to ask at all |
| `servers` | the four above | a list, see below |
| `minServers` | `2`, or all of them when fewer | how many must answer for the group to have a time |
| `maxDeviationSeconds` | `60` | how far apart they may be before it is written down; not how far apart they may be and be believed, see below |
| `hostname` | - | one server instead of a list |
| `ntsKEPort`, `ntpPort` | `4460`, `123` | for that one server |
| `timeoutSeconds` | `10` | per request |
| `checkEverySeconds` | `900` | how often the clock is checked |
| `errorLogging` | `5` | failed checks in a row before that is written down |
| `maxErrors` | `10`, `50` for "local" | failed checks in a row before what rests on the group is limited |
| `preflightSeconds` | `false` | after how long without a round each server is first sent its query, whose answer is ignored - the white paper's Preflight, chrony's `presend`, not the pre-flight check of name resolution; `false` for never |
| `legalTimeAuthority` | - | who the operator says stands behind it |
| `legalTimeToleranceSeconds` | `1` | how far off the clock may be |
| `legalTimeMaxAgeSeconds` | `3600` | how old the last check may be |
| `offsetReportingThresholdSeconds` | `5` | how far off a check may find the clock before that is reported; `false` for never |

The section names its groups under `groups`, and the one above is the legal
one. A node may have more - the white paper's NTP client groups, of which
"legal" and "local" are the well-known names - each with the keys above:

```json
"nts": { "groups": {
  "legal": { "servers": [ "ptbtime1.ptb.de", "ptbtime2.ptb.de" ], "minServers": 2,
             "legalTimeAuthority": "PTB" },
  "local": { "servers": [ "lc1.local" ], "checkEverySeconds": 30,
             "displayName": { "en": "Local time", "de": "Lokale Zeit" } }
} }
```

A group's name is lower-case letters, digits and hyphens, beginning with a
letter. `displayName` is what a page calls it - one text for every language,
or one per language - and without it a page says "local time". Only the legal
group may say `legalTimeAuthority`, `legalTimeToleranceSeconds`,
`legalTimeMaxAgeSeconds` and `offsetReportingThresholdSeconds`, because legal
time rests on it and on nothing else; its checks go into the metrological log,
every other group's into the log like anything else.

The node does not set its clock, it measures how far off it is. A check of
the legal group that finds it at least `offsetReportingThresholdSeconds` off -
the five seconds of the Secure Time Synchronization white paper, section 2.2,
in whole seconds from 1 to 86400 - is written into the metrological log as
security critical and raised as `OnNTSOffsetReached`, which a charging
station tells its CSMS as the security event `SettingSystemTime`. That is
said once: again only after a check has found the clock closer, which is
written down as well. The legal group naming no server is the PTB's four; any
other group has no default, is switched off while it names nobody, and is
refused switched on without a server.

Every group counts its checks that produced no time, by the white paper's
two numbers: at `errorLogging` in a row (5) that is written down, and at
`maxErrors` (10, and 50 for "local") what rests on the group's time is
limited - a dynamic tariff on legal time, load management on local time.
Whatever rests on a group decides what that takes away; the node says so in
`NTSGroup.IsLimited`, `OnNTSGroupLimited`, the group's JSON and on its tab.
The first check that produces a time again is written down as the end of the
run. Changing a group's servers or switching it off starts the count from
none, and the log says why. The count is kept in memory and starts from none
at every start.

A section with keys outside of `groups` is refused at the start, with where
they belong: the flat section of the files from before there were groups is
not read any more, and a save never moves it into a group for anybody - it is
refused as the next start would refuse it, and the file is left as it was.
No `nts` section at all, and `"nts": { }`, is the legal group as the node
makes it; `groups` without a legal one is a node
without legal time, which a country without the idea for charging stations
has, and whose clock says it is not legal time - and
`"groups": { }` is a node that checks its clock against nobody.

An entry of `servers` is a host name, or an object saying more than the name:

```json
{ "hostname": "time.local", "priority": 0, "ntsKEPort": 4460, "enabled": true }
```

`"aead": "AES-SIV-CMAC-256"` - or `"AES-128-GCM-SIV"` - has the server's key
exchange offer that one AEAD algorithm alone. Without it, the key exchange
offers both, AES-128-GCM-SIV first, and the server chooses. Those two are what
the time library offers: it can perform AES-256-GCM-SIV as well, but has never
run it against another implementation's server, so it can't be named. Like
what a server is held to, it goes by the server's name across every group.
The first entry that names an algorithm decides, so a group listing the same
server without one doesn't undo it. A server whose algorithm changes lets go
of its key exchange, and the next round makes a new one. Each server in the
answer says what its own entry names as `aead` (null where the server
chooses), and what its last key exchange agreed on as `aeadAlgorithm`. The
algorithms an entry may name are `limits.aeadAlgorithms`.

`"minRefreshSeconds": 43200, "maxRefreshSeconds": 86400` say when the
server's key exchange is made again: at a random time between the two after
the last one, so that many nodes don't reach the same server at the same
moment. The key exchange is the only moment the server's certificate is
checked, and cookies alone would go on for much longer. Left out, it's 12 to
24 hours, as the Secure Time Synchronization white paper says - before, it
was half an hour. Each may be from 60 seconds to 60 days, and the latest is
never before the earliest; an entry setting one of them has the default for
the other, unless that would put the latest before the earliest. A server
whose cookies run out makes a new key exchange at once, whatever these say,
and one that fails when it's due isn't asked until a new one succeeds. By the
server's name across every group, as its AEAD algorithm; a change lets go of
the key exchange. Each server in the answer shows what its own entry sets
(null where it sets nothing), and when the next one is due as `nextExchange`.
The bounds and the defaults are `limits.minRefresh`, `maxRefresh`,
`defaultMinRefresh` and `defaultMaxRefresh`.

`"delayAsymmetryMs": -0.05, "delayVarAsymmetry": -0.5` correct the offsets
measured with the server for what's known about the path to it, as chrony's
`offset` and `asymmetry` do. `delayAsymmetryMs` is added to every offset:
where packets there are on average 0.1 ms slower than packets back, the
offset is 0.05 ms too large, and the correction is -0.05. `delayVarAsymmetry`
says where a measurement held up beyond the shortest of the server's last 16
delays was held up, from -0.5 (all on the way there) to +0.5 (all on the way
back); the offset is corrected by it times the hold-up. Left out or 0, nothing
is corrected. At most a second either way, and a half. By the server's name
across every group; each server in the answer shows what its own entry sets,
and the bounds are `limits.maxDelayAsymmetryMs` and `maxDelayVarAsymmetry`.

`"ntsKEHostname": "ke.example"` names a key exchange server other than the
server itself, the white paper's NTSKEServerURL. The keys and cookies come from
there, and the server's host name is asked for as the NTP server by an NTPv4
Server Negotiation record; the NTP server is still the one the response names,
or the key exchange server where it names none. The certificate checked is the
key exchange server's, against its name; what the server is held to stays
under the server's name. By the server's name across every group; a change
lets go of the key exchange. Each server in the answer shows what its own
entry names as `ntsKEHostname`.

`"signedResponses": true` asks the server for a digitally signed response
after every measurement - the white paper's SignedResponses. It's asked for
after the measurement and not in it, as a second, scheduled response, so the
signing slows down nothing measured, and it costs no cookie. Every signed
response goes into the metrological log: the server, the key it names,
whether the signature is that key's - checked against the public keys its key
exchange fetched - and the response itself in Base64. A signature that isn't
the key's is a critical security entry. A server asked for one counts toward
the quorum and in the median only where its signature checked: one that sent
no signed response, or one signed by a key that isn't its own or that its key
exchange didn't name, is not trusted, however well its answer authenticated.
A server is asked where any entry for it asks; a change lets go of the key
exchange. Each server's answer in a sync says `signed`.

`"versions": [ "v5", "v4" ]` names the versions of NTP the server is asked in,
the preferred one first - the white paper's Versions. The key exchange offers
them as its next protocols in that order, NTPv5 of draft-ietf-ntp-ntpv5-10 as
`0x8001`, and the server is then checked in the first one it agreed to: in
NTPv5 under NTS where that is NTPv5, with the cookies of the same key exchange.
Left out, NTPv4 alone, as before; `[ "v5" ]` alone makes a server that does
not speak NTPv5 fail its key exchange. A server asked for signed responses is
asked for them in the version it is checked in, NTPv5 as well. By the server's name across every group,
the first entry that names versions deciding; a change gets the server a new
key exchange at its next check. Each server in the answer shows what its own
entry names as `versions`, and the version it is checked in after its last key
exchange as `ntpVersion`.

`"ssh": { … }` has the server's key exchange go over SSH instead of TLS - the
subsystem `ntske/1@open.charging.cloud` of the white paper "NTS Key
Establishment over SSH", NTSSSH of the OCPP Device Model - for a time server
on a network without a PKI of its own:

```json
{ "hostname": "time.lan", "ssh": { "port": 22, "user": "ntske", "hostKeyPins": [ "SHA256:…" ] } }
```

The node signs in under `user` (left out, `ntske`) on `port` (left out, 22)
with a key of its own: `ssh/ntske_client_ed25519_key` beside its SSH host key,
made the first time it's needed and kept, never the host key itself. Whoever
runs the time server enters its public half into the `authorized_keys` there,
or has it signed by an SSH CA; a CSMS reads it as SSHClientPublicKey. There is
no certificate, so the server is believed by its host key alone:
`hostKeyPins` are SHA-256 fingerprints of the keys it may show, as
`ssh-keygen -l` writes them - of the key itself, not of a certificate - and
`hostCAs` those of SSH CAs whose host certificate for its name it may show.
A server held to none of them is believed by nobody. A host key that is none
of them is refused, unless `onMismatch` there says `record` or `accept`, as
for a certificate; on first use nothing is learned. Nothing of TLS applies:
`ntsKEPort`, `ntsKEHostname` and what a certificate is held to are refused
beside `ssh`. The key exchange offers the exporter of the connection (option
A) before a transported secret (option B), and its cookies are never renewed
over TLS - the next key exchange over SSH renews them. By the server's name
across every group, as everything else; a change lets go of the key exchange.
Each server in the answer shows what its own entry sets as `ssh`, the host key
it showed last as `sshHostKey`, and what that came to as `hostKeyJudgement`.

`"ssh": { "connection": "shared" }` has the key exchange go over the SSH
connection the node keeps to the SSH peer the server's host is, as one more
channel of it (section 8.3 of the white paper; SSHConnection `Shared` of the
Device Model): a CSMS or a local controller that serves
`ntske/1@open.charging.cloud` beside OCPP on its SSH listener. The node signs
in as that connection does, and the server is held to the host key the peer is
held to, so `port`, `user`, `hostKeyPins`, `hostCAs` and `onMismatch` are
refused beside it, and no key of the node's own is made. The connection is the
node's, not OCPP's: where nothing made it yet, the key exchange has it made,
and it goes on after the key exchange for whatever else shares it. Where the
host is no SSH peer of the node, or its connection may not carry a key exchange
now, the server cannot be reached for it, and no other way is tried; the
cookies it handed out before keep NTP going. Whoever knows the hosts says which
peers there are, with `AddSSHPeer` of the node: a charging station, for the
hosts of its `ssh://` connections. A file written before says
`"useOCPPConnection": true` for the same, and is read as it was.
The test of a server makes its key exchange over SSH as well.

A server may be held to more than every server is held to - certificates
it may show, roots its chain may end at, each by its SHA-256 fingerprint,
written the way a certificate authority, a browser or openssl writes one:

```json
{ "hostname": "time.local", "rootFingerprint": "4F:1C:…", "onMismatch": "record" }
```

One of a kind is written as above; several are a list under
`certificateFingerprints` or `rootFingerprints`, and the server may show any
of them - two certificates are a renewal that has been announced, two roots a
CA moving to a new one, written down before it happens. A server showing
another certificate is refused - its key exchange ends, and it gives no time -
unless `onMismatch` says otherwise: `record` uses its time all the same and
writes the mismatch into the metrological log, `accept` uses it and says so in
the log. Every one of the three is tagged `security`, and for a time server
the metrological log gets the mismatch whichever it is, because it bears on
the time.

`"trustOnFirstUse": "root"` - or `"certificate"` - holds a server to what it
was first believed with: the root its chain ended at, or its certificate,
written into its entry of the file the moment it is learned, as a pin
somebody typed would be, and changed or taken away there like one. The root
is usually the one to learn: a certificate is renewed every few months, and a
pin on it turns every renewal into a mismatch. It is learned only from a
certificate that was believed anyway - trust on first use narrows what is
believed, and never widens it.

A page sends the whole list back, from what it loaded, and a server may be
held to more by then: what is learned is written at the first key exchange
or handshake after a save, seconds later and with the page still open. So an
entry a page sends may say under `pinsAsShown`, in the keys the entry itself
uses, what the page showed its server held to, and then only what was
changed on the page is changed: a fingerprint the page did not show is kept,
one it showed and no longer sends is taken away, and `onMismatch` and
`trustOnFirstUse` are the page's where the page changed them. The node works
that out under the lock trust on first use writes under, so nothing can be
learned between the two. An entry without `pinsAsShown` is what its server is
held to from then on, as an entry of the file is - and so is a server the
node does not have under that name, or on that transport and port.

The certificate is judged at every key exchange, of the group and of a
detailed test alike, and in this order: is it issued for the server's name;
does its chain end at a root this machine trusts, or at a TLS root of the
node's own store for `nts`, or at a root the server is held to where the
store has that one under whatever kind; and is it one the server is held to.
A pin narrows what is believed and never widens it: a certificate that
matches its pin and chains to nothing is refused, and a server with a
certificate it signed itself is believed by importing that certificate as a
TLS root - which says the same thing, on purpose. A key exchange is reused
for as long as its cookies last, up to half an hour, so a change to what a
server is held to forgets the exchange it has, and the pin counts from the
next round. The same verdict at every round is written down once, and its
end again.

What a server was believed with is remembered, pinned or not, in
`known-servers.json` beside the configuration file - fingerprints and nothing
else, in the spirit of SSH's known_hosts - and a server believed with another
certificate than before is said, with both fingerprints, tagged `security`
and, for a time server, in the metrological log: a certificate renewed on
schedule and one somebody in between presents look alike to a node that holds
its servers to nothing, and here the second is at least a line in the log.
What was refused is not remembered, or the genuine certificate would look
like a change the next time.

The NTS answer says, per server, the fingerprint of the certificate it showed
last - which is what a pin is written down from - what it is held to, what
the node made of it, and what it was last believed with. The judgement is the
same for any server a node connects to - `JudgeServer` - and a name server
reached over TLS or HTTPS goes through it too, handed over by Hermod's DNS
client: see above.

Servers sharing a priority are one band and are asked together; a lower
priority is asked first. The four above share priority 0 because they are
peers, and putting them in separate bands would say something about them that
is not true. A group naming a single `hostname` and no list is a group of
one, held to a quorum of one, and a group asking two of it is refused. A lone `hostname` saved from a page replaces the list,
in effect and in the file alike - the file used to keep its list beside the
new name, and the next start made the list again. And `legalTimeAuthority`
sent as `null`, or as nothing between the quotes, takes the authority away,
from the file as well, where a null otherwise means "the file does not say". A quorum the servers could never reach is refused
wherever it arrives: at the start, before anything is asked, and from a page,
before anything is written - and a page's save is checked as the next start
would read it, because the quorum the file holds and a shorter list saved now
can each be fine and together be a file the next start stops over.

The whole group is asked on that interval, authenticated, and **the node's own
clock is never set from the answer**. What is measured is how far the clock is
off, and what is reported is what the servers that answered agree on, with a
line for each of them: two servers that agree catch what one cannot, a server
that is wrong rather than absent. They agree where they can all be right at
once, each within the error it admits, its root distance (RFC 5905 § 11.2.1,
and section 3.2.3 of the white paper): more than half of them have to, and at
least `minServers`. So a server that is seconds off is not believed by servers
that are right to milliseconds, and the log, the page and `syncNTS` name it; two
servers that contradict each other are no time. A server that may be wrong by a
second or more is not counted at all, and servers that smear leap seconds do not
belong into one group with servers that do not. One measurement engine for the life of the
node, because it holds the key exchange of each server between rounds, and a
new one per check would pay a TLS handshake to every server every time.

"Legal time" is not a claim a node can make on its own. It holds only while a
check against a time source **the operator has vouched for** is both recent
enough and close enough; without a named authority this is an ordinary clock
that happens to be checked, and `ClockJSON()` says so in as many words: the
time, the group it is checked against, when it was last checked and how far
off it was then - and `legal`, with a `why` when it is not, `notClaimed` among
them. A kind of node puts that behind a route of its own. `ClockIsSynchronised` is
the one-letter version of it for a signed record: whether a check has found a
time at all since the servers were last replaced.

Against whom it was checked is said for a screen, and a screen speaks the
language it is set to: so the one server of a group of one is named, as
`server`, and a group of more is counted instead - `asked` and `answered` by
the last check - rather than named in a phrase made up here in English. A
charging station's display puts those numbers into its own sentence.

A host name written back into the file carries the root label -
`ptbtime1.ptb.de.` - because that is the absolute form it was parsed into,
and not a stray character. What the node prints for somebody to read drops it
again.


## Certificates, and where they live

Everything a node believes and everything it presents is in one store: a
directory of files with an `index.json` beside them, addressed by a short
handle rather than by a path - for the kinds of certificate its kind of node
keeps, and no directory at all for a kind that keeps none. The directory is
`certificates` beside the configuration file unless the file's
`certificates` section or the constructor says otherwise - beside the file rather than below the working
directory, because a store that moved when somebody typed `dotnet run` from
somewhere else would be a different store, and for a published binary the
working directory is the one `dotnet clean` empties.

Two groups, and they behave differently in every respect that matters. A
**root** is what the node believes: `v2gRoot` for a station's chain, `moRoot`
for a contract's, `oemRoot` for a provisioning chain. Any number of each may
be switched on at once, all of them are believed, and none is ever chosen for
a session; a root is a PEM file with no private key in it, and a sub-CA
offered as a root is refused rather than accepted and useless. A
**credential** is what the node presents: the Vehicle certificate is who it
is, the contract certificate is who pays, the OEM provisioning certificate is
what it was born with, and the tariff certificate is what a station's signed
tariff is checked against. Exactly one of each is chosen, and that choice is
the kind of node's to make.

The store holds private keys **unencrypted**: a PKCS#12 is opened with its
password once, at import, and written back without one, so that any number of
certificates per role work without any number of passwords to carry. A file
that opens only with a password, and was given none - a PKCS#12, or a PEM
whose key is encrypted - is refused with just that, and the command line says
where the password goes: `--certificate-password`, or `<PRODUCT>_CERT_PASSWORD`.
It was refused with .NET's "with the provided password, the password may be
incorrect", where none had been provided (found by the EMSP). A file not built
as a PKCS#12 is not asked for a password at all. A kind that reads a PKCS#12
of its own, outside the store, asks `CertificateStore.OpensOnlyWithAPassword`
the same of it, and says where its own password goes (asked for by the
charging station, for its certificate for V2G). The file
system is what guards them, and the node says so at every start and at every
import. A file somebody copied into the right directory by hand is adopted at
the next reload, because on a machine somebody already has a shell on that is
the shorter way to install a certificate; a file that went away is dropped,
because an entry pointing at nothing would fail at a handshake instead of here.
An expired certificate may be imported - knowing it is there is the point -
and is active and not usable: somebody switches a certificate on, and time
switches it off.

Seven of the kinds are ISO 15118's, which a vehicle keeps. Four are TLS's in
general, which any kind of node may keep: `tlsRoot`, what a server it connects
to may chain to - a time server's key exchange, a backend - and which is
believed beside the machine's roots, not instead of them; `clientRoot`, what a
client connecting to it has to chain to - a root, or the issuing CA below one
that signs the clients and nothing else, since the root would let in whatever
else it signed, and the one trust anchor that may therefore be signed by
somebody else, as long as it is a CA; `tlsServer`, what a server it
connects to shows, kept to be recognised - never with a private key, which
would be that server's key in the wrong place; and `tlsIdentity`, who the
node is as a client, with its key - what it shows a server that asks, a CSMS
or a backend. The twelfth, `tlsServerIdentity`, is who a server of the node
is, with its key: what a listener of a kind with listeners of its own shows
whoever connects - a meter's Modbus/TLS port and its web interface. One kind
for both had a controller's sign-in to its CSMS and a meter's web interface
on one page, each offered the other's uses. The thirteenth, `tlsIntermediate`,
is an issuing CA: a CA between a root and a certificate shown to the node,
kept so that the chain of that certificate can be built where whoever shows
it does not send the CAs above it along. It is somebody else's, never with
its key, and never a root; and it is believed nothing by itself, which is
what tells it from a `clientRoot`: a chain built through it still has to end
at a root the certificate is held to. A kind of node keeps those it has
a use for, and `CertificateKindExtensions.ISO15118` and `.TLS` name the two
groups. `MoveKind(from, to)` keeps every certificate of one kind as another
from then on - its file moved, its name, switch and usages kept - which a
meter calls at every start, its identities becoming server identities; asked
again, it moves nothing.

A TLS root and a server certificate are told as well what they are for: the
name servers, the time servers, both, or what a kind of node adds, such as a
backend it connects to. One root may vouch for several of them, which is why a
certificate has any number of usages. A certificate never told is for every
use, which is what every TLS root was before there were usages, and an index
written then still means it. The time servers are anchored by the TLS roots
for `nts`, and by the root a server is held to whatever it is kept for: naming
it in the server's configuration says the same thing, and more narrowly.

A root that is deleted, switched off or told it is for something else takes
the connections along that were believed through it, as a certificate is only
looked at in the handshake: the node lets go of them - to a name server, a
meter, a back end, a grid operator or a PKI - and makes them anew, judged
against the store as it is then. Where no other root vouches for the server,
it stays away. A connection to a back end, a grid operator or a PKI is let go
of a second later (`LetGoOfConnectionsAfter`), so that a back end that deletes
its own root still gets its answer.

A TLS server identity is told the same way where it is shown: a node with
more than one listener - a meter's Modbus/TLS port and its web interface -
names them in `CertificateListeners` and presents on each the identities for
it, and one never told is for every listener. `UsagesFor(kind)` is what the
node offers a kind - the services for a root or a server certificate, the
listeners for a server identity, nothing for the rest, a client's identity
among them. The node itself presents none of them: which
one a listener shows, and when it changes, is its kind's to say.

A usage is a `CertificateUsage`, a name - a letter, then letters, digits, `-`
or `_`, in lower case - and the node's own and its kind's are only what it
offers. Whoever looks after a node may mark any certificate, of any kind, with
a usage of their own where it is imported or changed: a mark, which nothing in
the node acts on until a configuration or code names it, and an identity
marked "for dns" is shown on no listener, which a usage does not make it. Such
a usage is offered for as long as a certificate is marked with it -
`KnownUsages(kind)`, the node's first, then the ones made up - and nowhere
remembered but on the certificates: once the last of them is deleted or told
otherwise, it is offered no more. It is offered to the kind it was marked
as, and to no other: a meter's identities "for web" made no root "for the
web interface". What is still refused is a name that is no
usage name, and an empty list, which is a certificate to switch off.

**One certificate, several kinds.** A self-signed identity may be the root its
peers are judged against as well, and one CA the root of the servers a node
connects to and of its clients alike. So a certificate is kept as any number
of kinds: each a registration of its own - a file in that kind's directory,
written as that kind's reader takes it, switched on and off and told its
usages on its own - and all of them one certificate, under one handle and
one name. `ByKind`, `UsableFor` and a file copied into a kind's directory work
as they always did; `Get(id, kind)` is the certificate as one kind,
`Registrations(id)` as every kind, and `Get(id)` as the first. Switched off or
deleted without a kind, a certificate goes as every kind, so that one
withdrawn is not left believed as the kind somebody forgot; with one, as that
kind alone. An import names its kinds - `Import(content, password, label,
registrations)` - and goes in as all of them or none: whatever can refuse one
of them is asked before anything is written. A trust anchor or a server's
certificate still refuses a key that comes along, unless the same import puts
the certificate in as a kind that presents it: then the key stays with that
kind, and the anchor is kept without it.

**Kinds of one's own.** `CertificateKind` is a name and a group - believed
(`TrustAnchor`), presented (`Credential`) or recognised (`Recognised`) - and
the thirteen above are its static definitions, with what each of them does. A
kind of node may define more with `CertificateKind.Define`, and whoever looks
after a node may make one up where they import a certificate,
`CertificateKind.Custom(name, group)`: a mark in its group, as a made-up usage
is - a root of one has to be a CA, a credential of one carries its key - kept
below `custom/<group>/<name>`, where the next start finds it with or without
the index, and forgotten with its last certificate. `KindsKept` is the store's
kinds and the made-up ones it has certificates of.

**Looking before importing.** `InspectFor(content, password)` says what a file
or a text holds without putting anything anywhere: each certificate that no
other one in it was issued by, with the ones above it that came with it and
its private key where it came with one - written out as PEM, as one import's
worth - and the kinds the store keeps it as already. Three roots pasted one
after the other are three; a leaf, its sub-CAs and its key are one, in
whatever order they were written. `Unsuitable(certificate)` says, for each
kind it cannot be kept as, why not.

Anything in the store is found by its SHA-256 fingerprint, whatever kind it
was kept as: `ByFingerprint` takes the whole of it and nothing shorter, in any
of the ways a fingerprint is written. A truncated fingerprint is a handle and
never evidence. What a trust decision rests on is written into the
metrological log, tagged `security` - an import, with the fingerprint; a
certificate switched on or off, or told what it is for; one deleted, or
dropped because its file went.


## Message servers

A kind of node that speaks a protocol of messages with whoever connects to
it - OCPI, which a CPO and an EMSP speak with a roaming hub over a WebSocket
or over SSH rather than over HTTP - gives itself a connection store and a
message server of that protocol, when it is made, and the node does the rest:

```csharp
UseConnections(new ConnectionRules { Types = [ ConnectionType.CPO, ConnectionType.EMSP ], OCPP1_6 = false },
               $"hub@{Environment.MachineName}", "ocpi");

OCPIServer = AddMessageServer(
                 new MessageServerProtocol("OCPI", ConnectionUse.OCPI, versions,
                                           OCPIWireNames.SubprotocolsOf, connection => OCPIWireNames.Offer(...),
                                           OCPIWireNames.SshSubsystem, () => OCPINetworkingNode,
                                           (version, settings) => OCPINetworkingNode.AttachWebSocketServer(...),
                                           version => OCPINetworkingNode.AttachSshServer(version)),
                 new MessageServerSetup(configuration.WebSocketServer, IPPort.Parse(2357), "ocpi",
                                        "roaming partner", PartnerWords, [ "ocpi", "partner" ]));
```

The protocol says only what is its own: its versions, their subprotocols,
its SSH subsystem and the networking node whose servers they are - the wire
names are the protocol library's, OCPI's are `OCPIWireNames` of WWCP_OCPI.
Everything else is the same for every protocol and the node's:

* **A section of the file**, `webSocketServer` where a node has one message
  server (`MessageServerConfiguration`): whether it listens - not unless the
  section says so -, where, how a client may say who it is, and whether the
  SSH subsystem is served as well. The port is the kind's, where the section
  names none.
* **Who signs in**, as at the station port of a node of OCPP and by the same
  checks: the WebSocket logins and the accepted chains beside the
  configuration file (`WebSocketLogins`, `ClientTrustStore`), the door of the
  WebSocket port (`WebSocketSignIns`), and over SSH `LoginSSHSignIns`.
  Whoever connects is written down as an inbound connection of the
  protocol's version; nothing that is not gets in, and a connection is let in
  at the server of its own version and over no other subprotocol.
* **One WebSocket server per version**: the first listens, on the port, and
  hands every WebSocket to the one of the subprotocol it asks for.
* **When it listens**: once the web interface does, before the node calls
  itself started, so that a port that can not be had ends the start - and it
  stops after the kind's `OnStopping()`. The connections the node makes by
  itself are made once it is started, and hung up on when it stops.
* **The routes and the commands**: `RegisterConnectionRoutes` and
  `RegisterMessageServerRoutes` of `NodeHTTPAPI` - GET and PUT of the server,
  its logins, groups and accepted chains below a root of the kind's choosing
  -, and `MessageServerCommand`, `MessageServerKeysCommand` and
  `MessageServerPinsCommand`, which a kind derives a command of its own name
  from. The page of the server is `connecting/pages/messageServer.ts`,
  beside the pages of the logins and the connections, told which server it is
  by `setLoginServer()`. A server a kind has beside that one - the OCPI
  server of a CSMS, hosted on the port of its charging stations - gets a page
  of its own by `messageServerPageOf(() => ({ ...loginServer(), root: ... }))`,
  its logins asked at `loginsRoot` where they are its host's, and the rights
  asked of `resource` where they are not those of `setStationsResource()`.
  Where the logins are not told the page, it says so and draws the rest.
* **Changed while it runs** (round 4 of Node-Connections-Concept.md): PUT
  of the server, and the page card by card, give the fields of its section
  to change and nothing else - `WWCPNode.TryUpdateMessageServer`. Written to
  the file first, then in effect where that can be done while it runs: the
  server switched on or off, the ways in, SSH, HTTP/3, what is logged. What
  is decided when the port opens - its address and number, the
  subprotocols, the oldest TLS - waits for the next start, and GET says so
  (`state.waitingForARestart`). GET answers in the shape OCPP's charging
  station server has always answered in: the section as it is saved, every
  field filled in, `ssh`, `logging`, `state` - the URL, HTTP/3, the key pins
  - and what may be chosen (`limits`). A kind refuses more by
  `WhyMessageServerUpdateIsRefused`, follows a change by
  `MessageServerReconfigured`, says more of the state by
  `MessageServerStateJSON`, and draws more on the page by
  `extendMessageServerPage()`. Of a server hosted on the port of another,
  only its subprotocols are its own.

Whether the login of an inbound connection lets it in, and why it can not
sign in, is its message server's to say, where the kind says nothing else.

### Several protocols on one port

A port may host more than one protocol - OCPP and OCPI on the port of a
CSMS. The second has no port of its own: it is hosted on the server of the
first, as round 2 of Node-Connections-Concept.md has it:

```csharp
OCPIServer = HostMessageServer(StationPort, ocpiProtocol,
                               new MessageServerSetup(null, IPPort.Parse(2357), "ocpi",
                                                      "roaming partner", PartnerWords, [ "ocpi", "partner" ]));
```

* **One port, one door**: its WebSocket servers - one per version - are
  handed their WebSockets by the host's listening server, by the subprotocol
  a client asks for. It has the host's logins, accepted chains, sign-ins,
  TLS and section; of a section of its own only the subprotocols it offers
  count. It listens, stops and is opened anew with the host, and is handed
  on by the new listener where the host serves by new networking nodes.
* **Each protocol lets in whom it lets in**: the door asks the server a
  connection arrives at who it is let in as. What the host lets in without a
  connection written down - OCPP its charging stations - is never let in
  over OCPI by that.
* **Over the protocols a login may come in over**: `"protocols"` of a login
  and of a login group (`OCPP`, `OCPI`, `Modbus`, `OpenADR`, `PKI`), both
  narrowing; none said is every protocol of the port, as before, and an empty
  list is none (`TrySetProtocols`, `TrySetGroupProtocols`,
  `WhyMayNotComeInOver`).
* **Over SSH**, a node has one kind of SSH logins, the host's: a login is let
  in to the subsystem of a hosted protocol where it is written down as a
  connection of it over SSH, and to the host's otherwise - each only where
  it may come in over that protocol.
* GET of a server says `"hostedOn"` of a hosted one, and `"hosts"` of its host.

### What a login may do once it is in

Round 2b of Node-Connections-Concept.md: a login is held, beside the
protocols it may come in over, to a **rights profile** per protocol - what it
may ask of the node (`inbound`) and what the node sends to it (`outbound`),
asked of every message:

```csharp
new MessageServerProtocol(..., Actions: OCPIActionPermissions.All,
                               Presets: [ new RightsProfile("readOnly", "Read only", ConnectionUse.OCPI, [ "*:read" ], [ "*" ]) ]);

var why = node.WhyMayNotHandle(connection, ConnectionUse.OCPI, "PutClientInfo", payload, MessageDirection.In);
```

* **An entry** of a profile is the name of an action as on the wire
  (`"Reset"`), a permission as `resource:operation` with read, edit or run -
  `*` for every resource, as the signer roles of signed messages write them,
  `"*:read"` -, or `"*"` for everything.
* **The catalogue** of a protocol (`Actions`, WWCP_Core's `ActionPermission`)
  says what each action needs, by fields of its payload where it depends on
  them (`Reset` with `type` `OnIdle` is not an immediate one). It is read as
  the signature policy reads it: of the entries whose conditions all hold,
  the one with the most. A permission entry allows an action where it holds
  all its entry needs; what the catalogue refuses whoever asks only `"*"`
  allows; an action it has no entry for is allowed by its name or `"*"`.
* **The profiles are the node's**: what a protocol brings (`Presets`) is
  written into the file of the logins once (`"rightsProfiles"`, beside
  `"groups"`), then changed or removed there, on the page or by the API.
  `"full"` - everything - every protocol has, and is not changed. A profile a
  login or a group names is not removed.
* **A login and its group** each have one per protocol (`"rights": { "OCPP":
  "readOnly" }`), and both are asked. None named is `"full"`, as before; one
  named that the node does not have allows nothing.
* **Asked by the protocol**, which knows what a message is - OCPP in the gates
  of its station port, OCPI in `OCPIMessaging.RequestGate` and `SendGate` -,
  of the login of the connection the message goes over: the immediate hop,
  which the door keeps with every connection it lets in (`WWCPNode.LoginKey`,
  and the user of an SSH connection). A connection this node made has none,
  and is the peer's to judge. A refusal is the protocol's - a SecurityError -
  and a warning in the log, with the login, the protocol and the action.
* **From the next message on**: a profile changed, or another given, holds for
  what comes next, and nobody is let go of. A login whose protocol is taken
  away is.
* The routes, below those of the logins: `POST .../rights`, `PUT` and `DELETE
  .../rights/{protocol}/{id}`, `PUT .../logins/{login}/rights` and
  `.../protocols`, the same for `.../groups/{id}`; GET of the logins says the
  protocols of the port and the profiles of each. The page of the logins has a
  chooser per protocol for every login and every group, and the profiles.

### Stream servers

A protocol that goes as a stream of bytes rather than as messages - Modbus,
whose frames go over a WebSocket or an SSH channel as they go over
Modbus/TCP, beside Modbus/TLS - has a stream server instead. What every
server others connect to has is the same, and shared (`InboundServer`): the
section of the file, the logins, the accepted chains and the door, the
certificate of its listener, the SSH sign-ins, when it listens and stops.
What is its own is the transport: one WebSocket server whose binary messages
are the stream (`StreamWebSocketServer`), the SSH channel as a stream, and
each connection handed to the kind as it is:

```csharp
UseConnections(new ConnectionRules { Types = [ ConnectionType.MeterReader ], Outbound = false, OCPP1_6 = false },
               $"meter@{Environment.MachineName}", "modbus");

Readers = AddStreamServer(
              new StreamServerProtocol("Modbus", ProtocolVersion.Modbus, [ ModbusWireNames.Subprotocol ],
                                       ModbusWireNames.SshSubsystem,
                                       (connection, token) => ServeModbus(connection.Stream, connection.Login, token)),
              new MessageServerSetup(configuration.WebSocketServer, IPPort.Parse(2357), "websocket",
                                     "meter reader", ReaderWords, [ "modbus", "reader" ]));
```

The kind is handed the connection it came in as, its login, the stream, the
peer and the transport, and does not care which transport it was. A
WebSocket that asks for none of the protocol's subprotocols is refused; the
node makes no connections of the protocol by itself; and what the
connections page says of an inbound connection - waited for, connected while
it is in, or why nothing can come - is the stream server's.

**Two bindings of one protocol on one port.** A node keeps one server per
version of a protocol, not one per protocol: where two share no version
(`InboundServer.Versions`) they may stand side by side - OpenADR's messages
(`ProtocolVersion.OpenADR(OpenADRBinding.Messages)`) on a port of their own,
and its REST tunnel (`OpenADRBinding.REST`) hosted on it with
`HostStreamServer(Host, Protocol, Setup)`, as `HostMessageServer` hosts a
message server. The host's listener hands each the WebSockets of its own
subprotocols; each serves the connections written down for its binding
(`Serves`), waits for them and is found as their server; over SSH a login is
let in to the subsystem of the binding it is written down for. A second
server of a version served already is refused, hosted or not.

**Whole messages instead of a stream.** A protocol of whole messages -
OpenADR's JSON messages - gives `ServeMessages` instead of `Serve`: each text
message of its WebSockets is handed on whole and in order
(`MessageConnection.Channel.Received`), and what it sends back goes as a text
message (`Channel.Send`); the channel is completed when the WebSocket ends.
Over SSH such a protocol frames its channel itself - HELLO and WELCOME, say -
with `ServeOverSSH`, called with the session (`SshConnection`) once the node
has let it in: the connection written down, over SSH, switched on, of this
binding. Without it the protocol is served over no SSH. A protocol gives
`Serve` or `ServeMessages`, one of the two.

**Let go of.** Whoever is in at a stream server and may no longer be is let
go of whenever the connections or the logins change: its connection switched
off, of the other binding now, under another name, over the other transport,
or its login no longer letting it in.

At every port, whoever is in by what is taken away is let go of as well - a
partner whose connection is written down, and anybody else the kind lets in,
such as a charging station at a CSMS. `WebSocketSignIns` keeps what each
connection was let in by, and asks it again whenever the logins, their groups
or the accepted chains change: a login removed or switched off, its password,
its TOTP secret or the pin of its key removed, a group switched off or no
longer allowing the way, the accepted chain removed or switched off. The
connection is closed with 1008 (policy violation), and the log says why. A
connection stays where nothing was taken away: its password is another one
now, its certificate has expired since, or a key pin was listed for its login
beside the chain it came in by. All of that is asked the next time it signs
in.


## Connections to peers, whatever they carry

Round 3 of Node-Connections-Concept.md: what a node connects to - its peers,
each reached by one endpoint of several - is the node's, and what is OCPP's
in it is asked of the protocol.

* **The directory** is `connections` beside the configuration file. A node
  that finds `ocpp-connections` there and no `connections` moves it, once and
  as a whole: the credentials and the keys of the SSH client in it keep who
  may read them. Where it cannot be moved, the node reads it where it is and
  says so in the log. A version of before, started afterwards, finds no
  connections where it looks.
* **What a connection carries** stands under `"protocol"` - `"OCPP 2.1"`,
  `"OCPI 2.2.1"`, `"Modbus"`, `"OpenADR rest"` -, beside `"ocppVersion"`,
  `"ocpiVersion"` and `"openADRBinding"`, which are written as before for a
  node of before; where those are not there, `"protocol"` says what they
  would, and where they say something else the connection is not read. A peer
  in `peers.json` says it for its endpoints.
* **One primary per protocol** (section 11.3 of EVQI Transport, one per
  station, for OCPP): a peer's role says it, and `IsPrimary` asks the role -
  after a switchover the new primary's connection is the one in charge, no
  longer the oldest. OCPP keeps a primary by itself; any other protocol has
  one where somebody made a peer one. The node of an OCPP version the primary
  does not speak keeps its CSMS as before: the oldest connection of that
  version.
* **The protocol's hooks**, each said by OCPP until OCPP says its own:

```csharp
// What a connection test asks once it is connected: OCPP a Heartbeat.
public override ConnectionProbe? Probe(ConnectionEntry Connection);

// Whether a peer is sent what waits as soon as it is connected - OCPP not
// before its BootNotification is accepted, and then says ReadyToSend.
public override Boolean ReadyOnceConnected(ConnectionEntry Connection);

protected internal override Task ReadyToSend(ConnectionEntry Connection);
protected internal override Task AfterSwitch(ConnectionUse Use, PeerEntry? From, PeerEntry To);
protected internal override void ReportSecurityEvent(ConnectionEntry? Connection, String Type, String TechInfo);
```

  `Probe` and `ReadyOnceConnected` are the protocol's (`ConnectingProtocol`),
  the rest the node's. `AfterSwitch` is told once the node took a switch,
  outside its lock; the connections of OCPP are connected anew before, as
  the names they are reached by - the CSMS's - go with the primary.
* **What waits for a peer** - WWCP_Core's `MessageQueue` and `PeerQueues`:
  a queue per peer, never sent to another one, held until the peer is ready
  and released then. A full queue lets go of the oldest message of the lowest
  class, ordinary before evidence before transaction messages (question 19 of
  EVQI Transport); a secondary's holds at most 10,000 messages or 7 days, and
  its peer is told how many were let go. A queue's file is the one OCPP's
  offline queue wrote, one message to a line; a line says its `"class"` and,
  for a node of before, `"evidence"`.
* **The log** tags a line about a connection with its protocol - `"ocpp"`,
  `"ocpi"` - beside `"connections"`; a line about none with no protocol.

### What a peer may do

Round 6 of Node-Connections-Concept.md (section 3.6): a peer - someone this
node dials, or one let in as an inbound connection - is held to a rights
profile as a login is, of the same kind: what it may ask of the node
(`inbound`) and what the node sends to it (`outbound`).

```csharp
public override IReadOnlyList<ActionPermission>?  Actions            => OCPPActionPermissions.All;
public override IReadOnlyList<RightsProfile>      PeerPresets        => OCPPActionPermissions.PeerPresets;
public override IReadOnlyCollection<String>       PrimaryOnlyActions => [ "Reset", "ChangeAvailability", ... ];
public override String? WhyPrimaryOnly(String Action, JObject? Payload) => OCPPActionPermissions.WhyPrimaryOnly(Action, Payload);

var why = node.WhyMayNotHandle(connection, ConnectionUse.OCPP, "GetVariables", payload, MessageDirection.In);
var not = node.WhyMayNotSend  (peer,       ConnectionUse.OCPP, "TransactionEvent", payload);
```

* **The role and the rights are two.** The role (`PeerRole`) stays what it
  was - the switchover, the primary of each protocol -; `"rights"` in
  `peers.json` is one of three: absent or `null` for the preset of the role
  (`"peer.successor"`, `"peer.energyManager"`, ...), the id of a profile
  (`"readOnly"`), or `{ "inbound": [...], "outbound": [...] }` of its own,
  shown as `"own"`. The primary has `"full"`; a Custom peer has no preset,
  and needs rights. Lists written before are read as they were; an entry the
  grammar of profiles refuses is dropped, said in the log, and the file
  written once without it.
* **The profiles of peers** are in `peers.json` (`"rightsProfiles"`), not in
  the file of the logins of a port: a node may dial a protocol it has no port
  of. What the protocol brings (`ConnectingProtocol.PeerPresets`) is written
  there once (`"presetsWritten"`), and is the node's then; one a peer has -
  by its name, or as the preset of its role - is not removed.
* **A protocol of a message server** that connects by the server's
  networking node - OCPI, say - says both where its server is declared:
  `MessageServerProtocol` takes `PeerPresets` beside `Presets`, and the
  `MessageConnecting` the server gives the node reads the rights of its peers
  with the same `Actions` its logins are read with. Nothing is the primary's
  alone there; a protocol that connects by itself, as OCPP, brings its own
  `Connecting`.
* **Qualifiers and conditions** (WWCP_Core's `ActionPermission`): an entry of
  the catalogue may be a variant of its action
  (`.Qualified("ChargingStationExternalConstraints")`), which a profile names
  as `"SetChargingProfile:ChargingStationExternalConstraints"` and which
  allows that entry alone; the name of the action allows every variant. An
  entry may instead read its variant off the message, where the variants
  are not known beforehand
  (`.QualifiedBy(payload => payload?["vendorId"]?.Value<String>())`):
  `"DataTransfer:com.vendor"` allows the messages of that vendorId alone,
  and a message it reads no qualifier off is allowed by the name of the
  action alone. An entry may have a condition
  (`.If((connectionId, peerId, payload) => ...)`),
  asked once a profile allowed it - that a certificate is the peer's own, say
  -; it narrows and never widens. Logins get both by the same change.
* **Asked in this order**, for a peer that is not the primary: what the
  protocol says is the primary's alone (`WhyPrimaryOnly`, of what it asks);
  its profile, read with the catalogue; the condition. A connection with a
  login is asked by its login, as before; one without is found as the
  endpoint of a peer - `WWCPNode.InboundConnectionKey` for one let in,
  `ConnectionKey` for one dialled, or by the client it belongs to -; one of
  neither may do anything. `WhyMayNotSend` asks the same before a message is
  put in a peer's queue, so a queue only ever holds what its peer may have.
  Every refusal is a warning, tagged with the protocol, `"peers"` and
  `"rights"`.
* **Refused when saved**: rights a secondary may not have - an action of
  `PrimaryOnlyActions` named, or covered by a permission (`"*"` is read as
  everything but those) -, a variant the catalogue does not know, a profile
  that is not there, a Custom peer without rights, and a change of a profile
  that would give one of its peers what is the primary's alone.
* **From the next message on**: a change that was saved is told
  (`WWCPNode.OnPeerRightsChanged(peer, before, after)`), and the protocol
  that keeps a peer's queue takes out of it what the peer may no longer have.
* **The routes**: the peers in `GET .../configuration/connections` carry
  `"effectiveRights"` (`profile`, `inbound`, `outbound`, and `primaryOnly`,
  what the rule of the primary takes away), beside `"peerRightsProfiles"`;
  `POST .../configuration/peers/update` changes what a peer is, `"rights"` in
  all three forms; `POST .../peers/rightsProfiles` and `.../remove` the
  profiles. At the command line: `peers list`, `peers rights <id>
  [<profile> | preset | own <inbound> <outbound>]`.
* **The page**: the Connections page has a tab "Peers" for every node - each
  peer with its role, its rights as they are written and what it may ask and
  is sent, a chooser of its rights (the preset of its role, `full`, a profile
  of its protocol, or lists of its own) for every peer but the primary, and
  the rights profiles of peers, made, changed and removed there
  (`connecting/pages/peers.ts`).


## Who may sign in

The accounts are Hermod's HTTPExt API, at `/ext` beside the JSON API rather
than under it - it is not the node's API, it has routes and a vocabulary of
its own, and putting it under `/api/v1` would promise that the node versions
it. Nobody can sign in to a web interface whose accounts are empty, and an
unauthenticated setup page would be a door of its own: so at a first start
the node makes one account, `root`, with a password made up on the spot and
shown once, on the console, to whoever started the process. It is never
written down anywhere; what the accounts hold is the hash. With SSH on, the
first start gives `root` a key as well, unless the command line brought one
- see "The command line over SSH" below for that, and why bringing one's own
is the way recommended. It is 24
characters out of 57 - no I or l, no O or 0, which read as each other on a
console - drawn from `RandomNumberGenerator`; it used to come from
`Random.Shared`, which is fast and not secret. A kind of node that keeps
something about its accounts beyond the node's own - a role given another way
before it was a node - is asked in `OnAccountsReady`, once they are read and
the groups made, and before the port opens.

Whether the sign-in, and everything after it, crosses the network in the
clear is the subject of "HTTPS, and the proxies in front" below.

What a node keeps on disk about who signs in, and as whom it signs, is for the
account it runs under alone: the accounts (password hashes, sessions, API
keys), the log files and the metrological log with its key, the certificate
store and the SSH host key. Each directory is made, and at every start taken
back, as its owner's alone - 0700 on Unix, and on Windows a protected access
list for that account, SYSTEM and the administrators, which what is in it
inherits. That is what matters on Windows: a node checked out below a folder at
the root of a drive would otherwise inherit read access for every
authenticated user of the machine. `OwnerOnly` does it, for a kind of node's
own directories as well; where a file system cannot say so - a mounted share -
the log warns and the node starts all the same.

A role is a user group under the same name, and membership is what carries
what it may do: a list of permissions, each an operation on a resource and
written `dns:edit`. The operations are three and fixed - `read`, `edit`, and
`run` for asking a server something or running a session - so that "may
read" means the same on every kind of node. The resources are names:
`configuration`, `dns`, `nts`, `certificates`, `ssh` and `log` for what every node
has, `node`, `reset`, `reset-immediate`, `state`, `firmware` and `signatures`
for what every node can be asked over OCPP by somebody who signs for it - a
message of its own, a restart once it is idle and one at once, what is going
on, its firmware, and who may sign what - and whatever a kind of node adds - `vehicle`, `v2g` and `session` for a
vehicle. `*` is every resource there is, the kind's included. The clock, the
log and the event stream are none of them, and for anybody signed in.

The roles are data, put together at every start from three places. The node
brings three: `viewer`, who may read everything, `support`, who may see what
is going on, have it reported again and restart the node once it is idle
(`state:read`, `state:run`, `reset:run`) and nothing else, and
`systemadmin`, who may do everything - the first account goes there, and
nobody but the node says what it may do, because a role that could be
narrowed could leave nobody able to put that right. A kind of node hands in
its resources and its roles as `Resources` and `RoleDefinitions` - a
vehicle's `driver` and `service` - and may bring a `viewer` or a `support`
of its own. And the `roles` section of the configuration
file adds roles, or says differently what one of them may do:

```json
"roles": { "helpdesk": [ "dns:read", "nts:read" ] }
```

A role there that names a resource the node does not have stops the start,
because a typo in `dns` would otherwise be a role that quietly grants
nothing; what the file added or changed is said in the log at every start,
tagged `security`. A kind of node that still enforces roles of its own hands
in their names as `Roles`, and gets their groups and nothing else - and a
`roles` section in its file stops the start as well, because nobody would
enforce what it says.

The groups are made at every start rather than only the first, because they
are the node's vocabulary and not somebody's data: a group deleted by hand
would otherwise leave a role nobody can ever hold again - and Hermod's floor
for a group's identification is lowered to the shortest role there is,
because it is four characters and a charging station's `cpo` is three. The
floor for the organization is the kind's `Organization` where that is
shorter than Hermod's own: a PKI's accounts are in `PKI`, which a floor of
four refused at its first start (found by the PKI).

What an account may do is asked of the node - `IsAllowed`, `RolesOf`,
`PermissionsOf` - on every request rather than once at sign-in, so that
taking somebody out of a group takes effect on their next request. The
HTTPExt API knows users, groups and organizations and has no opinion about
what "may edit the DNS settings" means; it answers who somebody is, and the
node answers what that lets them do. `PermissionsOf` spells `*` out resource
by resource, for a web interface that greys out what its user may not do.
The permissions a vehicle brought here as an enumeration, in
`Web/Permissions.cs` and `Web/UserRoles.cs`, are marked obsolete and stay
until every kind of node that uses them has moved over.

Several of these programs may share one server and one sign-in. A node handed
an `HTTPServer` registers within it and neither starts nor stops it; one
handed an `HTTPExtAPI` signs in against accounts it shares, and the groups it
makes land in the same set - an account in `systemadmin` is an administrator
of every one of them. Told apart by the first path segment rather than by
the port: everything of a node sits below its `BasePath`, which is the root
for a node on a port of its own.


## HTTPS, and the proxies in front

The sign-in's password, the `Authorization` and `API-Key` headers and the
session cookie - which is good for 30 days - all travel with every request
to the web interface and its JSON API. Over plain HTTP beyond the machine
they cross the network in the clear, and whoever reads them can do whatever
the account may (POI3-ISSUES.md S13 in RoamingHubCLI). Every node offers two
ways out of that, both optional and both said in the `web` section of the
configuration file: HTTPS of its own, and reverse proxies in front of it that
do the HTTPS and are believed when they say so. Either way the node knows
which of its requests reached a browser over HTTPS, and sets a secure session
cookie and HSTS on those.

**HTTPS of its own.** With `tls`, the web interface's port speaks HTTPS - one
port, one protocol - with a certificate from one of two places:

```json
"web": { "tls": { "certificate": "store" } }
```

is the certificate store's TLS server identity for the listener `web` - or
one told no listener, which is for every listener - switched on and valid
now, and of several the one whose validity began last, so that a certificate
put in before the old one runs out takes over on the day it becomes valid. It
is put there like every other, on the Server identities page, with
`--import-certificate tlsServerIdentity=<file>`, or by copying it in. A kind
of node whose store keeps no server identities otherwise keeps them where this
is asked for. `--import-certificate` takes them where the kind's usage lists
the kind, or with `--https` on the same command line; where only the file asks
for the store, the switch is refused before the node is made, which has not
read the file yet, and the certificate goes in on the Server identities page
or by copying it in. And

```json
"web": { "tls": { "certificate": { "fullchain": "/etc/letsencrypt/live/hub.example.org/fullchain.pem",
                                   "privateKey": "/etc/letsencrypt/live/hub.example.org/privkey.pem" },
                  "redirectPort": 80 },
         "hsts": { "maxAge": 31536000 } }
```

is a pair of PEM files somebody else keeps up to date - certbot, say; a
relative path is measured from the configuration file, as the store's own
directory is, and `privateKey` may be left out where the key is in the first
file. They are read again when their content changes, looked at no more often
than every ten seconds (Hermod's `ServerCertificateFile`, by their SHA-256
and not their time stamps: certbot replaces symbolic links, and a deploy hook
copies with the original times), so a renewal is shown from the next
handshake on without a restart - and at once after a reload, which looks at
them whenever they were looked at last (see Reloading). Where the new files
do not read - half of a renewal, the certificate copied and the key not yet -
the certificate before is shown still, and the log says why, once per
change. Files that are not there yet do not stop the start: a node waiting for
its first certificate has to run for certbot to reach it. Both are asked at
every handshake, and with nothing to show a connection is refused rather than
served without TLS, which is what Hermod would do with no certificate; the log
says that once, when it begins, and again when there is something to show.

`redirectPort` is a second port, of plain HTTP, that answers every request -
whatever its method and path - with a 308 to the same path and query over
HTTPS, at the name the browser asked for, and serves nothing else: no page,
no API, no sign-in. Off unless a port is given. A port in use there is said
as the node's own is, with `--redirect-port` as the switch to change it.

**Behind proxies.** Behind a reverse proxy every request comes from the proxy,
and who the client is matters three times: in the log, in the count of
password guesses of the sign-in's rate limits, and for an API key bound to
addresses, which opens the door only from them. Only the proxy knows, and
says so in a header - which anybody can write. `trustedProxies` names the
proxies that are believed, by address or network, and `clientAddressHeader`
the one header they write:

```json
"web": { "trustedProxies": [ "127.0.0.1", "::1" ], "clientAddressHeader": "X-Forwarded-For" }
```

for nginx on the same machine, with

```nginx
location / {
    proxy_pass          http://127.0.0.1:2593;
    proxy_set_header    Host               $host;
    proxy_set_header    X-Forwarded-For    $proxy_add_x_forwarded_for;
    proxy_set_header    X-Forwarded-Proto  $scheme;
    proxy_buffering     off;    # the event stream
}
```

`X-Forwarded-For` where the header is not named, as nginx writes it with
`$proxy_add_x_forwarded_for`; `Forwarded` (RFC 7239) and `X-Real-IP` are the
others. One header and not the first of several that is there, because a
proxy that writes one of them passes the others on as the client wrote them.
It is read from the right: every proxy appends whom it got the request from,
so the first address from the right that is no trusted proxy is the client,
and whatever stands left of it is the client's own word; an entry that is no
address ends the search. Whether the browser's leg was HTTPS is read from the
same proxies: from `Forwarded`'s `proto` of the element the client was found
at, where that is the header, and from the last value of `X-Forwarded-Proto`
otherwise - what the proxy in front of the node wrote, as nginx writes
`$scheme`; a chain of proxies passes the outer one's value on. `https` and
nothing else is HTTPS. The name the browser asked for, where the node says it
somewhere - the host of a `known_hosts` line on the SSH page - is
`Forwarded`'s `host` or `X-Forwarded-Host`, where nginx is not told
`proxy_set_header Host $host` already.

A request from anybody else is its TCP peer's, whatever its headers say, and
so is every request without the section: its headers are ignored, and said
at debug level in the log - the first thing to look for where every password
guess is counted against the proxy. Read at the start; on an `HTTPExtAPI`
that was handed in, who the client is and whether its cookie is secure is the
owner's to say, and the log says so.

**The cookie and HSTS.** A node that speaks HTTPS of its own sets a secure
session cookie, and names itself by `https` URLs; one that does not, and no
proxy says HTTPS for, sets one that is not, because a browser keeps no secure
cookie over plain HTTP and nobody could stay signed in. Behind proxies it is
decided per request - the cookie of a sign-in whose browser came over HTTPS is
a secure one, and that of one over plain HTTP is not - which is what Hermod's
`HTTPExtAPI.SecureCookiesFor` asks. HSTS is sent on the web interface and the
JSON API (including event streams and pipeline refusals) wherever a request
reached a browser over HTTPS, and on no others: a year (`max-age=31536000`)
unless `hsts` says otherwise - `maxAge` in seconds up to two years,
`includeSubDomains` - or `"hsts": false`, which leaves it to the proxy. Behind
nginx sending it does no harm where nginx sends one of its own: a browser takes
the first. A kind of node whose `FrontendSecurityHeaders` say an HSTS of their
own keeps that one across both the web interface and the JSON API.

**How long a body may take.** `requestBodyTimeout` says, in seconds, how long
the body of one request to the web interface and its JSON API may take to
arrive, from its first byte to its last - five minutes where it is not said,
between a second and a day where it is:

```json
"web": { "requestBodyTimeout": 900 }
```

Hermod's own default, its receive timeout of 30 seconds, wants more than
2 Mbit/s for the 8 MiB a request held in memory may bring - Hermod's
`MaxBufferedHTTPBodySize` -, and a part of a file sent from
a browser over a slow line was cut off half-way; five minutes is the same
8 MiB at a little more than 220 kbit/s. A body past its time is answered with
408, or the connection is closed. What the Configuration page is told says
the time in effect as `requestBodyTimeout`. On an `HTTPServer` that was handed
in, the time is its owner's to say, and the log says the key is not used.

**Neither, beyond the machine.** A node that listens beyond the loopback -
with `--any`, which a roaming hub needs for its OCPI peers, or on one of the
machine's other addresses - with neither TLS nor a trusted proxy is not
refused: a node on a bench in a closed network is reached that way. It says
so as loudly as a node says anything: as a warning in the log at the start,
in a box below the banner on the console, and above every page of the web
interface to every administrator - `systemadmin` - as `notices` in what
`/api/v1/auth/me` answers, which the shared frontend's shell shows. On the
loopback alone it says nothing: whoever reaches that is on the machine
already. The Configuration page's HTTP card shows what is in effect - the
certificate shown and until when, HSTS, the proxies - and the warning.

**The command line.** `--https` takes the store's identity, `--https-cert
<file>` with `--https-key <file>` the PEM files - measured from where the node
is started, and refused where they are not there, or where `--https-cert`
comes alone and its file holds no private key - `--redirect-port <number>`
the redirect, which wants one of the other two, and `--trusted-proxy
<address>`, given as often as there are proxies, the proxies. They win over
the file where both say something: the certificate and the redirect port
each on its own, so that `--redirect-port 80` keeps the file's certificate,
and the proxies as a whole, so that the list in effect can be read off one
place. `NodeArguments.Web` is what they say, and the node is handed it as
`Web`, beside `SSH`; a program whose kind of node does not pass it on is
stopped by `ImportCertificates` before it starts, saying where else it can be
said - rather than starting over plain HTTP with `--https` on its command
line. The file needs no code of a kind at all: every node reads its `web`
section.

**What a kind brings of its own.** A kind of node that hands in a certificate
of its own - `ServerCertificateSelector`, and the chain beside it - keeps
doing so: the Modbus/TLS meter shows its web interface's identity by rules of
its own. So does a server that is handed in, which brings its own TLS or none,
and the node goes by it. For both, a `tls` in the file is not used, and the
log says so; the proxies, HSTS and the warning hold as for every node.


## The command line over SSH

What somebody at the console types at, somebody signed in with PuTTY or
`ssh` can type at too: the same prompt, the same commands, Tab and the
history, and the log above the line being typed. Nothing else is served -
no shell of the machine, no `exec`, no tunnels: the session is the command
line, and the command line is all there is. The node's own files are served
over SFTP beside it where the file switches that on - see "Files over SFTP"
below.

The history outlives the session. Each account keeps its own in
`<accounts>/history/<account>` - its name, with every character but
lower-case letters, digits, `-` and `_` written `%XX` - shared by every
session it has open, and
the console keeps its own beside them in `@console`: Up brings back what
was typed last time, the newest 1000 lines. A mistyped line comes back with
Up in its own session, to be put right, and is never written down - nothing
answered to it, so nothing can say whether it carries a secret - and nor is
a line whose command says it carries one: `apiKeys` with a `key` given, or
one to `remove`. A command of a kind's own that takes a secret says so with
`MayBeKept`. Below the accounts, the files are the node's owner's alone as
everything there is, and go wherever the accounts go.

It is Hermod's SSH server, on the address the web interface listens on - the
loopback, or every address with `--any`, which is one decision about who may
reach the node and not two - and on a port twenty thousand above the web
interface's: the vehicle's 22347 beside its 2347. The web ports of the kinds
lie close together, and one above each would be the next kind's. Whether it
runs at all is the program's to say: every program hands in its switches'
`SSH`, which is on unless `--no-ssh` says otherwise, while a node made in a
test serves no SSH unless the test asks for it - twenty thousand above a
port of the dynamic range is no port, and a test has no business opening a
second one. Between the two sits the file:

```json
"ssh": { "enabled": true, "port": 22347, "passwords": false, "sftp": false }
```

A switch wins over the file, the file over the program's default.

Who signs in is an account of the node, under its name, with a key of its
own - kept with the account, in the HTTPExt API's database, beside its
password and its API keys. A key is a line as OpenSSH's `authorized_keys`
has it, and `from="..."` or `expiry-time="..."` in front of it hold. Who
let it in, and when, is written down with it, as a link of the database's
hash chain. The keys are asked at every sign-in: a key taken out lets nobody
in from that moment on. And asked again while a session lasts, before every
command that needs a role and every five seconds besides
(`SSHSessionRecheckEvery`): an account switched off, out of every role or
gone, or the key it came with taken out, switched off or expired, ends its
sessions - the command running in them and their log with them - with
"Signed out: ..." on the terminal, exit status 1, and a line in the log, as
its sessions on the web interface end. `--authorize-ssh-key <account>=<file>` puts one in -
an OpenSSH `.pub`, or what PuTTYgen saves - once the accounts are read and
before a port opens, so at a first start too.

`sshKeys` lists, lets in and takes out an account's SSH keys, and `apiKeys`
does the same for its API keys - at the console and over SSH:

```
sshKeys [<account>] [add <authorized_keys line> | remove <fingerprint>]
apiKeys [<account>] [add [readOnly | readWrite] [key <key>] [from <address>[,<address>]] [<description>] | remove <key>]
```

A fingerprint is written as OpenSSH writes it, `SHA256:...`, or by enough of
its beginning to be only one key's; an API key whole, by the beginning of its
hint where that is only one key's, or by the beginning of its hash after a
`#`. An API key is a secret the account shares with its programs, and it is
shown once, when it is made: the HTTPExt API keeps the SHA-256 of the key
alone, with its first six characters as its hint, so whoever reads the
accounts' file can not sign in with what is there (POI3-ISSUES.md S20). A
list names each key by its hint and the beginning of its hash,
`alices... #41WyMKor`, and so does the log.
An API key is read-only unless `readWrite` says otherwise, and is the one
given after `key` - letters, digits and `. _ ~ -`, at least 20 of them, so
that it goes into an `API-Key` header and a URL as it is - or else 40
letters and digits made by the node. After `from` it is bound to addresses,
and opens the door only from them, as the HTTPExt API compares them: one by
one, so no network, without a zone, and an IPv4 address in its four parts -
behind a reverse proxy the client is the one the `web` section believes the
proxy about; the list says `only from ...`. Over SSH the account may be left
out, and is then the one signed in; another account's keys are for
an account in the `systemadmin` role - every account's, another
systemadmin's too - and beyond that for whoever the HTTPExt API lets act
for it, as its routes `/ext/users/{UserId}/SSHKeys` and the API keys' own
decide: an admin of its admins' organization, `Admins`, which a node does
not make by itself. Those routes stay as the HTTPExt API has them, so on
the web an account manages its own keys. The console names the account,
and may do everything.
Every key let in or taken out is in the log, tagged `security`, naming who
did it - an API key by its hint and hash, as a list names it.
A key switched off - on the account's page - is listed as switched off, and
signs nobody in until it is switched on again.

**The account's own page** (`/account`) opens from the name at the foot of
the menu. Everybody signed in has one, whatever their roles, and it is their
own account's and nobody else's: it asks the HTTPExt API's own routes below
`/ext/users/{UserId}`, which let everybody at their own account and nobody
at another - the system administrator's included, as above. Three tabs:
**Details** - the name, the e-mail address, telephone and mobile phone, a
homepage and a description, saved with `SET /ext/users/{UserId}`, which
takes the whole account, so the page sends back what it was given with what
the form changed; the organizations the account belongs to are shown, not
changed. **API keys** - typed in, as `apiKeys add ... key` takes one, or
else made on the page, 40 letters and digits from the browser's random
source; read-only unless it says otherwise, valid until a day or for good,
and bound to the addresses typed in or to none, as `from` takes them. The
key is shown once, when it is made, with a button to copy it: only its hash
is kept. The list names each key by its hint and the beginning of its hash,
and says where it opens the door from.
**SSH keys** - an `authorized_keys` line added with a label, as `sshKeys`
takes it. Either kind of key is switched off and on again with
`SET .../APIKeys/{hash}` or `SET .../SSHKeys/{fingerprint}` and
`{"isDisabled": true|false}`, and removed after a question. What the page
changes is in the accounts' database file, with the account that did it, and
in the log as the command line's changes are - who changed which details of
which account, or their password (and nothing of it), or gave, switched or
took which key, tagged `web` (passwords and keys also `security`), an API key
by its hint and hash. The node reads it from what
these routes answered, so a change that was refused is not in it; and the
line every request writes says an API key in its path by its beginning too.

**At a first start, bring `root` a key of your own** - this is the way
recommended:

```
<program> --authorize-ssh-key root=~/.ssh/id_ed25519.pub
```

The private key then never leaves the machine it was made on, and no console
shows it. Where the first start was given no key for `root`, and SSH is on,
the node makes up an Ed25519 key pair for it, lets its public key in and
shows its private key once, below the password in the banner's first-start
box - outside the box, so that it can be copied as it stands, from
`-----BEGIN OPENSSH PRIVATE KEY-----` to the END line, and saved as a file
only its owner can read. `ssh -i <file> ssh://root@<host>:<port>` then signs
in, or PuTTY with the file imported in PuTTYgen. Like the password it is
written down nowhere - but a console may be kept: a service's journal,
`docker logs`, a redirected output. Replace that key with your own and take
it out - `sshKeys root add <your key.pub's line>`, then `sshKeys root remove
<its fingerprint>`; the log names it by its fingerprint and the comment
`root@<kind>-first-start`. An account that is switched off, or holds none of
the node's roles, is not let in; a password only where the file says
`"passwords": true`, and never for an account with a second factor on the
web interface, for which SSH would be the way around it. A password guessed
over SSH counts against the web interface's sign-in: the same ration of
guesses per client address and per account, and a name that opens nothing
takes as long to refuse as one that does.

What an account may do there is what its roles let it do on the web
interface: a command asks `MayDo` the question its route asks, and is
refused with the roles that would do. The log names it as the web
interface names the account that pressed a button - "'root' at the command
line over SSH asked this electric vehicle to synchronise its time." - tagged
`cli` and `ssh` where the page says `web`. The console may do everything: whoever
is at it has the process.

Each session has a log of its own, from the level the console shows, which
`log debug` or `log off` changes for that session alone. An entry is queued
for it and written by a task of its own, because the log calls its listeners
on the thread that is logging and a session is at the far end of a network:
a client that reads slowly never holds up the node, and what does not fit
in the queue is said to have been left out. `quit`, `exit` and Ctrl+D leave
the session and the node keeps running; Ctrl+C stops the command that is
running, or abandons the line; `who` says who else is there. A node that
stops says so on every session while its channel is still open, and then
ends it.

The node presents a host key of its own, made at the first start that
serves SSH, written into the log book as a certificate is, and kept in
`ssh/` beside the configuration file. The banner says where the server is
and the key's fingerprint, to compare PuTTY's first question with - and,
while no account has a key, how to give one one. A key that is there and
cannot be read stops the start: a new one would be another machine to every
client that knew this one. Who signed in, from where and with which key, who
could not, and what was refused are in the log, tagged `ssh`.

Each kind that signs in has connections of its own. The accounts may have
20 open at once, and the logins a kind of node lets in besides - a local
controller's charging stations - 100, unless the `ssh` section says
otherwise, from 1 to 10000 for each kind:

```json
"ssh": { "enabled": true, "maxConnections": { "account": 20, "station": 500 } }
```

A connection counts once it has signed in, until it closes, however it
closes. One more of a full kind is refused at the door, and the log says so
at most once a minute for each kind, with how many it did not say: stations
knocking again and again write a line a minute, not a line each. So
stations filling the server leave room for an account, and an account's
scripts leave room for the stations. The server as a whole lets in what
every kind may have together and the 10 connections not signed in yet
besides, so that no kind takes another's place before it is known who
signed in. It takes that number when it starts: a change of
`maxConnections` holds at once for each kind - the connections open beyond
it stay, and the next of their kind is refused - and for the server as a
whole once it starts again, which the answer says where that is fewer until
then. A kind not sent keeps what it had.

**Configuration > SSH server** (`/configuration/ssh`, `nodeMenu.ssh`) shows
the server - whether it runs, on which address and port, whether passwords
open it and whether it serves SFTP - and what the file and the command line
say of that; its host key, as a client shows it the first time and as a
`known_hosts` line, each with a Copy button; the folders SFTP shows and what
reading and writing each needs; who is connected now - at the command line
or with SFTP - from where, since when and with which key; the keys every
account may sign in with; what the server allows; and the algorithms it
offers, in the order it prefers them. `GET /api/v1/configuration/ssh` at
`ssh:read` says all of it, each kind's connections under
`limits.byKind`; `PUT` at `ssh:edit` takes `enabled`, `port`, `passwords`,
`sftp` and `maxConnections`, saves them in the `ssh` section and makes them at
once (`TryUpdateSSHConfiguration`): a new port is bound before the old one is
let go, and a port that is taken is a 409 that leaves the server where it was
and the file as it was. Moved, switched off or told otherwise of passwords,
the server that ran ends its sessions, which the page asks about first;
SFTP switched off ends the sessions of SFTP alone, which the page asks about
too. A switch on the command line - `--no-ssh`, `--ssh-port` - wins over the
file, as at a start: what was sent is saved for the next start without it,
and the answer's `notice` says so. Who changed it is in the log, tagged
`ssh`, `web` and `security`.


### Names and time for the logins of a kind

The logins a kind of node lets in besides its accounts - a local controller's
charging stations - may resolve names and get their time over the SSH
connection they sign in with, beside OCPP, where the `ssh` section says so.
Both are off where it says nothing:

```json
"ssh": { "enabled": true,
         "dns": { "enabled": true },
         "nts": { "enabled": true, "ntpPort": 123 } }
```

`dns` serves DNS-over-SSH, the subsystem `dns@open.charging.cloud`. The node
answers no name itself: every question is passed on to its own name servers -
those of the `dns` section, over whatever they are reached by - and their
answer goes back, never authoritative and with recursion available, as a
forwarder's does (Hermod's `ForwardingDNSRequestHandler`).

`nts` starts a time server of the node's own: NTS key establishment over SSH,
the subsystem `ntske/1@open.charging.cloud`, and NTP with NTS on UDP port
`ntpPort` (123 where left out) of the address the node listens on. Its time is
the clock of the machine. It has no key exchange over TLS and binds no TCP
port for one: the cookies come over SSH alone, under the key the station
signed in with. Its master keys are kept in `ssh/nts_master_keys.json` beside
the SSH host key, so that the cookies a station holds stay good across a
restart. A station asks for the time at the host it signed in at, on port 123;
on another port the key exchange has to tell it the host as well, so
`ntpHost` is then required, and a change without it is refused. A port that
is taken - by a time server of the machine, say - or that the node may not
bind (below 1024 on Linux without the right to) is said in the log, on the
page and in the answer's `notice`; the node runs on without it.

It answers NTS alone: a plain NTP request, without NTS, gets no answer at all
- a time anybody on the network could have answered in its place is not one
the node hands out unless asked to. `"plainNTP": true` answers it as well.

What it says about its clock (RFC 5905 § 7.3) is what the check of the clock
against the legal group found - the node does not set the clock, it checks it:

- Found within `legalTimeToleranceSeconds` by a check no older than
  `legalTimeMaxAgeSeconds`: one stratum below the server the check rests on -
  of the servers that agree, the one of the lowest stratum, and of these the
  closest to its reference - that server as the reference identifier (its
  IPv4 address, or the first four octets of the MD5 of its IPv6 address), its
  root delay with the round trip to it, its root dispersion with the offset
  found and what the clock may have drifted since, and a leap second it
  announces.
- Never checked yet, checked too long ago, or found further off: not
  synchronised - leap indicator 3, stratum 16 - and no station takes its time
  from it, but keeps its own.
- Not checked at all, NTS switched off: stratum 1 and `LOCL`, an uncalibrated
  local clock, which is what it then is.

The log says when it changes between these.

Who has either is the station's login group's, as ever: the channel among its
SSH channels, and the SSH access rules besides. No account is given either. A
kind that serves one of the two subsystems itself - a name server, a time
server - keeps its own, and the log says so.

**Configuration > SSH server** shows both under *Names and time for
stations*, with what is served, on which port of which host, what the time
server says about its clock, and why not where something is not;
`GET /api/v1/configuration/ssh` says it as `dns`, `nts` - with `plainNTP` and
`clock` - and `namesAndTimeProblem`, and `PUT` takes `"dns": { "enabled" }`
and `"nts": { "enabled", "ntpPort", "ntpHost", "plainNTP" }` - an `ntpHost`
sent empty takes the host away - and makes them at once.


## Running under systemd

Every program that runs its node with `NodeCLI.RunUntilStopped` - the PKI,
the CSMS, the charging station, the local controller and the others - can
run as a systemd service on Linux without a line of its own. In Visual
Studio, in a terminal or in `screen` nothing changes: the console is a
prompt. Started by systemd it is not, and the command line is served over
SSH alone.

```
dotnet publish PKICLI --configuration Release --runtime linux-x64 --output /opt/pkicli
/opt/pkicli/PKICLI --systemd-unit --any --authorize-ssh-key root=/etc/pkicli/you.pub > /etc/systemd/system/pkicli.service
/opt/pkicli/PKICLI --systemd-socket --any > /etc/systemd/system/pkicli.socket
mkdir -p /etc/pkicli; cp you.pub /etc/pkicli/
systemctl daemon-reload
systemctl enable --now pkicli
journalctl -u pkicli -f
ssh -p 22360 root@127.0.0.1
```

`--systemd-unit` writes the unit instead of starting the node, and starts it
with the rest of the command line. The node reads what systemd puts into its
environment, and only where `INVOCATION_ID` says that systemd started it -
on Linux, and never anywhere else (`SystemdEnvironment`):

- **No prompt.** Not even where the unit gives the process a terminal
  (`StandardInput=tty`). The journal says that the command line is served
  over SSH, and where; with SSH switched off it says, as a warning, that
  there is no command line at all.
- **Type=notify.** `READY=1` once the node listens - every program comes to
  `RunUntilStopped` after its start and its banner - with a `STATUS=` line
  that `systemctl status` shows, and `STOPPING=1` as soon as it is to stop.
  Where the unit says `WatchdogSec=`, `WATCHDOG=1` at half that interval.
  It is `sd_notify(3)` without libsystemd (`SystemdNotifier`): one datagram
  to `NOTIFY_SOCKET`, a path or a name in the abstract namespace.
- **A log for the journal** (where `JOURNAL_STREAM` is set). Every line
  begins with its syslog priority, `<4>` for a warning down to `<7>` for
  debug, so that `journalctl -p warning` finds the warnings. There is no time
  of its own, which the journal keeps to the microsecond, and never any
  colour. Everything goes to stdout, so that an error and the warning just
  before it are not kept out of order from two streams.
- **Its files where systemd made room for them.** What a node keeps below
  its repository root - the configuration file and everything beside it,
  the SSH host key, the certificate store, the accounts and their histories -
  goes into `StateDirectory=`, `/var/lib/<name>`, kept for the service alone
  (0700: a PKI's keys are among it) across restarts and updates of the
  binary. Its log files go into `LogsDirectory=`, `/var/log/<name>`.
  `--config`, `--accounts` and `--log-file` still win. The current directory
  of a service is `/`, the binary lies read-only below `/opt`, and a host key
  made anew at every start is a new identity each time, which every SSH
  client rightly takes for an impostor.
- **The password of a first start stays out of the journal.** The journal is
  readable by the groups adm and systemd-journal and is kept for months. So
  the box with the password, and with the private key where one was made up,
  goes into `first-start.txt` in the state directory, 0600, and the journal
  says to read it once with `sudo cat` and then delete it. Better: bring your
  own key with `--authorize-ssh-key`, as above, and none is made up.

The unit runs the node as `Type=notify` and restarts a crash. It does not
restart exit codes 1 and 2 (`RestartPreventExitStatus=1 2`): those are a
node that could not be set up, a port somebody else holds, or a command line
the node refused. Starting again changes none of them, so the unit stays
failed, with the reason in the journal. The node runs as a user made for it
(`DynamicUser=yes`), behind `ProtectSystem=strict`, `ProtectHome=yes`,
`PrivateTmp=yes`, `NoNewPrivileges=yes` and the rest, with no capability at
all - except `CAP_NET_BIND_SERVICE` where one of its ports, the web
interface's, the SSH server's or the redirect's, is below 1024. Not
`MemoryDenyWriteExecute=yes`: the .NET JIT writes the code it then runs.
The user made for it has no home, and .NET asks for one in every TLS
handshake: without one, a node under systemd presented no TLS server
certificate at all. So `HOME` is its state directory (`Environment=HOME=`).
A connection to the web interface that fails on the node's side - as every
handshake did there, without a word - is a warning in its log, once for each
reason.
Paths on its command line are paths on the machine the unit is for, and are
not looked at when it is written; a word of it with a space, `%` or `$` is
quoted as systemd reads it back.

A node whose command line is its own rather than `NodeArguments`' - the
Modbus/TLS energy meter's, whose `--port` is its Modbus/TLS port, 802 -
writes its unit with `SystemdUnit.Of(Usage, ServiceArguments, Ports,
SSHPort)`: what the unit starts it with, and every port it listens on, so
that one below 1024 among them is given the capability.

A kind of node that needs more of the machine than every node says so in its
`NodeUsage` (`ServiceNeeds`): the address families beside `AF_INET`,
`AF_INET6`, `AF_UNIX` and `AF_NETLINK`, the capabilities beside
`CAP_NET_BIND_SERVICE`, and why - which the unit writes as a comment above
`RestrictAddressFamilies=` and grants in `AmbientCapabilities=` and
`CapabilityBoundingSet=`, and nothing more. The vehicle of EVCLI is one: SLAC,
EtherType 0x88E1, and the 10BASE-T1S bus of a megawatt coupler are Ethernet
frames of their own, sent and received over `AF_PACKET` with `CAP_NET_RAW`,
which the unit of every other node refuses. A name systemd would not read -
`af_packet`, `NET_RAW` - is refused when the program is written, not when
the unit is loaded.

A node with switches of its own names their ports and directories to
`Refused` - `MorePorts`, `MoreDirectories` - for the unit it writes. A port
below 1024, a download server's `--download-port 443`, needs
`CAP_NET_BIND_SERVICE` as much as the web interface's. A directory given as
an absolute path, a log server's `--uploads /srv/logs`, is writable behind
`ProtectSystem=strict` (`ReadWritePaths=`) - made beforehand, and writable by
the user systemd makes up for the service; a relative one is beside the
configuration, in the state directory, and needs nothing.

The unit is written from the command line, before any file is read: a port
below 1024 that only the configuration file names - the WebSocket port of a
message server, say - is not granted. The node says so where it can not have
it (`PortUnavailableException`, on Linux): that a port below 1024 needs
`CAP_NET_BIND_SERVICE`, that the unit grants it for the ports on its command
line only, and that socket activation needs none - see below - or a port
above 1023. On Windows a refused port is most often one of a range kept for
Hyper-V or WSL, and it says only that.

### Reloading

`systemctl reload <name>` sends the node SIGHUP (`ExecReload=` of the unit).
The node tells systemd `RELOADING=1`, reads again what it keeps in files and
may change while it runs, and tells it `READY=1` once it has
(`WWCPNode.Reload()`):

- **the log file**, opened anew by its name - for logrotate, which renames
  the file the node is writing;
- **the certificate store**, read again as `certificates reload` reads it, and
  every listener then shows the certificate it is to show now - a renewed TLS
  identity is served without a restart;
- **the PEM files of the web interface** (`--https-cert`/`--https-key`, or
  `tls.certificate` of the "web" section), looked at at once rather than
  within the ten seconds they are looked at again by themselves - certbot's
  deploy hook reloads and may check right after; where the new files do not
  read, the certificate before is shown still, and the journal says why;
- **the connections**, read again, and those that changed made again;
- **the chains each message server accepts** for TLS client certificates.

A kind of node reads what is its own in `OnReload()`. Not reloaded is the
configuration file: its ports and addresses are had by the sockets that
listen, and take a restart. What cannot be read is said in the journal, and
the rest is read all the same. SIGHUP means reload under systemd alone;
anywhere else it is a terminal that went away, which ends the program as it
always did.

### Socket activation

`--systemd-socket` writes the `.socket` unit of the node beside its service:
the ports of its command line - the web interface, SSH and the redirect to
HTTPS - on `127.0.0.1`, or on every address with `--any`.

```
/opt/pkicli/PKICLI --systemd-socket --any > /etc/systemd/system/pkicli.socket
systemctl daemon-reload
systemctl enable --now pkicli.socket pkicli.service
```

systemd then holds the ports itself and hands them over when it starts the
node (`LISTEN_FDS`, `SystemdSockets`). They are open before the node is and
stay open while it restarts: a client connecting meanwhile waits rather than
being refused, and the first one starts the node where it is not running. A
port below 1024 wants no capability of the service this way.

Each socket handed over is taken by the listener of the node on the same port:
the web interface, the redirect, SSH and every message and stream server - so
a port of the configuration file, the `webSocketServer` of a message server
say, goes into the `.socket` unit as one more `ListenStream=`. A socket no
listener takes, or that is no TCP or UDP socket on an IP address, is said as
a warning in the journal. A listener a kind of node opens itself in
`OnListening()` takes its socket with `HandedOverSocketFor(Port, What)`. A
program whose command line is not every node's writes the unit with
`SystemdUnit.SocketOf(Usage, Ports, AnyAddress, MoreListens)`, naming its
ports itself - as the energy meter does for Modbus/TLS on 802.

A listener on more than one socket of one port takes them all with
`HandedOverSocketsFor(Port, SocketType, What)`. A name server, for example,
answers on 53 over UDP (`ListenDatagram=`) and TCP (`ListenStream=`), on
IPv4 and IPv6. The kind adds those lines to what `--systemd-socket` writes
with `Refused(..., MoreListens: [ "ListenDatagram=53", "ListenStream=53" ])`.
The sockets are the unit's: a listener that stops leaves them open, and one
started again accepts on them again.


## Files over SFTP

Files are moved over SFTP, on the SSH server, where the file says so:

```json
"ssh": { "enabled": true, "sftp": true }
```

Off unless it says `true`, and only where the SSH server runs: after an
update a node does nothing it did not do before - unless its program serves
SFTP by default (`SSHSettings.SftpByDefault`, as the energy meter does), and
then `"sftp": false` switches it off. Switched on or off on the
SSH server page, it takes effect for the next session without the server
starting anew; switched off, the sessions of SFTP open end. `sftp`, `scp`
(OpenSSH's speaks SFTP since 9.0), WinSCP and FileZilla come in as the
command line's sessions do - an account of the node, with one of its keys -
and see a tree of *areas*, and nothing else of the machine: not the
configuration file, the accounts, the host key or the certificates.

An area (`SftpArea`) is one directory on the disk, shown as a folder: of it
only the names it admits - an allowlist, never "the whole directory" - with
what reading it needs beyond being signed in and what writing it needs, or
nobody. The root lists the areas an account may read or write, and only
those. What reading and writing need is asked of the role model at every
operation, as the web interface asks it at every request; and what let the
session in is asked again as the command line's is, before every operation
and every `SSHSessionRecheckEvery`: an account switched off, out of every
role or gone, or its key taken out, ends the session, and a download in it.
The sessions are among the SSH sessions, which `who` and the page show.

Every node has two areas:

| Folder | Shows | Read by | Written by |
|---|---|---|---|
| `/logs` | the day's files, `<prefix>-yyyy-MM-dd.log` | who may read the Logs page (`ToReadTheLog`) | nobody |
| `/logs/metrological` | the day's files of the metrological log and `signing-key.pub.pem` - never `signing-key.pem`, its private key, which lies beside them | as `/logs` | nobody |

The logs are evidence, administrators' included: nobody writes, renames or
removes there. A kind adds areas of its own before the start
(`AddSftpArea`), with a check of a name at `OPEN` and of the content at
`CLOSE`, a largest file and a most files. An upload is written under a
hidden name beside where it goes, checked when it is closed, and put in place
with one rename - only then is it there, and the area's `Changed` is raised.
One refused, too large or left unfinished leaves nothing behind. Folders are
neither made nor removed, links neither made nor followed, and of a file's
attributes only its times are set.

The log says who opened SFTP from where, every file put up (with its size
and SHA-256), removed or renamed, every download once its handle is closed,
and in one line what the session came to: "'cpo1' left SFTP after 3 min: 2
file(s) up (310 KiB), nothing down." Tagged `ssh` and `sftp`, and the area's
own tags.


## The log

One log for everything, and everything goes through it - which is the whole
reason there is one: what somebody actually has in front of a node is "what
happened just now", and a log kept somewhere else than the rest of the node
cannot be asked that.

It is a ring buffer of the last two thousand entries in memory, each with an
id, a level from `debug` to `critical`, and tags, so that a page can ask for
what came after the entry it last saw and a kind of node can put the whole
thing on an event stream. Three listeners are attached before anything else
is built, so that what the DNS client and the HTTP server say while they are
being made is already in the log a browser will see later:

* **The console**, at a level chosen to keep it readable - `info` by default.
  A node at a console assumes the console is its own; the moment somebody is
  typing a command on the same screen, `ShareConsoleWith` hands the writing
  over to whoever owns the line, who takes the entry, clears what is being
  typed, writes the entry as one piece and puts the line back.
* **A file per day**, UTC, below `logs/` by default and called
  `ev-2026-09-24.log` for a vehicle - every entry down to `debug`, with the
  timestamp in full, because a file is read long after and often somewhere
  else. A file that cannot be written does not take the node down and is
  said once; every entry is tried again, and the first one that makes it
  brings the size of the gap, written into the file where the gap is.
* **The debug bridge**: everything the libraries below write with Illias'
  DebugX, tagged `trace` and with whatever the kind's table finds in it, so
  that what Hermod or Norn say about a connection ends up in the same place
  as what the node says about it. A name in the table counts where a word of
  its own could begin - at the start, after a sign, at a capital - and not
  inside a word written in lower case: found anywhere, "nts" tagged every
  line that said "accounts".

**The metrological log** is the fourth, and the one that is evidence: what
bears on the time a node stamps things with and on what it trusts, written
entry by entry as metrological by whoever writes it - `Log.Metrological(...)` -
rather than picked out by a tag or a level, because what is metrologically
relevant is a question about what happened, not about how loudly it was said.
The node writes its start and its end there, the plan of its clock check,
every synchronisation with what each server answered, the servers disagreeing,
every change of the NTS configuration and of what legal time rests on, a time
server refused or believed again, and every change of the certificate store;
a kind of node adds its own. They are ordinary entries as well, numbered in
the log's own sequence and marked for the page.

It is a `SignedLog`, below `logs/metrological/` beside the log files unless
it is put elsewhere, and never thinned out: one JSON object per line, one
file per day, each line carrying the hash of the line before it and an ECDSA
P-256 signature by a key kept beside it, whose public half is written beside
it too. `Verify` walks every file and says whether each line still matches
its hash, follows the line before it and carries the key's signature - and
where not, which line and why; a file that could not be written for a while
says what it missed, in a line of the chain like any other. What signing a
file cannot catch is a file cut off at the end, and the key taken with it:
the head of the chain is the one value worth keeping somewhere the node
cannot reach. The Modbus/TLS energy meter's signed log moved here, and a
meter's metrological log carries on its chain. The numbering of the log
carries on after a restart from the highest number the metrological log -
or any store of every entry a kind of node hands in, `IEventLogStore` -
holds.

What bears on trust is tagged `security`, in the log and in the file: a
server's certificate refused, tolerated, recorded, learned or changed; every
change of the certificate store; a role the configuration file adds or says
differently. One tag and not another log, because a page and a `grep` pick it
out either way, and what is also evidence is in the metrological log already.

What the log says about itself - a listener that failed, a file that cannot
be written - cannot go through the log, and goes to stderr. It goes through
the same console block as the entries, so that it cannot land in the middle
of a half-typed command either; and where the block itself fails, because the
thing being complained about is the console, the complaint is written without
it, once.


## Diagnostics

Making the node try something, to find out whether it can - step by step,
as JSON, for a page that shows the steps as they happen:

* `ResolveAsync` asks a name server for a name: the servers in effect or one
  of them, a handful of record types, and what came back, with every step
  said in a sentence. Name resolution switched off is a step, not an
  exception.
* `TestTimeServerAsync` asks one time server for the time the way the group
  would: the NTS-KE handshake, the certificate it presented and the chain
  this machine built - each certificate with both ends of its validity and
  the days it has left, the server's and the root's fingerprints, a verdict
  in words, and what the node made of it beyond the machine: a root of its
  own, and what the server is held to - then the NTP exchange, and how far
  off the node's clock is.
* `SyncTimeAsync` asks the whole group, which is what the clock check does on
  its interval.

None of it sets the clock. Stepping the clock of a running node is a
different decision from measuring it, and not one a page should be able to
make.


## The JSON API

Every node answers the same routes below `/api`, from one class,
`NodeHTTPAPI`. A kind of node derives its own API from it and registers what
only it has on top:

| | |
|---|---|
| `POST v1/auth/logout`, `GET v1/auth/me` | signing out, and who is signed in with what they may do |
| `GET v1/status` | how the node is doing; `service` is its kind's product |
| `GET v1/clock` | what time it is here, and what that is worth |
| `GET v1/configuration` | what the node is made of |
| `GET`/`PUT v1/configuration/dns`, `POST …/dns/query` | name resolution, and one look-up |
| `GET`/`PUT v1/configuration/nts`, `POST …/nts/sync`, `POST …/nts/test` | the time servers, one synchronisation, one server asked everything |
| `GET`/`POST v1/certificates`, `POST …/inspect`, `POST …/reload`, `GET`/`PATCH`/`DELETE …/{id}` | the certificate store: a POST with `kinds` puts every certificate of a file or a text in as every kind given, each answered on its own; `inspect` says what a file or a text holds, PEM and keys included, at the permission to change the store; `kind` in a PATCH and `?kind=` in a DELETE name the kind a certificate kept as several is changed or taken out as |
| `GET v1/logs`, `GET v1/events` | the log's snapshot, and the event stream after it |
| anything else below `/api` | a JSON 404, for every method |

It used to be eight copies - the vehicle's, the charging station's, the local
controller's and five more - and they had begun to differ: the clock at
`v1/configuration/time` on five of them and at `v1/clock` on three, a JSON 404
without PATCH, a `server` or a `host` that one copy refused in a sentence and
another took as it came and threw out of as a 500, and an event stream that
went on after its session had ended. What does differ between the kinds is
said where the kind says it:

* `ProductStatus()` - what the status says beyond every node's, such as the
  identity a local controller has towards its CSMS.
* `ProductMe(User)` - what `auth/me` says beyond every node's, such as the
  name a meter gives the role somebody holds there.
* `ToReadTheClock` and `ToReadTheLog` - what reading the clock, or the log and
  its stream, needs beyond a sign-in: nothing, unless a kind has accounts the
  log is not for.
* The node's `CompleteCertificatesJSON(JSON)` - what the store's answer says
  beyond every node's, such as the certificates a vehicle chose for a session.
* The node's `WhatUses(Handle, Kind)` - what of the node names a certificate
  as the kind it would be deleted as, null for as every kind, as the
  sentence a DELETE of it is refused with, 409. A vehicle's certificate
  chosen as its contract certificate goes as its vehicle certificate all
  the same. Switching it off is still allowed: that is how a vehicle's
  chosen credential is taken out of service.
* The node's `WhatWouldLose(Entry, ActiveAfter, UsagesAfter)` - asked of every
  kind the change touches, the usages as `CertificateUsage`s - what would
  be left without a certificate it needs, were it switched off or told
  other usages, as the sentence a PATCH or a DELETE is refused with, 409 -
  asked before any of the change is made, with the usages as the store
  would keep them. A meter's listener with nothing else to show, say.
* The store's `OnChanged` - sent after anything in the store changed,
  through the API or by the node's own work, and outside the store's lock:
  what a kind derives from its store, such as the identity a listener
  shows, is asked again at once rather than at the next turn of a timer.
* `EventStreamOf(Request, Source, Reader, MayStillRead)` and `StillLetIn` - a
  stream of the kind's own, carried for as long as its reader would still be
  let in.

Who changed something is in the log at Notice, on every kind of node: the
name resolution, the time source, and each change of the certificate store -
"'alice' changed the time source of this charging station." So is who asked
it to synchronise its time, with "Sync now" or `syncNTS`: a request about
the clock that everything it writes down is stamped with. The node says
what changed; only the request knows who. And a certificate's handle may be
written in capitals, as a tool it was copied out of may have written it: the
store spells handles in lower case, and so does the API before it asks.

A change that is fine in itself, and that a file cannot take - the
configuration file, a certificate's file in the store or its index - is
answered 500 with why, and changes nothing, now or at the next start: `PUT`
of `dns` and `nts`, and `POST`, `PATCH` and `DELETE` of the store. It was
the status of a refusal - 400, or 404 for a certificate whose file could not
be deleted - and a label, on or off and what a certificate is for were
answered 200 while the index could not keep them, and were gone at the next
start. What was wrong with a change is answered as it was.

The helpers a kind's own routes use are the same ones: `TryAuthorize`,
`TryGetUser`, `TryParseJSONObject`, `ErrorJSON`, `JSONResponse` - and
`NotChanged(Request, WhatWasWrong, Error, NotSaved)`, which answers a change
that was not made with the status of what was wrong with it, or with 500
where its file refused: the node's stores and its `TryUpdate...` say which
with an `out Boolean NotSaved`, as the local controller's stores do. A stream
opened with a password is asked about the password before every entry, as a
new request with it is; that needs Hermod f4aa17db or newer, which believes
Basic credentials it has verified for a while and forgets them when the
password changes - with an older Hermod it would be 600 000 rounds of PBKDF2
and a turn of the sign-in's rate limit for every line of the log.


## The web interface

What every kind of node shows in a browser - the sign-in, the log, the name
resolution, the time servers, the store - was eight copies too, one per kind,
of the same TypeScript and SCSS, and they had begun to differ as the API had.
`Frontend/src` is where it goes instead, a few files at a time. So far:

| | |
|---|---|
| `view.ts` | how every page and the frame draw: `html` and `render`, with lit-html, which compares a draw with what is on the page and leaves what it does not change - what is typed into another form, the focus, how far a list is scrolled |
| `html.ts` | `must()`: an element, or an error naming the one that is not there - what is left of the tagged template every page was written in, the one file all eight had alike |
| `config.ts` | what the node wrote into the page's `<meta>` tags: where the page and its APIs are, the versions, and the node's name |
| `basePath.ts` | where the page is mounted, added to a route on the way into the address bar and taken off on the way out |
| `router.ts` | which page a path is, and the way from one page to the next |
| `unsaved.ts` | what a page holds that the node has not been told about, and the question before it is left behind |
| `api/client.ts` | how the node is asked - a deadline on every request, a refusal in the node's own words, a 401 handed on to whoever signs out - and the HTTPExt API, where the accounts are: `extRequest()`, with the same deadline over the whole answer, for the sign-in and for what a kind asks there, a sign-up or a change of password; the types of everything every node answers, checked against what `NodeHTTPAPI` sends, and `nodeAPI()`, its routes |
| `ui.ts` | what else the pages share: a form held still while it is saved, a field read as a number, a time and a number as people read them, a key as a label, the way back after the sign-in |
| `cardViews.ts` | the cards of a Configuration page: `cardView()`, a section as the node sent it - a value that is a thing of its own, or a list of them, as a block below its name, inside a block as well - and `librariesCardView()`, one line per repository with its whole commit, naming an assembly only where two lines share a name |
| `logs/order.ts`, `logs/store.ts` | the browser's copy of the log: the snapshot and the stream after it, why a stream stopped - a session gone, an account that may no longer read the log - the stream closed while a page waits in the browser's back/forward cache, and what a kind publishes on the same stream |
| `auth.ts` | who is signed in, what they may do, and the guard that sends everybody else to the sign-in |
| `shell.ts` | the frame every signed-in page sits in: the menu - each entry shown to whoever may open its page, and on a screen too narrow for it beside the page folded away behind a button - who is signed in, and the versions; and what a page says somebody may not do, `mayButNot()` |
| `start.ts` | `startNode()`: the routes, the pages every node has, and following the log while somebody it is for is signed in, and across the browser's back/forward cache - `followAcrossTheCache()`, which a kind with a stream of its own calls for that one too |
| `index.html` | the page itself, which every kind's webpack names itself into - its title, what it is, the version of its frontend - and the node fills in as it serves it |
| `pages/login.ts`, `pages/notFound.ts`, `pages/logs.ts` | the sign-in, the page for an address with none, and the log as it happens |
| `pages/ssh.ts` | the SSH server: its settings, saved and made at once - asked about first where they end the sessions over SSH - its host key with Copy buttons, who is connected, the keys of the accounts, its limits and its algorithms |
| `pages/dns.ts`, `pages/nts.ts` | the name servers and the time servers - with what counts as legal time, and the clock - and what each server's certificate is held to (`pins.ts`, `pinViews.ts`, `dnsServers.ts`, `ntsServers.ts`) |
| `pages/certificates.ts` | the certificate store, on three pages - each kind on the one its `page` names: **Certificates** (`/configuration/certificates`), what the node keeps without a private key - the roots it believes, the servers it recognises, a tariff it checks; **Identities** (`/configuration/client-identities`, `identitiesPage`), who it is as a client, each with its key; and **Server identities** (`/configuration/server-identities`, `serverIdentitiesPage`), who its servers are, each with its key. Each in three tabs: by usage, kind by kind (`certificateUsages.ts`); every certificate once, by name or by fingerprint, with every kind it is kept as; and the upload - a box of text certificates are pasted into and files dropped on, which the node reads into PEM, what is in it said certificate by certificate before anything goes in, and the kinds to keep it as, a kind or a usage made up among them. The certificates' upload sends no private key, and says where one goes; a section of a kind of node stands on the page it names, or by the group it stands below |
| `tabs.ts`, `pemBox.ts` | building blocks of a page: tabs that are switched on the page and kept in the address as `?tab=`, every tab drawn so that what is typed into one outlives a look at another; and a box for certificates as text, with a Paste button where the browser lets a page read the clipboard and files dropped on it |
| `styles/` | what all of it looks like, in the kind's colour |

The shared pages say what the node says, in its name: the question before
a page's changes are left behind is "…that the local controller has not been
told about" on a local controller and "…that the charging station has not
been told about" on a station. The node writes its `Kind.Name` into the stub
as it serves it - `{{NodeName}}`, like `{{ServerVersion}}` - and `config.ts`
reads it from `index.html`:

```html
<meta name="node-name" content="{{NodeName}}" />
```

Without the tag a page says "the node".

A kind of node builds its own client from `api/client.ts`: everything every
node answers is re-exported, so its pages go on importing `../api/client`, and
it says what its own of it are - its resources, what its "me", its status and
its configuration say beyond every node's, the kinds its store keeps - and
adds its own routes, which go through the same `request()` - and what it
asks of the HTTPExt API through `extRequest()`, as the e-mobility provider
signs up and the meter changes a password:

```ts
export * from '@node/api/client';

export type Resource = NodeResource | 'csms' | 'stations';
export type Me       = NodeMe<Resource>;

export const api = {
    ...nodeAPI<{ me: Me; status: Status; configuration: Configuration; kind: CertificateKind; store: CertificateStore }>(),
    csms: { get: () => request<CSMSConfiguration>('GET', '/configuration/csms') }
};
```

And its `auth.ts` hands on the one `AuthState` there is - the router's guard
and the shell read the same - typed with its own:

```ts
export const auth = nodeAuth as unknown as AuthState<Me, Resource>;
```

A kind of node starts its web interface with `startNode()`, and says only
what is its own: what it is called, what its menu has, and its own pages.
The sign-in, the log, the name servers, the time servers, the certificate
store, the frame and the page for an address with none come with it - the
local controller's `main.ts`, less its imports:

```ts
startNode({
    name:  'Local Controller',
    icon:  'fa-sitemap',
    menu:  [
        nodeMenu.configuration([
            nodeMenu.dns,
            nodeMenu.nts,
            { path: '/configuration/csms', label: 'CSMS connection', icon: 'fa-satellite-dish', permission: [ 'csms:read' ] },
            { ...nodeMenu.certificates, label: 'Certificate store', icon: 'fa-vault' },
            nodeMenu.identities,
            nodeMenu.serverIdentities
        ]),
        nodeMenu.logs
    ],
    certificates: {
        title:   'Certificate store',
        chosen:  { csmsClientCertificate: { label: 'signs in to the CSMS' } }
    },
    pages: {
        '/configuration':       configurationPage,
        '/configuration/csms':  csmsPage
    }
});
```

A page of its own at a path every node has a page for is the kind's. `"/"`
opens the first page of the menu the person signed in may open - the
configuration for whoever may read it, the name servers for a desk that
may read only those, where a kind's own "/" had shown them a page that
answered 403. An e-mobility provider's sign-up goes into `publicPages`, which
nobody has to be signed in for, and a meter's old bookmarks into `routes`,
which are asked first. `signIn`, `logs`, `certificates` and `who` say what
the sign-in, the Logs page, the certificate store and the foot of the menu
say where the node's words do not fit - the store's `chosen` names what the
node chose a certificate for, on its row: a handle marks it as every kind it
is kept as, `{ id, kind }` as that kind alone.

Each menu entry is shown to whoever may open its page: `permission` is any
one of the permissions the node writes into "me", or a function. Whether the
log is for somebody is the node's to say, not the page's - "me" carries
`mayReadTheLog`, which is what the log itself would answer - and the Logs
entry, the Logs page and following the log all go by it. Every kind had
repeated its own node's rule in its pages - signed in, `configuration:read`,
`log:read` - and a page that asked the wrong one opened a stream the node
refused, and then told the account it may no longer read a log it had never
been let read. So, too, with the pages of certificates: "me" carries
`certificatePages`, the pages the store keeps kinds for, and
`nodeMenu.identities` and `nodeMenu.serverIdentities` are shown only there,
to whoever may read certificates. A local controller keeps a server identity
only where its web interface is served from the store, and its menu offers
the Server identities page then and only then, rather than a page that says
it looks after nothing.

Its stylesheet begins with every node's, in its own colour, and adds what
only its own pages need, with the tokens and the `panel` mixin at hand:

```scss
@use '@node/styles/node' as * with ($color-accent: #1b5f7f, $color-accent-dark: #14495f);
```

A kind of node loads none of it from anywhere when it runs. Its own webpack
bundles these files into its own bundle, as it bundles its own, and its own
build embeds that bundle into its assembly as before - so the files a kind
gets are the ones in the WWCP_Node its repository pins, as with the C#. It
imports them as `@node/...`:

```ts
import { html, render } from '@node/html';
```

and says where that is in three places, each relative to its `Frontend`
directory - `libs/<Kind>/<Kind>/Frontend`, with this repository in
`libs/WWCP_Node`, where its `.csproj` already finds `..\..\WWCP_Node`:

* `webpack.config.js`, for the bundle and its page - the node's
  `index.html`, which the kind names itself into, and which stops the build
  where the kind does not say what it is:
  ```js
  resolve: {
      extensions: ['.ts', '.js'],
      alias:      { '@node': path.resolve(__dirname, '../../../WWCP_Node/Frontend/src') }
  },
  ...
  new HtmlWebpackPlugin({
      template:     path.resolve(__dirname, '../../../WWCP_Node/Frontend/src/index.html'),
      title:        'Local Controller',
      description:  'The web interface of an OpenChargingCloud local controller, served by the Hermod HTTP/1.1 server',
      version:      appVersion,
      ...
  })
  ```
* `tsconfig.json`, for the type checker, which checks the shared files as the
  kind's own - `"paths": { "@node/*": [ "../../../WWCP_Node/Frontend/src/*" ] }`
  among the compiler options, `../../../WWCP_Node/Frontend/src/**/*.ts` in
  `include`, and its tests in `exclude`.
* `package.json`, for the tests, which Node runs, and Node knows neither the
  alias nor the paths - `"imports"` cannot say it either, since it may not
  point out of the package:
  ```
  "test": "node --import ../../../WWCP_Node/Frontend/test/resolve.ts --test \"src/**/*.test.ts\""
  ```
  `test/resolve.ts` tells Node what webpack is told: where `@node/...` is, and
  that a relative import without its extension means the `.ts` file.

A test that draws one of its pages draws it into a document of happy-dom,
against a node that is a stand-in for fetch - `test/node.ts`, which every
kind shares: `open(page, path, permissions, answers, drawn)`, what was
`asked` and `said`, `until`, `field`, `submit`, `change` and `type`. A kind
says in a file of its own who it is, and adds what only it has:

```ts
// test/controller.ts
import { standIn } from '@node/../test/node.ts';
export * from '@node/../test/node.ts';

standIn({ name: 'Local Controller', icon: 'fa-sitemap' });
```

Its own pages are held to what the shared ones are, by the same rules -
`test/pages.ts`, which `src/pages/pages.test.ts` asks of the shared pages -
in its own `src/pages/pages.test.ts`; `@node/..` is `WWCP_Node/Frontend`:

```ts
import { everyPageIn } from '@node/../test/pages.ts';

everyPageIn(new URL('./', import.meta.url), {
    withForms: [ 'csms.ts', 'ocppServer.ts' ]
});
```

Every page with a form says whether it is holding a draft, holds every form
it has - by name, `typedSinceDrawn(content.querySelector('#…'))`, or all at
once, `anyFormTypedSinceDrawn(content)` - and asks before its Reload throws
one away; it draws by comparing, with `html` and `render` from `view.ts`,
which leave what is typed into its other forms where it is when it draws
again after a save, a removal or a row opened for editing - drawn with
innerHTML, every form was drawn anew and what was typed thrown away; its
Reload is `reloadButton()`, which asks for it; every number typed, on every
page, with a form or without, is read with `numberField`, or `numberFrom`
for an input outside a form, not `Number()`, which makes an emptied field 0 -
but where a page says itself what empty means, `=== '' ? ... :` before it. The
rule asked only the pages with a form, and the charging station's power fields,
inputs of their own, were 0 kW once emptied. Every page links through `toURL`,
since `href="/..."` leads past the base the node may be served under in a new
tab or a copied link; and takes its look from the stylesheet, by a class -
`style="..."` is dropped by the policy the pages are served with,
`style-src 'self'`, which the kit asks every kind for. `input.capitals` and a
card heading's `.heading-action` are there for what three partner pages wrote as
style attributes. A table sits in a `<div class="table-scroll">`, which scrolls
it inside its card: outside one, a table wider than its card stood past it on a
phone, and the page scrolled sideways. What somebody may not do, a page says
through `mayButNot('look at the name resolution', 'change it')` - "Signed in as
cpo, which may look at the name resolution but not change it. That needs a role
that may change it." - and it names no role as the one that is needed: which
roles there are, and what each may, is the configuration file's to say.
`withForms` names the pages with a form, so that the rules are not said of
nothing; `dialogForms` names the forms that are a dialog's, which asks for
itself when it is closed; `notDrafts` names a page whose form is none, with
why - signing in is the way in, and nothing typed there is the node's to lose.
So every kind has a frontend test of its own, and the scaffolding with it; one
whose pages have no form yet has `withForms: []`, which says so, and says it
again the day one has.

Asked of every kind's own pages before they were shared, the rules found
pages of five kinds that held nothing at all, or not every form - a flag of
the page's own holds what is added to its list, not what is typed into a
form and not yet added - and one kind's numbers that an emptied field made 0.

And in its `.csproj`, without which a new WWCP_Node changes nothing: the
frontend is built only when an input of `BuildFrontend` changed, and the
shared files have to be among them -

```xml
<FrontendInput Include="$(MSBuildProjectDirectory)\..\..\WWCP_Node\Frontend\src\**\*" />
```

Without it, a WWCP_Node that had changed only shared files left the bundle
up to date, and the old one was embedded - on a machine that keeps `dist/`;
CI, which starts from nothing, would not have noticed. The local
controller's `.csproj` also touches `dist/index.html` after webpack has run:
webpack leaves a file alone whose content did not change, which kept
`index.html` older than what had just been built, so the target was never up
to date again and every build ran npm.

What a shared file may not do:

* Import anything of a kind. What differs between the kinds is handed in,
  or asked of the JSON API - which says per kind already, for one, what the
  store takes.
* Be anything but types to strip: `erasableSyntaxOnly` in
  `Frontend/tsconfig.json`. Node runs the tests with the types stripped, and
  a parameter property in `html.ts` - code to be generated, not a type - was
  why no test of any kind could load a page.
* Import an npm package. webpack would look for it upwards from
  `WWCP_Node/Frontend`, not in the kind's `node_modules`. The day a shared
  file has to, every kind's `webpack.config.js` says first where to look -
  `resolve: { modules: [ path.resolve(__dirname, 'node_modules'), 'node_modules' ] }`,
  which none says yet.

`imports.test.ts` holds every shared file to that: it may import another
shared file and nothing else.

`Frontend/` has a `package.json` of its own, for the type checker; the
workflows run its checks and its tests on the Debian leg:

```
cd Frontend
npm ci
npm run typecheck
npm run typecheck:test
npm test
```


## Testing a kind of node

What every node answers alike is tested once, in `WWCP_Node_TestKit`, and
run by every kind of node against its own: the sign-in, the configuration,
name resolution and the time servers with their diagnostics, the log and its
event stream, stopping with browsers watching, the certificate store, the
web interface, roles the configuration file adds and what a kind starts
with - one hundred and thirteen tests that the suites of the local controller,
the charging station, the CSMS and the e-mobility provider each had a copy
of, and the vehicle, the gateway, the roaming hub and the meter part of one
or none.

What the node's own code does without a web interface in front of it - the
log, the console, the clock, the configuration file and its sections, the
start, a time server's test - is tested once as well, in `WWCP_Node_Tests`,
against a node of no particular kind. Those were copies too: the local
controller's suite, the CSMS's and the e-mobility provider's each carried
the same tests of the same log. A kind's own suite keeps what is about its
wiring - its own sections of the file, the certificates it keeps, the name
of its log files.

A kind's suite references the kit and derives one fixture, which says how a
node of its kind is made:

```csharp
public class LocalControllerConformance : NodeConformanceTests
{
    protected override WWCPNode NewNode(String Directory, JObject Configuration)
        => TestControllers.New(Directory, Configuration);
}
```

- **`NewNode(Directory, Configuration)`** makes a node of the kind, not
  started, on a free port - `TestPorts.Free()` - with its accounts in the
  directory and the given configuration written into its file before it is
  read. The time client is switched off in it, so nothing reaches the
  network.
- **`AdminLogin`, `SignInPath`, `SignInBody(...)`** are the first account and
  the HTTPExt API's form, for a kind that signs in otherwise.
- **One fixture, not one per topic**, so that a test added to the kit is run
  by every kind without any of them adding a line. A test that needs a node
  configured otherwise says so with `[WithNode(NodeSetup...)]`: a name server
  that never answers, servers that learn their root on first use, a time
  client that is on, or roles the file adds.
- **Ports come from `TestPorts` and `ClosedPort`**: a free one, and one held
  closed for as long as a test needs nothing to answer on it. `TestPorts`
  hands out no port twice in a test run - the operating system does: Linux
  picks one at random from some fourteen thousand, and a run that asks a
  thousand times is given the same one again. A kind's own tests take their
  ports from the same two, so that theirs and the kit's never meet. Where
  the machine has no buffer space left for a socket - WSAENOBUFS, 10055,
  seen while the whole suites of several test runs ran at once - `Free()`
  asks again, after a pause that grows, up to five times.
- **A test that spends a ration of password guesses calls
  `Rations.HoldStill(node)` first**: a ration gives one guess back every six
  seconds, and a busy machine takes longer than that for ten of them.
- **A node is started through `TestPorts.StartedOnFreshPorts(() => ...)`**,
  the kit's own as a kind's own: made again on fresh ports and started
  again, up to three times, where another test run on the same machine took
  a port in the gap between its being handed out and its being bound, which
  nothing can close. The accounts a failed first start made go with it, so
  that the next is a first start too; accounts that were there stay. A node
  given up on, or whose start failed for another reason, is let go of
  before the start ends in what it failed with.
- **A test with a time limit hands its token on**: `[CancelAfter]` stops
  nothing by itself. `StartedOnFreshPorts(() => ..., CancellationToken)`
  takes it, and what takes none is waited for with
  `WaitAsync(CancellationToken)`. A `catch` around it lets the cancellation
  through: NUnit takes a test that swallowed it for a passed one.
- **A stub of a peer is started through
  `TestPorts.StartedOnAFreshPort(port => ..., stub => stub.Start())`**: made
  on a port `Free()` hands out, and made again on a fresh one where starting
  it ends in a `SocketException` that says the port is taken -
  `AddressAlreadyInUse`, or `AccessDenied`, which Windows says of a port
  another socket holds for itself. The stub is `IAsyncDisposable`, and one
  given up on is let go of (proposed by the hub, whose stub OCPI peers had a
  loop of their own for this).
- **A command line over SSH is read through `SSHScreen`**: made on the
  shell with the prompt the node draws, `AtPrompt()` waits for the first
  one and `Run(line)` types a line and returns what it answered - nothing
  of the keys typed, nothing of the next prompt. Waiting for the prompt
  after typing is not enough: the command line draws its row anew with
  every key, so the prompt is on the screen again before Enter is read, and
  a test that waited for it took the echo of its own keys for the answer
  (NTSServer CI, Windows). `Run` waits for the prompt, the line and a line
  feed right after it - which only Enter writes; a redraw has none, and a
  log line above the row has no prompt and line before its own - and then
  for the next prompt. `WaitFor(text)` is left for what is not a whole line
  typed: Tab, an arrow key, a line that ends the session.
- **What a kind's code says is held to `SourceRules`**, as its pages are to
  `test/pages.ts`: `ArticlesBeforeANameIn(...)` finds "a" or "an" put in
  front of a name that is interpolated. Which article a name takes goes by
  how it is said - "an OEM root" but "a V2G root" - and "A {Node.Kind.Name}"
  read "A electric vehicle" in the kit's own messages (found by the EV).
  A name is said with its article - `CertificateKind.WithArticle()` - or
  without one: "this electric vehicle". An article at the end of a line is
  read with the next one, where the string goes on there with a name, the `+`
  before or after the break: `"is a " +` above `$"{entry.Kind.AsText()} ..."`
  said "is a oemRoot" (found by the EV). A kind asks its own sources - its
  tests' too, if it likes - finding its repository by a file of each project,
  not by their directories: built with `--artifacts-path`, a build's
  `artifacts/bin` holds a directory named after every project, and was taken
  for the repository (found by the charging station). A directory with no C#
  file below it is refused rather than found clean.
  ```csharp
  var repository = SourceRules.RepositoryAbove(AppContext.BaseDirectory, "LocalController/LocalController.csproj",
                                                                         "LocalControllerTests/LocalControllerTests.csproj");

  Assert.That(SourceRules.ArticlesBeforeANameIn(Path.Combine(repository, "LocalController")), Is.Empty);
  ```
- **What a kind does not have is not failed.** A store that keeps no TLS root
  or identity, or a node built without its web interface, makes the tests of
  those inconclusive, saying why; a kind that refuses to lose an identity it
  needs - `WhatWouldLose` - is not asked to.

Its first run against a node of no particular kind found that such a node's
stub said "v" where it says its version - the constructor's argument of that
name, rather than the node's - and that the stop tests had passed against a
node that leaves its event streams open, since a heartbeat ends them fifteen
seconds later; they run without one now. The roaming hub's run found that
they still passed against such a node one time in eight: the line a stop
begins with woke the stream, and where its write came after the socket was
closed, it failed and ended the stream. They hold the stop at that line now,
until every stream has been sent it.


## Building it

This repository cannot be built on its own. `WWCP_Node.csproj` references
`..\..\Hermod\Hermod\Hermod.csproj`, `..\..\Norn\...`, `..\..\Styx\...` and
`..\..\Urdr\...` - sibling directories - and Norn and Hermod reach for their
own siblings the same way. So the five are checked out side by side:

```
Styx/
Hermod/
Norn/
Urdr/
WWCP_Node/
```

and then:

```
dotnet build WWCP_Node_Tests/WWCP_Node_Tests.csproj
dotnet test  WWCP_Node_Tests/WWCP_Node_Tests.csproj --no-build
```

`Directory.Build.props` stamps every assembly with the repository and the
commit it was compiled from, `-dirty` where the tree was not clean, so that a
bug report names the code that ran rather than the code that was checked
out. The workflows in `.github/` do the same checkout on Windows and in a
Debian 13 container, on every push and once a night; nothing in them pins the
four libraries, so a breaking change in one of them turns this red on the day
it lands. [EVCLI](https://github.com/OpenChargingCloud/EVCLI) pins all of them
as submodules and asks the other question.


## What it is not

A node of any kind. On its own it has the JSON API every node has and
nothing else to serve; it listens, signs people in, keeps a log and a clock,
and waits for a kind of node to make something of that.

And not yet as general as its name. The certificate kinds are ISO 15118's
and a vehicle's - they came here with the rest. The second kind, the charging station, has said what of
it is every node's so far: the roles are the kind's, a node may listen on
more than one port, and a clock check is counted for a screen rather than
described to it. It has its own certificates for the back ends it connects to, and
keeps none in the store - which is why the kinds a store keeps are the kind's
to say too, and why a node that keeps none says it in its own name rather
than as "this node". The third, the local controller, has added that what is
worth a tag in the debug bridge is the kind's to say, as its roles are - and
it keeps the keys of its station port and the chains it accepts from
stations in stores of its own too.


## Your participation

This software is free and Open Source under [GNU Affero General Public License (AGPL)](LICENSE).
We appreciate your participation in this ongoing project, and your help to
improve it and the e-mobility ICT in general. If you find bugs, want to request
a feature or send us a pull request, feel free to use the normal GitHub
features to do so. For this please read the Contributor License Agreement
carefully and send us a signed copy or use a similar free and open license.
