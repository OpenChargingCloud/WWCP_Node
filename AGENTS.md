# Working on WWCP_Node

WWCP_Node is what every kind of node shares: log, configuration file,
accounts, certificates, DNS, time, SSH, the JSON API and the web interface, in
C# on .NET 11 with TypeScript and SCSS. An electric vehicle, a charging
station, a local controller, a CSMS and others are built on it. Use English
for code, comments, documentation and commit messages.

## Find the right file

[README.md](README.md) explains each part, and why it is as it is. It is long:
search it for the name of what you change.

| Area | Where |
| --- | --- |
| The node, in parts by topic | `WWCP_Node/WWCPNode*.cs` |
| The names a kind of node goes by | `WWCP_Node/NodeKind.cs` |
| The configuration file and its sections | `WWCP_Node/Configuration/` |
| The certificate store | `WWCP_Node/Certificates/` |
| Commands, switches and the console | `WWCP_Node/CommandLine/` |
| SSH and SFTP | `WWCP_Node/SecureShell/` |
| The JSON API, resources and roles | `WWCP_Node/Web/` |
| The log | `WWCP_Node/Logging/` |
| Running under systemd | `WWCP_Node/Systemd/` |
| The shared part of the web interface | `Frontend/`, imported as `@node/...` |
| Tests every kind of node runs against itself | `WWCP_Node_TestKit/` |
| Tests of this code alone | `WWCP_Node_Tests/` |

Sockets, HTTP, DNS, TLS and SSH come from
[Hermod](https://github.com/Vanaheimr/Hermod), secure time from
[Norn](https://github.com/Vanaheimr/Norn). Fix a defect in them there, and do
not work around it here.

## Build and test

This repository does not build on its own. Its siblings are referenced by
relative path and have to be checked out beside it:

```
Styx/  MetrologicalCBOR.NET/  Hermod/  TOTP.NET/  Norn/  Urdr/
WWCP_Core/  COSE.NET/  WWCP_Node/
```

The checkouts in `.github/workflows/ci.yml` are the list that is kept right.
On Windows, `git config --global core.longpaths true` first. There is no
solution file:

```sh
dotnet build WWCP_Node_Tests/WWCP_Node_Tests.csproj
dotnet test WWCP_Node_Tests/WWCP_Node_Tests.csproj --no-build
```

- The tests take minutes. Narrow a run with `--filter "FullyQualifiedName~..."`
  while working.
- They ask nothing on the Internet, so CI runs them without a filter.
- CI runs on Windows and on Debian 13, with `master` of the siblings. A red
  run may come from one of them.

The frontend, in `Frontend`, after `npm ci`:

```sh
npm run typecheck
npm run typecheck:test
npm test
```

It has no build of its own: each kind of node bundles it into its web
interface.

## Rules to keep

- **Nothing about one kind of node.** What only a vehicle or only a station
  has goes into its repository. What differs between kinds is asked of the
  kind.
- **Every kind of node depends on this.** A changed signature, JSON field,
  route or section of the configuration file reaches all of them. Say so in
  the commit, and build at least one of them.
- **No "a" or "an" right before an interpolated name**: it read "A electric
  vehicle". `SourceRules` in the test kit finds it.
- **The protocol is called ISO 15118**, never "V2G", in every text a person
  reads. Existing identifiers keep their names.
- **A setting that is refused changes nothing**, neither in the node nor in
  its file.
- **Passwords and private keys never go into the log**, an answer of the API,
  a test's output or a commit.
- **Every route asks who may use it.** A new one needs a resource, an
  operation, and a test that somebody without the right is refused.

## Write tests

- Add a test that fails without the change, and see it fail.
- What every node answers alike is tested in `WWCP_Node_TestKit`, in
  `NodeConformanceTests`. A test added there runs in every kind's suite, so it
  must hold for all of them, or be inconclusive where a kind lacks the thing.
- Take ports from `TestPorts` and `ClosedPort`, and start nodes with
  `TestPorts.StartedOnFreshPorts`. A fixed port is taken by somebody else
  sooner or later.
- Read a command line over SSH with `SSHScreen`.
- Wait for what the test checks, with a generous limit, and not for a fixed
  time. Machines under load are slow.

## Packages

Update npm packages within the ranges of `package.json`, and commit
`package-lock.json` with it. TypeScript stays on 6 and `@types/node` on 24.
Keep a NuGet package at the version the sibling repositories have.

## Style

Follow the code around you: framework type names (`String`, `Boolean`),
parameters in PascalCase, locals in camelCase, aligned columns, `#region`
blocks named after their member, XML documentation. New files start with the
AGPL header of the existing ones. A comment says why, not what.

## Prepare the change

- Update [README.md](README.md) when it is affected.
- The subject of a commit says what is true now, the body says why.
- State which checks you ran and which you left out.
