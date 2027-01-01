<p align="center">
  <img src="docs/icon.png" alt="ADInternals HardenCheck" width="112">
</p>

<h1 align="center">ADInternals HardenCheck</h1>

<p align="center">
  A free Active Directory engineering tool by <a href="https://adinternalshub.com/"><b>ADInternals Hub</b></a> &middot; <a href="https://adinternalshub.com/">adinternalshub.com</a> &middot; by Jinish Kunjilikkattil
</p>

<p align="center">
  <b>Score the hardening of your domain controllers check by check, see who would break, and roll the tested values out by GPO - one DC first.</b><br>
  Windows Server 2028 (preview) and 2025 &middot; server, domain or forest &middot; starts as a normal user &middot; one executable.
</p>

<p align="center">
  <img src="https://img.shields.io/badge/license-MIT-blue.svg" alt="MIT License">
  <a href="https://github.com/adinternalshub/ADHardenCheck/releases/latest"><img src="https://img.shields.io/github/v/release/adinternalshub/ADHardenCheck" alt="Latest release"></a>
  <a href="https://github.com/adinternalshub/ADHardenCheck/actions/workflows/build.yml"><img src="https://github.com/adinternalshub/ADHardenCheck/actions/workflows/build.yml/badge.svg" alt="Build"></a>
  <img src="https://img.shields.io/badge/platform-Windows-0078D6.svg" alt="Windows">
  <img src="https://img.shields.io/badge/.NET%20Framework-4.5%2B-512BD4.svg" alt=".NET Framework 4.5+">
  <a href="https://adinternalshub.com/"><img src="https://img.shields.io/badge/adinternalshub.com-0f6c7c.svg" alt="adinternalshub.com"></a>
</p>

<p align="center">
  <img src="docs/images/hardencheck-tour.gif" alt="A tour of ADInternals HardenCheck: dashboard, explore, impact check, GPO creation, pilot rollout, what changed" width="900">
</p>

---

> **This tool can change servers and Group Policy.** Collecting only reads. Every change is shown first and starts only after
> you type a confirmation. Test in a lab, then on one DC. It is independent work, not made or endorsed by Microsoft, and
> Windows Server 2028 is preview software: names and checks may change.

## Documentation

| Guide | What is in it |
|---|---|
| [How-to guides](docs/HOWTO.md) | First score, whole forest, smart card, hardening one server, **running Microsoft's tool on Windows Server 2025**, impact check, GPOs, pilot rollout, rollback, troubleshooting |
| [User guide](docs/USAGE.md) | Every page, rule, file and limit |
| [Changelog](CHANGELOG.md) &middot; [Security](SECURITY.md) &middot; [Privacy](PRIVACY.md) &middot; [Code signing](CODE_SIGNING_POLICY.md) &middot; [Contributing](CONTRIBUTING.md) | Release history and policies |
| [Article: MSHardenedPolicyEval on Windows Server 2028](https://adinternalshub.com/articles/mshardenedpolicyeval-windows-server-2028/) | The research behind this tool |

## Download

**PowerShell, one line, no installer** (downloads the latest release into the current folder):

```powershell
iwr https://github.com/adinternalshub/ADHardenCheck/releases/latest/download/ADHardenCheck.exe -OutFile ADHardenCheck.exe
```

**winget** (once Microsoft has reviewed the package):

```powershell
winget install ADInternalsHub.ADHardenCheck
```

**Scoop:**

```powershell
scoop install https://raw.githubusercontent.com/adinternalshub/ADHardenCheck/main/packaging/scoop/adhardencheck.json
```

Or download `ADHardenCheck.exe` from the [**Releases**](https://github.com/adinternalshub/ADHardenCheck/releases/latest) page and
double-click it. There is nothing to install.

### Check what you downloaded

1. **Hash.** Every release lists the SHA-256 hash of the exe. Compare it before you run the file on a server:

   ```powershell
   Get-FileHash .\ADHardenCheck.exe -Algorithm SHA256
   ```

2. **Signed build record.** GitHub signs a statement for each release: this file was built by this repository's workflow, from this
   commit. Check it with the [GitHub CLI](https://cli.github.com/):

   ```powershell
   gh attestation verify .\ADHardenCheck.exe --repo adinternalshub/ADHardenCheck
   ```

3. **Code-signing certificate.** The exe has none yet, so Windows SmartScreen may warn at the first start. The release workflow is
   ready for a certificate of the SignPath Foundation: see the [code signing policy](CODE_SIGNING_POLICY.md).

Want to build it yourself? See [Build](#build). You don't need Visual Studio or any extra tools.

## Why this tool exists

Windows Server 2028 preview builds contain `MSHardenedPolicyEval.exe`. It compares a server with Microsoft's hardened values and
prints a score. That is a good start, but a domain is not one server:

- The output is a long text. It does not say what a value does, or what it can break.
- It looks at one server. A domain needs the same values on every DC.
- It does not know your clients. Enforcing LDAP signing or SMB encryption can lock out a scanner, a NAS or an old application.
- Windows Server 2025 does not have the tool.

HardenCheck covers the way from *what is my score* to *the tested values are on every DC*, with proof at each step.

| | `MSHardenedPolicyEval.exe` | **HardenCheck** |
|---|---|---|
| Windows Server 2028 preview score | Yes | Yes, it runs Microsoft's tool and checks its totals |
| Windows Server 2025 score | Not included in 2025 | Yes, with its own 231 rules |
| Servers | The one it runs on | One, a domain or a forest |
| Explains impact, benefit and risk per check | No | Yes, for the documented checks |
| Enable a single check, and revert it | By category | By check, with the old value saved |
| Shows which clients would break | No | Yes, for 8 settings, from the event logs |
| Creates GPOs and rolls them out step by step | No | Yes, one DC first |

## Features

- **Score and dashboard** - hardening wheel, category map, score trend, largest gaps and quick wins.
- **Explore and customise** - every check with value, target, impact, benefit, risk and a test. Preview, apply and revert single checks.
- **Windows Server 2025** - own rules without any Microsoft file. Compared with Microsoft's tool on the values of a real 2025 DC: same result for every shared check.
- **Impact check** - reads the events of every DC and says *Ready*, *Blocked*, *No data* or *Already enforced*, with clients and accounts. LDAP signing and channel binding, SMB signing and encryption, Kerberos RC4, NTLM.
- **Tested baseline** - only values that passed on a real server.
- **GPO creation** - unlinked GPOs with your own naming convention, and a report of conflicts with existing GPOs.
- **Pilot rollout** - one DC first, then the next, then all. Checks Group Policy, values, DC health, events and clients. Refuses the next step if something is wrong.
- **Rollback** - writes the saved old values back, or gives you a script per DC for an emergency.
- **What changed** - checks that now fail or pass since an earlier evaluation.
- **Reports** - HTML for score, impact, GPOs and rollout; CSV for the checks.
- **No elevation** - starts as a normal user and has no UAC prompt. Works with a smart card logon from an admin workstation.

## Screenshots

| Posture dashboard | Explore and customise |
|---|---|
| <img src="docs/images/hardencheck-1-dashboard.png" alt="Posture dashboard" width="440"> | <img src="docs/images/hardencheck-3-explore.png" alt="Explore and customise" width="440"> |
| **Impact check** | **GPO creation** |
| <img src="docs/images/hardencheck-4-impact.png" alt="Impact check" width="440"> | <img src="docs/images/hardencheck-5-gpo.png" alt="GPO creation" width="440"> |
| **Pilot rollout** | **Tested baseline** |
| <img src="docs/images/hardencheck-6-rollout.png" alt="Pilot rollout" width="440"> | <img src="docs/images/hardencheck-7-baseline.png" alt="Tested baseline" width="440"> |
| **Fleet overview** | **What changed** |
| <img src="docs/images/hardencheck-2-fleet.png" alt="Fleet overview" width="440"> | <img src="docs/images/hardencheck-8-changes.png" alt="What changed" width="440"> |
| **Harden by category** | **Checks** |
| <img src="docs/images/hardencheck-9-harden.png" alt="Harden by category" width="440"> | <img src="docs/images/hardencheck-10-checks.png" alt="Checks" width="440"> |
| **Compare servers** | **About** |
| <img src="docs/images/hardencheck-11-compare.png" alt="Compare servers" width="440"> | <img src="docs/images/hardencheck-12-about.png" alt="About" width="440"> |

All screenshots show invented sample data: the domain `lab.test`, its servers, accounts and addresses do not exist.

## Requirements

| What | Detail |
|---|---|
| App | Windows 10 / 11 or Windows Server, .NET Framework 4.5 or later (part of Windows). No installation |
| Servers with a score | Windows Server 2028 preview, build 29683 or later. Windows Server 2025, build 26100. Older servers are listed and skipped |
| Impact check | All DCs; the SMB events exist from Windows Server 2025 on |
| Rights | Administrator on the servers you evaluate or change. Domain rights to create and link GPOs for those two pages |
| Firewall | WMI and file sharing to remote servers, remote event log for the impact check |
| GPO pages | Group Policy Management feature, in the domain |

**Run as administrator is not needed** when you run the app on another server or an admin workstation. On the server where it runs,
Windows gives a normal start only partial access. The app does not try to get around UAC.

## Quick start

1. Start `ADHardenCheck.exe` on an admin workstation or another server, signed in with an account that is administrator on the DCs.
2. **Targets**: choose **One domain controller**, **Domain** or **Forest**, then **Find servers**, then **Run on ... selected**.
3. Look at the **Posture dashboard**, then at **Explore and customise** for the failing checks.
4. Harden one lab server, and create a **Tested baseline** from it.
5. Run the **Impact check** for all DCs. Fix the clients it names.
6. **GPO creation**, then **Pilot rollout** with one DC.

Each step in detail: [how-to guides](docs/HOWTO.md).

### Microsoft's tool on Windows Server 2025

In a lab, `MSHardenedPolicyEval.exe` from a 2028 server also runs on Windows Server 2025, from its own folder. You need four files:
[which files, the copy commands, how to run it and how to read the score](docs/HOWTO.md#7-run-microsofts-tool-on-windows-server-2025-lab).
It is not supported by Microsoft, and HardenCheck does not contain these files.

## Command line

```text
ADHardenCheck.exe                 open the window
ADHardenCheck.exe /open <file>    open saved output of MSHardenedPolicyEval.exe -v
ADHardenCheck.exe /debug          show debug lines in the App console from the start
```

## How it works

1. **2028:** starts `MSHardenedPolicyEval.exe -v` on the server (remote: over WMI), reads each check from the output and compares its own totals with the totals of the tool. If they differ, it shows no score.
2. **2025:** reads registry, user rights, audit policy and account policy, and compares them with the rules in [`src/Rules2025.cs`](src/Rules2025.cs). A value that could not be read is never counted as failed.
3. **Impact check:** *Ready* needs auditing and a log that cover the whole window on every DC. Everything else is *No data*.
4. **Rollout:** sets the security filter of each GPO to the pilot DC before the link is created, so no other DC can apply it.
5. **No internet:** no telemetry, no update check. See [PRIVACY.md](PRIVACY.md).

## What has been tested

- More than 1,100 automated checks run at every build: parser, rules, GPO files, conflicts, rollout and rollback against a simulated domain, and the layout of every page at 100% and 150% scaling.
- Used in one lab: evaluation and hardening of a Windows Server 2028 preview DC, and evaluation of a Windows Server 2025 DC.
- **Not yet proven in a real domain:** the later steps of a rollout (more DCs, password GPO) and the rollback. Use a lab first, and please [report](https://github.com/adinternalshub/ADHardenCheck/issues) what you find.

## Build

The project builds with the compiler that is part of the .NET Framework on every Windows machine.

```bat
build.cmd
tests\run-tests.cmd
```

The output is `ADHardenCheck.exe`. The GitHub workflow in [.github/workflows/build.yml](.github/workflows/build.yml) runs the same two
scripts. For a version tag it also signs the build record of the exe that the release offers.

## Project layout

```text
ADHardenCheck/
|- src/              parser, rules, collectors, impact check, GPOs, rollout, reports, window
|- tests/            automated checks and sample output
|- lab/              script: can Microsoft's 2028 tool start on an older server?
|- docs/             HOWTO.md, USAGE.md, images
|- packaging/        winget and Scoop manifests
|- res/              icon and manifest (asInvoker: no elevation)
|- build.cmd         build without Visual Studio
`- LICENSE           MIT
```

## Contributing and security

Issues and pull requests are welcome; see [CONTRIBUTING.md](CONTRIBUTING.md). Please report security issues privately as described in
[SECURITY.md](SECURITY.md). Reports, logs and saved output contain server names and security settings: treat them as confidential and
never attach real ones to a public issue.

## License

Released under the [MIT License](LICENSE). Copyright &copy; 2026 Jinish Kunjilikkattil. Provided as is, without warranty of any kind. Use it
only on systems you are authorised to administer.

Microsoft, Windows, Windows Server and Active Directory are trademarks of the Microsoft group of companies. This project is not
affiliated with or endorsed by Microsoft and contains no Microsoft files.

## Author

**Jinish Kunjilikkattil** - Active Directory Engineer & Researcher - [adinternalshub.com](https://adinternalshub.com/) - support@adinternalshub.com
Part of the **ADInternals Hub** collection of Active Directory engineering tools: [ADLens](https://github.com/adinternalshub/ADLens) &middot; [ADLdapEventAnalyzer](https://github.com/adinternalshub/ADLdapEventAnalyzer) &middot; [ADACLSizeAudit](https://github.com/adinternalshub/ADACLSizeAudit) &middot; [all tools](https://adinternalshub.com/tools/).
