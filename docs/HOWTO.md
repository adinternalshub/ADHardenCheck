<p align="center"><img src="icon.png" alt="ADInternals HardenCheck" width="96"></p>

# ADInternals HardenCheck - How-to guides

Step-by-step guides for the most common jobs. Each guide says what you need, the steps, and how to read the result. For
every page, option and limit in detail see the [user guide](USAGE.md).

> **HardenCheck can change servers and Group Policy.** Collecting only reads. Every change is shown first and starts only
> after you type a confirmation. Use a lab, or one domain controller, before you touch the rest.

## Contents

1. [Get HardenCheck running and check the download](#1-get-hardencheck-running-and-check-the-download)
2. [Get the first score of one server](#2-get-the-first-score-of-one-server)
3. [Score a whole domain or forest, without elevation and with a smart card](#3-score-a-whole-domain-or-forest)
4. [Find out why a check fails](#4-find-out-why-a-check-fails)
5. [Harden one server and take a change back](#5-harden-one-server-and-take-a-change-back)
6. [Score Windows Server 2025 with the built-in rules](#6-score-windows-server-2025-with-the-built-in-rules)
7. [Run Microsoft's tool on Windows Server 2025 (lab)](#7-run-microsofts-tool-on-windows-server-2025-lab)
8. [Find out who would break before you enforce a setting](#8-find-out-who-would-break-before-you-enforce-a-setting)
9. [Turn tested values into GPOs](#9-turn-tested-values-into-gpos)
10. [Roll the GPOs out, one DC first](#10-roll-the-gpos-out-one-dc-first)
11. [Roll back](#11-roll-back)
12. [See what changed since last time](#12-see-what-changed-since-last-time)
13. [Troubleshooting](#13-troubleshooting)

---

## 1. Get HardenCheck running and check the download

**You need:** Windows 10/11 or Windows Server with .NET Framework 4.5 or later (part of Windows). No installation.

1. Download `ADHardenCheck.exe` from the [latest release](https://github.com/adinternalshub/ADHardenCheck/releases/latest).
2. Compare its SHA-256 hash with the one in the release notes:

   ```powershell
   Get-FileHash .\ADHardenCheck.exe -Algorithm SHA256
   ```

3. Optional, needs the [GitHub CLI](https://cli.github.com/): prove that GitHub built this file from this repository.

   ```powershell
   gh attestation verify .\ADHardenCheck.exe --repo adinternalshub/ADHardenCheck
   ```

4. Double-click the file. It starts as a normal user and never asks for elevation.

Windows SmartScreen may warn at the first start, because the file has no code-signing certificate yet (see the
[code signing policy](../CODE_SIGNING_POLICY.md)). If the hash is right, choose **More info > Run anyway**, or remove the
download mark with `Unblock-File .\ADHardenCheck.exe`.

You can also [build it yourself](../README.md#build): one command, no Visual Studio.

## 2. Get the first score of one server

**You need:** administrator rights on the server.

1. Open **Targets**. Under **Scope** choose **This server**, or **One domain controller** and type its full name.
2. Under **What to collect** choose **Full evaluation**.
3. Press **Find servers**, then **Run on 1 selected**.
4. The **Posture dashboard** opens: the score, the category map, and what to look at first.

| Server | How it is scored |
|---|---|
| Windows Server 2028 preview, build 29683 or later | Microsoft's own tool, `MSHardenedPolicyEval.exe -v` (237 checks) |
| Windows Server 2025, build 26100 | The app's own rules (231 checks), see [guide 6](#6-score-windows-server-2025-with-the-built-in-rules) |
| Older | Listed and skipped |

On the server where the app itself runs, Windows gives full access only to an elevated program. Without elevation you can
get a *partial* result there. Run the app from another server instead: [guide 3](#3-score-a-whole-domain-or-forest).

<img src="images/hardencheck-1-dashboard.png" alt="Posture dashboard" width="860">

## 3. Score a whole domain or forest

**You need:** an account that is administrator on the DCs, and the WMI and file-sharing firewall rules on the DCs.

1. Sign in to an admin workstation or another server, **with the smart card** if you use one. Start the app with a normal
   double-click. "Run as administrator" is not needed, also where policy blocks it on DCs.
2. **Targets**: choose **Domain** or **Forest** and type its DNS name. Keep **Current Windows logon**.
3. Press **Find servers**. Untick what you do not want, then press **Run on ... selected**.
4. **Fleet overview** shows one row per server. Double-click a row for its dashboard.

- Use DNS names, not IP addresses. A smart card and Protected Users need Kerberos.
- Is the admin card not the one you signed in with? **Start again with another smart card...** lets Windows start the app
  with it. Windows asks for the PIN; the app never sees it.
- If you run the app on a DC, it reads the other DCs completely and that one only partly. Read that one from another DC.

<img src="images/hardencheck-2-fleet.png" alt="Fleet overview" width="860">

## 4. Find out why a check fails

1. On the dashboard click a category in the map, or open **Explore and customise** and expand it.
2. Select a check. **Overview** shows the current value, the impact if enabled, the benefit, the risk and a note for DCs.
3. **Target and apply** shows the target value. **Test** reads the value now.

**Checks** lists everything in one table with search and filters. **Export** in the menu saves an HTML report or a CSV.

<img src="images/hardencheck-3-explore.png" alt="Explore and customise" width="860">

## 5. Harden one server and take a change back

**You need:** a full evaluation less than one hour old. Start with a lab server.

Single checks (2028 and 2025):

1. **Explore and customise**: tick the checks, or select a category and press **Tick failing**.
2. **Preview ticked** lists every old and new value. Nothing is written.
3. **Apply ticked...** asks for the server name, writes the values, evaluates again and lists MET or UNMET per check.
4. To take it back: **Revert this check**, **Revert last change** or **Revert all...**. This works until you close the app.

Whole categories (2028 only, with Microsoft's tool):

1. **Harden by category**: tick the categories, then **What-if: show the changes**.
2. **Enable selected categories...** asks for the server name and evaluates again.
3. **Remove hardened values...** returns standard Windows behaviour. That is **not** your earlier setting.

Some values need a restart. The app never restarts a server. For more than one DC use GPOs: [guide 9](#9-turn-tested-values-into-gpos).

## 6. Score Windows Server 2025 with the built-in rules

Windows Server 2025 does not have Microsoft's tool. The app reads the registry, user rights, audit policy and account
policy itself and compares them with its own rules. **No Microsoft file is needed**, and this is the recommended way.

1. **Targets**: find the server. The column **Hardening tool** says *HardenCheck rules*.
2. Choose **Full evaluation** and run it.

The rules are the values of the 2028 tool without 6 settings that Windows Server 2025 does not have, so the total is **231**
and not 237. Do not compare this score with a 2028 score. For 8 settings there is no proof that 2025 uses them; the app
says so at each one.

## 7. Run Microsoft's tool on Windows Server 2025 (lab)

**Can `MSHardenedPolicyEval.exe` run on Windows Server 2025? Yes, as a lab test.** On one lab DC with build 26100 it
started, scored all 25 categories and ended without an error. You only need this to compare Microsoft's own result with
[guide 6](#6-score-windows-server-2025-with-the-built-in-rules).

> **Before you start**
>
> - Microsoft does not support this. The files belong to a preview version of Windows Server 2028: check that your licence
>   terms allow the copy. HardenCheck does not contain them and does not download them.
> - Use a **test VM with a checkpoint**, never a production DC.
> - Only evaluate (`-v`). **Never use `-ap` or `-rp` on 2025**: that writes settings that exist only in 2028.
> - Never replace a file in `System32`. The tool runs from its own folder.

### The files

All four are on a Windows Server 2028 preview server (build 29683 or later). None of them exists on Windows Server 2025.

| Copy from the 2028 server | To the 2025 server |
|---|---|
| `C:\Windows\System32\MSHardenedPolicyEval.exe` | `C:\EvalTest\MSHardenedPolicyEval.exe` |
| `C:\Windows\System32\MSHardenedPolicy.dll` | `C:\EvalTest\MSHardenedPolicy.dll` |
| `C:\Windows\System32\en-US\MSHardenedPolicyEval.exe.mui` | `C:\EvalTest\en-US\MSHardenedPolicyEval.exe.mui` |
| `C:\Windows\System32\en-US\MSHardenedPolicy.dll.mui` | `C:\EvalTest\en-US\MSHardenedPolicy.dll.mui` |

The `.mui` files hold the texts of the tool. On a server in another language the folder has another name than `en-US`.

### Step 1: copy the files

Run this on the **2025** server in PowerShell **as administrator**. Put the name of your 2028 server in the first line.

```powershell
$from  = '\\SERVER2028\C$\Windows\System32'
$to    = 'C:\EvalTest'
$files = 'MSHardenedPolicyEval.exe', 'MSHardenedPolicy.dll', 'en-US\MSHardenedPolicyEval.exe.mui', 'en-US\MSHardenedPolicy.dll.mui'
New-Item -ItemType Directory -Force "$to\en-US" | Out-Null
foreach ($f in $files) { Copy-Item "$from\$f" "$to\$f" -ErrorAction Stop }
foreach ($f in $files) { [pscustomobject]@{ File = $f; Same = (Get-FileHash "$from\$f").Hash -eq (Get-FileHash "$to\$f").Hash } }
```

Every line must say `True`.

No network path between the two servers? Use the script
[`lab/Test-PolicyEvalOnOlderWindows.ps1`](../lab/Test-PolicyEvalOnOlderWindows.ps1). On the **2028** server:

```powershell
.\Test-PolicyEvalOnOlderWindows.ps1 -Collect -Folder C:\EvalTest
```

Then copy the whole folder `C:\EvalTest` to the 2025 server, for example with an ISO file or the clipboard of the VM window.

### Step 2: check that the files can start

Copy the script to the **2025** server too, and run it in PowerShell as administrator. It reads which Windows functions the
two files need and looks for each one. It does not start the tool.

```powershell
.\Test-PolicyEvalOnOlderWindows.ps1 -Folder C:\EvalTest
```

On build 26100 the result was `124 needed functions checked, 0 missing`. If a function is missing, stop here. Do not copy
more system DLLs.

If PowerShell refuses to run scripts, allow it for this window only:

```powershell
Set-ExecutionPolicy -Scope Process -ExecutionPolicy RemoteSigned
Unblock-File .\Test-PolicyEvalOnOlderWindows.ps1
```

### Step 3: run the tool and get the score

```powershell
.\Test-PolicyEvalOnOlderWindows.ps1 -Folder C:\EvalTest -Run
```

This starts the copy with `-v` (evaluate only), stops it after 2 minutes if it does not end, and saves everything as
`C:\EvalTest\output_<server>_<build>.txt`. The last lines show the overall score.

Or without the script:

```powershell
cmd /c "C:\EvalTest\MSHardenedPolicyEval.exe -v > C:\EvalTest\output.txt"
Get-Content C:\EvalTest\output.txt -Tail 30
```

### Step 4: read the result in HardenCheck

On **Targets** press **Open saved output...** and choose the file, or start the app with it:

```powershell
.\ADHardenCheck.exe /open C:\EvalTest\output.txt
```

You get the dashboard, every check and the reports. It is a saved file, so the app does not change the server from it.

### How to read the score

| | Microsoft's tool on 2025 | HardenCheck rules (guide 6) |
|---|---|---|
| Checks | 237 | 231 |
| Settings that exist only in 2028 | 6 are counted, and always fail on a normal 2025 server | Left out |
| Example: the same unhardened 2025 DC | 23 of 237 = 9.70% | 23 of 231 = 9.95% |
| Event log 1000 and 1001, **Score only** | Not available | Not needed |
| Supported by Microsoft | No | No, independent tool |

- The 6 settings are the NTLM values `BlockAll`, `BlockDomainAccountSSO` and `BlockDomainControllerAuth`, the Kerberos values
  `DisableIAKerb` and `DisableLocalKDC`, and the HTTP value `DisableUnprivilegedLoopback`. Setting them on 2025 would raise
  the score without protecting anything.
- `ERROR: required value is undefined` with status `0x1F` means that the tool stopped at a missing registry value. Such a run
  has no score.
- A live evaluation of a 2025 server in HardenCheck always uses the app's rules, also when Microsoft's files are there.

### Clean up

```powershell
Remove-Item C:\EvalTest -Recurse
```

Or go back to the checkpoint of the VM.

**Windows Server 2022 and 2019:** not tested. Step 2 tells you whether the files could start. A start does not prove that the
results are right.

## 8. Find out who would break before you enforce a setting

Example: LDAP signing. Devices that bind without signing fail when it is required.

1. **Targets**: find all DCs of the domain.
2. **Impact check**: press **Check impact**. It reads events and settings and changes nothing.
3. Read the verdict per setting. Select a row to see the clients and accounts.

| Verdict | What to do |
|---|---|
| Ready | Recorded for the whole window, and no client was affected |
| Blocked | Fix the listed clients first |
| No data | No proof. Turn auditing on and wait |
| Already enforced | It is on. Clients that fail now are listed where events show them |

4. For **No data**: **Turn on auditing...** shows every change and asks for a typed word. Wait for the whole window (7, 14 or
   30 days), then check again. **Turn auditing back...** restores the old values.

Covered: LDAP signing (events 2886 to 2889), LDAP channel binding, SMB signing and encryption, Kerberos RC4 and DES, NTLM.
A client that was not used in the window is not seen. Include a month end if jobs run monthly.

<img src="images/hardencheck-4-impact.png" alt="Impact check" width="860">

## 9. Turn tested values into GPOs

**You need:** the Group Policy Management feature (it is on DCs) and the right to create GPOs.

1. Harden one server and test it: [guide 5](#5-harden-one-server-and-take-a-change-back).
2. **Tested baseline**: **Create from this server**. Only values that passed there go in. Untick what you do not want.
3. Run the impact check for all DCs: [guide 8](#8-find-out-who-would-break-before-you-enforce-a-setting).
4. **GPO creation**: choose the domain, and set prefix, version and naming template. Double-click a name to edit it.
5. **Check conflicts** compares the values with the GPOs that already reach the DCs.
6. **Create unlinked GPOs...** asks for the domain name. The new GPOs have no link, so no server changes.

Settings with the verdict Blocked never go in. Firewall values are left out, and the password policy gets its own GPO.

<img src="images/hardencheck-5-gpo.png" alt="GPO creation" width="860">

## 10. Roll the GPOs out, one DC first

1. **Pilot rollout**: choose the domain and a watch time, and press **Read state**.
2. Tick **one** DC, not the PDC emulator if you can, and press **Start pilot...**. The app saves its current values, filters the
   GPOs to that DC, and only then links them.
3. Press **Check now**, and again after the watch time. Look at **Check results** and **Clients affected**.
4. **Rollback package...** now: a ZIP with a script per DC. Keep it away from the DCs.
5. **Roll out to ticked DCs...** opens the next step only when every DC so far passed.
6. **Password GPO...** comes last, because it applies to the whole domain at once.
7. **Validate** compares score, values, DC health, events and clients with the state before.

A line above the table says why a button is grey.

<img src="images/hardencheck-6-rollout.png" alt="Pilot rollout" width="860">

## 11. Roll back

1. **Stop rollout...** removes the links and refreshes Group Policy on the DCs.
2. **Restore old values...** writes the saved values back. It is needed because Windows keeps some values after a GPO is gone.
   It is grey while the GPOs are still active, because they would set their values again.
3. App cannot reach a DC? Run the script from the rollback package on that DC. It only lists the differences until you add
   `-Apply`.

Not written, but listed with the old value: the password and lockout policy, and values that another GPO sets.

## 12. See what changed since last time

Every complete evaluation is kept on your Desktop in `ADHardenCheck\Snapshots` (the newest 30 per server).

1. Evaluate the server again.
2. **What changed** lists the checks that now fail, now pass or have another value. Choose an older evaluation, or
   **Compare with a file...**.
3. **Export CSV...** saves the list.

Run it after each patch day or GPO change to find settings that were reset.

## 13. Troubleshooting

| What you see | Reason and fix |
|---|---|
| **Access is denied** for a remote server | The account is not administrator there, or the WMI or file-sharing firewall rules are off. Use the DNS name, not the IP address |
| **Partial, not a score** | The app runs on that server without elevation. Start it on another server ([guide 3](#3-score-a-whole-domain-or-forest)) |
| The run **stopped** with `0x1F` | Microsoft's tool found a required value missing. The dashboard offers **Repair and evaluate again** |
| **Score only** shows nothing | It reads events 1000 and 1001. They exist only where Microsoft's tool has already run. Use **Full evaluation** |
| A firewall log path fails although it is set | The check also needs the log file to exist. Let the firewall write it: turn logging on, and give the service `NT SERVICE\mpssvc` write access to the folder |
| The list of domains is empty on the GPO page | Find a DC on **Targets** first, or run the app on a computer in the domain |
| **Password GPO** or **Restore old values** is grey | The blue line on the page says what is missing |
| NTLMLess stays at 0 of 7 | Expected: Microsoft has not hardened this category in the preview |
| A user right comes back after a while | The Default Domain Controllers Policy sets it again. Put the value in a GPO |
| Antivirus reports a process started through WMI | That is the remote evaluation. It runs `MSHardenedPolicyEval.exe -v`, or `auditpol` on 2025 |

Need help? **Collect logs...** on the About page makes a ZIP. It contains server and account names: send it by e-mail to
support@adinternalshub.com, and **never attach it to a public issue**.
