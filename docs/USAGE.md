<p align="center"><img src="icon.png" alt="ADInternals HardenCheck" width="96"></p>

# ADInternals HardenCheck - User guide

Every page, option, rule and limit. For step-by-step instructions see the [how-to guides](HOWTO.md).

Collecting only reads. These pages can change a server or the domain, always after a preview and a typed confirmation:
**Explore and customise**, **Harden by category**, **Impact check** (auditing only), **GPO creation** and **Pilot rollout**.

## Pages

| Page | What it does |
|---|---|
| Targets | Scope (this server, one DC, domain, forest), account, what to collect, list of servers with check boxes |
| Fleet overview | One row per server: result, score, checks passed, categories scored, event |
| Posture dashboard | Hardening wheel, posture gauge against Microsoft's 80.59% reference, score trend, category map, signals (with one-click repair of a blocking value), priorities |
| Explore and customise | Every category expanded into its checks: target, impact, benefit, risk, test; apply, revert and test each check on its own; save and load profiles |
| Checks | Every check with current value, result and bitmask; search and filters |
| Compare servers | Category scores of two servers side by side, and the checks that differ |
| What changed | The checks that fail, pass or have another value since an earlier evaluation of the same server, or since a saved output file; CSV export |
| Harden by category | Tick one or many categories, preview (what-if), enable, validate before and after |
| Tested baseline | The values that passed on one evaluated server, with a tick per value and how a GPO can carry it; save and open |
| Impact check | Reads the events of every DC and says per setting: Ready, Blocked, No data or Already enforced, with the affected clients and accounts |
| GPO creation | Turns the tested values into a set of unlinked GPOs for one domain, with your own names and a conflict report |
| Pilot rollout | Links those GPOs for one DC first, checks it, then the next DCs, then all; compares before and after, and rolls back |
| Event log | Events 1000 and 1001 of the MSHardenedPolicyEval channel |
| App console | The application log, live, with debug lines on request; collects logs into one ZIP |

`ADHardenCheck.exe /open <file>` opens saved output of `MSHardenedPolicyEval.exe -v`.
`ADHardenCheck.exe /debug` shows debug lines in the App console from the start and, when the app is
started from a command prompt, also prints the log to that console window.
The menu button at the top left shrinks the menu to icons. A narrow window does that by itself. **Export** in the menu saves
the HTML report, the checks as CSV or the raw output.

The results in the window are not loaded again at the next start. The app does keep each complete evaluation of a live or
remote run as a text file in the Desktop folder `ADHardenCheck\Snapshots` (the newest 30 per server), for the page
**What changed**. These files list security settings: treat them as confidential. **Clear score history** on the Fleet
overview page deletes them. "Clear all results" and "Remove
selected" drop results that are no longer wanted, and results older than 24 hours are marked stale.

## Repair of a blocked evaluation

When the tool stops with `ERROR: required value is undefined` and status `0x1F`, the dashboard shows
a red signal card. For `HKLM\SOFTWARE\Microsoft\Windows NT\CurrentVersion\Setup\RecoveryConsole\SetCommand`
(the documented case) **Repair and evaluate again** creates it as DWORD 0, then evaluates again and
reports before and after. For any other value it asks for the data first. The repair needs a live
evaluation, the typed server name, and on this server an elevated session. It is recorded and can be
reverted.

## Explore and customise

1. Expand a category: each check is listed with PASS/FAIL, its current value and its hardened target.
2. Select a check. **Overview** shows impact if enabled, benefit, risk, a DC note and the source of the
   target. **Target and apply** lets you change the value and apply only this check. **Test** reads the
   value now, runs a behaviour test command (editable) or evaluates the server again.
3. Tick several checks (or **Tick failing** for the selected category, or all), **Preview ticked**, then
   **Apply ticked...**. The app applies each one, evaluates again and lists MET/UNMET per check.
4. **Revert this check** / **Revert last change** restore the value recorded before the change.
5. **Save profile...** / **Load profile...** keep a selection with your own values as `.hcprofile`.

How single checks are applied:

| Check type | Method | Revert |
|---|---|---|
| Registry value | Written directly: local registry, or StdRegProv over WMI | Old value written back, or deleted if it did not exist |
| Audit subcategory | `auditpol /set /subcategory:` | Previous setting re-applied |
| User right | `secedit /configure` with an INF (members by SID; the whole list is replaced) | Previous list re-applied |
| Account policy (SAMPolicy) | Not applied: domain policy; set it in the Default Domain Policy | - |

Targets come from the Windows Server security baseline and the ADInternals Hub lab article. Microsoft
has not published the 2028 table, so a target can differ from what the tool expects: the validation
after each change shows whether the check now passes. Checks without a documented target (for example
the seven NTLMLess switches) can be enabled through the category on the Harden page, or with a value
you type. Every change goes to `ADHardenCheck_changes.log`; scores go to `ADHardenCheck_history.csv`.

## Harden by category

This page changes a server. It works on one server at a time: the one selected.

1. Run a full evaluation of the server on the Targets page.
2. On **Harden by category**, tick one category, several, or use **Select all lagging**.
   The two boxes show the score now and the score if every ticked check passed (an upper bound).
3. **What-if: show the changes** lists every check that would change, calculated from the evaluation.
   Nothing is started on the server.
4. **What-if on the server (-WhatIf)** runs `Set-MSHardenedPolicy -Category ... -WhatIf` there and
   shows what the tool itself says it would write.
5. **Enable selected categories...** runs `MSHardenedPolicyEval.exe -ap <selectors>` after a
   confirmation in which the server name must be typed. The app then evaluates the server again and
   fills the tab **Validation after the change**: before, after, change and a verdict per category.
6. **Remove hardened values...** runs `-rp <selectors>` the same way.

Read before using it:

- Removing the values is not an undo. It returns standard Windows Server behaviour, not your earlier
  settings.
- On a server managed by Group Policy or OSConfig the change can conflict with that management. On a
  domain controller a GPO is the better place for these values.
- A restart may be needed before every value takes effect.
- The selector column is editable. The defaults are Audit, LSA and SAM for the three policy categories
  and the category name for the others; **List selector names** asks the server for the valid names.
- A change needs a full evaluation that is less than one hour old, and on this server an elevated
  session. Every change is written to `ADHardenCheck_actions.log` in the Desktop folder ADHardenCheck.

## Tested baseline

Needs a complete, verified evaluation. The baseline holds only values that passed there. Some are not ticked at first:
firewall values, because a GPO writes another key than the tool reads, and checks that pass while not set.
Files end in `.hcbaseline`.

## Impact check

1. Find the domain controllers on the **Targets** page. Choose the domain or forest, so that no DC is missed. Older DCs
   without Microsoft's tool are included.
2. **Check impact** reads events and settings. It changes nothing. It needs administrator rights on the DCs.
3. If the verdict is **No data** because auditing is off, **Turn on auditing...** lists every change and asks for a typed
   word. Wait for the whole window (7, 14 or 30 days), then check again. **Turn auditing back...** restores the old values.
4. **Export impact report...** writes the result, the clients and the baseline as HTML.

| Verdict | Meaning |
|---|---|
| Ready | Recorded for the whole window and no client was affected |
| Blocked | At least one client would fail |
| No data | No proof either way. Do not enforce |
| Already enforced | The setting is on. Clients that fail now are listed where events show them |

| Setting | Events |
|---|---|
| LDAP signing | 2886, 2887, 2888, 2889 |
| LDAP channel binding | 3039, 3040, 3041, 3074, 3075 |
| SMB signing and encryption | 3021, 3022, 31998, 31999 (Windows Server 2025 and later) |
| Kerberos RC4 and DES | 4768, 4769 |
| NTLM | 8001-8006, 4020-4023, 4030-4033 |

Limits:

- A client that was not used in the window is not seen. Include a month end if jobs run monthly.
- If auditing was switched off and on again between two checks, the app cannot always see that.
- Settings outside this table have no event that shows who would break. They are marked Not measurable.
- `ADHardenCheck_auditing.xml` in the Desktop folder holds the old values. Keep it until auditing is turned back.

## GPO creation

Creates GPOs **without a link**: no server changes until you link them, yourself or with the Pilot rollout page. Existing GPOs are only read.

1. Find the domain controllers, create or open a baseline, and run the impact check.
2. Choose the domain. Set the prefix, version and naming template, or double-click a name to edit it. Placeholders:
   `{Prefix}`, `{Area}`, `{Version}`, `{Domain}`, `{Date}`. A name that exists in the domain is refused.
3. **Check conflicts** reads the GPOs linked to the domain, the Domain Controllers OU and the sites of the DCs.
4. **Create unlinked GPOs...** reads the domain again and asks for the typed domain name. If one GPO fails, all GPOs of
   that run are removed again.
5. **Export GPO report...** writes the GPOs, values, left-out settings and conflicts as HTML.

Needs the Group Policy Management feature (it is on domain controllers), your current Windows logon, and the right to
create GPOs.

What goes in:

- Blocked settings are never included. Settings without impact data, or with a DC of the domain that was not checked, are
  included only if you tick **Include values without impact data**.
- Password and lockout policy gets its own GPO. It works only when linked to the domain root.
- Firewall values are left out until they are tested in a lab: a GPO writes another key than the tool reads.

| Conflict result | Meaning |
|---|---|
| Same value | No conflict |
| New one wins | The existing GPO is linked further away |
| Link order decides | Same place: the GPO with the lower link order number wins |
| Existing one wins | Its link is enforced or closer to the DCs |
| Fix first | The two GPOs set the value through different parts of Group Policy. Test it |

Not compared: scripts, security filtering, item-level targeting and values that were set by hand. A GPO that could not be
read is listed under **Not compared**. The created GPOs are recorded with their GUID in `ADHardenCheck_gpos.xml`.

## Pilot rollout

Applies the GPOs from the **GPO creation** page to one DC first, then to the DCs you choose, then to all. This page changes
the domain. Every step is prepared read-only, shown, and starts only after a typed confirmation.

1. Choose the domain and the watch time. **Read state** shows the GPOs and the DCs.
2. Tick one DC, not the PDC emulator if you can. **Start pilot...** saves the current values of that DC, sets the security
   filter of each GPO to that DC only, checks the filter, and only then links the GPO to the Domain Controllers OU.
   It also reads the newest client events of that DC. A client that can fail with the new values stops the start and is
   named, even when the impact check was clean or was not run. Step 4 checks every further DC the same way.
3. The app waits for replication, refreshes Group Policy on the DC and checks it. Use **Check now** again after the watch
   time.
4. **Roll out to ticked DCs...** opens the next step only when every DC of the rollout passed a check after the watch time.
   When the last DC is in, the GPOs get their standard filter back, so DCs that you add later receive them too.
5. **Password GPO...** comes last, because password and lockout values apply to the whole domain at once.
6. **Validate** runs the check, reads the score again and compares everything with the state from before. See below.
7. **Stop rollout...** removes the links, restores the filter and refreshes Group Policy on the DCs. The GPOs stay.
8. **Restore old values...** is the second half of a rollback. See below.
9. **Export report...** writes the state, the comparison, the checks, the values, the rollback and the log as HTML.

| Check | What must be true |
|---|---|
| Group Policy | The DC applied every GPO of the rollout, in the current version |
| Values | Every value of the GPOs is in effect |
| DC health | AD services, SYSVOL, NETLOGON, LDAP and replication are not worse than before |
| Events | No new Group Policy, security policy or service crash error |
| Clients | No client fails because of a setting of the GPOs, as far as events show it |
| Other DCs | None of the GPOs is applied there |

Anything that cannot be read counts as a problem, not as OK. If a GPO, its filter or its link is changed by hand, the next
step is refused.

### Before and after

Before a DC gets the GPOs, the app saves its score, values, DC health, errors and affected clients of the last 24 hours. The
tab **Before and after** and the report show each point as better, same, worse or not comparable.

- A DC without Microsoft's tool has no score. Its values are read directly: how many GPO values were in effect before, and now.
- A check that passed before and fails now is shown as worse, even when the total score went up.
- Something that could not be read, or that Windows does not record, is "not comparable". It never counts as good.
- The periods differ: 24 hours before, and the whole time since the rollout after. Both are shown.

### Rollback

Removing a GPO does not bring every old value back. Some user rights, audit settings and registry values can stay.

1. **Stop rollout...** first. The DCs must have taken the GPOs out. A DC that still applies one is left out.
2. **Restore old values...** compares each DC with its saved values, lists what it will write, and starts only after you type
   the domain name. It restores registry values with their type, user rights and audit settings, then reads each one again.
3. If a value was changed by someone after the rollout, the app asks before it writes the old value there.

Not written, but listed with the old value: the password and lockout policy (it belongs in its own GPO), values that another GPO
sets, and texts with variables such as `%SystemRoot%` on remote DCs, because Windows returns only the result.

**Rollback package...** saves a ZIP with one PowerShell script per DC and the report. Use it when the app cannot reach a DC any
more: run the script on that DC. It only lists the differences until you add `-Apply`. Save it right after the pilot starts and
keep it outside the DCs. Unlike the app, the script does not ask about values that someone changed after the rollout.

Limits:

- The saved values are in `ADHardenCheck_rollouts.xml` in the Desktop folder. Without that file or the package there is no way
  back to them. Restore the old values before you start a new pilot on the same DC.
- A new link is used by a DC at its next policy refresh. Some values need a restart. The app never restarts a DC.
- It needs the Group Policy Management feature, your current Windows logon, the right to change and link the GPOs, and
  administrator rights on the DCs.
- The automated tests use a simulated domain. In a real domain, only the start of a pilot and its checks have been used so far, in
  one lab. Use it in a lab domain first.

## What to collect

- **Score only** reads the newest event 1000 or 1001 from the event log of each server. Nothing runs on
  the server. It shows a score only where an evaluation has already run.
- **Full evaluation** starts the built-in tool with `-v` only. On this server it is started directly. On a
  remote server it is started through WMI (DCOM); its output goes to a temporary file in the Temp folder
  of that server, is read over the admin share and deleted. This needs administrator rights on the
  target and the WMI and file-sharing firewall rules. Endpoint protection may report a process that
  was started through WMI.

## Windows Server 2025

Choose **Full evaluation** on the Targets page. The app then reads the registry, user rights, audit policy and account policy
of the server itself. No Microsoft file is needed, and nothing is changed: no setting is written, and `auditpol` only
writes a temporary file that is deleted.

- **Rules:** the values that Microsoft's 2028 tool expects, without 6 settings that Windows Server 2025 does not have:
  231 instead of 237. The saved output lists the 6.
- **Checked against Microsoft's tool:** with the values of a real 2025 DC (build 26100) every kept check gives the same
  result: 23 passed. Microsoft's tool counts that as 23 of 237 (9.70%), the app as 23 of 231 (9.95%).
- **Not confirmed:** for 8 settings there is no proof that 2025 uses them. They count, and the app says so at each one.
- **Do not compare** a 2025 score with a 2028 score, and do not read it as a Microsoft score for Windows Server 2025.
- A missing value fails. Microsoft's tool stops the whole run at some missing values.
- **Partial result:** on the server where the app runs, Windows refuses some values without elevation: the audit policy, the
  user rights and a few registry values. The app shows every check it can read, marks the others **Not read** with the reason, and
  labels the result **Partial, not a score**. A check that was not read never counts as failed. A partial result gives no
  baseline and no point in the score trend, and the app does not change a check that it could not read. For a score, run the
  app on another server: see "Account".
- **Enable settings:** on **Explore and customise**, tick a category or single checks, use **Preview ticked**, then **Apply
  ticked...**. The app writes the values itself. The Harden page stays for 2028, because it uses Microsoft's tool.
- **Not written by the app:** firewall values (30), the account policy of the domain (7), log retention (4) and the logon
  banner (2), until you type your own text. **Tick failing** also leaves out the 8 settings that are not confirmed.
- **Undo:** **Revert this check**, **Revert last change** or **Revert all...** write the old values back. The app remembers them
  until you close it. After that they are only in `ADHardenCheck_changes.log`.
- **Baseline and GPOs** work from a 2025 result. The 8 settings that are not confirmed are not ticked. The GPO page warns when
  a DC of the domain runs another Windows version than the tested server, because the GPOs reach it too.
- User rights that the Default Domain Controllers Policy also sets come back at a policy refresh. Use the GPO for these.
- Only build 26100 with a server edition is scored.

## Logs and debugging

- Every session writes a log to the Desktop folder `ADHardenCheck\Logs`
  (`ADHardenCheck_<date>_<time>.log`). The newest 20 session logs are kept, older ones are deleted.
- The file always holds the debug lines: each LDAP bind and search, the DC locator answer, each WMI
  connection and command line, process ids and run times, the admin-share read and delete, event log
  queries, what the parser found, and for every error the exception type, HRESULT and stack.
- The **App console** page shows the same log live. "Show debug lines" and the filter act on the whole
  session, not only on new lines. Errors are red, warnings amber.
- **Collect logs...** (App console and About) writes `ADHardenCheck_logs_<date>_<time>.zip` to the
  Desktop folder `ADHardenCheck`: the session logs, `ADHardenCheck_actions.log`,
  `ADHardenCheck_changes.log`, `ADHardenCheck_history.csv`, a crash file if one exists, and
  `diagnostics.txt`. The raw tool output of the servers is included only if you say yes,
  because it lists server names and security settings.
- Passwords are never logged. User names, server names and command lines are.

## Account

**No elevation (UAC).** The app starts as a normal user and never shows a UAC prompt. It does not get around UAC either:
Windows gives a program administrator rights on *another* server with the normal logon, but on the server where it runs only
in an elevated session. So where "Run as administrator" is blocked on DCs:

1. Start the app on an admin workstation or another server, signed in with an account that is administrator on the DCs.
2. On the Targets page choose **One domain controller**, **Domain** or **Forest**. Every DC can then be read and changed.

When the app runs on a DC without elevation, it covers all the other DCs. Of that one it shows only a partial result.

**Smart card.** Sign in to Windows with the card and keep **Current Windows logon**: the whole domain or forest is read with
that logon (Kerberos). If the admin card is not the one you signed in with, **Start again with another smart card...** lets
Windows start the app with it. Windows asks for the PIN; the app never sees it. For a forest, the account must be
administrator on the DCs of every domain.

The default is the current Windows logon (Kerberos). With smart-card logon nothing else is needed.
A user name and password can be typed instead; they are kept in memory for the session only.

## Notes

- The tool exists only on Windows Server 2028 preview builds. Windows Server 2025 is scored by the app's own rules. Older servers are listed and skipped.
- A run that stopped early has no overall score and is shown as stopped, never as a low score.
- The parser checks its own totals against the totals the tool prints. If they differ, the run is
  marked Unverified and no score is shown, because the output format may have changed.
- Branding texts are in `src/Ui.cs`, class `Brand`.
- A local full evaluation may need an elevated session, and a local change always does. The app itself
  never asks for elevation: run it from another server instead, see "Account".

## Lab script: the 2028 tool on older Windows

`lab\Test-PolicyEvalOnOlderWindows.ps1` checks whether a copy of Microsoft's tool can start on an older Windows Server, and runs it
with `-v` if you add `-Run`. Step by step: [Run Microsoft's tool on Windows Server 2025](HOWTO.md#7-run-microsofts-tool-on-windows-server-2025-lab).
HardenCheck does not contain Microsoft's files.
