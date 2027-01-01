# Privacy policy

This policy covers ADInternals HardenCheck (`ADHardenCheck.exe`), published by ADInternals Hub (Jinish Kunjilikkattil).

**In short:** everything stays on your computer and your servers. The app has no telemetry and sends nothing to the author or to
anyone else.

## What it reads

Only when you start a page or an evaluation, from the servers you choose:

- security settings: registry values, user rights, audit policy, account policy, and the output of Microsoft's
  `MSHardenedPolicyEval.exe`;
- names of domains, domain controllers and their Windows versions, from Active Directory;
- for the impact check and the rollout: events about clients that use LDAP, SMB, Kerberos or NTLM in a weak way. These hold **client
  names, IP addresses and account names**;
- for the GPO pages: the GPOs that reach the domain controllers, their links and security filters, and DC health.

It never reads passwords or password hashes.

## What it stores, and where

The app writes to the folder `ADHardenCheck` on the Desktop of the person who runs it:

| File | When | What it contains |
|---|---|---|
| `Logs\ADHardenCheck_<date>_<time>.log` | Every start | What the app did, with server names, user names and command lines. Never passwords |
| `Snapshots\...` | Each complete evaluation of a live or remote server | Security settings of that server |
| `ADHardenCheck_history.csv` | Each evaluation with a score | Server name, time, score |
| `ADHardenCheck_actions.log`, `ADHardenCheck_changes.log` | You change a server | What was changed, with old and new values |
| `ADHardenCheck_auditing.xml` | You turn auditing on | The old audit values, needed to turn it back |
| `ADHardenCheck_gpos.xml`, `ADHardenCheck_rollouts.xml` | You create or roll out GPOs | GPO names and IDs, DC names, old values, affected clients |
| `ADHardenCheck_crash.txt` | The app crashes | The error text |
| Reports, CSV, raw output, baselines, profiles, rollback and log ZIP files | Only when you save one | The data of the page, including names |

If the Desktop cannot be written, the app uses the Temp folder.

On a remote server, an evaluation writes a temporary file to its Temp folder and deletes it after reading.

## Retention and deletion

- The newest 20 logs and the newest 30 snapshots per server are kept. Older ones are deleted by the app.
- **Clear score history** on the Fleet overview page deletes the history and the snapshots.
- Everything else stays until you delete it. Delete the folder `ADHardenCheck` and all of it is gone. Keep
  `ADHardenCheck_rollouts.xml` and `ADHardenCheck_auditing.xml` while you may still need to go back to old values.

## What it does not do

- No telemetry, analytics, crash upload, update check or advertising. The app contacts only the servers you choose and the domain
  controllers of your forest.
- **Send feedback** opens your own mail program. Nothing is attached or sent by the app.
- **Collect logs** only writes a ZIP file. You decide whether to send it.

## Credentials

The default is your Windows logon. A user name and password typed into the app are kept in memory for the session only, and are never
written to a file or a log. For a smart card, Windows asks for the PIN; the app never sees it.

## Your control over the data

You choose the servers, the pages and the files. Reports, logs and snapshots describe the security of your servers: store them where
only the right people can read them.

## Changes to this policy

Changes are made in this file, so its full history is public in the repository.

## Contact

Questions about privacy: support@adinternalshub.com. ADInternals Hub: https://adinternalshub.com/

Last updated: 1 January 2027
