# Changelog

All notable changes to this project are documented here. This project adheres to
[Semantic Versioning](https://semver.org/).

## [2.9.2] - 2027-01-01
First public release. It replaces 2.9.1, which was online for a short time and has the same functions.

### Added
- How-to guides, with a new one: **run Microsoft's tool on Windows Server 2025** - which files to fetch, where to copy them, how to run
  it, and how to read its score next to HardenCheck's own.
- The About page links to this project.
- Every release lists the SHA-256 hash of the exe and has a signed build attestation from GitHub.
- Privacy policy, security policy, code signing policy, winget and Scoop manifests.

### What it does
- Scores Windows Server 2028 (preview) with Microsoft's own tool and Windows Server 2025 with its own rules, for one server, a domain or
  a forest, without asking for elevation.
- Enables and reverts single checks or whole categories, after a preview and a typed confirmation.
- Finds the clients that would break, turns tested values into unlinked GPOs, and rolls them out to one DC first, with checks and a
  rollback.

## Before the first public release

### 2.9.0
New look: navy and blue theme, a banner with the user and the rights, bold menu names, rounded cards. Tables: scrolling no
longer leaves lines that cut the text of a row, and the text starts exactly under its heading. Pilot rollout: the page says why
"Password GPO" and "Restore old values" are grey. Before and after: "none" after a short time is "too early to compare" and no longer
"better"; it counts as better when about three events were to be expected by then, or after 24 hours.

### 2.8.1
Pilot rollout: the start, and each further DC, now judges the client events that it reads itself. Before, it used only
the impact check of the session, so a client that came later, or a missing impact check, did not stop the start. The message
names the clients. If the events cannot be read, the confirmation says so.

### 2.8.0
New page **What changed**: which checks fail, pass or have another value since an earlier evaluation, also shown on the
dashboard. New left menu with icons and groups, which shrinks to icons. The window opens maximised on a small screen, every page
fits down to 1000 x 660, and sizes follow the display scaling (125%, 150%). The score trend no longer draws labels over each other.

### 2.7.0
Windows Server 2025: a partial result instead of an empty page when the app may not read every value, for example on
the DC itself without elevation. It is no score.

### 2.6.0
Windows Server 2025: enable single settings or categories from the Explore page, baselines and GPOs from a 2025
result, and a warning for domains with mixed Windows versions. **Revert all...** and a start with another smart card. The
messages say how to work without elevation.
Fixed: undoing a user right wrote the text of the evaluation instead of the accounts. Registry names ending in "Logon" were
taken for the audit setting "Logon", so they could not be applied. The target of `RunAsPPL` is 2, as Microsoft's tool expects.

### 2.5.0
Windows Server 2025 gets a score, from the app's own rules. It only reads.

### 2.4.1
The **GPO creation** and **Pilot rollout** pages now know the domain of this computer. Before, the domain list stayed
empty after "This server" or "One domain controller" on the Targets page. An impact check made that way is now also found by
these two pages; before, it was treated as missing.

### 2.4.0
Pilot rollout: **Validate** compares score, values, DC health, events and clients before and after. **Restore old
values** and the **Rollback package** bring the saved values back. "No affected client" is now a note, not OK, when Windows
does not record such clients.

### 2.3.0
New page **Pilot rollout**: one DC first, a check, then the next DCs, with a typed confirmation for each step.

### 2.2.0
New page **GPO creation**: unlinked GPOs for one domain, own names, conflict report. The lists under a table
now always belong to the selected row.

### 2.1.0
New pages **Tested baseline** and **Impact check**, and the impact report.

### 2.0.1
A text value with line breaks, such as a logon banner in `LegalNoticeText`, is now read as one
value. In 2.0.0 that check was lost, so a complete run was marked Unverified and showed no score. When a
value cannot be read, the message now names the check. Regression tests: `tests\run-tests.cmd`.
