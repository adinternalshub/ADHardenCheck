# Security policy

## What the tool can do

Unlike the other ADInternals Hub tools, HardenCheck **can change servers and Group Policy**. This is how it is limited:

- Collecting, checks, comparisons, reports and the impact check only read. On a 2028 server the built-in tool is started with `-v`. An
  evaluation writes a temporary file on the server and deletes it.
- A change is shown first and starts only after you type the name of the server or domain, or a word. The pages that can change something:
  Explore and customise, Harden by category, the repair on the dashboard, Impact check (auditing only), GPO creation, Pilot rollout.
- The old values are saved before a change, where Windows can return them.
- New GPOs have no link. Existing GPOs of others are only read.
- The app runs as the signed-in user, never asks for elevation and does not get around UAC.
- It contacts no internet address. It contains no Microsoft files and no third-party code.
- A typed password is kept in memory for the session and never written to a file or log.

Logs, snapshots, reports and saved output contain server names, account names and security settings. Treat them as confidential. The
`.gitignore` of this repository leaves them out.

## Reporting a vulnerability

Please report it privately, not as a public issue:

- use GitHub's [private vulnerability reporting](https://github.com/adinternalshub/ADHardenCheck/security/advisories/new), or
- e-mail **support@adinternalshub.com**.

Include the version, the environment and the steps to reproduce. You will receive an acknowledgement, and a fix or mitigation will be
prioritised.

## Supported versions

The latest release is supported. Older versions are not maintained.
