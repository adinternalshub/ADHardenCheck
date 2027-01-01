# Contributing to ADInternals HardenCheck

Thank you for your interest in improving the tool. Issues and pull requests are welcome.

## Ground rules

- **Collecting only reads.** A change to a server or the domain needs a preview, a typed confirmation, the saved old value and a log entry.
- **Never a false good result.** What could not be read is "not read" or "no data", never passed and never failed.
- **No elevation and no way around UAC.** The app stays `asInvoker`.
- **No Microsoft files.** Do not add `MSHardenedPolicyEval.exe`, its DLL or other Windows files to the repository, an issue or a pull request.
- **No runtime dependencies.** .NET Framework 4.5 on a plain Windows: no NuGet packages, no internet resources.
- **Keep it buildable with `build.cmd`.** C# 5 only: no string interpolation, no `?.`, no `nameof`, no expression-bodied members.

## Building and testing

```bat
build.cmd
tests\run-tests.cmd
```

Both must end without an error. Test changes that write something in a lab domain, and say in the pull request what you tested.

## Pull requests

1. Fork the repository and create a feature branch.
2. Keep changes focused and match the existing code style.
3. Describe **what** and **why**, and how you tested it. Add a test for a fixed bug.
4. Add a line to `CHANGELOG.md` under an *Unreleased* heading.

## Reporting bugs

Open an issue with the version (About page), the Windows version of the app and of the server, and the error message. **Never paste real
server, domain or account names, addresses, logs or reports of a production environment** - replace the names first.

Questions? Visit [adinternalshub.com](https://adinternalshub.com/) or write to support@adinternalshub.com.
