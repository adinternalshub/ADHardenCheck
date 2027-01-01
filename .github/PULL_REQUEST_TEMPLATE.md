## Summary

<!-- What does this change, and why? -->

## Testing

<!-- How did you verify it? e.g. tests\run-tests.cmd, tested in a lab domain with one 2028 DC. -->

## Checklist

- [ ] Collecting still only reads. Anything that changes a server or GPO has a preview, a typed confirmation and a saved old value.
- [ ] It still runs without elevation and without new runtime dependencies.
- [ ] No Microsoft files and no real server, domain or account names.
- [ ] `build.cmd` and `tests\run-tests.cmd` pass.
- [ ] `CHANGELOG.md` updated.
