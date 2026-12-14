## What this changes

## Checks

- [ ] Tried in a Dry Run first, then Apply, on Windows 10 or 11
- [ ] The change can be reversed from Recovery
- [ ] Works in Windows PowerShell 5.1
- [ ] Handbook in `docs/wiki/` updated if behaviour changed
- [ ] No keys, tokens, passwords or personal data in the change
- [ ] CI is green (integrity, smoke load, tests)

## Version

Anything that will ship to users needs a new version number: bump `ScriptVersion` in `src/Bastion.Init.ps1` and add a `CHANGELOG.md` entry in the same pull request. A published release zip is never replaced.
