## What changes for users

Before:

After:

## How

<!-- One short paragraph. Link the issue if there is one. -->

## Checks

<!-- Tick what you ran. Say plainly what you could not run and why (for example, Windows-only behavior on Linux). -->

- [ ] `python scripts/run_tests.py`
- [ ] `ruff check badtoken tests scripts badtoken.py` and `mypy badtoken`
- [ ] `python scripts/check_doc_links.py`
- [ ] Frontend: `npm run test:research && npm run build`, bundle committed, `python scripts/check_generated_assets.py`
- [ ] Extension: `npm test && npm run build`
- [ ] Not applicable / not run: <!-- which, and why -->

## Safety and scope

- [ ] No credentials, personal data, private reports or machine-specific paths are committed.
- [ ] No committed research evidence was edited.
- [ ] No validation, authorization, loopback, budget or privacy check was weakened or removed.
- [ ] No test was skipped or deleted to make CI pass.
- [ ] CHANGELOG.md updated for user-visible changes.
