# Contributing to BadToken

Thank you for helping. This project tests language models and chat applications for security
weaknesses, so contributions are held to two standards: the code must be correct, and it must not
make the tool more harmful.

## Scope

Welcome: bug fixes, tests, documentation, portability, packaging, reporting and analysis features,
dashboard and extension usability, and defensive improvements (better evidence, safer defaults,
clearer limits).

Out of scope, and declined: new offensive capabilities aimed at systems the user does not own,
techniques for evading detection or rate limits, credential testing, higher attack throughput, and
anything that removes the authorization, budget, loopback or privacy checks. Flipper Zero, NFC and
wireless functionality is excluded by the project's LLM-first scope.

## Before you start

1. Read [docs/engineering/DEVELOPMENT.md](docs/engineering/DEVELOPMENT.md) and set up with
   `pip install -e ".[dev]"`.
2. For anything larger than a small fix, open an issue first so the approach can be agreed.
3. Never commit credentials, tokens, personal data, private reports, real run outputs or
   machine-specific paths. Use synthetic data in tests and examples.

## Making a change

- Keep each commit to one logical change with a message that says what and why.
- Add or update tests with every behavior change; for refactors, pin current behavior first.
- Do not skip or delete a failing test to make CI pass. If a test is wrong, fix it and explain why
  in the commit.
- Do not edit committed research evidence (`research/`, `reports/`, `docs/hydra-live-evidence/`,
  dated sections of `VALIDATION.md`). Add a new dated record instead.
- If you change `frontend/`, rebuild and commit `badtoken/assets/hydra/index.html` in the same pull
  request.
- Do not change public version numbers unless the change is a release; see
  [docs/engineering/RELEASING.md](docs/engineering/RELEASING.md).
- Add a line under **Unreleased** in [CHANGELOG.md](CHANGELOG.md) for user-visible changes.

## Checks to run

```sh
python scripts/run_tests.py
ruff check badtoken tests scripts badtoken.py
mypy badtoken
python scripts/check_doc_links.py
```

plus the frontend or extension commands in [TESTING.md](docs/engineering/TESTING.md) when you touch
those directories. Say in the pull request which checks you ran and which you could not run (for
example, Windows-only behavior on a Linux machine).

## Reporting security problems

Do not open a public issue for a vulnerability in BadToken itself; follow [SECURITY.md](SECURITY.md).

## License of contributions

The repository does not yet have a license. Until the owner chooses one, contributions are accepted
on the understanding that the owner may license the project, including your contribution, under the
license they select. If that is not acceptable to you, say so in your pull request before it is merged.
