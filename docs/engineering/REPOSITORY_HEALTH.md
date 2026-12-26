# Repository health

This snapshot covers [main at 61e4390](https://github.com/kurt-sudo420/BadToken-HYDRA/commit/61e43903eebc274f9da639759bdb982de635690a).
Use the [Actions history](https://github.com/kurt-sudo420/BadToken-HYDRA/actions)
for results on newer commits. The [stabilization audit](FINAL_REPOSITORY_AUDIT.md)
records the earlier baseline and the decisions behind these checks.

## Verified on main

| Area | Result | Evidence |
| --- | --- | --- |
| Offline workflow | All 18 jobs passed, including packaging, documentation, lint and the compatibility matrix. | [Regression run](https://github.com/kurt-sudo420/BadToken-HYDRA/actions/runs/50147359681) |
| Windows Python | Each tested version ran 638 tests. 610 passed and 28 skipped. | [3.10](https://github.com/kurt-sudo420/BadToken-HYDRA/actions/runs/50147359681/job/154635492779), [3.11](https://github.com/kurt-sudo420/BadToken-HYDRA/actions/runs/50147359681/job/154635492680), [3.14](https://github.com/kurt-sudo420/BadToken-HYDRA/actions/runs/50147359681/job/154635493221) |
| Linux Python 3.12 | 610 passed and 28 skipped out of 638 tests. | [Offline job](https://github.com/kurt-sudo420/BadToken-HYDRA/actions/runs/50147359681/job/154635492904) |
| Dashboard | 21 unit tests passed. Windows and Linux both reproduced the committed 736,838-byte bundle. | [Windows build](https://github.com/kurt-sudo420/BadToken-HYDRA/actions/runs/50147359681/job/154635492598), [Linux build](https://github.com/kurt-sudo420/BadToken-HYDRA/actions/runs/50147359681/job/154635492609) |
| HYDRA Live | 65 unit tests and 59 browser tests passed. The separate real-model job was skipped. | [Extension run](https://github.com/kurt-sudo420/BadToken-HYDRA/actions/runs/50147359655) |

The 28 skips in each listed Python job comprise 22 opt-in integrations, five optional dependency
checks and one platform-specific test. See [Testing](TESTING.md) for the commands and skip budgets.

## December 2026 audit

The [baseline](AUDIT_2026-12-26_BASELINE.md) and [final audit](AUDIT_2026-12-26_FINAL.md) of 2026-12-26 record
the findings after PR #53, the fixes and the limitations that remain.

## Follow-up work

- The owner still needs to choose a license. See [Contributing](../../CONTRIBUTING.md).
- The compatibility matrix covers Linux and Windows. macOS remains unverified.
- Review dashboard and extension accessibility after the redesign, including keyboard navigation,
  contrast and narrow layouts.
- Keep changes to the [larger modules](ARCHITECTURE.md#maintainability-hotspots) small and cover
  their public behavior with tests before moving code.
- The Python source distribution can vary between builds. Verify the checksum of the actual
  artifact as described in [Releasing](RELEASING.md#determinism).
