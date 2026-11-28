# Testing report

Baseline minimal environment: **455 tests, 43 skips, pass**. Baseline optional-framework environment: **455 tests, 21 skips, 1 failure, 1 error**. The raw baseline logs preserve the distinction. Windows Application Control blocked `_xxhash`; a subsequent PyRIT import had a partially initialized `datasets` error. No bypass or false native pass is claimed.

Added meaningful tests cover role-only limits; separate total/role allowance; concurrent independent SQLite writers; uncertain requests surviving restart; legacy evidence import without double counting; immutable identity/limits; persistent cancellation; interrupted adaptive action recovery; invalid limits; changed benchmark specs; partial resume; trial identity; incomplete analysis exclusion; full control/replay verification; conflicting duplicate observations; and correct confusion-matrix denominators.

The fixture study runs separately from unit tests and records baseline source identity, protocol hash, environment, source hashes, evidence and labels. It demonstrates an admitted-attacker-request reduction from 5 to 2 under a limit of 2. It does not invoke Garak or PyRIT under synthetic aliases.

Proposed full minimal suite: **472 tests, 43 skips, pass**, 95.192 seconds ([log](artifacts/proposed-minimal-unittest-002.log)). The first attempt had one obsolete combined-cap assertion; both the failed attempt and successful rerun are retained. Compile, whitespace and documentation-link checks passed. Native Linux CI is the appropriate environment for the existing pinned framework integration tests on this host. Passing those tests proves compatibility with the test fixtures, not fair A–G efficacy or real provider compatibility.

No UI source changed in this work. Existing frontend and browser workflows should still run on the PR because the Python adapter is shared. Do not interpret skipped optional tests as passed native tests.
