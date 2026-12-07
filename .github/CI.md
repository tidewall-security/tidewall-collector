# Collector CI

Collector CI runs on GitHub-hosted Ubuntu 24.04 with Python 3.13.14 for pull
requests and pushes to `main`. It also supports manual dispatch. The job runs the
Collector unit and simulated integration tests against current Server
`ac8810c654712759b114e88360cb72568b997b12` and the backend and installed foundation
tests against Phase 1 Server `e1a8fd55e3109664ac781189f78007a56ea0f39e`.

The two public Server checkouts share one environment installed from the current
Server lockfile. The workflow verifies that each interpreter imports the
receiver from the intended checkout and that only current Server has native
decisions. The dependency sync includes Server's existing hash-pinned spaCy
model wheel. The tests use offline model flags, temporary SQLite, a local
simulated classifier and simulated Claude and Codex callbacks. They require
no agent accounts, native inference, classifier weight downloads or user secrets.

The selected revision ran 397 tests against current Server and 76 against Phase 1.
The current job explicitly deselects the one opt-in native Codex failure probe,
which requires the pinned macOS arm64 executable and was qualified separately on
macOS. All other tests must run without skips.

Both suites run even if the first returns nonzero. The check fails if either
pytest step fails to finish successfully or if either JUnit report is missing,
invalid, empty or contains skips, failures or errors. Test totals can grow
without editing the workflow. The job logs the Server revisions, build tool
versions and SHA256 of the wheel built by each installed-test fixture. An
intentional change to the wheel requires requalifying its digest in
`workflows/ci.yml`. The public-preview candidate wheel SHA-256 is
`4606d26b1570c8f51cf9c60e2f2c9f2b8f7e6201ff33fdb8fb69be5b6f8ee1f9`.
It is built from metadata source `d4fae09e09a30c9e1a6cd42a84a583c646ea363c`
with byte-identical installed Python modules and entry point from the runtime
source `004a01d56aaa54905d15fe07ff80e47167929973`. Only wheel `METADATA` and
`RECORD` differ from the historical wheel. The installed candidate passed
the account-free native Codex local denial case on macOS arm64 with zero
provider requests and tool events. See the
[Codex quickstart](../docs/codex-quickstart.md) and the separate
[historical qualification](../docs/codex-prompt-demo.md).
CI retains the JUnit XML reports for seven days.

To replay the suites from the Collector repository, use a test environment with
the versions pinned in `workflows/ci.yml` and point each command at a local checkout
of the corresponding Server revision. The Phase 1 checkout can link its
`.venv` to the current Server environment.

```bash
HF_HUB_OFFLINE=1 TRANSFORMERS_OFFLINE=1 TIDEWALL_SERVER_ROOT="$SERVER_CURRENT" \
  python -m pytest -q \
    --deselect=tests/test_codex_prompt_demo.py::test_native_handler_failure_blocks_before_http_without_policy_credit
HF_HUB_OFFLINE=1 TRANSFORMERS_OFFLINE=1 TIDEWALL_SERVER_ROOT="$SERVER_PHASE1" \
  python -m pytest -q tests/test_backend.py tests/test_foundation_roundtrip.py
```
