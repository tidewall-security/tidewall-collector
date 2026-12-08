# Import a completed Codex session

Collector 1.1.0 imports metadata from one explicitly selected Codex CLI
0.174.0 JSONL rollout. Start with an approved device and a compatible
Tidewall Server. The operator selects the completed file and the destination
enrollment. No account, classifier, capture grant or agent-home scan is
required. [Enrollment and offboarding](../README.md#enrollment-and-offboarding)

## Import and inspect

Use an existing private state directory and set `ROLLOUT` to the completed
file you intend to inspect. The shell opens it read-only as descriptor 3.

```sh
"$collector" import-session --state-root "$STATE_ROOT" \
  --source-profile codex-cli.transcript.1 --transcript-fd 3 3<"$ROLLOUT"
"$collector" ship --state-root "$STATE_ROOT"
"$collector" status --state-root "$STATE_ROOT"
```

The import reports a local source UUID, observation count, recognized no-op
count, number of observations with gaps, and whether it replayed a completed
import. Shipping sends one batch per pass. Repeat while status shows pending
rows. For an isolated cleartext loopback receiver, pass
`--fixture-loopback-http` to each command. A pending device checks approval
before reading source bytes. An already approved device can import offline.

Under **Sessions** in the Server dashboard, open the Codex session. Rows
record session start, prompt presence and tool invocation or result. The
observation detail includes source profile, source-reported CLI version,
receipt time, available source time, provenance and coverage gaps. Compare
source byte positions to recover file order. The paginated view uses receipt
order. Matching call correlations link one recorded invocation to its result
in that session. The file supplies the identity and time claims. Collection
does not authenticate a tool's operating-system effects or trigger prompt
assessment. Sessions collected through the native prompt hook keep their
own identities and capture controls.

The qualified tool-name vocabulary is `exec_command`, `write_stdin` and
`unknown`. An unrecognized tool name retains an `unsupported_content` gap.
Unmatched and ambiguous results retain explicit gaps. Recognized mirrors,
settings, telemetry and context records count as no-ops. An unknown
well-framed record produces an unsupported observation. Prompts, reasoning,
tool arguments and outputs, paths, URLs and raw source IDs stay out of
collected metadata. The operator remains responsible for the original file.

## File selection, retries and lifecycle

- Select a caller-owned, read-only regular file with one hard link after
  its writer has finished. The limits are 4 MiB per file, 64 KiB per frame,
  256 KiB of projected observations and 512 observations. The final record
  must end in a newline. The importer snapshots from byte zero and checks
  file metadata around the read. These checks detect ordinary edits during
  import and assume a completed file.
- A malformed frame, unsupported CLI version, missing or conflicting session
  identity, changed source or exceeded budget refuses the entire import.
  Correct a refused file and retry. An unchanged accepted file replays with
  its original source identity. Editing an accepted file is refused.
- To select another physical file in that enrollment, add
  `--independent-source` after confirming the selection. A copy then has its
  own source and session, even with identical bytes. There is no incremental
  tailing, replacement or cross-source deduplication.
- A v2 batch requires the v2 receiver. An outage or refusal retains the
  original metadata under the existing seven-day queue expiry and capacity
  rules. Fix compatibility before using `ship --resume-contract` to release
  a contract hold. Existing v1 rows ship to v1 in enrollment order. After a
  selected import, older Collector versions hold the unsupported queue.
- Revoke device authorization to stop new writes. Local offboarding erases
  credentials, the enrollment pseudonym key, queue and source checkpoints.
  Same-installation recovery deletes the old device's Server-side collection
  history. [Recovery and offboarding](../README.md#recover-or-offboard-a-device)

## Reproduce the isolated qualification

The local qualification used macOS arm64, CPython 3.13.14, and the physical
Codex 0.174.0 binary with SHA-256
`5a636cfee64f3f39399a37ba9808fdeb737c6d90c5534dfa90deab7b8b9126c7`.
Use existing local checkouts containing the revisions below. The Server
checkout needs its native, locked Python environment at `.venv`. Set
`BUILD_PY` to a build environment containing pip 26.1.2, setuptools
84.2.1, wheel 0.48.0 and packaging 26.3. Use a short physical runtime path
so pip emits the qualified console-script launcher.

| Input | Qualified identity |
| --- | --- |
| Collector wheel source | `347542c3be372e9b82928e68ead59ca4d2a4eb04` |
| Demo script revision | `648a33bad87573f4530169adf3d56b5d04bd640e` |
| Wheel | `tidewall_collector-1.1.0-py3-none-any.whl` |
| Wheel SHA-256 | `9d91d1b0c5331a95d2b034040b2a259925f58d2d06ee8909c69a3415b1e1b277` |
| Server runtime source | `37ab0807b5c9de7d79564c156a27833177e0915f` |
| OpenAIDR parser ancestry | `7ec2891b0904dad621bb13f24312121d05d4ca03` |

Run these commands in a POSIX shell with `COLLECTOR_REPO`, `SERVER`,
`BUILD_PY` and `CODEX_BINARY` set to absolute paths. `CODEX_BINARY` must
name the physical Rust executable. The script checks its digest and version.

```sh
set -eu
umask 077
Q="$(mktemp -d /private/tmp/twcs.XXXXXX)"
mkdir "$Q/source" "$Q/dist"
(umask 022; git -C "$COLLECTOR_REPO" archive 347542c3be372e9b82928e68ead59ca4d2a4eb04 | tar -x -C "$Q/source")
git clone --quiet --no-hardlinks "$COLLECTOR_REPO" "$Q/harness"
git -C "$Q/harness" checkout --quiet --detach 648a33bad87573f4530169adf3d56b5d04bd640e
(
  umask 022
  SOURCE_DATE_EPOCH=315532800 "$BUILD_PY" -m pip wheel --no-index --no-deps \
    --no-build-isolation --wheel-dir "$Q/dist" "$Q/source"
)
WHEEL="$Q/dist/tidewall_collector-1.1.0-py3-none-any.whl"
printf '%s  %s\n' 9d91d1b0c5331a95d2b034040b2a259925f58d2d06ee8909c69a3415b1e1b277 "$WHEEL" | shasum -a 256 -c -
"$BUILD_PY" -m venv --without-pip "$Q/rt"
"$BUILD_PY" -m pip --python "$Q/rt/bin/python" install --no-index --no-deps "$WHEEL"
"$BUILD_PY" "$Q/harness/scripts/codex_collection_demo.py" \
  --collector "$Q/rt/bin/tidewall-collector" --collector-wheel "$WHEEL" \
  --server-root "$SERVER" --codex-binary "$CODEX_BINARY" --receipt "$Q/collection.json"
cat "$Q/collection.json"
```

The demo uses a new private home, Codex home and work directory. A scripted
loopback Responses provider issues a single dynamic tool call. Its handler
reads one generated fixture. A macOS network policy restricts the native
version check and app-server to that provider port and denies reads from the real home. Codex
exits after stdin EOF. The demo opens the RPC-reported rollout through owned,
non-symlink directory descriptors and passes that same file descriptor to
both imports. The receipt identifies the verified harness revision. The
installed Collector and a migrated local Server return the observations
through the same scoped API used by Sessions.

The native qualification observed 19 records, 15 no-ops and four stored
observations. The dynamic call and its result shared a correlation, both had
the unknown-tool gap, and replay preserved the source identity. The
classifier trap received zero requests. The provider received exactly two
scripted requests and zero catalog requests. This run exercised no paid
inference, built-in shell command or classifier. A separate native prompt
hook regression used the unchanged local Qwen detector and verified a denial
with the 1.1.0 wheel. The previous 1.0.0 live cases and public quickstart
remain historical. [Historical prompt qualification](codex-prompt-demo.md)
