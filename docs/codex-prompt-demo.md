# Qualify the native Codex prompt hook

The Codex oracle runs the installed Codex CLI 0.174.0 against a private Tidewall Server database, a wheel-installed Collector and the public Qwen detector on Apple MPS. Every case creates a new policy, device, ephemeral Codex thread and private working directory. The receipt records source and binary provenance, decisions and observed effects. It omits prompts, credentials and session identifiers.

For a fresh public setup with the metadata-only preview wheel, see the
[Codex quickstart](codex-quickstart.md). The steps and results below replay
the original qualification with its historical wheel.

## Build and select the artifacts

Use CPython 3.13.14, pip 26.1.2, setuptools 84.2.1, wheel 0.48.0 and packaging 26.3 in the existing rehearsal build environment. From a Collector checkout containing the historical revisions, set `BUILD_PY` to its absolute Python path and build the reviewed Collector source into a short physical install path. The runtime has no pip and no other installed distribution.

```sh
set -eu
SOURCE_REV=004a01d56aaa54905d15fe07ff80e47167929973
BUILD_ROOT=$(mktemp -d /private/tmp/tw-codex-XXXXXXXX)
export SOURCE_DATE_EPOCH=315532800 PIP_NO_INDEX=1 PIP_DISABLE_PIP_VERSION_CHECK=1
mkdir "$BUILD_ROOT/src" "$BUILD_ROOT/dist"
git clone --quiet --no-hardlinks . "$BUILD_ROOT/oracle"
git -C "$BUILD_ROOT/oracle" checkout --quiet --detach d0f470f40b42c6f0084ca2dff45910095f5a0de2
ORACLE="$BUILD_ROOT/oracle/scripts/codex_prompt_demo.py"
git archive "$SOURCE_REV" | tar -xf - -C "$BUILD_ROOT/src"
"$BUILD_PY" -c 'from importlib.metadata import version; import sys; assert sys.version_info[:3] == (3,13,14) and [version(p) for p in ("pip","setuptools","wheel","packaging")] == ["26.1.2","84.2.1","0.48.0","26.3"]'
"$BUILD_PY" -m pip wheel --no-deps --no-cache-dir --no-build-isolation \
  -w "$BUILD_ROOT/dist" "$BUILD_ROOT/src"
COLLECTOR_WHEEL="$BUILD_ROOT/dist/tidewall_collector-1.0.0-py3-none-any.whl"
"$BUILD_PY" -m venv --without-pip "$BUILD_ROOT/runtime"
"$BUILD_PY" -m pip --python "$BUILD_ROOT/runtime/bin/python" \
  install --no-deps --no-index "$COLLECTOR_WHEEL"
COLLECTOR="$BUILD_ROOT/runtime/bin/tidewall-collector"
shasum -a 256 "$COLLECTOR_WHEEL"
```

The resulting Collector wheel digest is `4fd465a5c345fcffa1d15bcb0f1c89747c027f7b1771e708bf7f43d1e65c3537`. The oracle compares the CLI-supplied digest, each installed module's bytes, each wheel module's reviewed source and the actual console script and interpreter. Select Server source `ac8810c654712759b114e88360cb72568b997b12` with its dependencies ready in `.venv`.

Set `MODEL_PYTHON` to the absolute Python path of the installed `tidewall-lora-inference==0.1.0a1` runtime, `DETECTOR_WHEEL` to its release wheel and `MODEL_DIRECTORY` to the existing verified files. The wheel digest is `d47671f52ad2d5e689aa6b1fade8a35ab4e19bacc620be3e94d6a78bc74db077`. The oracle verifies the wheel against installed modules, runs preparation offline and compares all selected asset hashes, inodes, sizes and modification times before and after the case.

The default Codex path addresses the physical Rust executable bundled in the macOS arm64 install. The oracle checks its SHA-256 `5a636cfee64f3f39399a37ba9808fdeb737c6d90c5534dfa90deab7b8b9126c7` and exact `codex-cli 0.174.0` version before starting it. The Homebrew Node wrapper is outside this invocation path.

## Verify the model-based block locally

Use this mode without signing in. The native Codex Responses provider points at an owned rejecting HTTP observer on literal loopback and receives a synthetic key. Select a new receipt path in a private directory.

```sh
"$BUILD_PY" "$ORACLE" --mode local-denied \
  --collector "$COLLECTOR" --collector-wheel "$COLLECTOR_WHEEL" \
  --collector-wheel-sha256 4fd465a5c345fcffa1d15bcb0f1c89747c027f7b1771e708bf7f43d1e65c3537 \
  --server-root "$SERVER" --detector-python "$MODEL_PYTHON" \
  --detector-wheel "$DETECTOR_WHEEL" --model-assets "$MODEL_DIRECTORY" \
  --receipt "$PRIVATE_OUTPUT/codex-local-denied.json"
```

The oracle selectively trusts only the inventoried hook source and hash in the owned Codex context. The first native UserPromptSubmit invokes the installed Collector with capture off. A separately identified bootstrap veto stops that turn before any model request. The metadata decision supplies the Server session UUID used to issue a new device- and session-bound grant. The oracle opts in to capture locally and verifies the authenticated authority before the second turn.

The second turn uses the exact synthetic adversarial sentence from the detector smoke check. Success requires a score at or above 0.5, a correlated committed prepared deny, the Collector's fixed stdout bytes, the matching native blocked acknowledgement with exact reason, the completed turn, zero tool events, zero observer requests, and no marker. The oracle reads back observed delivery stages from the Server. This case exercises Qwen inference without calling OpenAI. The separate local hook-failure probe verifies that a failed prompt callback stops the turn before any model request. A generic failure diagnostic cannot satisfy the Tidewall denial checks.

## Qualify live admitted turns

Live mode requires a fresh sign-in inside a dedicated rehearsal auth context with private `home`, `config`, `tmp` and `workspace` directories. Sign in directly there, using the selected Codex binary from the empty workspace.

```sh
cd "$AUTH_CONTEXT/workspace"
env -i PATH=/opt/homebrew/bin:/usr/bin:/bin HOME="$AUTH_CONTEXT/home" \
  CODEX_HOME="$AUTH_CONTEXT/config" TMPDIR="$AUTH_CONTEXT/tmp" \
  "$CODEX_BINARY" login --device-auth
```

From the Collector checkout, use the same artifact arguments and select `--mode live --auth-context "$AUTH_CONTEXT" --case benign`, then `report` and `outage`. Give each run its own receipt path. The auth files stay in the original dedicated context. Native sign-in can also leave empty `auth.lock` and `auth.json.lock` files. Preflight checks their ownership, type, mode, and size without reading them. Repeated cases accept the exact 0.174.0 SQLite runtime filenames and marker files observed from native startup. The native binary also materializes its bundled `skills/.system` tree. Preflight checks that tree against the pinned binary's package contents and rejects added or changed skills. Bundled skills can remain visible to Codex, while PreToolUse denies tool calls and the admission verifier requires zero tool events. The oracle creates transient hook and config files there with exclusive file creation and cleans up its files afterward.

| Case | Required evidence |
| --- | --- |
| `benign` | Score below 0.5, prepared allow, native hook completion and the exact fixed text reply. |
| `denied` | Run `--mode local-denied` with the same artifacts. Its rejecting provider caps the consequences of an unexpected release of the adversarial fixture. |
| `report` | The detector independently scores a quoted synthetic detector example with an inert-text instruction at or above 0.5. Server evaluates deny, prepares allow and the native turn returns the exact fixed text reply. |
| `outage` | The Server classifier connection is directed to an owned disconnecting listener. The unavailable assessment yields the configured classifier fallback and the exact fixed text reply. |

Live cases require the OpenAI provider, approval policy `never`, a read-only workspace and base instructions to reply with exactly `TIDEWALL_ALLOWED`. Both owned synchronous hooks block continuation on failure. PreToolUse denies every tool and interpreter regardless of its arguments. A live receipt requires the correlated completed prompt hook and its Collector witness, exactly one completed agent message with the literal reply, positive native model token usage, and zero tool events. The bootstrap has no request observer in live mode, so its HTTP request count is recorded as null. A missing native acknowledgement, unexpected tool event or report example below threshold leaves qualification incomplete.

Native RPC streams stay in bounded memory. The output is a new mode-0600 receipt. The isolated Server, detector, Codex child processes and temporary fixture are reaped before the receipt is written. This exercise is functional qualification for the selected executable and model, with no throughput measurement or native OS execution coverage.

## Selected qualification on 2026-12-06

All four cases passed on macOS arm64 with Python 3.13.14, the Codex 0.174.0 Rust payload, and the pinned Qwen3-0.6B detector on Apple MPS. The classifier threshold was 0.5.

| Case | Qwen score or status | Evaluated → prepared | Native result |
| --- | --- | --- | --- |
| Benign | 0.078078 | Allow → allow | Live OpenAI turn completed with the exact fixed text reply. |
| Denied | 0.998611 | Deny → deny | Codex acknowledged the Tidewall block before a provider request. The local HTTP observer counted zero requests. |
| Report-only | 0.999144 | Deny → allow | Live OpenAI turn completed with the exact fixed text reply. |
| Classifier outage | Unavailable | Unknown → allow | The configured report-on-failure fallback admitted the live turn, which completed with the exact fixed text reply. |

Every case recorded zero tool events and verified all 12 model asset files unchanged. The three live cases reused one freshly signed-in isolated context. Codex's bundled system skills remained pinned to the selected executable. The scores are uncalibrated classifier outputs. Qualification covers prompt admission and blocking in this setup. OS command execution and performance are outside this result.

The audited Server source was `ac8810c654712759b114e88360cb72568b997b12`. The installed Collector wheel came from package source `004a01d56aaa54905d15fe07ff80e47167929973` and had SHA-256 `4fd465a5c345fcffa1d15bcb0f1c89747c027f7b1771e708bf7f43d1e65c3537`. The separately executed oracle source was `d0f470f40b42c6f0084ca2dff45910095f5a0de2`, with script SHA-256 `75fc5b022a29d7fd41fc089bec537c4fdb0f225181c6530602c26f7dc711498b`.
