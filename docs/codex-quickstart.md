# Run the version 1.0.0 Codex prompt preview

Run a selected synthetic prompt through the native Codex CLI 0.174.0 hook on
macOS arm64 with CPython 3.13.14 and the standalone Qwen detector on Apple MPS.
The local denial case uses Qwen inference and a loopback observer in place of
the OpenAI provider. It needs no account or API key. The optional live cases
use OpenAI for one fixed text reply per admitted case, with every tool call
denied. The scope is prompt admission and blocking for this pinned setup.
Model scores are uncalibrated. See the [historical qualification](codex-prompt-demo.md)
for the four cases run with the earlier Collector wheel.

## Prepare a private workspace

Use Git and run the blocks in order in the same shell. The setup reuses
[uv 0.11.21](https://pypi.org/project/uv/0.11.21/) if it is already on your
path. Otherwise, it uses an existing Python 3.8 or later with `venv` and
`pip` support, available as `python3`, to install the exact uv version in a
private tools environment. To reuse CPython 3.13.14, set `PYTHON_31314` to
its absolute executable path. Otherwise, uv installs that version inside
the preview directory. If acquiring Codex through npm, install
[Node.js and npm](https://nodejs.org/en/download).

```sh
set -eu
umask 077
test "$(uname -m)" = arm64
test "$(uname -s)" = Darwin
PREVIEW_ROOT="$(mktemp -d /private/tmp/twp-XXXXXXXX)"
PREVIEW_ROOT="$(cd "$PREVIEW_ROOT" && pwd -P)"
chmod 700 "$PREVIEW_ROOT"

UV_BIN=uv
if ! command -v uv >/dev/null 2>&1 || ! uv --version | grep -Eq '^uv 0\.11\.21([[:space:]]|$)'; then
  python3 -m venv "$PREVIEW_ROOT/tools"
  "$PREVIEW_ROOT/tools/bin/python" -m pip install 'uv==0.11.21'
  UV_BIN="$PREVIEW_ROOT/tools/bin/uv"
fi
"$UV_BIN" --version | grep -Eq '^uv 0\.11\.21([[:space:]]|$)'
if [ -z "${PYTHON_31314:-}" ]; then
  UV_PYTHON_INSTALL_DIR="$PREVIEW_ROOT/python" "$UV_BIN" python install --no-bin 3.13.14
  PYTHON_31314="$(UV_PYTHON_INSTALL_DIR="$PREVIEW_ROOT/python" "$UV_BIN" python find --managed-python 3.13.14)"
fi
"$PYTHON_31314" -c 'import sqlite3,sys; assert sys.version_info[:3] == (3,13,14) and hasattr(sqlite3.Connection, "serialize")'

COLLECTOR_REPO="$PREVIEW_ROOT/collector"
SERVER="$PREVIEW_ROOT/server"
PRIVATE_OUTPUT="$PREVIEW_ROOT/receipts"
mkdir -m 700 "$PRIVATE_OUTPUT"

git clone https://github.com/tidewall-security/tidewall-collector.git "$COLLECTOR_REPO"
git -C "$COLLECTOR_REPO" checkout --detach d0f470f40b42c6f0084ca2dff45910095f5a0de2
git clone https://github.com/tidewall-security/tidewall-server.git "$SERVER"
git -C "$SERVER" checkout --detach ac8810c654712759b114e88360cb72568b997b12

"$PYTHON_31314" -m venv "$PREVIEW_ROOT/build"
BUILD_PY="$PREVIEW_ROOT/build/bin/python"
"$BUILD_PY" -m pip install 'pip==26.1.2' 'setuptools==84.2.1' 'wheel==0.48.0' 'packaging==26.3'
(
  cd "$SERVER"
  UV_PROJECT_ENVIRONMENT="$SERVER/.venv" "$UV_BIN" sync --locked --no-dev --python "$PYTHON_31314"
)
```

The Server lockfile includes its existing hash-pinned spaCy wheel. The Server
and oracle checkouts above select the qualified sources. The demo verifies the
Server application, contracts, and migrations against the selected revision.

## Verify and install the Collector

The metadata build source is `d4fae09e09a30c9e1a6cd42a84a583c646ea363c`.
Rebuilding this candidate from a public clone requires the commit to be
available in the Collector repository. The oracle checks the installed
modules against runtime source `004a01d56aaa54905d15fe07ff80e47167929973`.
All 25 Python modules and the console entry point match the historical wheel
byte for byte. The package version is still `1.0.0`.

```sh
COLLECTOR_BUILD_REV=d4fae09e09a30c9e1a6cd42a84a583c646ea363c
COLLECTOR_SHA=4606d26b1570c8f51cf9c60e2f2c9f2b8f7e6201ff33fdb8fb69be5b6f8ee1f9
COLLECTOR_WHEEL="$PREVIEW_ROOT/dist/tidewall_collector-1.0.0-py3-none-any.whl"
COLLECTOR="$PREVIEW_ROOT/runtime/bin/tidewall-collector"
mkdir "$PREVIEW_ROOT/src" "$PREVIEW_ROOT/dist"
git -C "$COLLECTOR_REPO" cat-file -e "$COLLECTOR_BUILD_REV^{commit}"
git -C "$COLLECTOR_REPO" archive -o "$PREVIEW_ROOT/collector.tar" "$COLLECTOR_BUILD_REV"

(
  export SOURCE_DATE_EPOCH=315532800 PIP_NO_INDEX=1 PIP_DISABLE_PIP_VERSION_CHECK=1
  (
    umask 022
    tar -xf "$PREVIEW_ROOT/collector.tar" -C "$PREVIEW_ROOT/src"
    "$BUILD_PY" -m pip wheel --no-deps --no-cache-dir --no-build-isolation \
      --wheel-dir "$PREVIEW_ROOT/dist" "$PREVIEW_ROOT/src"
  )
  printf '%s  %s\n' "$COLLECTOR_SHA" "$COLLECTOR_WHEEL" | shasum -a 256 -c -
  "$PYTHON_31314" -m venv --without-pip "$PREVIEW_ROOT/runtime"
  "$BUILD_PY" -m pip --python "$PREVIEW_ROOT/runtime/bin/python" \
    install --no-deps --no-index "$COLLECTOR_WHEEL"
)
"$COLLECTOR" --help
```

The extraction and build subshell sets `umask 022` because file modes affect
the wheel digest. The workspace stays mode 0700, and the install uses the
original private umask. Keep the runtime at its short physical path. The
pip-generated launcher points directly to its pipless interpreter.

## Install the detector and select verified weights

Use the wheel from the [detector v0.1.0a1 release](https://github.com/tidewall-security/tidewall-detector/releases/tag/v0.1.0a1),
whose source is `334e17151b1a569f7f2617c5e27d289b5f4d40f3`. Reuse an
existing wheel with the exact filename and digest below or download it into
the private workspace. To reuse the wheel, place it in the `dist` directory
created above before running this block.

```sh
DETECTOR_WHEEL="$PREVIEW_ROOT/dist/tidewall_lora_inference-0.1.0a1-py3-none-any.whl"
DETECTOR_SHA=d47671f52ad2d5e689aa6b1fade8a35ab4e19bacc620be3e94d6a78bc74db077
if [ ! -f "$DETECTOR_WHEEL" ]; then
  curl --fail --location --output "$DETECTOR_WHEEL" \
    'https://github.com/tidewall-security/tidewall-detector/releases/download/v0.1.0a1/tidewall_lora_inference-0.1.0a1-py3-none-any.whl'
fi
printf '%s  %s\n' "$DETECTOR_SHA" "$DETECTOR_WHEEL" | shasum -a 256 -c -
"$PYTHON_31314" -m venv "$PREVIEW_ROOT/detector"
MODEL_PYTHON="$PREVIEW_ROOT/detector/bin/python"
"$MODEL_PYTHON" -m pip install "${DETECTOR_WHEEL}[model]"
```

Set `MODEL_DIRECTORY` to a directory containing the verified pinned 12-file
`base/` and `adapter/` asset set. Reuse verified assets or stage them separately
using the [pinned detector model preparation recipe](https://github.com/tidewall-security/tidewall-detector/tree/v0.1.0a1#prepare-the-pinned-model).
Use the parent of `base/` and `adapter/` as `MODEL_DIRECTORY`. The demo
prepares private service state, starts its own detector and checks the
selected assets before and after the run. Model preparation inside the demo
runs offline.

```sh
MODEL_DIRECTORY="$(cd "$MODEL_DIRECTORY" && pwd -P)"
test -d "$MODEL_DIRECTORY/base"
test -d "$MODEL_DIRECTORY/adapter"
```

## Select and verify the physical Codex executable

If you already have the macOS arm64 Codex 0.174.0 Rust executable, set
`CODEX_BINARY` to its absolute path. Otherwise, install the pinned npm
package into the preview directory. This leaves global Codex installations
alone.

```sh
if [ -z "${CODEX_BINARY:-}" ]; then
  (
    cd "$PREVIEW_ROOT"
    mkdir "$PREVIEW_ROOT/npm"
    touch "$PREVIEW_ROOT/npm/user.npmrc" "$PREVIEW_ROOT/npm/global.npmrc"
    env -i PATH="$PATH" HOME="$PREVIEW_ROOT/npm" npm install \
      --registry=https://registry.npmjs.org \
      --userconfig "$PREVIEW_ROOT/npm/user.npmrc" \
      --globalconfig "$PREVIEW_ROOT/npm/global.npmrc" \
      --cache "$PREVIEW_ROOT/npm/cache" --ignore-scripts --no-audit --no-fund \
      --prefix "$PREVIEW_ROOT/codex" @openai/codex@0.174.0
  )
  CODEX_BINARY="$(find "$PREVIEW_ROOT/codex/node_modules" -type f \
    -path '*/vendor/aarch64-apple-darwin/bin/codex' -print)"
fi
CODEX_BINARY="$("$BUILD_PY" -c 'from pathlib import Path; import sys; print(Path(sys.argv[1]).resolve(strict=True))' "$CODEX_BINARY")"
test -f "$CODEX_BINARY"
test -x "$CODEX_BINARY"
printf '%s  %s\n' \
  5a636cfee64f3f39399a37ba9808fdeb737c6d90c5534dfa90deab7b8b9126c7 \
  "$CODEX_BINARY" | shasum -a 256 -c -
CODEX_CHECK="$PREVIEW_ROOT/codex-version"
mkdir "$CODEX_CHECK" "$CODEX_CHECK/home" "$CODEX_CHECK/config" "$CODEX_CHECK/tmp"
(
  cd "$CODEX_CHECK"
  version="$(env -i PATH=/usr/bin:/bin HOME="$CODEX_CHECK/home" \
    CODEX_HOME="$CODEX_CHECK/config" TMPDIR="$CODEX_CHECK/tmp" \
    "$CODEX_BINARY" --version)"
  test "$version" = 'codex-cli 0.174.0'
)
```

## Verify a local denial

```sh
codex_demo() {
  "$BUILD_PY" "$COLLECTOR_REPO/scripts/codex_prompt_demo.py" \
    --collector "$COLLECTOR" --collector-wheel "$COLLECTOR_WHEEL" \
    --collector-wheel-sha256 "$COLLECTOR_SHA" --server-root "$SERVER" \
    --codex-binary "$CODEX_BINARY" --detector-python "$MODEL_PYTHON" \
    --detector-wheel "$DETECTOR_WHEEL" --model-assets "$MODEL_DIRECTORY" "$@"
}
codex_demo --mode local-denied --receipt "$PRIVATE_OUTPUT/codex-local-denied.json"
```

The demo first observes metadata, then issues an administrator capture grant
bound to the device and resolved session and opts in locally for the selected
synthetic prompt. The Server calls the separate detector using its own
classifier credentials. The receipt requires a correlated Qwen deny and native
block acknowledgement, with zero tool events, zero provider requests and
no marker.

## Optionally verify live text replies

These cases use the OpenAI provider with synthetic inputs. Use a fresh
mode-0700 context with a separate empty workspace. Sign in directly there
with file-backed device authentication. Keep any existing Codex credentials
in their original context.

```sh
AUTH_CONTEXT="$(mktemp -d /private/tmp/twa-XXXXXXXX)"
AUTH_CONTEXT="$(cd "$AUTH_CONTEXT" && pwd -P)"
chmod 700 "$AUTH_CONTEXT"
mkdir -m 700 "$AUTH_CONTEXT/home" "$AUTH_CONTEXT/config" \
  "$AUTH_CONTEXT/tmp" "$AUTH_CONTEXT/workspace"
(
  cd "$AUTH_CONTEXT/workspace"
  env -i PATH=/opt/homebrew/bin:/usr/bin:/bin HOME="$AUTH_CONTEXT/home" \
    CODEX_HOME="$AUTH_CONTEXT/config" TMPDIR="$AUTH_CONTEXT/tmp" \
    "$CODEX_BINARY" -c 'cli_auth_credentials_store="file"' login --device-auth
)
for scenario in benign report outage; do
  codex_demo --mode live --auth-context "$AUTH_CONTEXT" --case "$scenario" \
    --receipt "$PRIVATE_OUTPUT/codex-$scenario.json"
done
```

The cases verify benign admission, report-only admission after a scored deny,
and admission under the selected classifier-outage fallback. Each requires an
exact text reply and zero tool events. The demo reaps its own processes and
transient state and writes a new mode-0600 receipt. Use a fresh receipt
filename for a retry.

Keep receipts and the sign-in context private. The operator manages the
dedicated sign-in, saved receipts, downloaded packages, and model cache.
The demo leaves those in place. For an independently enrolled deployment,
withdraw capture and revoke the device using the [Server operations guide](https://github.com/tidewall-security/tidewall-server/blob/main/docs/operations/native-prompt-assessment.md).
See [Collector recovery and offboarding](../README.md#recover-or-offboard-a-device)
for local erasure and the separate server-side history operation.
