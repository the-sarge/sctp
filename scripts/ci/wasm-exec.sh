#!/usr/bin/env bash
set -euo pipefail

# Go's wasm_exec.js enforces a small argv+env byte limit that Task and GitHub
# Actions runners exceed when forwarding the full host environment.
goroot="$(GOTOOLCHAIN=local go env GOROOT)"
exec env -i PATH="$PATH" HOME="$HOME" "$goroot/lib/wasm/go_js_wasm_exec" "$@"
