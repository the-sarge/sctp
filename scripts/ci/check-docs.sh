#!/usr/bin/env bash
set -euo pipefail

# Whitespace hygiene over unstaged edits, staged edits, and committed diffs.
# git owns the diff representation; this script adds no parsing of its own.
git diff --check
git diff --cached --check

# shellcheck source=scripts/ci/commit-range.sh
source "$(dirname -- "${BASH_SOURCE[0]}")/commit-range.sh"
if ! resolve_ci_range; then
  printf 'error: docs lane cannot determine a trustworthy commit range\n' >&2
  exit 1
fi

head_sha="$(git rev-parse --verify "${CI_RANGE_HEAD}^{commit}")"
if ! merge_base="$(git merge-base "$CI_RANGE_BASE" "$head_sha")"; then
  printf 'error: docs lane cannot determine a trustworthy merge base\n' >&2
  exit 1
fi

if [[ "${CI_DOCS_SNAPSHOT:-0}" == "1" || "$merge_base" == "$head_sha" ]]; then
  empty_tree="4b825dc642cb6eb9a060e54bf8d69288fbee4904"
  set -f
  # shellcheck disable=SC2206
  doc_globs=(${CI_DOCS_GLOBS:-*.md docs/*.md DEV-JOURNAL.md LICENSE LICENSE.md LICENSE.txt LICENSES/*.txt})
  set +f
  git diff --check "$empty_tree" "$head_sha" -- "${doc_globs[@]}"
else
  git diff --check "$merge_base" "$head_sha"
fi

printf 'docs lane: whitespace hygiene passed\n'
