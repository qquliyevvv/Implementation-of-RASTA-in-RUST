#!/usr/bin/env bash
set -euo pipefail

repo_root="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
source_dir="$repo_root/external/librasta"
build_dir="$source_dir/build"
expected_revision="$(tr -d '\r\n' < "$repo_root/external/LIBRASTA_COMMIT.txt")"

command -v git >/dev/null || { echo "git is required" >&2; exit 1; }
command -v cmake >/dev/null || { echo "cmake is required" >&2; exit 1; }

actual_revision="$(git -c safe.directory="$source_dir" -C "$source_dir" rev-parse HEAD)"
if [[ "$actual_revision" != "$expected_revision" ]]; then
    echo "Librasta revision mismatch: expected $expected_revision, found $actual_revision" >&2
    exit 1
fi

if [[ -n "$(git -c safe.directory="$source_dir" -C "$source_dir" status --porcelain --untracked-files=no)" ]]; then
    echo "Librasta tracked worktree is dirty; refusing a non-reproducible build." >&2
    exit 1
fi

cmake -S "$source_dir" -B "$build_dir" \
    -DBUILD_LOCAL_EXAMPLES=ON \
    -DBUILD_TESTING=OFF \
    -DENABLE_RASTA_TLS=OFF \
    -DENABLE_RASTA_OPAQUE=OFF
cmake --build "$build_dir" --parallel

echo "Built pinned Librasta revision $actual_revision"
