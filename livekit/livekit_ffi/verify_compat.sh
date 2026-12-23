#!/usr/bin/env bash
# Run on Linux AArch64. Optionally pass the Bazel-built worker to check its runfiles.
set -euo pipefail
export LC_ALL=C
dir=${LIVEKIT_LIB_DIR:-$(cd "$(dirname "$0")/linux-aarch64" && pwd)}
fail() { echo "$*" >&2; exit 1; }
[[ $(uname -m) == aarch64 ]] || fail "Run on Linux AArch64"
(cd "$dir" && sha256sum -c SHA256SUMS)
for lib in "$dir"/liblivekit{,_ffi}.so; do
    elf=$(readelf -Whd "$lib")
    grep -q 'Machine:.*AArch64' <<<"$elf" || fail "Wrong architecture: $lib"
    if grep -Eq '\((RPATH|RUNPATH)\)|Shared library: \[(/|lib(ssl|crypto)\.so\.)' <<<"$elf"; then
        fail "Unexpected search path or direct dependency: $lib"
    fi
    versions=$(readelf -WV "$lib" | awk '/Name: / {print $3}' | sort -Vu)
    for cap in GLIBC_2.31 GLIBCXX_3.4.28 CXXABI_1.3.12; do
        highest=$(grep "^${cap%_*}_" <<<"$versions" | tail -1 || true)
        [[ -n "$highest" ]] || continue
        echo "${lib##*/} requires $highest"
        [[ $(printf '%s\n' "$cap" "$highest" | sort -V | tail -1) == "$cap" ]] ||
            fail "Exceeds Ubuntu 20.04 baseline: $highest"
    done
    report=$(LD_LIBRARY_PATH="$dir" ldd -r "$lib" 2>&1) || fail "$report"
    if grep -Eq 'not found|undefined symbol' <<<"$report"; then fail "$report"; fi
done
symbol=wheelos_set_four_camera_bitrates_v1
nm -D --defined-only "$dir/liblivekit_ffi.so" | grep -E " T $symbol$"
if (( $# )); then
    worker=$1
    nm -D "$worker" | grep -E " U $symbol$"
    report=$(ldd -r "$worker" 2>&1) || fail "$report"
    if grep -Eq 'not found|undefined symbol' <<<"$report"; then fail "$report"; fi
    for name in liblivekit.so liblivekit_ffi.so; do
        path=$(awk -v name="$name" '$1 == name {print $3}' <<<"$report")
        [[ -f "$path" ]] && cmp -s "$path" "$dir/$name" || fail "Wrong $name: $path"
        readlink -f "$path"
    done
    LD_BIND_NOW=1 timeout 30 "$worker" --sdk-smoke
fi
echo "LiveKit ARM64 checks passed"
