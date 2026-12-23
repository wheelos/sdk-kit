#!/usr/bin/env bash
# Maintainer build in an isolated, native Ubuntu 20.04 ARM64 build environment.
# Outputs stay in the work directory until the pair has passed integration tests.
set -euo pipefail
dir=$(cd "$(dirname "$0")" && pwd)
if [[ $(uname -m) != aarch64 || $(getconf GNU_LIBC_VERSION) != "glibc 2.31" ]]; then
    echo "Use a native Linux AArch64 glibc 2.31 build environment" >&2
    exit 1
fi
# The Rust WebRTC bridge uses Chromium's bundled libc++ and needs Clang.
export CC="${LIVEKIT_CLANG:-clang-21}"
export CXX="${LIVEKIT_CLANGXX:-clang++-21}"
export RUSTFLAGS="-C link-arg=-fuse-ld=lld"
for tool in "$CC" "$CXX" ld.lld cargo gcc-9 g++-9 cmake ninja patch curl; do
    command -v "$tool" >/dev/null || { echo "Missing $tool" >&2; exit 1; }
done
work=$(mktemp -d "${1:-/tmp}/livekit-arm64.XXXXXXXX")
echo "Building in $work"
cd "$work"
commit=e7d33fd86201b288b43d7002516d52ab9b0d3641
curl -fLSs --retry 3 "https://codeload.github.com/livekit/client-sdk-cpp/tar.gz/$commit" -o sdk.tar.gz
echo "7f2ef929c79e5e6c749d686bc7774049456e17f36e2d9b193638775ae1273b60  sdk.tar.gz" | sha256sum -c -
tar -xzf sdk.tar.gz
sdk=$PWD/client-sdk-cpp-$commit
cmake -DEDGE_FFI_WORK="$PWD/ffi" -DEDGE_FFI_PREPARE_ONLY=ON \
    -DEDGE_FFI_PATCH="$dir/livekit-data-sender.patch" \
    -DEDGE_FFI_SENDER="$dir/livekit_sender.rs" \
    -DEDGE_PATCH="$(command -v patch)" -P "$dir/LiveKitFFIPatch.cmake"
rmdir "$sdk/client-sdk-rust"
ln -s "$PWD"/ffi/rust-sdks-* "$sdk/client-sdk-rust"
sed -i 's/set(ARGS build --package livekit-ffi)/set(ARGS build --locked --package livekit-ffi)/' "$sdk/cmake/run_cargo.cmake"
export CARGO_BUILD_JOBS=${CARGO_BUILD_JOBS:-4}
cmake -S "$sdk" -B build -G Ninja -DLIVEKIT_VERSION=1.13.0 \
    -DCMAKE_C_COMPILER=gcc-9 -DCMAKE_CXX_COMPILER=g++-9 -DCMAKE_BUILD_TYPE=Release -DCMAKE_SKIP_RPATH=ON \
    -DCMAKE_CXX_FLAGS_RELEASE="-O1 -DNDEBUG" -DCMAKE_C_FLAGS_RELEASE="-O1 -DNDEBUG" \
    -DCMAKE_SHARED_LINKER_FLAGS="-Wl,--as-needed,-z,defs"
cmake --build build --target livekit --parallel "$CARGO_BUILD_JOBS"
mkdir linux-aarch64
install -m 644 build/lib/liblivekit{,_ffi}.so linux-aarch64/
(cd linux-aarch64 && sha256sum liblivekit{,_ffi}.so > SHA256SUMS)
LIVEKIT_LIB_DIR="$PWD/linux-aarch64" bash "$dir/verify_compat.sh"
echo "Candidate libraries: $PWD/linux-aarch64"
