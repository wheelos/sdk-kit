# `livekit_sdk@1.13.0` 构建与 BCR 平台拆分

本文说明 `livekit_sdk@1.13.0` 的 Rust FFI 补丁，以及本地 BCR 中按 Linux 架构选择 SDK 的实现。
本地 BCR 的 `1.13.0` 由 WheelOS 平台归档提供 x86_64 和 AArch64 SDK。

---

## 1. 组成结构说明

`@livekit_sdk//:livekit_sdk` 由两部分组成：

1. **按平台发布的 SDK 归档（包含头文件及补丁版 `.so`）**
   - x86_64：`https://dl.wheelos.cn/release/public/livekit_sdk/1.13.0/linux-x86_64/livekit-sdk-1.13.0-linux-x86_64.tar.gz`
   - x86_64 SHA256：`c713ebc7f67e40a85baeaa0acc19e4e96d10042a0f7bd6639f3db1bff53f795a`
   - AArch64：`https://dl.wheelos.cn/release/public/livekit_sdk/1.13.0/linux-aarch64/livekit-sdk-1.13.0-linux-aarch64.tar.gz`
   - AArch64 SHA256：`a5edbd476a4ca4f7c34a682c22e9b7b901a008400adb596fc4c89d4614ad50b5`
   - 两个归档均包含 `include/livekit/`、`lib/liblivekit.so` 和补丁版 `lib/liblivekit_ffi.so`。BCR 只保存带校验值的下载规则，不再保存 FFI `.so` 文件。

2. **补丁版 Rust FFI 的来源**
   - **为什么需要补丁**：
     在 LiveKit SFU 中，远程驾驶前端（浏览器控制端）仅通过 DataChannel 发送控制包（不发布音视频 Track）。SFU 会对非媒体发布者的 `ParticipantUpdate` 信令做批处理延迟下发；当首个 `vehicle.control.v2` 数据包到达车端时，`livekit-ffi`（Rust 层 `RoomInner::handle_data`）若尚未在本地 `participants` 表中查到该远端参与者，会将 `event.participant` 置为 `None`，导致车端 `ControlReceiver` 无法校验 `event.participant->identity() == expected_sender_id`。
   - **补丁内容**：
     基于 `livekit-sdk-cpp v1.13.0` 对应的 `livekit/rust-sdks` 提交 `ede8ac53843a8fb91d6f4fb5629f5245f1758e38`，应用本目录下的：
     - `livekit-data-sender.patch`
     - `livekit_sender.rs`
     当收到带有 SFU 认证元数据（`participant_identity` 非空且 `participant_sid` 以 `"PA_"` 开头）的数据包但本地尚未注册该参与者时，立即用 SFU 认证的 `identity/sid` 注册远端参与者并填充 `event.participant`。

---

### 四路 H.264 启动码率

Linux AArch64 使用 `linux-aarch64/` 中配套的 `liblivekit.so` 和 `liblivekit_ffi.so`。
`livekit_cpp.bzl` 只从 1.13.0 平台包传递编译头文件。
`livekit/BUILD.bazel` 为 worker 链接和 `runtime_files` 部署选择同一组库。
ARM64 worker 在链接时要求存在四路接口。Linux x86_64 继续使用平台包的两份动态库。

每个 worker 进程只管理一个房间，连接前通过
`wheelos_set_four_camera_bitrates_v1` 一次登记四路完整配置，避免首个 offer 受发布顺序影响。

首个含本地视频且具备有效目标的 offer 只写一次 `x-google-start-bitrate`。
取四路总码率的 90% 和建连耗时上限中的较小值，单位为十进制 kbps。
建连不超过 1.5 秒或时间未知时，上限为 2000。1.5 到 3.5 秒间线性降至 300，
之后保持 300。总目标低于 300 kbps 时沿用上游跳过提示的行为。
此值仅用于连接启动，不设置最低发送码率。单路、三路、模拟视频、屏幕共享
及后续每路拥塞反馈维持原策略。

## 2. ARM64 兼容性与验证

### 2.1 在目标容器内编译与检查

在 Apollo 工作区使用包含本次改动的 `data/sdk-kit`。开发构建通过
`--config=dev` 选择这个本地仓库。日常编译不需要 Rust，也不用调整系统 glibc。

```bash
cd /apollo
bash apollo.sh build_opt_gpu --config=dev modules/teleop
bash data/sdk-kit/livekit/livekit_ffi/verify_compat.sh \
  bazel-bin/external/wheelos_sdk_kit~/livekit/vehicle_media_worker
```

脚本校验 [SHA256SUMS](linux-aarch64/SHA256SUMS)、ELF 架构、符号版本、
动态依赖以及四路接口。传入 worker 后还会检查 `ldd -r` 解析到的两份库是否与
仓库文件一致，并运行 `--sdk-smoke`。该测试在本地初始化房间和视频源，不连接服务器。
如果加载了旧库，检查 `LD_LIBRARY_PATH` 和部署目录。

### 2.2 兼容范围

旧 FFI 需要 `GLIBC_2.35`，旧 C++ 库还需要 `GLIBC_2.34`、
`GLIBCXX_3.4.30` 和 OpenSSL 3。仅替换其中一份仍会在 Ubuntu 20.04 失败。
下表列出仓库内两份库引用的最高符号版本。

| AArch64 动态库 | GLIBC | GLIBCXX | CXXABI |
| --- | --- | --- | --- |
| `liblivekit.so` | 2.29 | 3.4.26 | 1.3.11 |
| `liblivekit_ffi.so` | 2.30 | 无直接依赖 | 无直接依赖 |

两份库共用 Ubuntu 20.04 的 ABI 基线。C++ 层依赖系统提供的
`libcurl.so.4`（`CURL_OPENSSL_4`），由系统 libcurl 加载相应的 OpenSSL。
应用自身及其他依赖仍需在目标系统上构建。请将 `@sdk_kit//livekit:runtime_files`
中的 worker 和两份库一起部署，避免把 22.04 编译的 worker 直接复制到 20.04。

### 2.3 维护者重建两份库

当前产物在 AArch64 上用 Ubuntu 20.04 sysroot（glibc 2.31-0ubuntu9.18、
GCC 9.4）构建。C++ SDK 使用提交 `e7d33fd86201b288b43d7002516d52ab9b0d3641`，
重新编译同版本的 Protobuf、UniFFI 生成代码和 C++ 依赖。Rust 1.97.1 复用
对应锁定版本的 Cargo 依赖和 WebRTC `webrtc-a545de4` 静态库，
重编带补丁的 livekit 和 livekit-ffi，并用 LLD 对上述 sysroot 链接。
两份成品库均经过 2.31 用户态和 2.35 开发容器的 worker 初始化检查。

从源码完整重建可在独立的 Ubuntu 20.04 ARM64 环境使用以下维护脚本。
准备好 GCC/G++ 9、CMake 3.24 或更高版本、Ninja、Rust 1.97.1、Clang 21、
LLD（`ld.lld`）、libclang、pkg-config、GLib/GIO、libcurl OpenSSL、
OpenSSL 和 zlib 开发包，以及 curl、patch、tar。需要访问上游源码和依赖。
工具名不同可设置 `LIVEKIT_CLANG` 和 `LIVEKIT_CLANGXX`。

```bash
cd /apollo/data/sdk-kit
bash livekit/livekit_ffi/build_compat.sh /tmp
```

脚本校验 SDK 源码，应用两项补丁，再由 CMake 调用 Cargo、生成绑定和构建两份库。
输出在独立的临时目录，不覆盖仓库。更新时同步两份库、校验文件和
[第三方许可说明](linux-aarch64/CPP_NOTICES.md)。在两种系统上分别执行 2.1 的检查，
并复测四路视频、弱网降级与控制端身份识别。重建时间和工具链不同会改变文件哈希。

### 2.4 单独开发 Rust FFI

以下命令仅用于调试 Rust 补丁。直接在 Ubuntu 22.04 链接的产物可能引用更高的
glibc 版本。发布前请按 2.3 配套重建并检查。在 Apollo 根目录执行以下命令。

```bash
WORK_DIR=/tmp/livekit-ffi-build
SCRIPT_DIR="$PWD/data/sdk-kit/livekit/livekit_ffi"

cmake \
  -DEDGE_FFI_WORK="${WORK_DIR}" \
  -DEDGE_FFI_PATCH="${SCRIPT_DIR}/livekit-data-sender.patch" \
  -DEDGE_FFI_SENDER="${SCRIPT_DIR}/livekit_sender.rs" \
  -DEDGE_FFI_LIBRARY="${WORK_DIR}/liblivekit_ffi.so" \
  -DEDGE_CARGO="$(command -v cargo)" \
  -DEDGE_PATCH="$(command -v patch)" \
  -P "${SCRIPT_DIR}/LiveKitFFIPatch.cmake"
```

该脚本内部执行的固定版本与校验值如下：
1. 下载 `https://codeload.github.com/livekit/rust-sdks/tar.gz/ede8ac53843a8fb91d6f4fb5629f5245f1758e38`
   - 校验 SHA256：`9b9266fa6dd061f138f6386658e9082e46eca2c5c745d588653ad4968d3c6cfa`
2. 下载子模块 `livekit/protocol`（`3fbe509850cb24aa90a0bc20134936698333dceb`）
   - 校验 SHA256：`56ab5173ba657ec84037a69679dfa8f1d7ec275913669ac5f5c5ddb878ba375a`
3. 下载子模块 `libyuv`（`917276084a49be726c90292ff0a6b0a3d571a6af`）
   - 校验 SHA256：`eaf0d447eb2ce4a5eab6e4a9af53a81f551bd36bca06e9441e28e6cb54b28e8d`
4. 应用身份和四路启动补丁，复制 `data_sender.rs` 与 `four_camera.rs`。
5. 执行 `cargo build --locked --release -p livekit-ffi` 产出 `${WORK_DIR}/liblivekit_ffi.so`。

在打过补丁的 Rust 工作目录中运行 `cargo test --locked -p livekit --lib four_camera`
可检查启动码率逻辑。

## 3. BCR 平台选择与修订文件

规则位于 `data/bazel-central-registry/modules/livekit_sdk/1.13.0`。它为 x86_64
和 AArch64 声明对称的 `livekit_linux_<arch>` 外部仓库，分别固定归档 URL、SHA256。
两边均导出 `livekit_sdk` 与 `runtime_libs`，模块顶层再按
`@platforms//cpu` 和 `@platforms//os:linux` 自动选择；其他平台标记为不兼容。

LiveKit 二进制归档由 WheelOS 发布服务托管，BCR overlay 中不存放 `.so`。如需更新 Bazel
规则，计算 overlay 文件的 SRI（`sha256-<base64>`）并同步写入 `source.json`：

```bash
BCR_MOD=/home/wfh/01code/apollo-base/data/bazel-central-registry/modules/livekit_sdk/1.13.0

# 计算各 overlay 文件的 SRI 哈希 (sha256-<base64>)
sri_hash() {
  echo "sha256-$(openssl dgst -sha256 -binary "$1" | openssl base64 -A)"
}

for file in BUILD.bazel MODULE.bazel livekit_repositories.bzl sdk.BUILD.bazel; do
  echo "${file}: $(sri_hash "${BCR_MOD}/overlay/${file}")"
done
```

最终的 `modules/livekit_sdk/1.13.0/source.json` 记录 BCR 基础归档及 overlay
文件的完整性值；平台 SDK 归档则由固定 SHA256 的外部仓库规则获取。不要改写已发布版本目录，
该本地开发注册表按要求直接将平台选择规则放入 `1.13.0`。

构建时，`@livekit_sdk//:livekit_sdk` 和 `@livekit_sdk//:runtime_libs` 根据目标平台自动选择
`livekit_linux_x86_64` 或 `livekit_linux_aarch64`。对应仓库下载固定校验的远程归档；
其他操作系统和 CPU 架构不兼容。
