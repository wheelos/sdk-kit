# WheelOS Vehicle SDK Kit (`wheelos_sdk_kit`)

`sdk-kit` is the standalone Bzlmod C++ repository hosting **only** the two standalone third-party SDK wrappers (`//auth` and `//livekit`) with zero dependency on Apollo Cyber (`//cyber`) or `//modules/teleop` domain services.

## Architecture & Module Responsibilities

```text
data/sdk-kit/
├── auth/           # [SDK 1] Vehicle Authentication, Enrollment & HTTP SDK (libcurl + jsoncpp + libcrypto)
│   ├── include/vehicle_edge/{auth_config.h,http_client.h,auth_client.h,diagnostics.h,bootstrap.h}
│   └── {auth_config.cc,http_client.cc,auth_client.cc,vehicle_auth_diagnostics.cc,vehicle_auth_check.cc,bootstrap.cc,bootstrap_crypto.cc,bootstrap_http.cc,bootstrap_storage.cc,vehicle_bootstrap.cc}
├── livekit/        # [SDK 2] LiveKit WebRTC Media & Control Transport SDK (@livekit_sdk)
│   ├── include/vehicle_edge/{encoded_video.h,media_backend.h}
│   ├── {encoded_video.cc,media_backend.cc,media_worker.cc}
│   ├── livekit_cpp.bzl
│   └── livekit_ffi/    # FFI patches and Linux AArch64 C++ and Rust libraries
└── tests/          # Standalone SDK unit tests
    └── {auth_diagnostics_test.cc,bootstrap_test.cc,encoded_video_test.cc,media_config_test.cc}
```

## Public Bazel Targets

- **SDK 1 — Authentication (`//auth`)**:
  - `@sdk_kit//auth:vehicle_auth_sdk` (alias `@sdk_kit//:vehicle_auth_sdk`)
  - `@sdk_kit//auth:auth_diagnostics` (alias `@sdk_kit//:auth_diagnostics`)
  - `@sdk_kit//auth:vehicle_auth_check` (alias `@sdk_kit//:vehicle_auth_check`)
  - `@sdk_kit//auth:bootstrap` (alias `@sdk_kit//:bootstrap`)
  - `@sdk_kit//auth:vehicle_bootstrap` (alias `@sdk_kit//:vehicle_bootstrap`)
- **SDK 2 — LiveKit Transport & Worker (`//livekit`)**:
  - `@sdk_kit//livekit:encoded_video` (alias `@sdk_kit//:encoded_video`)
  - `@sdk_kit//livekit:worker_runtime` (alias `@sdk_kit//:worker_runtime`)
  - `@sdk_kit//livekit:vehicle_media_worker` (alias `@sdk_kit//:vehicle_media_worker`)
  - `@sdk_kit//livekit:runtime_files` (alias `@sdk_kit//:media_worker_runtime_files`)

All Apollo Teleop domain services (`common`, `data`, `control`, `media`) and Cyber/GStreamer hardware adapters reside in `/apollo/modules/teleop`.

## Bzlmod publication

The BCR module entry is `wheelos_sdk_kit@0.1.0`, sourced from
`https://github.com/wheelos/sdk-kit/releases/download/v0.1.0/sdk-kit-0.1.0.tar.gz`
and registered in the local Bazel Central Registry under
`modules/wheelos_sdk_kit/0.1.0`. Its BCR overlay pins the LiveKit SDK platform
revision. After the registry update is published and synced, Apollo's normal
Bazel configuration can resolve the module from the WheelOS registry without
`--config=dev`; the local registry and module override are only needed while
testing unpublished local changes.

## Build & Test Commands

```bash
bazel build //...
bazel test //...
```

## Runtime HTTP diagnostics

`HTTPResponse::diagnostics` carries a redacted transport summary: fixed request
category, method, host, curl code, HTTP status, cumulative DNS/TCP/TLS/first-byte
timings and total elapsed milliseconds. URL paths, request/response bodies,
headers and credentials are excluded. `HTTPTransportError` preserves the curl
code and this summary; OAuth transport errors retain it rather than discarding
the underlying cause. Callers can append the summary when rejecting an HTTP
status without logging the response body.

Transport-completed requests taking at least 1000 ms emit a slow-request log,
limited to one message per HTTP client per 30 seconds. Zero phase timings can
mean a phase was not reached or the connection was reused; `new_connections`
helps distinguish reuse.

`HTTPClient` and `AuthenticatedClient` accept an optional per-request
`HTTPTimeouts{connect_ms, total_ms}` argument. Both values must be positive;
the default is 1000/2000 ms. OAuth token acquisition through
`SharedTokenProvider` uses 5000/10000 ms. Apollo Teleop data uploads explicitly
select 3000/5000 ms. Media token acquisition at /api/token/vehicle also uses
3000/5000 ms in the Teleop client, media worker and auth diagnostic. Media demand,
control context and other callers retain the default unless they supply an
override. Diagnostics report the actual
`connect_timeout_ms` and `timeout_ms` selected for each transfer.

The total HTTP timeout includes connection setup but excludes waiting for the
shared token lock or a separate OAuth request. Shared-token locking, retries,
media authorization expiry checks and bootstrap HTTP timeouts are unchanged.

## Enrollment configuration

Normal `vehicle_bootstrap` configuration needs only `gateway_url`. Use a manual
foreground run: `vehicle_bootstrap --gateway-url HTTPS_URL`; it configures the
address, provisions protected storage and begins enrollment in one invocation.
Gateway returns the configured console URL when creating the enrollment. Device
metadata is assigned during manual console approval; there is no automatic
authorization or systemd requirement. The device key is generated locally and
never transmitted. The displayed SHA-256 public-key fingerprint matches the
console and must be compared over a trusted channel. Configuration writes take
the enrollment lock.

Enrollment no longer reads a runtime template. Redeemed credentials are staged
inside `enrollment.json`, validated for exact `token_url`/`issuer` origin plus
OAuth and Gateway `device-auth-check`, and only then committed to
`/etc/teleop/credentials.json` (without `allow_insecure_localhost` in
production) and complete runtime defaults in `/etc/teleop/device.json`
(`credentials_file` reference). New configurations enable four-camera H.264
media and set `control_mode` to `cyber`. The default system status channel is
`/apollo/monitor/system_status`. Tasks start disabled. The default LiveKit URL
uses the Gateway address with a WebSocket scheme. Set `livekit_url` for a
separate media endpoint or
`media_worker_path` for an alternate executable in `bootstrap.json`.
The default database and camera configuration paths are
`/var/lib/teleop/data/data.sqlite3` and `/etc/teleop/cameras.json`.
Explicit `data_store_path: null` still disables durable storage.
`DefaultRuntimeConfiguration` defines the generated fields. Existing files gain
only missing keys and preserve explicit values, including `false` and optional
`null`. For older files, backfill sets missing `media_enabled` to `false`,
`camera_layout` to `single` and `control_mode` to `disabled`. Missing
`camera_source`, `livekit_url` and `media_worker_path` default to `null`.
Enrollment and backfill omit `control_longitudinal_mode` and
`max_remote_speed_mps` unless already present. Teleop reads both values from
`teleop_component_conf.pb.txt`. Repeated authentication leaves the runtime file
unchanged when no fields are missing. If valid credentials are already on disk after a
lost acknowledgment, `vehicle_bootstrap` verifies `device-auth-check` and
completes `installation-complete` idempotently without re-redeeming. There is no
old configuration migration or inline runtime-authentication fallback. Retired
and unknown bootstrap fields are rejected, including `console_url` and the
removed `allow_legacy_complete_404` flag. Installation acknowledgment must
return `204`. Rotation preserves existing runtime settings while backfilling
missing defaults.
`LoadDeviceConfigJSON` resolves the reference for Apollo, authentication
diagnostics and the media worker; `ResolveDeviceConfig` rejects mixed file
responsibilities. `LoadAuthConfig` also accepts an authentication-only file for
standalone SDK diagnostics, not a mixed runtime file. Local simulation can use
authentication-only debug credentials; runtime files still need a separate
credentials reference. Split production files support root-owned `0600`, or
root-owned dedicated-group `0640` under a protected `0750` directory; atomic
root rotation preserves existing group and mode. Non-root manual enrollment
uses `--config PATH` with explicit account-owned `0600` files and `0700` paths.

Root-managed enrollment accepts `--runtime-user USER`, resolved inside the
container to an existing non-root UID and non-root primary GID. Selection is
explicit option, saved `runtime_user` in the protected bootstrap config, then
non-root `SUDO_USER` for Gateway-address commands. Direct root invocation without
a saved account must supply the option. A different saved account is rejected;
identity/data migration is a separate offline operation. The account is not a
runtime `device.json` field or part of the server enrollment payload.
The Apollo wrapper validates first, saves the account with `--configure`, prepares
data and camera paths, then enrolls. Root-managed enrollment also performs these
preparations when invoked directly. Existing runtime values and device keys are
preserved. Bootstrap config, key/state and lock remain private to root. Runtime
config, credentials and cameras are root-owned `0640` with the runtime's primary
group, under dedicated protected `0750` parents. New files and atomic replacements
use the same policy. Compatible existing root-owned `0600` runtime files are
shared without replacing their contents; unrelated groups are rejected.

The Apollo wrapper calls `vehicle_bootstrap --prepare-data-directory
--gateway-url HTTPS_URL --runtime-user USER` before enrollment. This offline
command reads the protected bootstrap/runtime files,
uses the same missing-key defaults as installation, preserves custom paths and
skips explicit null. It prepares the runtime configuration parent if absent and
the private database parent (`0700`, owned by the selected runtime account), but
does not write configuration, create
SQLite files, generate keys or start services. Existing data directories with
incorrect owners/permissions, symlinks, parent traversal and paths inside the
bootstrap state directory are rejected. Existing data ownership is never
changed. Existing database, lock, WAL and SHM files must belong to the runtime
account and primary group with mode `0600`; otherwise offline migration is
required. Only the named root-owned shared configuration/data parents are
prepared as `0750`; no recursive ownership changes are performed.
When using bootstrap directly, prepare storage explicitly. A non-root runtime
must use its own data directory and run
`vehicle_bootstrap --prepare-data-directory --config PATH` as that account
with its protected bootstrap config. Fully non-root enrollment remains supported
without the root-managed `runtime_user` field. SQLite files and tables
are created by the Apollo runtime on startup, not by enrollment. Persist the
data directory outside the container writable layer if containers are replaced.

### Camera preparation and layouts

The Apollo wrapper runs `vehicle_bootstrap --prepare-camera-config
--gateway-url HTTPS_URL --runtime-user USER`. For non-root preparation, use
`vehicle_bootstrap --prepare-camera-config --config PATH` with a protected
bootstrap config. Preparation respects custom `camera_capture_config` paths,
skips explicit `null` and preserves existing file contents. A missing file
is created as root-owned, runtime-group-readable `0640` in root-managed mode
or account-owned `0600` in non-root mode. Preparation runs offline without
opening cameras or changing runtime switches.

[DefaultCameraCaptureConfiguration](auth/bootstrap.cc) generates a `cameras`
array at the configured path (default `/etc/teleop/cameras.json`). All four
entries specify 1920×1080 capture at 20 fps and `keyframe_interval` of 20.

| Slot | `track` | `device` | Output size | `bitrate_bps` |
| ---: | --- | --- | --- | ---: |
| 0 | `camera-left` | `/dev/video0` | 854×480 | 450000 |
| 1 | `camera-center` | `/dev/video1` | 1920×1080 | 2500000 |
| 2 | `camera-right` | `/dev/video2` | 854×480 | 450000 |
| 3 | `camera-rear-center` | `/dev/video3` | 1920×1080 | 2500000 |

New installations use `camera_layout` set to `four`. The generator always
writes four entries when creating a file. For `three`, keep slots 0–2 in
order. For `single`, configure one entry in slot 0 matching `camera_track`
(default `camera0`). Check the count, track order and distinct device paths
before enabling capture on an existing installation.

### H.264 publication

With `media_enabled` set to `true`, `camera_source` set to `h264_annexb`
and a configured capture path, [the media worker](livekit/media_backend.cc)
reads the same protected camera file as Apollo. Apollo requires its built-in
camera option for physical capture. Simulation and disabled media skip the
file. A null or missing capture path lets pre-encoded integrations retain
their existing publication behavior.

Each track uses its own `output_width` and `output_height` for the encoded
source, with `bitrate_bps` and `fps` as explicit publication limits. This
avoids implicit resolution-based limits. The worker publishes pre-encoded
H.264 with simulcast disabled. Actual encoded and received rates can vary.
The four default video ceilings total 5.9 Mbps before transport overhead
and retransmissions. Existing installations keep their configured limits.

Linux AArch64 builds use the [four-camera FFI extension](livekit/livekit_ffi/README.md)
from this repository automatically. The worker registers all four H.264
ceilings before joining the room. The first video offer uses 90% of their
sum, capped at 2 Mbps for setup times up to 1.5 s. The cap falls linearly
to 300 kbps at 3.5 s. This is a one-time hint for the shared WebRTC
connection. Each track retains its own limit and congestion feedback.
Linux x86_64 builds continue to use the published SDK's startup behavior.

For Apollo development builds, run
`bash apollo.sh build_opt_gpu --config=dev modules/teleop`.
Deploy the worker together with both libraries from
`@sdk_kit//livekit:runtime_files`. Linux AArch64 uses the 1.13.0 platform headers
and the two shared libraries in `livekit/livekit_ffi/linux-aarch64`. These
target Ubuntu 20.04 (glibc 2.31) and also run on Ubuntu 22.04. Build the
worker on the target distribution. To check the library versions, paths,
checksums and SDK initialization after a local Apollo build, run

```bash
cd /apollo
bash data/sdk-kit/livekit/livekit_ffi/verify_compat.sh \
  bazel-bin/external/wheelos_sdk_kit~/livekit/vehicle_media_worker
```

After editing the camera file, restart the capture runtime and worker at a
safe maintenance point. Check stderr for `[teleop_video_publish]` with the
expected `track`, `width`, `height`, `max_bitrate_bps` and `max_fps`.
Apollo reports the encoder settings and local H.264 output separately in
`[teleop_bitrate]`.

### Per-camera feedback over IPC

The worker polls each encoded source for feedback. A v1 packet can carry
four `camera_bitrate_bps` slots in the order above. For example, this packet
updates the front and rear tracks while preserving both side rates.

```json
{
  "version": 1,
  "keyframe_requested": false,
  "camera_bitrate_bps": [0, 2200000, 0, 2100000],
  "target_bitrate_bps": 2100000,
  "framerate_fps": 20
}
```

- [EncodedIngress](livekit/encoded_video.cc) prefers the array whenever it
  contains a nonzero request. Zero slots leave the previous rates unchanged.
  IPC retries and pending updates preserve the latest nonzero request per
  camera. Reactivation resets rate state for the new session.
- The worker sends the smallest nonzero request in the packet as
  `target_bitrate_bps` for older supervisors. A legacy worker sending only
  a scalar rate causes that request to apply to every camera. Deploy matching
  worker, supervisor and capture code for independent control.
- `camera_mask` selects tracks for keyframe requests independently of bitrate.
  Apollo adjusts encoder bitrate while keeping the configured output size
  and frame rate fixed.

### Runtime compatibility and credentials

Consumers must support nullable runtime fields before enrollment backfills the
expanded configuration. Older minimal runtime files remain valid; loading a
file without `data_store_path` still disables storage until enrollment backfills
the missing field. Existing explicit null is preserved during backfill. The media
worker treats an unset camera source as disabled and requires an explicit
source when media is enabled; it never infers simulation from `null`.
`SharedTokenProvider` reloads the protected credentials file once
on OAuth `invalid_client` when vehicle/client/endpoint identities are unchanged.
Credential changes also persist a maintenance notice until authentication and
installation acknowledgment succeed; neither enrollment nor renewal restarts a
runtime.

HTTPS uses the operating system CA bundle and verifies hostnames. Publicly
trusted endpoint certificates (including proxied Cloudflare Universal SSL
certificates) avoid private CA distribution. Private deployments must provision
their verified public CA into the actual runtime environment. Cloudflare Origin
CA certificates are for the proxy-to-origin hop, not direct vehicle trust.

Before networking, bootstrap checks kernel `adjtimex` readiness (no
`TIME_ERROR`/`STA_UNSYNC`, uncertainty <=1 second), plus the epoch sanity floor;
telemetry uses the same evidence. Containers inherit host time discipline.
Chrony/NTP or PTP must discipline the system clock, not only a hardware PHC.
There is no systemd dependency; unqueryable/unsynchronized/uncertain clocks fail
closed. Trusted host/servo evidence is not independent proof of UTC.
Bootstrap then gates `/api/v1/version` on `ok`, version `1` and
`teleop-enrollment-v1`, including restarts with existing credentials.
Gateway delegates to an exact HTTPS issuer origin (persisted as `issuer`);
absent an issuer, only the exact Gateway origin is accepted. Effective ports
matter; shared suffixes such as `co.uk` or `github.io` confer no trust. This is
not protection against a fully compromised trusted Gateway.

Compatibility: original six-field credentials without `issuer` still work
only when token and Gateway have the exact same origin. Existing cross-subdomain
or cross-port credentials are intentionally rejected by runtime. To upgrade,
stop runtime at a safe maintenance point and rerun the same canonical bootstrap
with the trusted Gateway. It preserves old files/key and requests manual
same-key recovery approval without sending the old secret to that token URL;
only Gateway-delivered issuer-bound credentials passing OAuth/device checks
replace them. This also applies if saved enrollment is pending and a poll says
active: that state is not evidence of local issuer trust; bootstrap starts a
new signed same-key recovery requiring approval/maintenance drain. After the
issuer-bound credentials are verified and persisted, restart runtime manually:
adding/changing issuer is an identity change and is deliberately not hot-reloaded.
Do not guess/edit issuer or client secrets manually.
