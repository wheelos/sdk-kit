// Copyright 2026 WheelOS. All Rights Reserved.
//
// Licensed under the Apache License, Version 2.0 (the "License");
// you may not use this file except in compliance with the License.
// You may obtain a copy of the License at
//
//     http://www.apache.org/licenses/LICENSE-2.0
//
// Unless required by applicable law or agreed to in writing, software
// distributed under the License is distributed on an "AS IS" BASIS,
// WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
// See the License for the specific language governing permissions and
// limitations under the License.

#include "vehicle_edge/media_backend.h"

#include <livekit/encoded_video_source.h>
#include <livekit/livekit.h>
#include <poll.h>
#include <signal.h>
#include <sys/prctl.h>
#include <sys/socket.h>
#include <unistd.h>

#include <algorithm>
#include <chrono>
#include <cstdint>
#include <cstring>
#include <future>
#include <iostream>
#include <map>
#include <memory>
#include <set>
#include <stdexcept>
#include <string>
#include <vector>

#include "vehicle_edge/auth_client.h"
#include "vehicle_edge/corridor_packet.h"
#include "vehicle_edge/encoded_video.h"
#include "vehicle_edge/trace_reporter.h"

#ifdef WHEELOS_FOUR_CAMERA_FFI
// Require the extension at link time on platforms shipping the patched FFI.
extern "C" void wheelos_set_four_camera_bitrates_v1(
    std::uint32_t left, std::uint32_t center, std::uint32_t right,
    std::uint32_t rear);
#endif

namespace vehicle_edge {
namespace {

std::string OptionalStringField(const Json::Value &root, const char *key,
                                const std::string &fallback = "",
                                bool nullable = false) {
  if (!root.isMember(key) || (nullable && root[key].isNull())) return fallback;
  if (!root[key].isString() || root[key].asString().empty()) {
    throw std::invalid_argument(
        std::string("expected non-empty config string: ") + key);
  }
  return root[key].asString();
}

bool ValidEndpointScheme(const std::string &url, const char *s1,
                         const char *s2) {
  if (url.find(' ') != std::string::npos) return false;
  const bool first = url.rfind(s1, 0) == 0 && url.size() > std::strlen(s1);
  const bool second = url.rfind(s2, 0) == 0 && url.size() > std::strlen(s2);
  return first || second;
}

unsigned CameraNumber(const Json::Value &root, const char *name,
                      unsigned fallback, unsigned minimum, unsigned maximum) {
  if (!root.isMember(name)) return fallback;
  if (!root[name].isUInt() || root[name].asUInt() < minimum ||
      root[name].asUInt() > maximum)
    throw std::invalid_argument(std::string("invalid camera setting: ") + name);
  return root[name].asUInt();
}

std::vector<VideoPublishConfig> ParseCameraVideoPublishConfigs(
    const Json::Value &root, const std::vector<std::string> &tracks) {
  if (!root.isObject() ||
      (tracks.size() != 1 && tracks.size() != 3 && tracks.size() != 4))
    throw std::invalid_argument("invalid camera publication configuration");
  if (!root.isMember("cameras")) {
    const auto shared = ParseCameraVideoPublishConfig(root);
    return std::vector<VideoPublishConfig>(tracks.size(), shared);
  }
  if (root.isMember("devices") || !root["cameras"].isArray() ||
      root["cameras"].size() != tracks.size())
    throw std::invalid_argument(
        "camera publication entries differ from camera layout");

  const std::set<std::string> camera_fields{
      "track", "device", "width", "height", "fps", "output_width",
      "output_height", "bitrate_bps", "keyframe_interval"};
  std::set<std::string> devices;
  std::vector<VideoPublishConfig> result;
  result.reserve(tracks.size());
  for (Json::ArrayIndex i = 0; i < root["cameras"].size(); ++i) {
    const auto &entry = root["cameras"][i];
    if (!entry.isObject())
      throw std::invalid_argument(
          "camera publication entry must be an object");
    for (const auto &name : entry.getMemberNames()) {
      if (!camera_fields.count(name))
        throw std::invalid_argument("unknown camera publication setting");
    }
    if (!entry["track"].isString() ||
        entry["track"].asString() != tracks[i] ||
        !entry["device"].isString() ||
        entry["device"].asString().rfind("/dev/video", 0) != 0 ||
        !devices.insert(entry["device"].asString()).second)
      throw std::invalid_argument(
          "camera publication entry has an invalid track/device mapping");

    Json::Value merged = root;
    merged.removeMember("cameras");
    merged.removeMember("devices");
    for (const auto &name : camera_fields) {
      if (entry.isMember(name)) merged[name] = entry[name];
    }
    (void)CameraNumber(merged, "keyframe_interval", 30, 1, 120);
    result.push_back(ParseCameraVideoPublishConfig(merged));
  }
  return result;
}

std::string FetchMediaTokenFallback(const MediaWorkerConfig &config) {
  AuthenticatedClient client(config);
  const auto response =
      client.Get("/api/token/vehicle", HTTPTimeouts{3000, 5000});
  if (response.status != 200)
    throw std::runtime_error("device request rejected (HTTP " +
                             std::to_string(response.status) + ")");
  const auto json = ParseHTTPJSON(response.body);
  if (!json["token"].isString() || !ValidBearerToken(json["token"].asString()))
    throw std::runtime_error("invalid media token response");
  return json["token"].asString();
}

}  // namespace

VideoPublishConfig ParseCameraVideoPublishConfig(const Json::Value &root) {
  if (!root.isObject())
    throw std::invalid_argument(
        "camera capture configuration must be an object");
  if (root.isMember("cameras")) {
    if (!root["cameras"].isArray() || root["cameras"].empty() ||
        !root["cameras"][0].isObject())
      throw std::invalid_argument("camera entries must be a non-empty array");
    Json::Value first = root["cameras"][0];
    for (const auto *field : {"width", "height", "fps", "output_width",
                              "output_height", "bitrate_bps"}) {
      if (!first.isMember(field) && root.isMember(field))
        first[field] = root[field];
    }
    return ParseCameraVideoPublishConfig(first);
  }
  // Match the capture pipeline's defaults and bounds. Publish its encoded
  // output dimensions, not the sensor's input dimensions.
  const auto input_width = CameraNumber(root, "width", 1920, 16, 4096);
  const auto input_height = CameraNumber(root, "height", 1080, 16, 4096);
  VideoPublishConfig config;
  config.width =
      CameraNumber(root, "output_width", config.width, 16, input_width);
  config.height =
      CameraNumber(root, "output_height", config.height, 16, input_height);
  config.fps = CameraNumber(root, "fps", config.fps, 1, 60);
  config.bitrate_bps =
      CameraNumber(root, "bitrate_bps", config.bitrate_bps, 64000, 10000000);
  if (((input_width | input_height | config.width | config.height) & 1u) ||
      config.width > input_width || config.height > input_height)
    throw std::invalid_argument(
        "camera dimensions must be even and output must fit input");
  return config;
}

MediaWorkerConfig ParseMediaWorkerConfig(const Json::Value &root) {
  MediaWorkerConfig config;
  static_cast<AuthConfig &>(config) = ParseAuthConfig(root);
  config.livekit_url = OptionalStringField(root, "livekit_url", "", true);
  if (root.isMember("media_enabled")) {
    if (!root["media_enabled"].isBool()) {
      throw std::invalid_argument("media_enabled must be a boolean");
    }
    config.media_enabled = root["media_enabled"].asBool();
  }
  config.camera_source =
      OptionalStringField(root, "camera_source", "disabled", true);
  config.camera_layout = OptionalStringField(root, "camera_layout", "single");
  config.camera_track = OptionalStringField(root, "camera_track", "camera0");
  config.camera_capture_config =
      OptionalStringField(root, "camera_capture_config", "", true);
  if (!config.camera_capture_config.empty() &&
      (config.camera_capture_config.front() != '/' ||
       config.camera_capture_config.size() > 4096 ||
       config.camera_capture_config.find_first_of("\r\n\t") !=
           std::string::npos))
    throw std::invalid_argument(
        "camera_capture_config requires an absolute path without control "
        "characters");
  config.control_mode = OptionalStringField(root, "control_mode", "disabled");
  if (config.camera_source != "disabled" &&
      config.camera_source != "simulation" &&
      config.camera_source != "h264_annexb") {
    throw std::invalid_argument("invalid camera_source");
  }
  if (config.camera_layout != "single" && config.camera_layout != "three" &&
      config.camera_layout != "four") {
    throw std::invalid_argument("invalid camera_layout");
  }
  if (!ValidIdentifier(config.camera_track)) {
    throw std::invalid_argument("invalid camera_track");
  }
  if (config.control_mode != "disabled" && config.control_mode != "cyber") {
    throw std::invalid_argument(
        "set control_mode=disabled or cyber; simulation control was retired");
  }
  if (config.IsLocalSimDebug() && config.control_mode == "cyber") {
    throw std::invalid_argument("local_sim_debug forbids cyber control_mode");
  }
  if (config.media_enabled) {
    if (config.camera_source == "disabled" ||
        !ValidEndpointScheme(config.livekit_url, "ws://", "wss://")) {
      throw std::invalid_argument(
          "media requires livekit_url and active camera_source");
    }
    const auto endpoint = config.livekit_url.rfind("wss://", 0) == 0
                              ? "https://" + config.livekit_url.substr(6)
                              : (config.livekit_url.rfind("ws://", 0) == 0
                                     ? "http://" + config.livekit_url.substr(5)
                                     : "");
    if (config.IsLocalSimDebug() && !LoopbackURL(endpoint)) {
      throw std::invalid_argument(
          "local_sim_debug requires loopback livekit_url");
    }
  }
  return config;
}

MediaWorkerConfig LoadMediaWorkerConfig(const std::string &path) {
  auto config = ParseMediaWorkerConfig(LoadDeviceConfigJSON(path));
  if (config.media_enabled && config.camera_source == "h264_annexb" &&
      !config.camera_capture_config.empty()) {
    const auto camera_config = LoadProtectedJSON(config.camera_capture_config);
    const std::vector<std::string> tracks =
        config.camera_layout == "four"
            ? std::vector<std::string>{"camera-left", "camera-center",
                                       "camera-right", "camera-rear-center"}
            : (config.camera_layout == "three"
                   ? std::vector<std::string>{"camera-left", "camera-center",
                                              "camera-right"}
                   : std::vector<std::string>{config.camera_track});
    config.camera_video_publish =
        ParseCameraVideoPublishConfigs(camera_config, tracks);
    if (!config.camera_video_publish.empty())
      config.video_publish = config.camera_video_publish.front();
  }
  return config;
}

}  // namespace vehicle_edge

namespace {

std::string EncodeJSON(const Json::Value &value) {
  Json::StreamWriterBuilder builder;
  builder["indentation"] = "";
  builder["useSpecialFloats"] = false;
  return Json::writeString(builder, value);
}

std::optional<std::string> EncodeRTCState(const Json::Value &snapshot,
                                          const Json::Value &sources) {
  Json::Value packet;
  packet["type"] = "vehicle.state";
  packet["schema_version"] = 2;
  packet["telemetry"] = snapshot;
  packet["sources"] = sources;
  auto encoded = EncodeJSON(packet);
  if (encoded.size() > 12000) {
    Json::Value minimal_sources(Json::objectValue);
    if (sources.isObject() && sources.isMember("vehicle_status")) {
      minimal_sources["vehicle_status"] = sources["vehicle_status"];
    }
    packet["sources"] =
        minimal_sources.empty() ? Json::Value() : minimal_sources;
    packet["sources_omitted"] = true;
    encoded = EncodeJSON(packet);
    if (encoded.size() > 12000 && !minimal_sources.empty()) {
      packet["sources"] = Json::Value();
      encoded = EncodeJSON(packet);
    }
  }
  if (encoded.size() > 12000) return std::nullopt;
  return encoded;
}

volatile sig_atomic_t stopping = 0;
void Stop(int) { stopping = 1; }

struct SDKLifetime {
  SDKLifetime() { livekit::initialize(livekit::LogLevel::Off); }
  ~SDKLifetime() { livekit::shutdown(); }
};

struct ControlDelegate : livekit::RoomDelegate {
  bool enabled = false;
  std::atomic<bool> failed{false};
  const std::string vehicle;
  explicit ControlDelegate(const vehicle_edge::MediaWorkerConfig& config)
      : enabled(config.control_mode == "cyber"), vehicle(config.vehicle_id) {}
  void onUserPacketReceived(
      livekit::Room &, const livekit::UserDataPacketEvent &event) override {
    if (!enabled || event.topic != "vehicle.control.v2" ||
        (event.kind != livekit::DataPacketKind::Reliable &&
         event.kind != livekit::DataPacketKind::Lossy) ||
        !event.participant)
      return;
    if (event.data.size() > 2048) return;
    Json::Value packet;
    packet["sender"] = event.participant->identity();
    packet["body"] = std::string(event.data.begin(), event.data.end());
    packet["received_ns"] =
        Json::Int64(std::chrono::duration_cast<std::chrono::nanoseconds>(
                        std::chrono::steady_clock::now().time_since_epoch())
                        .count());
    const auto body = EncodeJSON(packet);
    if (body.size() > 4096 ||
        send(3, body.data(), body.size(), MSG_DONTWAIT | MSG_NOSIGNAL) !=
            static_cast<ssize_t>(body.size()))
      failed = true;
    if (vehicle_edge::TraceReporter::Active()) {
      try {
        const auto wire =
            vehicle_edge::ParseHTTPJSON(packet["body"].asString());
        if (!wire["session_id"].isString() || !wire["sequence"].isInt64() ||
            event.participant->identity() !=
                "control-" + wire["session_id"].asString())
          return;
        Json::Value receipt;
        for (const auto* key :
             {"session_id", "revision", "receiver_instance_id"})
          receipt[key] = wire[key];
        vehicle_edge::TraceReporter::Control(
            vehicle, "command.received", receipt,
            packet["received_ns"].asInt64() / 1000000.0,
            wire["sequence"].asInt64());
      } catch (...) {
        // The supervisor independently validates the complete command.
      }
    }
  }
};

struct Update {
  std::string vehicle_id;
  Json::Value snapshot;
  Json::Value sources;
  Json::Value control_feedback;
  Json::Value corridors;
  vehicle_edge::SteadyTime deadline{};
  Json::UInt64 generation = 0;
  bool video_required = true;
  std::string media_token;
};

bool Authorized(const Update &update) {
  return !stopping && update.generation != 0 &&
         std::chrono::steady_clock::now() < update.deadline;
}

bool Receive(Update *update, bool wait, bool watch_video = false,
             int timeout_ms = 20) {
  pollfd descriptors[2]{
      {3, POLLIN, 0},
      {4, static_cast<short>(watch_video ? POLLIN : 0), 0},
  };
  const nfds_t descriptor_count = watch_video ? 2 : 1;
  if (poll(descriptors, descriptor_count, wait ? timeout_ms : 0) <= 0 ||
      !(descriptors[0].revents & (POLLIN | POLLHUP | POLLERR)))
    return false;
  char buffer[65537];
  const auto size = recv(3, buffer, sizeof(buffer), MSG_DONTWAIT);
  if (size == 0) {
    stopping = 1;
    return false;
  }
  if (size <= 0 || size > 65536)
    throw std::runtime_error("media supervisor disconnected");
  Json::CharReaderBuilder builder;
  builder["rejectDupKeys"] = true;
  builder["failIfExtra"] = true;
  std::unique_ptr<Json::CharReader> reader(builder.newCharReader());
  Json::Value value;
  std::string errors;
  if (!reader->parse(buffer, buffer + size, &value, &errors) ||
      !value["generation"].isUInt64() || value["generation"].asUInt64() == 0 ||
      !value["deadline_ns"].isInt64() || !value["snapshot"].isObject() ||
      (value.isMember("video_required") && !value["video_required"].isBool()) ||
      (value.isMember("media_token") &&
       (!value["media_token"].isString() ||
        !vehicle_edge::ValidBearerToken(value["media_token"].asString()))))
    throw std::runtime_error("invalid supervisor message");
  if (value["snapshot"]["vehicle_id"] != update->vehicle_id)
    throw std::runtime_error("supervisor vehicle identity mismatch");
  const auto deadline = vehicle_edge::SteadyTime(
      std::chrono::nanoseconds(value["deadline_ns"].asInt64()));
  if (deadline > std::chrono::steady_clock::now() + std::chrono::seconds(5) ||
      (update->generation != 0 &&
       value["generation"].asUInt64() != update->generation))
    throw std::runtime_error("invalid supervisor authorization");
  update->deadline = deadline;
  update->generation = value["generation"].asUInt64();
  update->video_required =
      !value.isMember("video_required") || value["video_required"].asBool();
  if (value.isMember("media_token"))
    update->media_token = value["media_token"].asString();
  update->snapshot = value["snapshot"];
  update->sources = value["sources"];
  update->control_feedback = value["control_feedback"];
  update->corridors = value["corridors"];
  return true;
}

void Drain(Update *update) {
  while (Receive(update, false, false)) {
  }
}

// The generated-camera bench writes the Gateway clock into the displayed
// pixels.
struct BenchClockSample {
  std::uint32_t epoch = 0;
  std::int64_t elapsed_ms = 0;
  vehicle_edge::SteadyTime received{};
};

BenchClockSample SampleBenchClock(vehicle_edge::AuthenticatedClient &client,
                                  const std::string &vehicle_id) {
  try {
    auto response =
        client.Get("/api/vehicles/" + vehicle_id + "/control/bench-clock",
                   vehicle_edge::HTTPTimeouts{500, 1000});
    const auto received = std::chrono::steady_clock::now();
    if (response.status == 200) {
      const auto body = vehicle_edge::ParseHTTPJSON(response.body);
      if (body["epoch"].isUInt() && body["elapsed_ms"].isUInt64() &&
          body["elapsed_ms"].asUInt64() < (1ULL << 40))
        return {body["epoch"].asUInt(), body["elapsed_ms"].asInt64(), received};
    }
  } catch (const std::exception &) {
    // Camera observation continues if the authenticated clock is unavailable.
  }
  return {};
}

std::optional<std::array<std::uint8_t, 12>> CaptureStamp(
    int view, const BenchClockSample &sample, vehicle_edge::SteadyTime captured) {
  if (captured < sample.received) return std::nullopt;
  const auto delta = std::chrono::duration_cast<std::chrono::milliseconds>(
                         captured - sample.received)
                         .count();
  if (!sample.epoch || delta < 0 || delta > 15000 || view < 0 || view > 3) return std::nullopt;
  // Sampling at HTTP receipt yields a lower bound. Allow 1000 ppm oscillator
  // drift.
  const auto stamp = sample.elapsed_ms + delta - (delta / 1000 + 1);
  if (stamp < 0 || stamp >= (1LL << 40)) return std::nullopt;
  std::array<std::uint8_t, 12> bytes{};
  bytes[0] = 0xb0 + view;
  for (int i = 0; i < 4; ++i) bytes[1 + i] = sample.epoch >> (24 - 8 * i);
  for (int i = 0; i < 5; ++i) bytes[5 + i] = stamp >> (32 - 8 * i);
  unsigned crc = 0xffff;
  for (int i = 0; i < 10; ++i) {
    crc ^= bytes[i] << 8;
    for (int bit = 0; bit < 8; ++bit)
      crc = ((crc << 1) ^ ((crc & 0x8000) ? 0x1021 : 0)) & 0xffff;
  }
  bytes[10] = crc >> 8;
  bytes[11] = crc;
  return bytes;
}

void StampGeneratedFrame(std::uint8_t *pixels, int width, int view,
                         const BenchClockSample &sample,
                         vehicle_edge::SteadyTime generated) {
  const auto stamp = CaptureStamp(view, sample, generated);
  if (!stamp) return;
  const auto &bytes = *stamp;
  for (int bit = 0; bit < 96; ++bit) {
    const auto value = bytes[bit / 8] & (0x80 >> (bit % 8)) ? 240 : 16;
    for (int y = 0; y < 16; ++y)
      for (int x = bit * 6; x < (bit + 1) * 6; ++x)
        std::fill_n(pixels + (y * width + x) * 4, 3, value);
  }
}

constexpr int generated_width = 640;
constexpr int generated_height = 480;
constexpr int generated_stride = generated_width + 80;

// Store one extra stripe period so each frame is a shifted row copy.
std::vector<std::uint8_t> StripePattern(int view) {
  constexpr int stride = generated_stride;
  constexpr int height = generated_height;
  std::vector<std::uint8_t> pixels(stride * height * 4);
  for (int y = 0; y < height; ++y) {
    for (int x = 0; x < stride; ++x) {
      const auto offset = (y * stride + x) * 4;
      const bool stripe = x % 80 < 40;
      pixels[offset] = stripe ? 220 : 30;
      pixels[offset + 1] = static_cast<std::uint8_t>(y * 255 / height);
      pixels[offset + 2] = stripe ? 30 : 220;
      if (view >= 0) {
        // Left/center/right have red/green/blue dominant synthetic patterns.
        pixels[offset] = 20;
        pixels[offset + 1] = 20;
        pixels[offset + 2] = 20;
        pixels[offset + view] = stripe ? 220 : 80;
        pixels[offset + (view + 1) % 3] =
            static_cast<std::uint8_t>(y * 50 / height);
      }
      pixels[offset + 3] = 255;
    }
  }
  return pixels;
}

void SimulationFrame(const std::string& vehicle, livekit::VideoSource* source,
                     std::uint64_t sequence, int view,
                     const std::vector<std::uint8_t>& pattern,
                     const BenchClockSample& sample) {
  constexpr int width = generated_width;
  constexpr int height = generated_height;
  const auto generated = std::chrono::steady_clock::now();
  auto frame = livekit::VideoFrame::create(width, height,
                                           livekit::VideoBufferType::RGBA);
  auto *pixels = frame.data();
  const int shift = sequence % 80;
  for (int y = 0; y < height; ++y) {
    std::memcpy(pixels + y * width * 4,
                pattern.data() + (y * generated_stride + shift) * 4, width * 4);
  }
  StampGeneratedFrame(pixels, width, view, sample, generated);
  if (vehicle_edge::TraceReporter::Active()) {
    const char* camera = view < 0    ? "front"
                         : view == 0 ? "left"
                         : view == 1 ? "center"
                         : view == 2 ? "right"
                                     : "rear-center";
    const auto us = std::chrono::duration_cast<std::chrono::microseconds>(
                        generated.time_since_epoch())
                        .count();
    livekit::VideoCaptureOptions opts;
    opts.metadata.emplace();
    opts.metadata->user_timestamp_us = us;
    vehicle_edge::TraceReporter::Frame(vehicle, "frame.capture", camera, us, us,
                                       "vehicle_monotonic");
    source->captureFrame(frame, opts);
    vehicle_edge::TraceReporter::Frame(vehicle, "frame.published", camera, us,
                                       us, "vehicle_monotonic");
  } else {
    source->captureFrame(frame);
  }
}

}  // namespace

int vehicle_edge::RunMediaBackend(const MediaWorkerConfig &config) {
  const auto parent = getppid();
  if (parent <= 1 || prctl(PR_SET_PDEATHSIG, SIGKILL) != 0 ||
      getppid() != parent)
    throw std::runtime_error("media supervisor unavailable");
  stopping = 0;
  signal(SIGTERM, Stop);
  signal(SIGINT, Stop);
  const bool encoded = config.camera_source == "h264_annexb";
  const bool multi_camera = config.camera_layout != "single";
  const bool three = config.camera_layout == "three";
  const bool four = config.camera_layout == "four";
  const bool stamp_camera = encoded && multi_camera &&
                            !config.camera_capture_config.empty();
  if (!config.media_enabled ||
      (!encoded && config.camera_source != "simulation"))
    throw std::runtime_error("media is not explicitly enabled");
  Update update;
  update.vehicle_id = config.vehicle_id;
  while (!stopping && !Receive(&update, true, false)) {
  }
  if (!Authorized(update)) return 0;
  std::string token = update.media_token;
  if (token.empty()) {
    token = FetchMediaTokenFallback(config);
  }
  Drain(&update);
  if (!Authorized(update)) return 0;
#ifdef WHEELOS_FOUR_CAMERA_FFI
  // One room per worker. Plan all four tracks before even the first offer.
  const auto &cameras = config.camera_video_publish;
  if (encoded && four && cameras.size() == 4) {
    wheelos_set_four_camera_bitrates_v1(
        cameras[0].bitrate_bps, cameras[1].bitrate_bps,
        cameras[2].bitrate_bps, cameras[3].bitrate_bps);
  }
#endif
  // SDK diagnostics are suppressed: upstream transport errors may contain URLs.
  SDKLifetime sdk;
  vehicle_edge::TraceReporter trace(config, "sdk");
  {
    ControlDelegate control(config);
    livekit::Room room;
    room.setDelegate(&control);
    livekit::RoomOptions options;
    options.auto_subscribe = false;
    options.join_retries = 0;
    if (!room.connect(config.livekit_url, token, options))
      throw std::runtime_error("RTC connection failed");
    Drain(&update);
    if (!Authorized(update)) {
      room.disconnect();
      return 0;
    }
    const auto participant = room.localParticipant().lock();
    if (!participant) throw std::runtime_error("RTC participant unavailable");
    const bool publish_video = update.video_required;
    std::vector<std::shared_ptr<livekit::EncodedVideoSource>> encoded_sources;
    std::vector<std::shared_ptr<livekit::VideoSource>> sources;
    std::vector<std::shared_ptr<livekit::LocalVideoTrack>> tracks;
    const std::vector<std::string> names =
        !publish_video
            ? std::vector<std::string>{}
            : (four ? std::vector<std::string>{"camera-left", "camera-center",
                                               "camera-right",
                                               "camera-rear-center"}
                     : (three ? std::vector<std::string>{"camera-left",
                                                        "camera-center",
                                                        "camera-right"}
                     : std::vector<std::string>{config.camera_track}));
    std::vector<std::vector<std::uint8_t>> patterns;
    std::map<std::string, std::uint64_t> corridor_sequence;
    std::string corridor_stream;
    for (std::size_t i = 0; i < names.size(); ++i) {
      const auto &name = names[i];
      const VideoPublishConfig *video = nullptr;
      if (i < config.camera_video_publish.size())
        video = &config.camera_video_publish[i];
      else if (config.video_publish)
        video = &*config.video_publish;
      std::shared_ptr<livekit::VideoSource> source;
      if (encoded) {
        auto encoded_source = std::make_shared<livekit::EncodedVideoSource>(
            livekit::VideoCodec::H264,
            video ? video->width : 640, video ? video->height : 480);
        encoded_sources.push_back(encoded_source);
        source = std::move(encoded_source);
      } else {
        source = std::make_shared<livekit::VideoSource>(640, 480);
      }
      std::shared_ptr<livekit::LocalVideoTrack> track;
      if (encoded) {
        track = livekit::LocalVideoTrack::createLocalVideoTrack(name, source);
        livekit::TrackPublishOptions publish_options;
        publish_options.source = livekit::TrackSource::SOURCE_CAMERA;
        publish_options.video_encoder =
            livekit::VideoEncoderBackend::PreEncoded;
        publish_options.video_codec = livekit::VideoCodec::H264;
        publish_options.simulcast = false;
        if (video) {
          publish_options.video_encoding = livekit::VideoEncodingOptions{
              video->bitrate_bps, static_cast<double>(video->fps)};
        }
        publish_options.frame_metadata_features.emplace();
        publish_options.frame_metadata_features->user_timestamp = true;
        publish_options.frame_metadata_features->user_data = stamp_camera;
        participant->publishTrack(track, publish_options);
        if (video) {
          std::cerr << "[teleop_video_publish] track=" << name
                    << " width=" << video->width
                    << " height=" << video->height
                    << " max_bitrate_bps=" << video->bitrate_bps
                    << " max_fps=" << video->fps << "\n";
        }
      } else {
        track = livekit::LocalVideoTrack::createLocalVideoTrack(name, source);
        livekit::TrackPublishOptions options;
        options.source = livekit::TrackSource::SOURCE_CAMERA;
        options.simulcast = false;
        options.video_encoding = livekit::VideoEncodingOptions{1500000, 30.0};
        options.frame_metadata_features.emplace();
        options.frame_metadata_features->user_timestamp = true;
        participant->publishTrack(track, options);
        patterns.push_back(
            StripePattern(multi_camera ? static_cast<int>(patterns.size()) : -1));
      }
      if (!track) throw std::runtime_error("RTC video publication failed");
      sources.push_back(std::move(source));
      tracks.push_back(std::move(track));
      Drain(&update);
      if (!Authorized(update)) {
        room.disconnect();
        return 0;
      }
    }
    if (send(3, "A", 1, MSG_NOSIGNAL | MSG_DONTWAIT) != 1)
      throw std::runtime_error("media supervisor unavailable");
    std::uint64_t sequence = 0;
    auto next_frame = vehicle_edge::SteadyTime{};
    constexpr auto frame_period = std::chrono::nanoseconds(1000000000 / 30);
    auto next_clock = vehicle_edge::SteadyTime{};
    std::unique_ptr<AuthenticatedClient> clock_client;
    std::future<BenchClockSample> clock_request;
    BenchClockSample clock_sample;
    BenchClockSample previous_clock;
    if (publish_video && multi_camera && (!encoded || stamp_camera))
      clock_client = std::make_unique<AuthenticatedClient>(config);
    auto next_state = vehicle_edge::SteadyTime{};
    auto next_control = vehicle_edge::SteadyTime{};
    std::array<bool, vehicle_edge::kMaxCameraStreams> waiting_keyframe{};
    waiting_keyframe.fill(true);
    std::array<std::int64_t, vehicle_edge::kMaxCameraStreams> last_pts{};
    std::array<std::int64_t, vehicle_edge::kMaxCameraStreams> base_pts{};
    std::array<std::int64_t, vehicle_edge::kMaxCameraStreams> base_time{};
    std::array<std::int64_t, vehicle_edge::kMaxCameraStreams> last_output_time{};
    std::string last_control_feedback;
    vehicle_edge::VideoFeedback feedback;
    feedback.keyframe_requested = publish_video && encoded;
    bool was_reconnecting = false;
    auto reconnecting_since = vehicle_edge::SteadyTime{};
    constexpr auto kMaxWorkerReconnectWait = std::chrono::seconds(5);
    while (Authorized(update)) {
      const auto conn_state = room.connectionState();
      if (conn_state == livekit::ConnectionState::Disconnected)
        throw std::runtime_error("RTC disconnected");
      Drain(&update);
      if (!Authorized(update)) break;
      const auto now = std::chrono::steady_clock::now();
      if (control.failed) throw std::runtime_error("control IPC unavailable");
      if (conn_state == livekit::ConnectionState::Reconnecting) {
        if (!was_reconnecting) {
          was_reconnecting = true;
          reconnecting_since = now;
          for (std::size_t cam = 0; cam < waiting_keyframe.size(); ++cam) {
            waiting_keyframe[cam] = true;
            base_pts[cam] = 0;
          }
        } else if (now - reconnecting_since > kMaxWorkerReconnectWait) {
          throw std::runtime_error("RTC reconnect timed out");
        }
        if (publish_video && encoded) {
          for (int count = 0;
               count < static_cast<int>(vehicle_edge::kMaxCameraStreams * 4) &&
               Authorized(update);
               ++count) {
            if (!vehicle_edge::ReceiveEncodedFrame(4)) break;
          }
        }
        Receive(&update, true, publish_video && encoded);
        continue;
      }
      if (was_reconnecting) {
        was_reconnecting = false;
        if (publish_video && encoded) {
          feedback.keyframe_requested = true;
          feedback.camera_mask = (1u << encoded_sources.size()) - 1u;
        }
      }
      if (control.enabled && update.control_feedback.isObject()) {
        const auto body = EncodeJSON(update.control_feedback);
        if (now >= next_control || body != last_control_feedback) {
          participant->publishData(
              std::vector<std::uint8_t>(body.begin(), body.end()), true, {},
              "vehicle.control.feedback.v2");
          if (TraceReporter::Active())
            TraceReporter::Control(config.vehicle_id, "feedback.sent",
                                   update.control_feedback);
          last_control_feedback = body;
          next_control = now + std::chrono::milliseconds(50);
        }
      }
      if (clock_request.valid() &&
          clock_request.wait_for(std::chrono::seconds(0)) ==
              std::future_status::ready) {
        previous_clock = clock_sample;
        clock_sample = clock_request.get();
      }
      if (clock_client && !clock_request.valid() && now >= next_clock) {
        clock_request =
            std::async(std::launch::async, SampleBenchClock,
                       std::ref(*clock_client), config.vehicle_id);
        next_clock = now + std::chrono::seconds(8);
      }
      if (publish_video && encoded) {
        for (std::size_t cam = 0; cam < encoded_sources.size(); ++cam) {
          const auto requested = encoded_sources[cam]->takeFeedback();
          if (requested.keyframe_requested) {
            feedback.keyframe_requested = true;
            feedback.camera_mask |= (1u << cam);
          }
          if (requested.rate_control &&
              requested.rate_control->target_bitrate_bps > 0) {
            // Keep the latest pending request for each track across IPC retries.
            feedback.camera_bitrate_bps[cam] =
                requested.rate_control->target_bitrate_bps;
            feedback.framerate_fps = requested.rate_control->framerate_fps;
          }
        }
        if (feedback.keyframe_requested || feedback.HasCameraBitrates()) {
          if (vehicle_edge::SendVideoFeedback(4, feedback)) feedback = {};
        }
        // Bound work per supervisor iteration, even if a producer floods IPC.
        for (int count = 0;
             count < static_cast<int>(vehicle_edge::kMaxCameraStreams * 4) &&
             Authorized(update);
             ++count) {
          auto frame = vehicle_edge::ReceiveEncodedFrame(4);
          if (!frame) break;
          if (frame->camera_index >= encoded_sources.size()) {
            feedback.keyframe_requested = true;
            continue;
          }
          const auto cam = frame->camera_index;
          if (frame->timestamp_us <= last_pts[cam]) {
            waiting_keyframe[cam] = true;
            base_pts[cam] = 0;
            feedback.keyframe_requested = true;
            feedback.camera_mask |= (1u << cam);
            last_pts[cam] = frame->timestamp_us;
            continue;
          }
          if (frame->discontinuity) {
            waiting_keyframe[cam] = true;
            base_pts[cam] = 0;
            if (!frame->keyframe) {
              feedback.keyframe_requested = true;
              feedback.camera_mask |= (1u << cam);
              last_pts[cam] = frame->timestamp_us;
              continue;
            }
          }
          last_pts[cam] = frame->timestamp_us;
          if (waiting_keyframe[cam] && !frame->keyframe) {
            feedback.keyframe_requested = true;
            feedback.camera_mask |= (1u << cam);
            continue;
          }
          bool resync_base = waiting_keyframe[cam];
          waiting_keyframe[cam] = false;
          const auto clock_us =
              std::chrono::duration_cast<std::chrono::microseconds>(
                  now.time_since_epoch())
                  .count();
          if (!base_pts[cam] || resync_base) {
            base_pts[cam] = frame->timestamp_us;
            base_time[cam] = std::max(clock_us, last_output_time[cam] + 1);
          }
          auto elapsed_us = frame->timestamp_us - base_pts[cam];
          if (elapsed_us > clock_us - base_time[cam] + 500000 ||
              clock_us - base_time[cam] - elapsed_us > 500000) {
            // Self-heal single-camera PTS drift or >500ms hardware stall
            // without tearing down sibling cameras or the DataChannel control
            // worker.
            if (frame->keyframe) {
              base_pts[cam] = frame->timestamp_us;
              base_time[cam] = std::max(clock_us, last_output_time[cam] + 1);
              elapsed_us = 0;
            } else {
              waiting_keyframe[cam] = true;
              base_pts[cam] = 0;
              feedback.keyframe_requested = true;
              feedback.camera_mask |= (1u << cam);
              continue;
            }
          }
          livekit::EncodedVideoSource::Frame input_frame;
          input_frame.is_keyframe = frame->keyframe;
          input_frame.width = frame->width;
          input_frame.height = frame->height;
          input_frame.timestamp_us = base_time[cam] + elapsed_us;
          last_output_time[cam] = input_frame.timestamp_us;
          if (frame->capture_time_us > 0) {
            input_frame.metadata.emplace();
            input_frame.metadata->user_timestamp_us =
                static_cast<std::uint64_t>(frame->capture_time_us);
          }
          if (stamp_camera && frame->capture_monotonic_us > 0 &&
              frame->capture_monotonic_us <= clock_us) {
            const vehicle_edge::SteadyTime captured{
                std::chrono::microseconds(frame->capture_monotonic_us)};
            const auto &clock = captured < clock_sample.received &&
                                        previous_clock.epoch == clock_sample.epoch
                                    ? previous_clock : clock_sample;
            if (const auto stamp = CaptureStamp(cam, clock, captured)) {
              if (!input_frame.metadata) input_frame.metadata.emplace();
              input_frame.metadata->user_data.emplace(stamp->begin(), stamp->end());
            }
          }
          input_frame.data = std::move(frame->data);
          if (encoded_sources[cam]->captureFrame(input_frame)) {
            if (TraceReporter::Active()) {
              const char *camera = !multi_camera
                                       ? "front"
                                       : cam == 0   ? "left"
                                       : cam == 1   ? "center"
                                       : cam == 2   ? "right"
                                       : "rear-center";
              TraceReporter::Frame(config.vehicle_id, "frame.published", camera,
                                   frame->capture_time_us,
                                   frame->capture_monotonic_us);
            }
          } else {
            waiting_keyframe[cam] = true;
            feedback.keyframe_requested = true;
            feedback.camera_mask |= (1u << cam);
          }
        }
      } else if (publish_video && now >= next_frame) {
        ++sequence;
        for (std::size_t view = 0; view < sources.size(); ++view) {
          Drain(&update);
          if (!Authorized(update)) break;
          SimulationFrame(config.vehicle_id, sources[view].get(), sequence,
                          multi_camera ? static_cast<int>(view) : -1,
                          patterns[view],
                          clock_sample);
        }
        if (next_frame == vehicle_edge::SteadyTime{}) next_frame = now;
        const auto elapsed = std::chrono::steady_clock::now() - next_frame;
        next_frame += frame_period * (elapsed / frame_period + 1);
      }
      if (!Authorized(update)) break;
      if (publish_video && update.video_required && update.corridors.isArray() &&
          update.corridors.size() <= names.size() &&
          update.snapshot["stream_id"].isString()) {
        const auto stream = update.snapshot["stream_id"].asString();
        if (stream != corridor_stream) {
          corridor_sequence.clear();
          corridor_stream = stream;
        }
        const auto now_ns =
            std::chrono::duration_cast<std::chrono::nanoseconds>(
                std::chrono::steady_clock::now().time_since_epoch())
                .count();
        for (const auto &envelope : update.corridors) {
          vehicle_edge::CorridorPacket packet;
          if (!vehicle_edge::ParseCorridorPacket(
                  envelope, config.vehicle_id,
                  stream, now_ns, &packet) ||
              std::find(names.begin(), names.end(), packet.track) == names.end() ||
              packet.sequence <= corridor_sequence[packet.track]) {
            continue;
          }
          corridor_sequence[packet.track] = packet.sequence;
          const auto deadline = vehicle_edge::SteadyTime(
              std::chrono::nanoseconds(envelope["deadline_ns"].asInt64()));
          for (const auto &payload : packet.payloads) {
            if (!Authorized(update) ||
                std::chrono::steady_clock::now() >= deadline)
              break;
            participant->publishData(
                std::vector<std::uint8_t>(payload.begin(), payload.end()),
                false, {}, "vehicle.corridor.v1");
          }
        }
      }
      if (now >= next_state) {
        const auto data = EncodeRTCState(update.snapshot, update.sources);
        if (data)
          participant->publishData(
              std::vector<std::uint8_t>(data->begin(), data->end()), true, {},
              "vehicle.state");
        next_state = now + std::chrono::milliseconds(200);
      }
      const int wait_ms =
          publish_video && !encoded
              ? std::clamp<int>(
                    std::chrono::ceil<std::chrono::milliseconds>(
                        next_frame - std::chrono::steady_clock::now())
                        .count(),
                    0, 20)
              : 20;
      Receive(&update, true, publish_video && encoded, wait_ms);
    }
    for (const auto &track : tracks) participant->unpublishTrack(track->sid());
    tracks.clear();
    sources.clear();
    encoded_sources.clear();
    room.disconnect();
  }
  return 0;
}
