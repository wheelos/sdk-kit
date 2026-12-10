#include "vehicle_edge/trace_reporter.h"

#include <fstream>
#include <map>
#include <set>

namespace vehicle_edge {
namespace {
std::mutex queue_lock;
TraceReporter* current = nullptr;
std::atomic<bool> active{false};
}  // namespace

double TraceReporter::Now() {
  return std::chrono::duration<double, std::milli>(
             std::chrono::steady_clock::now().time_since_epoch())
      .count();
}
bool TraceReporter::Active() noexcept {
  return active.load(std::memory_order_relaxed);
}
TraceReporter::TraceReporter(const AuthConfig& cfg,
                             const std::string& component,
                             std::shared_ptr<SharedTokenProvider> provider)
    : vehicle_(cfg.vehicle_id), component_(component) {
  std::lock_guard<std::mutex> guard(queue_lock);
  if (current || cfg.gateway_url.empty()) return;
  worker_ = std::thread([this, cfg, provider] {
    try {
      Run(cfg, provider);
    } catch (...) {
      active = false;
    }
  });
  current = this;
}
TraceReporter::~TraceReporter() {
  stop_ = true;
  wake_.notify_all();
  if (worker_.joinable()) worker_.join();
  std::lock_guard<std::mutex> guard(queue_lock);
  if (current == this) {
    active = false;
    current = nullptr;
  }
}
namespace {
std::atomic<uint64_t> contended{0};
}
void TraceReporter::Offer(const std::string& vehicle, Json::Value event) {
  std::unique_lock<std::mutex> guard(queue_lock, std::try_to_lock);
  if (!guard) {
    ++contended;
    return;
  }
  if (!current || current->vehicle_ != vehicle || !active) return;
  if (current->queue_.size() == 512) {
    ++current->drops_;
    return;
  }
  current->queue_.push_back(std::move(event));
}
void TraceReporter::Frame(const std::string& vehicle, const char* stage,
                          const char* camera, int64_t stamp, int64_t captured,
                          const char* source_clock) {
  if (!Active()) return;
  Json::Value e;
  e["stage"] = stage;
  e["local_ms"] = Now();
  e["camera"] = camera;
  if (stamp > 0) {
    e["source_stamp_us"] = Json::Int64(stamp);
    e["source_clock"] = source_clock;
  }
  if (captured > 0) {
    e["capture_ms"] = captured / 1000.;
    e["capture_clock"] = "vehicle_monotonic";
  }
  Offer(vehicle, std::move(e));
}
void TraceReporter::Control(const std::string& vehicle, const char* stage,
                            const Json::Value& fields, double local,
                            int64_t attempted) {
  if (!Active() || !fields["session_id"].isString() ||
      fields["session_id"].asString().size() != 36)
    return;
  Json::Value e;
  e["stage"] = stage;
  e["local_ms"] = local >= 0 ? local : Now();
  for (auto key : {"session_id", "receiver_instance_id", "revision",
                   "accepted_sequence", "status", "reason"})
    if (fields.isMember(key)) e[key] = fields[key];
  if (fields["last_rejection"].isString() &&
      !fields["last_rejection"].asString().empty())
    e["reason"] = fields["last_rejection"];
  if (attempted >= 0) e["sequence"] = Json::Int64(attempted);
  Offer(vehicle, std::move(e));
}

void TraceReporter::Run(const AuthConfig& cfg,
                        std::shared_ptr<SharedTokenProvider> provider) {
  std::string instance;
  std::ifstream("/proc/sys/kernel/random/uuid") >> instance;
  if (instance.size() != 36) return;
  AuthenticatedClient http(cfg, std::move(provider));
  const std::string path = "/api/vehicles/" + vehicle_ + "/traces/";
  Json::StreamWriterBuilder writer;
  writer["indentation"] = "";
  using Targets = std::map<std::string, std::set<std::string>>;
  Targets previous;
  std::map<std::string, uint64_t> lost;
  uint64_t batch = 0;
  while (!stop_) {
    try {
      const double start = Now();
      auto response = http.Get(path + "vehicle/active", {500, 1500});
      const double end = Now();
      if (response.status != 200)
        throw std::runtime_error("trace discovery unavailable");
      auto discovery = ParseHTTPJSON(response.body);
      Targets next;
      for (const auto& target : discovery["targets"]) {
        const auto id = target["trace_id"].asString();
        if (id.size() != 36 ||
            id.find_first_not_of("0123456789abcdef-") != std::string::npos)
          continue;
        auto& sessions = next[id];
        for (const auto& session : target["sessions"])
          sessions.insert(session.asString());
      }
      std::deque<Json::Value> events;
      {
        std::lock_guard<std::mutex> guard(queue_lock);
        events.swap(queue_);
        active = !next.empty();
      }
      const auto dropped = drops_.exchange(0) + contended.exchange(0);
      Targets recipients = previous;
      for (const auto& t : next) recipients[t.first] = t.second;
      for (const auto& target : recipients) {
        Json::Value b;
        b["instance"] = instance;
        b["component"] = component_;
        b["clock"]["local_ms"] = (start + end) / 2;
        b["clock"]["gateway_ms"] = discovery["gateway_ms"];
        b["clock"]["uncertainty_ms"] = (end - start) / 2 + 1;
        b["events"] = Json::Value(Json::arrayValue);
        lost[target.first] += dropped;
        auto send = [&] {
          b["batch"] = Json::UInt64(++batch);
          b["drops"] = Json::UInt64(lost[target.first]);
          try {
            if (http.Post(path + target.first + "/vehicle",
                          Json::writeString(writer, b), {500, 1500})
                    .status == 204)
              lost[target.first] = 0;
            else
              lost[target.first] += b["events"].size();
          } catch (...) {
            lost[target.first] += b["events"].size();
          }
          b["events"] = Json::Value(Json::arrayValue);
        };
        for (const auto& event : events) {
          if (event.isMember("session_id") &&
              !target.second.count(event["session_id"].asString()))
            continue;
          b["events"].append(event);
          if (b["events"].size() == 128) send();
        }
        send();
        if (!next.count(target.first)) lost.erase(target.first);
      }
      previous = std::move(next);
    } catch (...) {
      active = false;
    }
    std::unique_lock<std::mutex> lock(wait_mutex_);
    wake_.wait_for(lock, std::chrono::milliseconds(active ? 300 : 2000),
                   [&] { return stop_.load(); });
  }
}

}  // namespace vehicle_edge
