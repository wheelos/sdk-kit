#pragma once

#include <atomic>
#include <condition_variable>
#include <deque>
#include <thread>

#include "vehicle_edge/auth_client.h"

namespace vehicle_edge {

// One per vehicle runtime or isolated media worker. Only the reporting thread
// performs HTTP. The hot paths try the queue lock once and never wait for it.
class TraceReporter {
 public:
  TraceReporter(const AuthConfig& config, const std::string& component,
                std::shared_ptr<SharedTokenProvider> provider = {});
  ~TraceReporter();
  static bool Active() noexcept;
  static double Now();
  static void Frame(const std::string& vehicle, const char* stage,
                    const char* camera, int64_t source_stamp_us,
                    int64_t monotonic_capture_us,
                    const char* source_clock = "vehicle_realtime");
  static void Control(const std::string& vehicle, const char* stage,
                      const Json::Value& fields, double local_ms = -1,
                      int64_t attempted_sequence = -1);

 private:
  static void Offer(const std::string& vehicle, Json::Value event);
  void Run(const AuthConfig&, std::shared_ptr<SharedTokenProvider>);
  std::string vehicle_, component_;
  std::deque<Json::Value> queue_;
  std::atomic<uint64_t> drops_{0};
  std::atomic<bool> stop_{false};
  std::thread worker_;
  std::mutex wait_mutex_;
  std::condition_variable wake_;
};

}  // namespace vehicle_edge
