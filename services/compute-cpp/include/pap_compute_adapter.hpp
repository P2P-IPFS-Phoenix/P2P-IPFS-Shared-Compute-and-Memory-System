#pragma once

#include <cstdint>
#include <string>

namespace pap::compute {

// External budget bounds enforced outside model prompts (PAP-B04).
struct ExecutionBudget {
  uint64_t max_wall_time_ms = 60000;
  uint64_t max_memory_mb = 2048;
  uint64_t max_output_bytes = 1048576;
};

struct InferenceRequest {
  std::string task_id;
  uint64_t fencing_token = 0;
  std::string runtime_kind;  // e.g., "llama.cpp" (selected in OQ-005)
  std::string model_ref;     // Local path or pre-verified artifact reference
  std::string input_payload; // Treated as untrusted data; never contains wallet seeds
  uint64_t simulated_duration_ms = 0;
  ExecutionBudget budget;
};

struct InferenceResponse {
  bool ok = false;
  std::string task_id;
  uint64_t fencing_token = 0;
  std::string runtime_kind;
  std::string output_payload;
  std::string error_code;    // e.g., "timeout_exceeded", "output_budget_exceeded"
  uint64_t elapsed_ms = 0;
};

// Process-isolated wrapper interface for mature C++ inference runtimes.
// Policy: process isolation first; no FFI or custom GPU kernels before profiling.
class ComputeAdapter {
 public:
  virtual ~ComputeAdapter() = default;
  virtual std::string runtime_name() const = 0;
  virtual InferenceResponse execute(const InferenceRequest& request) = 0;
};

}  // namespace pap::compute
