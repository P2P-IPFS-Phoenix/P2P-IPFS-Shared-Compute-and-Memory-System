#include "pap_compute_adapter.hpp"

#include <chrono>
#include <cstdint>
#include <functional>
#include <iostream>
#include <sstream>
#include <string>
#include <unistd.h>

namespace pap::compute {

namespace {

std::string json_escape(const std::string& input) {
  std::ostringstream oss;
  for (char c : input) {
    switch (c) {
      case '"': oss << "\\\""; break;
      case '\\': oss << "\\\\"; break;
      case '\b': oss << "\\b"; break;
      case '\f': oss << "\\f"; break;
      case '\n': oss << "\\n"; break;
      case '\r': oss << "\\r"; break;
      case '\t': oss << "\\t"; break;
      default: oss << c; break;
    }
  }
  return oss.str();
}

// Lightweight stdlib JSON field extractor for the constrained line protocol.
std::string extract_json_string(const std::string& line, const std::string& key) {
  const std::string pattern = "\"" + key + "\"";
  std::size_t pos = line.find(pattern);
  if (pos == std::string::npos) return "";
  pos = line.find(':', pos + pattern.size());
  if (pos == std::string::npos) return "";
  while (pos + 1 < line.size() && (line[pos + 1] == ' ' || line[pos + 1] == '\t')) ++pos;
  if (pos + 1 >= line.size() || line[pos + 1] != '"') return "";
  pos += 2;
  std::string result;
  while (pos < line.size()) {
    char c = line[pos++];
    if (c == '\\' && pos < line.size()) {
      char next = line[pos++];
      switch (next) {
        case '"': result.push_back('"'); break;
        case '\\': result.push_back('\\'); break;
        case 'n': result.push_back('\n'); break;
        case 'r': result.push_back('\r'); break;
        case 't': result.push_back('\t'); break;
        default: result.push_back(next); break;
      }
    } else if (c == '"') {
      break;
    } else {
      result.push_back(c);
    }
  }
  return result;
}

uint64_t extract_json_uint(const std::string& line, const std::string& key, uint64_t default_val) {
  const std::string pattern = "\"" + key + "\"";
  std::size_t pos = line.find(pattern);
  if (pos == std::string::npos) return default_val;
  pos = line.find(':', pos + pattern.size());
  if (pos == std::string::npos) return default_val;
  ++pos;
  while (pos < line.size() && (line[pos] == ' ' || line[pos] == '\t')) ++pos;
  uint64_t value = 0;
  bool found = false;
  while (pos < line.size() && line[pos] >= '0' && line[pos] <= '9') {
    found = true;
    value = value * 10 + static_cast<uint64_t>(line[pos] - '0');
    ++pos;
  }
  return found ? value : default_val;
}

std::string simple_digest_hex(const std::string& data) {
  const std::size_t h = std::hash<std::string>{}(data);
  std::ostringstream oss;
  oss << std::hex << h;
  return oss.str();
}

}  // namespace

// Runnable process-isolated C++17 adapter ready to wrap llama.cpp (no custom GPU kernels).
class ProcessIsolatedStubAdapter final : public ComputeAdapter {
 public:
  std::string runtime_name() const override {
    return "cpp17_stub_ready_for_llama_cpp";
  }

  InferenceResponse execute(const InferenceRequest& request) override {
    const auto start = std::chrono::steady_clock::now();
    InferenceResponse resp;
    resp.task_id = request.task_id;
    resp.fencing_token = request.fencing_token;
    resp.runtime_kind = runtime_name();

    if (request.task_id.empty()) {
      resp.ok = false;
      resp.error_code = "missing_task_id";
      return resp;
    }

    if (request.simulated_duration_ms > request.budget.max_wall_time_ms) {
      resp.ok = false;
      resp.error_code = "timeout_exceeded";
      resp.elapsed_ms = request.simulated_duration_ms;
      return resp;
    }

    std::ostringstream out;
    out << "processed:" << request.task_id
        << "|payload_bytes=" << request.input_payload.size()
        << "|digest=" << simple_digest_hex(request.input_payload);
    const std::string output_str = out.str();

    if (output_str.size() > request.budget.max_output_bytes) {
      resp.ok = false;
      resp.error_code = "output_budget_exceeded";
      return resp;
    }

    const auto end = std::chrono::steady_clock::now();
    resp.ok = true;
    resp.output_payload = output_str;
    resp.elapsed_ms = static_cast<uint64_t>(
        std::chrono::duration_cast<std::chrono::milliseconds>(end - start).count());
    return resp;
  }
};

}  // namespace pap::compute

int main() {
  using namespace pap::compute;
  ProcessIsolatedStubAdapter adapter;
  std::string line;
  while (std::getline(std::cin, line)) {
    if (line.empty()) continue;
    const std::string op = extract_json_string(line, "op");
    if (op == "health") {
      std::cout << "{\"ok\":true,\"op\":\"health\",\"status\":\"healthy\",\"pid\":"
                << static_cast<long>(getpid())
                << ",\"runtime\":\"" << json_escape(adapter.runtime_name()) << "\"}"
                << std::endl;
    } else if (op == "capabilities") {
      std::cout << "{\"ok\":true,\"op\":\"capabilities\",\"runtime\":\""
                << json_escape(adapter.runtime_name())
                << "\",\"protocol\":\"json-lines-v1\",\"process_isolated\":true,"
                << "\"custom_gpu_kernels\":false,"
                << "\"ops\":[\"capabilities\",\"health\",\"execute_task\"]}"
                << std::endl;
    } else if (op == "execute_task") {
      InferenceRequest req;
      req.task_id = extract_json_string(line, "task_id");
      req.fencing_token = extract_json_uint(line, "fencing_token", 0);
      req.runtime_kind = extract_json_string(line, "runtime_kind");
      req.model_ref = extract_json_string(line, "model_ref");
      req.input_payload = extract_json_string(line, "input_payload");
      req.simulated_duration_ms = extract_json_uint(line, "simulated_duration_ms", 0);
      req.budget.max_wall_time_ms = extract_json_uint(line, "max_wall_time_ms", 60000);
      req.budget.max_memory_mb = extract_json_uint(line, "max_memory_mb", 2048);
      req.budget.max_output_bytes = extract_json_uint(line, "max_output_bytes", 1048576);

      const InferenceResponse resp = adapter.execute(req);
      std::cout << "{\"ok\":" << (resp.ok ? "true" : "false")
                << ",\"op\":\"execute_task\""
                << ",\"task_id\":\"" << json_escape(resp.task_id) << "\""
                << ",\"fencing_token\":" << resp.fencing_token
                << ",\"runtime_kind\":\"" << json_escape(resp.runtime_kind) << "\""
                << ",\"output_payload\":\"" << json_escape(resp.output_payload) << "\""
                << ",\"error_code\":\"" << json_escape(resp.error_code) << "\""
                << ",\"elapsed_ms\":" << resp.elapsed_ms << "}"
                << std::endl;
    } else {
      std::cout << "{\"ok\":false,\"error_code\":\"unknown_op\",\"op\":\""
                << json_escape(op) << "\"}" << std::endl;
    }
  }
  return 0;
}
