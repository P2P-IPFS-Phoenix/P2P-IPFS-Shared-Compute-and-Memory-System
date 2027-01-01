# `compute-cpp` — Process-Isolated Inference Adapter Skeleton

Thin C++17 wrapper contract (`include/pap_compute_adapter.hpp`) intended to isolate mature inference runtimes (e.g., `llama.cpp`) behind subprocess/IPC boundaries with external execution budgets and fencing tokens.

- **No premature custom GPU kernels or unsafe FFI.**
- **First runtime selection is an open question:** see `docs/OPEN_QUESTIONS.md` (`OQ-005`).

## Build / Syntax Check
```bash
g++ -std=c++17 -Iinclude -c src/adapter_stub.cpp -o /tmp/adapter_stub.o
```
Or with CMake:
```bash
cmake -S . -B build && cmake --build build
```
