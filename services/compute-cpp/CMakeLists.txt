cmake_minimum_required(VERSION 3.16)
project(pap_compute_adapter LANGUAGES CXX)

set(CMAKE_CXX_STANDARD 17)
set(CMAKE_CXX_STANDARD_REQUIRED ON)

add_executable(pap_compute_worker src/adapter_stub.cpp)
target_include_directories(pap_compute_worker PUBLIC ${CMAKE_CURRENT_SOURCE_DIR}/include)
target_compile_options(pap_compute_worker PRIVATE -Wall -Wextra -O2)
