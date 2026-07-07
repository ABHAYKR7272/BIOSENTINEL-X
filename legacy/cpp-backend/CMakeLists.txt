# ===================================================================
#  BIOSENTINEL X — CMake build (backend C++ core)
#  Zero third-party dependencies. Single translation unit (main.cpp
#  includes the header-only DSA + engines + from-scratch WS server).
# ===================================================================
cmake_minimum_required(VERSION 3.15)
project(BioSentinelX VERSION 1.0.0 LANGUAGES CXX)

set(CMAKE_CXX_STANDARD 17)
set(CMAKE_CXX_STANDARD_REQUIRED ON)
set(CMAKE_CXX_EXTENSIONS OFF)
if(NOT CMAKE_BUILD_TYPE)
  set(CMAKE_BUILD_TYPE Release)
endif()

add_executable(biosentinel_x backend/main.cpp)
target_include_directories(biosentinel_x PRIVATE ${CMAKE_SOURCE_DIR}/backend)

find_package(Threads REQUIRED)
target_link_libraries(biosentinel_x PRIVATE Threads::Threads)

if(WIN32)
  # ws2_32  → Winsock (WebSocket server + honeypot)
  # iphlpapi → live OS network telemetry (GetExtendedTcpTable, GetIfTable2)
  target_link_libraries(biosentinel_x PRIVATE ws2_32 iphlpapi)
endif()

if(MSVC)
  target_compile_options(biosentinel_x PRIVATE /O2 /W3 /EHsc /utf-8)
else()
  target_compile_options(biosentinel_x PRIVATE -O2 -Wall -Wextra)
  # On MinGW, link the runtime statically so the .exe needs no DLLs.
  if(WIN32)
    target_link_options(biosentinel_x PRIVATE -static -static-libgcc -static-libstdc++)
  endif()
endif()

# Run from the project root so the server can serve the dashboard files:
#   ./build/biosentinel_x --web .
