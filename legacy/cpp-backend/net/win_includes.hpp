/* ===================================================================
   BIOSENTINEL X — net/win_includes.hpp
   Single, correctly-ordered Windows networking include surface for the
   live telemetry layer. winsock2.h MUST precede windows.h, and
   iphlpapi.h MUST follow winsock2.h — getting this wrong yields a wall
   of redefinition errors. Every net/*.hpp includes THIS first.

   Link (GCC/MinGW):  -liphlpapi -lws2_32
   (MSVC #pragma comment(lib,...) is ignored by GCC, so the -l flags in
    the build command / CMakeLists are what actually matter.)
   =================================================================== */
#ifndef BSX_WIN_INCLUDES_HPP
#define BSX_WIN_INCLUDES_HPP

#if defined(_WIN32)

#ifndef _WIN32_WINNT
#define _WIN32_WINNT 0x0601          // Windows 7+ : GetExtendedTcpTable, GetIfTable2, QueryFullProcessImageNameW
#endif
#ifndef WIN32_LEAN_AND_MEAN
#define WIN32_LEAN_AND_MEAN
#endif
#ifndef NOMINMAX
#define NOMINMAX                     // keep std::min / std::max usable
#endif

#include <winsock2.h>                // must come first
#include <ws2tcpip.h>                // getnameinfo, NI_* , inet_ntop
#include <iphlpapi.h>                // GetExtendedTcpTable/UdpTable, GetIfTable2, MIB_* structs
#include <windows.h>                 // OpenProcess, QueryFullProcessImageNameW, WideCharToMultiByte
#include <psapi.h>                   // (fallback) process helpers

#endif // _WIN32
#endif // BSX_WIN_INCLUDES_HPP
