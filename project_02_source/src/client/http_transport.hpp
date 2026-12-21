#pragma once

// The client uses numeric loopback addresses. MinGW's Winsock headers do not
// declare the cancellation API needed by cpp-httplib's optional async DNS.
#if defined(__MINGW32__)
#undef CPPHTTPLIB_USE_NON_BLOCKING_GETADDRINFO
#endif
#include <httplib.h>
