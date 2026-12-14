#include "LanDiagnostics.hpp"

#include <android/log.h>
#include <chrono>
#include <cstdarg>
#include <cstdio>
#include <mutex>
#include <string>

namespace {
constexpr long maxLogBytes = 512 * 1024;
std::mutex logMutex;
std::string logPath;
std::string previousLogPath;

void appendLog(const char *message) {
    const std::lock_guard<std::mutex> lock(logMutex);
    if (logPath.empty()) return;
    FILE *file = std::fopen(logPath.c_str(), "a");
    if (!file) return;
    if (std::fseek(file, 0, SEEK_END) != 0) {
        std::fclose(file);
        return;
    }
    const long size = std::ftell(file);
    if (size < 0) {
        std::fclose(file);
        return;
    }
    if (size >= maxLogBytes) {
        std::fclose(file);
        if (std::rename(logPath.c_str(), previousLogPath.c_str()) != 0) return;
        file = std::fopen(logPath.c_str(), "a");
        if (!file) return;
    }
    const auto now = std::chrono::duration_cast<std::chrono::milliseconds>(
        std::chrono::system_clock::now().time_since_epoch()).count();
    std::fprintf(file, "%lld %s\n", static_cast<long long>(now), message);
    std::fclose(file);
}
}

extern "C" void zt_configure_lan_diagnostics(const char *path) {
    try {
        const std::lock_guard<std::mutex> lock(logMutex);
        logPath = path;
        previousLogPath = logPath + ".1";
    } catch (...) {
        __android_log_write(ANDROID_LOG_WARN, "ZT-LAN", "Could not configure the diagnostic log file");
    }
}

extern "C" void zt_log_lan_diagnostics(const char *format, ...) {
    char message[1024];
    va_list args;
    va_start(args, format);
    std::vsnprintf(message, sizeof(message), format, args);
    va_end(args);
    __android_log_write(ANDROID_LOG_INFO, "ZT-LAN", message);
    try {
        appendLog(message);
    } catch (...) {
        // Diagnostic output must not interrupt the ZeroTier node.
    }
}

extern "C" void zt_log_lan_underlay(unsigned long long handle, const char *addresses) {
    zt_log_lan_diagnostics("underlay handle=%llu addresses=%s", handle, addresses);
}
