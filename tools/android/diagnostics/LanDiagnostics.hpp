#ifndef ZT_LAN_DIAGNOSTICS_HPP
#define ZT_LAN_DIAGNOSTICS_HPP

#ifdef __cplusplus
extern "C" {
#endif

void zt_configure_lan_diagnostics(const char *path);
void zt_log_lan_diagnostics(const char *format, ...);
void zt_log_lan_underlay(unsigned long long handle, const char *addresses);

#ifdef __cplusplus
}
#endif

#endif
