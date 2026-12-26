#ifndef EDR_OUTBOUND_EXFIL_TRACKER_H
#define EDR_OUTBOUND_EXFIL_TRACKER_H

#include <stdint.h>

/* Return 1 if ip is a routable public IPv4/IPv6 literal (rejects RFC1918,
 * loopback, link-local, CGNAT, ULA, and unspecified addresses). */
int edr_exfil_ip_is_public(const char *ip);

/* Record outbound byte transfer for a process + public destination IP within a
 * sliding window (default 300s, threshold 200 MiB). Returns 1 once per cooldown
 * when cumulative outbound bytes cross the threshold. */
int edr_outbound_exfil_record(uint32_t pid,
                              uint64_t start_key,
                              const char *exe_path,
                              const char *dst_ip,
                              uint64_t bytes,
                              uint64_t now_ns,
                              uint64_t *window_total_out);

/* Reset all sliding-window buckets (for unit tests). */
void edr_outbound_exfil_reset(void);

#endif
