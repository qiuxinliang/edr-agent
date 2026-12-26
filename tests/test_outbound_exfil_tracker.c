#include "edr/outbound_exfil_tracker.h"

#include <assert.h>
#include <stdio.h>

int main(void) {
  edr_outbound_exfil_reset();

  assert(edr_exfil_ip_is_public("198.51.100.42") == 1);
  assert(edr_exfil_ip_is_public("10.0.0.5") == 0);
  assert(edr_exfil_ip_is_public("172.16.1.1") == 0);
  assert(edr_exfil_ip_is_public("192.168.1.50") == 0);
  assert(edr_exfil_ip_is_public("127.0.0.1") == 0);
  assert(edr_exfil_ip_is_public("169.254.1.2") == 0);
  assert(edr_exfil_ip_is_public("100.64.0.1") == 0);
  assert(edr_exfil_ip_is_public("fd00::1") == 0);
  assert(edr_exfil_ip_is_public("fe80::1") == 0);

  uint64_t total = 0u;
  uint64_t ns = 1000ULL * 1000000000ULL;
  uint64_t mb = 1024ULL * 1024ULL;

  /* Allowlisted browser / backup client ignored */
  assert(edr_outbound_exfil_record(100u, 1ULL, "C:\\Program Files\\OneDrive\\OneDrive.exe",
                                   "198.51.100.42", 250ULL * mb, ns, &total) == 0);

  /* Private IP ignored */
  assert(edr_outbound_exfil_record(200u, 2ULL, "C:\\Temp\\exfil.exe",
                                   "192.168.1.10", 250ULL * mb, ns, &total) == 0);

  /* Unknown process crossing 200 MiB within 300s triggers once per cooldown */
  assert(edr_outbound_exfil_record(300u, 3ULL, "C:\\Temp\\custom_sync.exe",
                                   "198.51.100.42", 120ULL * mb, ns, &total) == 0);
  assert(total == 120ULL * mb);
  assert(edr_outbound_exfil_record(300u, 3ULL, "C:\\Temp\\custom_sync.exe",
                                   "198.51.100.42", 90ULL * mb, ns + 10ULL * 1000000000ULL, &total) == 1);
  assert(total == 210ULL * mb);
  /* Cooldown suppresses immediate duplicate */
  assert(edr_outbound_exfil_record(300u, 3ULL, "C:\\Temp\\custom_sync.exe",
                                   "198.51.100.42", 20ULL * mb, ns + 20ULL * 1000000000ULL, &total) == 0);
  /* Window expiry resets total */
  assert(edr_outbound_exfil_record(300u, 3ULL, "C:\\Temp\\custom_sync.exe",
                                   "198.51.100.42", 10ULL * mb, ns + 400ULL * 1000000000ULL, &total) == 0);
  assert(total == 10ULL * mb);

  printf("test_outbound_exfil_tracker OK\n");
  return 0;
}
