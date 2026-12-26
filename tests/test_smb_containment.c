#include "edr/smb_containment.h"

#include <assert.h>
#include <stdio.h>
#include <string.h>

static int s_hook_calls = 0;

static int fake_contain(const char *ip, const char *event_id, EdrSmbContainmentResult *out) {
  (void)event_id;
  s_hook_calls++;
  assert(strcmp(ip, "192.168.1.99") == 0);
  out->session_closed = 1;
  out->ip_blocked = 1;
  snprintf(out->reason, sizeof(out->reason), "smb_session_and_ip_blocked");
  return 0;
}

int main(void) {
  assert(edr_smb_validate_remote_ip("192.168.1.99", "192.168.1.155:8080") == 1);
  assert(edr_smb_validate_remote_ip("192.168.1.155", "192.168.1.155:8080") == 0);
  assert(edr_smb_validate_remote_ip("multiple", "192.168.1.155") == 0);
  assert(edr_smb_validate_remote_ip("127.0.0.1", "192.168.1.155") == 0);
  assert(edr_smb_validate_remote_ip("0.0.0.0", "192.168.1.155") == 0);
  assert(edr_smb_validate_remote_ip("::1", "192.168.1.155") == 0);
  assert(edr_smb_validate_remote_ip("1.2.3.4;whoami", "192.168.1.155") == 0);

  edr_smb_containment_set_test_hook(fake_contain);
  EdrSmbContainmentResult res;
  assert(edr_smb_contain_remote_ip("multiple", "e-1", "192.168.1.155", &res) == -1);
  assert(s_hook_calls == 0);
  assert(strcmp(res.reason, "invalid_or_protected_ip") == 0);

  assert(edr_smb_contain_remote_ip("192.168.1.99", "e-2", "192.168.1.155", &res) == 0);
  assert(s_hook_calls == 1);
  assert(res.session_closed == 1 && res.ip_blocked == 1);
  printf("test_smb_containment OK\n");
  return 0;
}
