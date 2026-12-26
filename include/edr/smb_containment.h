#ifndef EDR_SMB_CONTAINMENT_H
#define EDR_SMB_CONTAINMENT_H

typedef struct {
  int attempted;
  int session_closed;
  int ip_blocked;
  char remote_ip[64];
  char reason[96];
} EdrSmbContainmentResult;

/* Strictly validate a single non-loopback, non-unspecified IPv4/IPv6 literal
 * that does not match the EDR management host. */
int edr_smb_validate_remote_ip(const char *ip, const char *mgmt_host);

/* Disconnect SMB sessions from remote_ip and add an inbound TCP/445 firewall
 * block rule for that exact IP (never invoking a shell). */
int edr_smb_contain_remote_ip(const char *remote_ip,
                              const char *event_id,
                              const char *mgmt_host,
                              EdrSmbContainmentResult *out);

typedef int (*EdrSmbContainmentTestHook)(const char *remote_ip,
                                         const char *event_id,
                                         EdrSmbContainmentResult *out);
void edr_smb_containment_set_test_hook(EdrSmbContainmentTestHook hook);

#endif
