#ifndef EDR_LINUX_PROC_NET_PARSE_H
#define EDR_LINUX_PROC_NET_PARSE_H

#include <ctype.h>
#include <stdint.h>
#include <stdio.h>
#include <string.h>

typedef struct {
  char proto[8];
  char state[16];
  char local_ip[64];
  int local_port;
  char remote_ip[64];
  int remote_port;
  unsigned long inode;
} EdrLinuxProcNetEntry;

static inline const char *edr_proc_net_state_name(const char *proto, unsigned int st) {
  int is_tcp = proto && strncmp(proto, "tcp", 3) == 0;
  if (!is_tcp) {
    if (st == 0x01u) return "ESTAB";
    if (st == 0x07u) return "UNCONN";
    return "UNKNOWN";
  }
  switch (st) {
    case 0x01u: return "ESTAB";
    case 0x02u: return "SYN-SENT";
    case 0x03u: return "SYN-RECV";
    case 0x04u: return "FIN-WAIT-1";
    case 0x05u: return "FIN-WAIT-2";
    case 0x06u: return "TIME-WAIT";
    case 0x07u: return "CLOSE";
    case 0x08u: return "CLOSE-WAIT";
    case 0x09u: return "LAST-ACK";
    case 0x0Au: return "LISTEN";
    case 0x0Bu: return "CLOSING";
    default: return "UNKNOWN";
  }
}

static inline int edr_proc_net_decode_ipv4(const char *hex, char *out, size_t cap) {
  if (!hex || strlen(hex) != 8u || !out || cap < 16u) return -1;
  unsigned int raw = 0;
  if (sscanf(hex, "%8x", &raw) != 1) return -1;
  snprintf(out, cap, "%u.%u.%u.%u",
           raw & 0xffu, (raw >> 8) & 0xffu, (raw >> 16) & 0xffu, (raw >> 24) & 0xffu);
  return 0;
}

/* Linux /proc/net/tcp6 encodes IPv6 as four 32-bit words in host byte order (LE). */
static inline int edr_proc_net_decode_ipv6(const char *hex, char *out, size_t cap) {
  if (!hex || strlen(hex) != 32u || !out || cap < 48u) return -1;
  unsigned int w[4];
  if (sscanf(hex, "%8x%8x%8x%8x", &w[0], &w[1], &w[2], &w[3]) != 4) return -1;
  uint8_t b[16];
  for (int i = 0; i < 4; i++) {
    b[i * 4 + 0] = (uint8_t)(w[i] & 0xffu);
    b[i * 4 + 1] = (uint8_t)((w[i] >> 8) & 0xffu);
    b[i * 4 + 2] = (uint8_t)((w[i] >> 16) & 0xffu);
    b[i * 4 + 3] = (uint8_t)((w[i] >> 24) & 0xffu);
  }
  /* Common loopback/any shortcuts and full canonical hex groups. */
  int all_zero = 1;
  for (int i = 0; i < 16; i++) if (b[i] != 0) all_zero = 0;
  if (all_zero) {
    snprintf(out, cap, "::");
    return 0;
  }
  int is_loop = 1;
  for (int i = 0; i < 15; i++) if (b[i] != 0) is_loop = 0;
  if (is_loop && b[15] == 1) {
    snprintf(out, cap, "::1");
    return 0;
  }
  snprintf(out, cap, "%x:%x:%x:%x:%x:%x:%x:%x",
           ((unsigned)b[0] << 8) | b[1], ((unsigned)b[2] << 8) | b[3],
           ((unsigned)b[4] << 8) | b[5], ((unsigned)b[6] << 8) | b[7],
           ((unsigned)b[8] << 8) | b[9], ((unsigned)b[10] << 8) | b[11],
           ((unsigned)b[12] << 8) | b[13], ((unsigned)b[14] << 8) | b[15]);
  return 0;
}

static inline int edr_proc_net_decode_endpoint(const char *tok, int is_ipv6,
                                               char *ip_out, size_t ip_cap, int *port_out) {
  if (!tok || !ip_out || !port_out) return -1;
  const char *colon = strchr(tok, ':');
  if (!colon) return -1;
  size_t ip_hex_len = (size_t)(colon - tok);
  unsigned int port = 0;
  if (sscanf(colon + 1, "%4x", &port) != 1 || port > 65535u) return -1;
  char ip_hex[40];
  if (ip_hex_len >= sizeof(ip_hex)) return -1;
  memcpy(ip_hex, tok, ip_hex_len);
  ip_hex[ip_hex_len] = '\0';
  int rc = is_ipv6 ? edr_proc_net_decode_ipv6(ip_hex, ip_out, ip_cap)
                   : edr_proc_net_decode_ipv4(ip_hex, ip_out, ip_cap);
  if (rc != 0) return -1;
  *port_out = (int)port;
  return 0;
}

static inline int edr_linux_proc_net_parse_line(const char *line, const char *proto,
                                                int is_ipv6, EdrLinuxProcNetEntry *out) {
  if (!line || !proto || !out) return -1;
  memset(out, 0, sizeof(*out));
  while (*line && isspace((unsigned char)*line)) line++;
  if (!isdigit((unsigned char)*line)) return -1;

  char slot[16], local[80], remote[80], state_hex[16], queues[48], tr[48], retr[24];
  unsigned int uid = 0, timeout = 0;
  unsigned long inode = 0;
  int n = sscanf(line, "%15s %79s %79s %15s %47s %47s %23s %u %u %lu",
                 slot, local, remote, state_hex, queues, tr, retr, &uid, &timeout, &inode);
  if (n < 10) return -1;
  unsigned int st = 0;
  if (sscanf(state_hex, "%2x", &st) != 1) return -1;

  if (edr_proc_net_decode_endpoint(local, is_ipv6, out->local_ip, sizeof(out->local_ip), &out->local_port) != 0 ||
      edr_proc_net_decode_endpoint(remote, is_ipv6, out->remote_ip, sizeof(out->remote_ip), &out->remote_port) != 0) {
    return -1;
  }
  snprintf(out->proto, sizeof(out->proto), "%s", proto);
  snprintf(out->state, sizeof(out->state), "%s", edr_proc_net_state_name(proto, st));
  out->inode = inode;
  return 0;
}

#endif
