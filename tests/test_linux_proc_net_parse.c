#include "../src/command/linux_proc_net_parse.h"

#include <assert.h>
#include <stdio.h>
#include <string.h>

int main(void) {
  EdrLinuxProcNetEntry e;

  /* TCPv4 ESTAB 127.0.0.1:40123 -> 10.20.30.40:443 (0x9CB3 = 40115, 0x01BB = 443) */
  const char *tcp4 =
      "   0: 0100007F:9CB3 281E140A:01BB 01 00000000:00000000 02:00000100 00000000  1000        0 556677 2 00000000";
  assert(edr_linux_proc_net_parse_line(tcp4, "tcp", 0, &e) == 0);
  assert(strcmp(e.proto, "tcp") == 0);
  assert(strcmp(e.state, "ESTAB") == 0);
  assert(strcmp(e.local_ip, "127.0.0.1") == 0 && e.local_port == 40115);
  assert(strcmp(e.remote_ip, "10.20.30.40") == 0 && e.remote_port == 443);
  assert(e.inode == 556677UL);

  /* TCPv4 LISTEN 0.0.0.0:22 */
  const char *listen4 =
      "   1: 00000000:0016 00000000:0000 0A 00000000:00000000 00:00000000 00000000     0        0 12345 1 00000000";
  assert(edr_linux_proc_net_parse_line(listen4, "tcp", 0, &e) == 0);
  assert(strcmp(e.state, "LISTEN") == 0 && e.local_port == 22 && e.inode == 12345UL);

  /* TCPv6 ::1:8080 -> :::0 */
  const char *tcp6 =
      "   0: 00000000000000000000000001000000:1F90 00000000000000000000000000000000:0000 0A 00000000:00000000 00:00000000 00000000     0        0 88990 1 00000000";
  assert(edr_linux_proc_net_parse_line(tcp6, "tcp6", 1, &e) == 0);
  assert(strcmp(e.local_ip, "::1") == 0 && e.local_port == 8080);
  assert(strcmp(e.remote_ip, "::") == 0 && e.remote_port == 0);
  assert(strcmp(e.state, "LISTEN") == 0 && e.inode == 88990UL);

  /* UDPv4 UNCONN 0.0.0.0:53 */
  const char *udp4 =
      "  10: 00000000:0035 00000000:0000 07 00000000:00000000 00:00000000 00000000     0        0 9988 2 00000000";
  assert(edr_linux_proc_net_parse_line(udp4, "udp", 0, &e) == 0);
  assert(strcmp(e.proto, "udp") == 0 && strcmp(e.state, "UNCONN") == 0 && e.local_port == 53);

  /* Header and malformed lines rejected. */
  assert(edr_linux_proc_net_parse_line("  sl  local_address rem_address st", "tcp", 0, &e) == -1);
  assert(edr_linux_proc_net_parse_line("0: BAD:1 00000000:0 01 0 0 0 0 0 1", "tcp", 0, &e) == -1);

  puts("PASS test_linux_proc_net_parse");
  return 0;
}
