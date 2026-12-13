#ifndef EDR_LINUX_SECURITY_OBSERVATION_H
#define EDR_LINUX_SECURITY_OBSERVATION_H

#define EDR_LINUX_OBSERVATION_SCHEMA "linux_security_observation_v1"
#define EDR_LINUX_OBSERVATION_CAP 512u

#ifdef __linux__
#include <stdlib.h>
#include <string.h>
static inline int linux_observations_enabled(void) {
  const char *value = getenv("EDR_LINUX_SECURITY_OBSERVATIONS");
  return value && !strcmp(value, "1");
}

#include <arpa/inet.h>

/* Canonicalize mapped IPv4 and discard non-remote addresses before egress. */
static inline int edr_linux_observation_peer(const char *value, char peer[INET6_ADDRSTRLEN]) {
  struct in_addr ipv4;
  if (!value) return 0;
  if (inet_pton(AF_INET, value, &ipv4) != 1) {
    struct in6_addr ipv6;
    if (inet_pton(AF_INET6, value, &ipv6) != 1) return 0;
    if (!IN6_IS_ADDR_V4MAPPED(&ipv6)) {
      if (IN6_IS_ADDR_UNSPECIFIED(&ipv6) || IN6_IS_ADDR_LOOPBACK(&ipv6) ||
          IN6_IS_ADDR_LINKLOCAL(&ipv6) || IN6_IS_ADDR_MULTICAST(&ipv6)) return 0;
      return inet_ntop(AF_INET6, &ipv6, peer, INET6_ADDRSTRLEN) != NULL;
    }
    memcpy(&ipv4, ipv6.s6_addr + 12, sizeof(ipv4));
  }
  const unsigned long host = ntohl(ipv4.s_addr);
  const unsigned long first = host >> 24;
  if (first == 0 || first == 127 || first >= 224 || (host >> 16) == 0xa9fe) return 0;
  return inet_ntop(AF_INET, &ipv4, peer, INET6_ADDRSTRLEN) != NULL;
}
#endif

#endif
