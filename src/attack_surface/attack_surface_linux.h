#ifndef EDR_ATTACK_SURFACE_LINUX_H
#define EDR_ATTACK_SURFACE_LINUX_H

#include <stddef.h>

typedef enum {
  EDR_SURFACE_READ_FAILED = -1,
  EDR_SURFACE_READ_OK = 0,
  EDR_SURFACE_READ_PARTIAL = 1,
  EDR_SURFACE_READ_MISSING = 2
} EdrSurfaceRead;

/* Read only stdout from a fixed-argument tool; partial output ends on a newline. */
EdrSurfaceRead edr_surface_capture(const char *const argv[], char *out, size_t cap);

typedef struct {
  char protocol[5];
  char local[80];
  char peer[80];
  char process[160];
  int local_port;
  int peer_port;
  int pid;
  int listening;
} EdrSurfaceSocket;

typedef void (*EdrSurfaceSocketVisit)(const EdrSurfaceSocket *socket, void *user);
EdrSurfaceRead edr_surface_read_sockets(EdrSurfaceSocketVisit visit, void *user);

#endif
