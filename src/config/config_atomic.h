#ifndef EDR_CONFIG_ATOMIC_H
#define EDR_CONFIG_ATOMIC_H

#include <stdio.h>

/* Private to the policy and recovery writers. Always finish an opened file,
 * passing a nonzero failure flag to discard an invalid snapshot. */
FILE *edr_config_atomic_open(const char *path, char *tmp, size_t cap);
int edr_config_atomic_finish(FILE *out, const char *tmp, const char *path, int failed);

#endif
