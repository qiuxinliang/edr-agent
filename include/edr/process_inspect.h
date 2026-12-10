#ifndef EDR_PROCESS_INSPECT_H
#define EDR_PROCESS_INSPECT_H

#include <stddef.h>
#include <stdint.h>

#ifdef __cplusplus
extern "C" {
#endif

typedef int (*EdrProcessInspectTestProviderFn)(uint32_t pid,
                                               uint64_t expected_creation_100ns,
                                               char *out, size_t out_cap);

void edr_process_inspect_set_provider_for_test(EdrProcessInspectTestProviderFn fn);

/** Collect a single-process Process Explorer snapshot (modules, VAD/maps, threads,
 *  handle count, and AMSI/NTDLL inline hook diffs) into bounded JSON schema
 *  "edr.process_inspect.v1". Returns 0 on success, <0 on validation/access error. */
int edr_process_inspect_json(uint32_t pid, uint64_t expected_creation_100ns,
                             char *out, size_t out_cap);

#ifdef __cplusplus
}
#endif

#endif
