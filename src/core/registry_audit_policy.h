#ifndef EDR_REGISTRY_AUDIT_POLICY_H
#define EDR_REGISTRY_AUDIT_POLICY_H

#include "edr/local_evidence_cache.h"
#include <string.h>

enum {
  EDR_SYSTEM_AUDIT_SUCCESS = 1u,
  EDR_SYSTEM_AUDIT_FAILURE = 2u,
  EDR_SYSTEM_AUDIT_NONE = 4u,
};

static inline EdrRegistrySystemAuditState edr_registry_system_audit_query_state(
    int success, const void *returned_category, const void *requested_category,
    size_t category_size, uint32_t flags) {
  if (!success || !returned_category || !requested_category || !category_size ||
      memcmp(returned_category, requested_category, category_size) != 0)
    return EDR_REGISTRY_SYSTEM_AUDIT_UNKNOWN;

  switch (flags) {
  case EDR_SYSTEM_AUDIT_SUCCESS:
  case EDR_SYSTEM_AUDIT_SUCCESS | EDR_SYSTEM_AUDIT_FAILURE:
    return EDR_REGISTRY_SYSTEM_AUDIT_SUCCESS_ENABLED;
  case 0u:
  case EDR_SYSTEM_AUDIT_FAILURE:
  case EDR_SYSTEM_AUDIT_NONE:
    /* A successful GET can return zero after clearing the setting with
     * NONE. Query success is separate from the returned Success bit. */
    return EDR_REGISTRY_SYSTEM_AUDIT_SUCCESS_DISABLED;
  default:
    return EDR_REGISTRY_SYSTEM_AUDIT_UNKNOWN;
  }
}

#endif
