/* Standalone measurement only: never linked into Agent or Service. */
#include <stdatomic.h>
#include <stddef.h>
#include <stdint.h>
#include <stdio.h>
#include "atomic-layout.inc"

#if defined(_MSC_VER)
#define PROBE_NOINLINE __declspec(noinline)
#else
#define PROBE_NOINLINE __attribute__((noinline))
#endif
/* External, noinline, default seq_cst: retain each operation for inspection. */
PROBE_NOINLINE unsigned long long probe_load(atomic_ullong *p) {
  return atomic_load(p);
}
PROBE_NOINLINE void probe_store(atomic_ullong *p, unsigned long long v) {
  atomic_store(p, v);
}
PROBE_NOINLINE unsigned long long probe_fetch_or(atomic_ullong *p, unsigned long long v) {
  return atomic_fetch_or(p, v);
}
PROBE_NOINLINE unsigned long long probe_fetch_add(atomic_ullong *p, unsigned long long v) {
  return atomic_fetch_add(p, v);
}
int main(void) {
  atomic_ullong *objects[SERVICE_COST_SITES * (SERVICE_COST_FIELDS + 1u) + 1u];
  int lock_free[sizeof(objects) / sizeof(objects[0])];
  unsigned i, site, field, count = 0, all = 1, checked = 0, semantic_ok = 1;
  for (site = 0; site < SERVICE_COST_SITES; ++site) {
    for (field = 0; field < SERVICE_COST_FIELDS; ++field)
      objects[count++] = &s_service_cost[site].value[field];
    objects[count++] = &s_service_cost[site].active_start;
  }
  objects[count++] = &s_service_cost_sequence;
  for (i = 0; i < count; ++i) {
    lock_free[i] = atomic_is_lock_free(objects[i]) ? 1 : 0;
    if (!lock_free[i]) all = 0;
  }
  /* No tested business operation at all if any object is ineligible. No waits,
   * threads, timing loop, provider substitution or changes to the source guard. */
  if (all) {
    for (i = 0; i < count; ++i) {
      probe_store(objects[i], 3u);
      if (probe_fetch_or(objects[i], 4u) != 3u) semantic_ok = 0;
      if (probe_fetch_add(objects[i], 2u) != 7u) semantic_ok = 0;
      if (probe_load(objects[i]) != 9u) semantic_ok = 0;
      ++checked;
    }
  }
  printf("{\"schema\":\"edr.public.atomic-capability.v1\",\"macro\":%d,"
         "\"atomic_size\":%llu,\"atomic_alignment\":%llu,\"site_size\":%llu,"
         "\"site_alignment\":%llu,\"array_size\":%llu,\"array_alignment\":%llu,"
         "\"value_offset\":%llu,\"active_start_offset\":%llu,\"site_stride\":%llu,"
         "\"sequence_size\":%llu,\"sequence_alignment\":%llu,\"fields\":%u,\"sites\":%u,"
         "\"object_count\":%u,\"guard_satisfied\":%s,\"all_objects_lock_free\":%s,"
         "\"service_eligible\":false,\"operations_checked\":%u,\"operations_status\":\"%s\",\"objects\":[",
         ATOMIC_LLONG_LOCK_FREE, (unsigned long long)sizeof(atomic_ullong),
         (unsigned long long)_Alignof(atomic_ullong), (unsigned long long)sizeof(ServiceCostSite),
         (unsigned long long)_Alignof(ServiceCostSite), (unsigned long long)sizeof(s_service_cost),
         (unsigned long long)_Alignof(ServiceCostSite[SERVICE_COST_SITES]),
         (unsigned long long)offsetof(ServiceCostSite, value), (unsigned long long)offsetof(ServiceCostSite, active_start),
         (unsigned long long)((unsigned char *)&s_service_cost[1] - (unsigned char *)&s_service_cost[0]),
         (unsigned long long)sizeof(s_service_cost_sequence), (unsigned long long)_Alignof(atomic_ullong),
         SERVICE_COST_FIELDS, SERVICE_COST_SITES, count,
         ATOMIC_LLONG_LOCK_FREE == 2 ? "true" : "false", all ? "true" : "false", checked,
         !all ? "negative_ineligible" : semantic_ok ? "semantic_pass_only" : "semantic_failure");
  for (i = 0; i < count; ++i) {
    unsigned long long offset = i + 1u == count ? 0u :
      (unsigned long long)((unsigned char *)objects[i] - (unsigned char *)s_service_cost);
    printf("%s{\"index\":%u,\"site\":%u,\"field\":%u,\"offset\":%llu,"
           "\"alignment_remainder\":%llu,\"lock_free\":%s}",
           i ? "," : "", i, i / (SERVICE_COST_FIELDS + 1u), i % (SERVICE_COST_FIELDS + 1u), offset,
           (unsigned long long)((uintptr_t)objects[i] % _Alignof(atomic_ullong)),
           lock_free[i] ? "true" : "false");
  }
  puts("]}");
  return semantic_ok ? 0 : 1;
}
