#ifndef EDR_LOCAL_BASELINE_ENTITIES_H
#define EDR_LOCAL_BASELINE_ENTITIES_H

#include "edr/behavior_record.h"
#include "edr/local_baseline.h"

/* Project into a fresh observation. A target path, domain or recycled PID
 * cannot identify the process that performed the operation. */
static inline void baseline_map_entities(const EdrBehaviorRecord *br, int lifecycle_create,
                                         EdrBaselineObservation *obs,
                                         const char **child_id, const char **parent_id) {
  *child_id = br->image_path_canonical[0] ? br->image_path_canonical :
              br->exe_path[0] ? br->exe_path : br->process_name;
  *parent_id = "";
  if (!strcmp(*child_id, "unknown")) *child_id = "";
  obs->child_family_hash = edr_local_baseline_hash_normalized(*child_id);
  if (obs->child_family_hash) {
    obs->cms_keys[EDR_CMS_CH_PROCESS_PATH] = obs->child_family_hash;
    obs->cms_present[EDR_CMS_CH_PROCESS_PATH] = 1u;
    if (br->pid && br->pid != br->ppid && edr_behavior_parent_pid_usable(br) &&
        strcmp(br->parent_resolution_status, "CONFLICT") &&
        strcmp(br->parent_resolution_source, "parent_generation_conflict") &&
        (!br->process_creation_filetime_100ns ||
         br->parent_process_creation_filetime_100ns <= br->process_creation_filetime_100ns)) {
      *parent_id = br->parent_path[0] ? br->parent_path : br->parent_name;
      if (!strcmp(*parent_id, "unknown")) *parent_id = "";
      obs->parent_family_hash = edr_local_baseline_hash_normalized(*parent_id);
    }
  }
  /* Subsequent activity can consult the process family for scoring, but it
   * cannot count as another launch in either transition estimator. */
  obs->parent_query_only = !lifecycle_create || !edr_behavior_parent_context_bound(br);
  if (obs->parent_family_hash && !obs->parent_query_only) {
    obs->cms_keys[EDR_CMS_CH_PARENT_CHILD] =
        obs->parent_family_hash ^ (obs->child_family_hash * 0x9e3779b97f4a7c15ULL);
    obs->cms_present[EDR_CMS_CH_PARENT_CHILD] = 1u;
  }
  if (br->dns_query[0] || br->net_dst[0]) {
    obs->cms_keys[EDR_CMS_CH_EXT_DOMAIN] =
        edr_local_baseline_hash_normalized(br->dns_query[0] ? br->dns_query : br->net_dst);
    obs->cms_present[EDR_CMS_CH_EXT_DOMAIN] = 1u;
  }
  if ((br->type == EDR_EVENT_FILE_WRITE || br->kernel_file_write) && br->file_path[0]) {
    obs->cms_keys[EDR_CMS_CH_SENSITIVE_WR] = edr_local_baseline_hash_normalized(br->file_path);
    obs->cms_present[EDR_CMS_CH_SENSITIVE_WR] = 1u;
  }
  if (br->type == EDR_EVENT_DLL_LOAD && br->file_path[0]) {
    obs->cms_keys[EDR_CMS_CH_UNSIGNED_DLL] = edr_local_baseline_hash_normalized(br->file_path);
    obs->cms_present[EDR_CMS_CH_UNSIGNED_DLL] = 1u;
  }
  if (br->reg_key_path[0] || br->scheduled_task_path[0]) {
    obs->cms_keys[EDR_CMS_CH_PERSIST_OBJ] =
        edr_local_baseline_hash_normalized(
            br->reg_key_path[0] ? br->reg_key_path : br->scheduled_task_path);
    obs->cms_present[EDR_CMS_CH_PERSIST_OBJ] = 1u;
  }
}

#endif
