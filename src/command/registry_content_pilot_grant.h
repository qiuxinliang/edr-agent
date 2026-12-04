#ifndef EDR_REGISTRY_CONTENT_PILOT_GRANT_H
#define EDR_REGISTRY_CONTENT_PILOT_GRANT_H

#include "local_history_grant.h"

#define REGISTRY_CONTENT_PILOT_COMMAND "registry_transition_content_v1"
#define REGISTRY_CONTENT_PILOT_GRANT_ENV "EDR_REGISTRY_CONTENT_PILOT_GRANT"
#define REGISTRY_CONTENT_PILOT_RECEIPT ".registry-content-receipt.json"

static int registry_content_pilot_consume(const EdrConfig *cfg, const char *cache_path, const char *wire) {
  if (!cfg || !cache_path) return -1;
  EdrSoarCommandMeta meta = {0};
  EdrAlertWindowQuery q = {0};
  char id[41];
  cJSON *scope = history_pilot_authorize(wire, REGISTRY_CONTENT_PILOT_COMMAND, &meta, id);
  cJSON *key_item = NULL;
  const char *kind = window_string(scope, "kind");
  int result = -1;
  if (!cJSON_IsObject(scope) || cJSON_GetArraySize(scope) != 14 ||
      !kind || strcmp(kind, EDR_REGISTRY_CONTENT_KIND) ||
      cJSON_GetObjectItemCaseSensitive(scope, "pre_page")) goto done;
  key_item = cJSON_DetachItemFromObjectCaseSensitive(scope, "registry_key");
  const char *key = cJSON_GetStringValue(key_item);
  const char *configured = getenv(EDR_REGISTRY_CONTENT_KEY_ENV);
  if (!edr_registry_content_key_valid(key) || !edr_registry_content_key_valid(configured) ||
      !edr_registry_content_key_equal(key, configured)) goto done;
  /* The ordinary scope/parser is reused inside this authenticated local
   * operation. The network command parser never accepts this signed kind. */
  if (!cJSON_SetValuestring(cJSON_GetObjectItemCaseSensitive(scope, "kind"), EDR_REGISTRY_TRANSITION_KIND) ||
      !window_scope(scope, &q) || strcmp(q.tenant_id, cfg->agent.tenant_id) ||
      strcmp(q.endpoint_id, cfg->agent.endpoint_id)) goto done;
  q.expires_unix_ms = meta.issued_at_unix_ms + meta.deadline_ms;
  if (edr_command_state_replay_begin_policy(id, REGISTRY_CONTENT_PILOT_COMMAND, &meta, 0, NULL, NULL) !=
      EDR_COMMAND_STATE_BEGIN_READY) goto done;
  char detail[ALERT_WINDOW_MAX_BYTES + 1u] = {0};
  int rc = edr_local_evidence_cache_query_registry_content_json(&q, key, detail, (size_t)q.max_bytes + 1u);
  const int64_t finished = history_pilot_now_ms();
  if (!rc && finished >= meta.issued_at_unix_ms && finished < q.expires_unix_ms)
    rc = history_pilot_publish(cache_path, REGISTRY_CONTENT_PILOT_RECEIPT, id, detail);
  else rc = -1;
  if (edr_command_state_finish_once(id, REGISTRY_CONTENT_PILOT_COMMAND, &meta, rc ? "failed" : "success",
          rc ? 3 : 1, rc ? 1 : 0, "", "", 0) == 0 && !rc) result = 0;
done:
  cJSON_Delete(key_item);
  cJSON_Delete(scope);
  return result;
}
#endif
