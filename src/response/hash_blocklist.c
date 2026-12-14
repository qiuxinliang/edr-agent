#include "edr/hash_blocklist.h"
#include "edr/command_cancel.h"
#include "edr/command_util.h"
#include "edr/detection_decision.h"
#include "edr/sha256.h"
#include "cJSON.h"

#include <ctype.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <time.h>

#ifdef _WIN32
#include <windows.h>
#else
#include <pthread.h>
#endif

#ifdef _WIN32
static CRITICAL_SECTION s_hb_cs;
static volatile LONG s_hb_cs_init;
static void hb_lock(void) {
  if (InterlockedCompareExchange(&s_hb_cs_init, 1, 0) == 0) {
    InitializeCriticalSection(&s_hb_cs);
    InterlockedExchange(&s_hb_cs_init, 2);
  }
  while (InterlockedCompareExchange(&s_hb_cs_init, 2, 2) != 2) {
    Sleep(0);
  }
  EnterCriticalSection(&s_hb_cs);
}
static void hb_unlock(void) { LeaveCriticalSection(&s_hb_cs); }
#else
static pthread_mutex_t s_hb_mu = PTHREAD_MUTEX_INITIALIZER;
static void hb_lock(void) { pthread_mutex_lock(&s_hb_mu); }
static void hb_unlock(void) { pthread_mutex_unlock(&s_hb_mu); }
#endif

static EdrHashBlockEntry s_entries[EDR_HASH_BLOCKLIST_MAX_ENTRIES];
static char s_store_path[1024];

static int64_t hb_now_unix_ms(void) {
  return (int64_t)time(NULL) * 1000LL;
}

static uint64_t hb_fnv1a_64(const void *data, size_t len) {
  const uint8_t *p = (const uint8_t *)data;
  uint64_t h = 14695981039346656037ULL;
  for (size_t i = 0u; i < len; i++) {
    h ^= (uint64_t)p[i];
    h *= 1099511628211ULL;
  }
  return h;
}

int edr_hash_blocklist_normalize_sha256(const char *raw, char out65[65]) {
  if (!raw || !out65) return -1;
  size_t len = strlen(raw);
  if (len != 64u) return -1;
  int all_zero = 1;
  for (size_t i = 0u; i < 64u; i++) {
    unsigned char c = (unsigned char)raw[i];
    if (!isxdigit(c)) {
      out65[0] = '\0';
      return -1;
    }
    if (c != '0') all_zero = 0;
    out65[i] = (char)tolower(c);
  }
  out65[64] = '\0';
  if (all_zero) {
    out65[0] = '\0';
    return -1;
  }
  return 0;
}

static int hb_save_locked(void) {
  if (!s_store_path[0]) return 0;
  cJSON *arr = cJSON_CreateArray();
  if (!arr) return -1;
  for (size_t i = 0u; i < EDR_HASH_BLOCKLIST_MAX_ENTRIES; i++) {
    const EdrHashBlockEntry *e = &s_entries[i];
    if (!e->active) continue;
    cJSON *item = cJSON_CreateObject();
    if (!item) continue;
    cJSON_AddStringToObject(item, "sha256", e->sha256);
    cJSON_AddStringToObject(item, "policy_version", e->policy_version);
    cJSON_AddStringToObject(item, "rule_id", e->rule_id);
    cJSON_AddStringToObject(item, "reason", e->reason);
    cJSON_AddNumberToObject(item, "created_unix_ms", (double)e->created_unix_ms);
    cJSON_AddNumberToObject(item, "expires_unix_ms", (double)e->expires_unix_ms);
    cJSON_AddNumberToObject(item, "hit_count", (double)e->hit_count);
    cJSON_AddItemToArray(arr, item);
  }
  char *arr_text = cJSON_PrintUnformatted(arr);
  cJSON_Delete(arr);
  if (!arr_text) return -1;

  char digest[32];
  snprintf(digest, sizeof(digest), "%016llx",
           (unsigned long long)hb_fnv1a_64(arr_text, strlen(arr_text)));

  cJSON *root = cJSON_CreateObject();
  cJSON *parsed_arr = cJSON_Parse(arr_text);
  free(arr_text);
  if (!root || !parsed_arr) {
    cJSON_Delete(root);
    cJSON_Delete(parsed_arr);
    return -1;
  }
  cJSON_AddStringToObject(root, "schema", "edr.hash_blocklist.v1");
  cJSON_AddStringToObject(root, "digest_fnv64", digest);
  cJSON_AddItemToObject(root, "entries", parsed_arr);
  char *out = cJSON_PrintUnformatted(root);
  cJSON_Delete(root);
  if (!out) return -1;

  size_t plen = strlen(s_store_path);
  char *tmp = (char *)malloc(plen + 5u);
  if (!tmp) {
    free(out);
    return -1;
  }
  memcpy(tmp, s_store_path, plen);
  memcpy(tmp + plen, ".tmp", 5u);
  FILE *fp = fopen(tmp, "wb");
  int ok = fp != NULL;
  if (ok) {
    size_t olen = strlen(out);
    if (fwrite(out, 1u, olen, fp) != olen || fflush(fp) != 0) ok = 0;
    if (fclose(fp) != 0) ok = 0;
  }
  free(out);
  if (!ok || rename(tmp, s_store_path) != 0) {
    (void)remove(tmp);
    free(tmp);
    return -1;
  }
  free(tmp);
  return 0;
}

static int hb_load_locked(void) {
  if (!s_store_path[0]) return 0;
  FILE *fp = fopen(s_store_path, "rb");
  if (!fp) return 0;
  if (fseek(fp, 0, SEEK_END) != 0) {
    fclose(fp);
    return -1;
  }
  long sz = ftell(fp);
  if (sz <= 0 || sz > 4L * 1024L * 1024L || fseek(fp, 0, SEEK_SET) != 0) {
    fclose(fp);
    return -1;
  }
  char *buf = (char *)malloc((size_t)sz + 1u);
  if (!buf) {
    fclose(fp);
    return -1;
  }
  size_t nr = fread(buf, 1u, (size_t)sz, fp);
  fclose(fp);
  buf[nr] = '\0';

  cJSON *root = cJSON_Parse(buf);
  free(buf);
  if (!root) return -1;
  const cJSON *entries = cJSON_GetObjectItemCaseSensitive(root, "entries");
  const cJSON *digest = cJSON_GetObjectItemCaseSensitive(root, "digest_fnv64");
  if (!cJSON_IsArray(entries)) {
    cJSON_Delete(root);
    return -1;
  }
  if (cJSON_IsString(digest) && digest->valuestring[0]) {
    char *arr_text = cJSON_PrintUnformatted(entries);
    if (arr_text) {
      char actual[32];
      snprintf(actual, sizeof(actual), "%016llx",
               (unsigned long long)hb_fnv1a_64(arr_text, strlen(arr_text)));
      free(arr_text);
      if (strcmp(actual, digest->valuestring) != 0) {
        cJSON_Delete(root);
        return -2;
      }
    }
  }
  memset(s_entries, 0, sizeof(s_entries));
  size_t idx = 0u;
  const cJSON *item = NULL;
  cJSON_ArrayForEach(item, entries) {
    if (idx >= EDR_HASH_BLOCKLIST_MAX_ENTRIES) break;
    const cJSON *sha = cJSON_GetObjectItemCaseSensitive(item, "sha256");
    if (!cJSON_IsString(sha)) continue;
    char norm[65];
    if (edr_hash_blocklist_normalize_sha256(sha->valuestring, norm) != 0) continue;
    EdrHashBlockEntry *e = &s_entries[idx++];
    snprintf(e->sha256, sizeof(e->sha256), "%s", norm);
    const cJSON *pv = cJSON_GetObjectItemCaseSensitive(item, "policy_version");
    const cJSON *rid = cJSON_GetObjectItemCaseSensitive(item, "rule_id");
    const cJSON *rsn = cJSON_GetObjectItemCaseSensitive(item, "reason");
    const cJSON *cr = cJSON_GetObjectItemCaseSensitive(item, "created_unix_ms");
    const cJSON *ex = cJSON_GetObjectItemCaseSensitive(item, "expires_unix_ms");
    const cJSON *hc = cJSON_GetObjectItemCaseSensitive(item, "hit_count");
    snprintf(e->policy_version, sizeof(e->policy_version), "%s",
             cJSON_IsString(pv) ? pv->valuestring : "");
    snprintf(e->rule_id, sizeof(e->rule_id), "%s",
             cJSON_IsString(rid) ? rid->valuestring : "block_hash");
    snprintf(e->reason, sizeof(e->reason), "%s",
             cJSON_IsString(rsn) ? rsn->valuestring : "");
    e->created_unix_ms = cJSON_IsNumber(cr) ? (int64_t)cr->valuedouble : 0;
    e->expires_unix_ms = cJSON_IsNumber(ex) ? (int64_t)ex->valuedouble : 0;
    e->hit_count = cJSON_IsNumber(hc) ? (uint64_t)hc->valuedouble : 0u;
    e->active = 1u;
  }
  cJSON_Delete(root);
  return 0;
}

int edr_hash_blocklist_init(const char *storage_path) {
  hb_lock();
  if (storage_path && storage_path[0]) {
    snprintf(s_store_path, sizeof(s_store_path), "%s", storage_path);
  } else {
    const char *env_path = getenv("EDR_HASH_BLOCKLIST_PATH");
    if (env_path && env_path[0]) {
      snprintf(s_store_path, sizeof(s_store_path), "%s", env_path);
    } else {
      s_store_path[0] = '\0';
    }
  }
  int rc = hb_load_locked();
  hb_unlock();
  edr_detection_register_hash_blocklist_fn(edr_hash_blocklist_is_blocked);
  return rc;
}

void edr_hash_blocklist_shutdown(void) {
  edr_detection_register_hash_blocklist_fn(NULL);
  hb_lock();
  (void)hb_save_locked();
  memset(s_entries, 0, sizeof(s_entries));
  s_store_path[0] = '\0';
  hb_unlock();
}

void edr_hash_blocklist_clear_for_test(void) {
  hb_lock();
  memset(s_entries, 0, sizeof(s_entries));
  hb_unlock();
}

int edr_hash_blocklist_add(const char *sha256, const char *policy_version,
                           const char *rule_id, const char *reason,
                           int64_t expires_unix_ms) {
  char norm[65];
  if (edr_hash_blocklist_normalize_sha256(sha256, norm) != 0) return -1;
  int64_t now_ms = hb_now_unix_ms();

  hb_lock();
  size_t empty_idx = EDR_HASH_BLOCKLIST_MAX_ENTRIES;
  size_t evict_idx = 0u;
  int64_t oldest_ts = INT64_MAX;
  for (size_t i = 0u; i < EDR_HASH_BLOCKLIST_MAX_ENTRIES; i++) {
    EdrHashBlockEntry *e = &s_entries[i];
    if (e->active && e->expires_unix_ms > 0 && now_ms > e->expires_unix_ms) {
      e->active = 0u;
    }
    if (e->active && strcmp(e->sha256, norm) == 0) {
      snprintf(e->policy_version, sizeof(e->policy_version), "%s",
               policy_version ? policy_version : "");
      snprintf(e->rule_id, sizeof(e->rule_id), "%s",
               (rule_id && rule_id[0]) ? rule_id : "block_hash");
      snprintf(e->reason, sizeof(e->reason), "%s", reason ? reason : "");
      e->expires_unix_ms = expires_unix_ms;
      int rc = hb_save_locked();
      hb_unlock();
      return rc;
    }
    if (!e->active && empty_idx == EDR_HASH_BLOCKLIST_MAX_ENTRIES) {
      empty_idx = i;
    }
    if (e->active && e->created_unix_ms < oldest_ts) {
      oldest_ts = e->created_unix_ms;
      evict_idx = i;
    }
  }
  size_t slot = (empty_idx < EDR_HASH_BLOCKLIST_MAX_ENTRIES) ? empty_idx : evict_idx;
  EdrHashBlockEntry *dst = &s_entries[slot];
  memset(dst, 0, sizeof(*dst));
  snprintf(dst->sha256, sizeof(dst->sha256), "%s", norm);
  snprintf(dst->policy_version, sizeof(dst->policy_version), "%s",
           policy_version ? policy_version : "");
  snprintf(dst->rule_id, sizeof(dst->rule_id), "%s",
           (rule_id && rule_id[0]) ? rule_id : "block_hash");
  snprintf(dst->reason, sizeof(dst->reason), "%s", reason ? reason : "");
  dst->created_unix_ms = now_ms;
  dst->expires_unix_ms = expires_unix_ms;
  dst->active = 1u;
  int rc = hb_save_locked();
  hb_unlock();
  return rc;
}

int edr_hash_blocklist_remove(const char *sha256) {
  char norm[65];
  if (edr_hash_blocklist_normalize_sha256(sha256, norm) != 0) return -1;
  hb_lock();
  int found = 0;
  for (size_t i = 0u; i < EDR_HASH_BLOCKLIST_MAX_ENTRIES; i++) {
    if (s_entries[i].active && strcmp(s_entries[i].sha256, norm) == 0) {
      s_entries[i].active = 0u;
      found = 1;
    }
  }
  if (found) (void)hb_save_locked();
  hb_unlock();
  return found ? 0 : 1;
}

int edr_hash_blocklist_is_blocked(const char *sha256, int64_t now_unix_ms,
                                  char *out_rule_id, size_t out_rule_cap) {
  char norm[65];
  if (out_rule_id && out_rule_cap > 0u) out_rule_id[0] = '\0';
  if (edr_hash_blocklist_normalize_sha256(sha256, norm) != 0) return 0;
  if (now_unix_ms <= 0) now_unix_ms = hb_now_unix_ms();

  hb_lock();
  int hit = 0;
  for (size_t i = 0u; i < EDR_HASH_BLOCKLIST_MAX_ENTRIES; i++) {
    EdrHashBlockEntry *e = &s_entries[i];
    if (!e->active) continue;
    if (e->expires_unix_ms > 0 && now_unix_ms > e->expires_unix_ms) {
      e->active = 0u;
      continue;
    }
    if (strcmp(e->sha256, norm) == 0) {
      e->hit_count++;
      hit = 1;
      if (out_rule_id && out_rule_cap > 0u) {
        snprintf(out_rule_id, out_rule_cap, "%s", e->rule_id[0] ? e->rule_id : "block_hash");
      }
      break;
    }
  }
  hb_unlock();
  return hit;
}

size_t edr_hash_blocklist_count(void) {
  int64_t now_ms = hb_now_unix_ms();
  size_t n = 0u;
  hb_lock();
  for (size_t i = 0u; i < EDR_HASH_BLOCKLIST_MAX_ENTRIES; i++) {
    if (!s_entries[i].active) continue;
    if (s_entries[i].expires_unix_ms > 0 && now_ms > s_entries[i].expires_unix_ms) continue;
    n++;
  }
  hb_unlock();
  return n;
}

static int file_sha256_match(const char *path, const char expected_norm[65]) {
  if (!path || !path[0]) return 0;
  FILE *fp = fopen(path, "rb");
  if (!fp) return -1;
  EdrSha256Ctx ctx;
  edr_sha256_init(&ctx);
  uint8_t buf[8192];
  size_t nr = 0u;
  while ((nr = fread(buf, 1u, sizeof(buf), fp)) > 0u) {
    edr_sha256_update(&ctx, buf, nr);
  }
  fclose(fp);
  uint8_t digest[EDR_SHA256_DIGEST_LEN];
  edr_sha256_final(&ctx, digest);
  static const char kHex[] = "0123456789abcdef";
  char actual[65];
  for (size_t i = 0u; i < EDR_SHA256_DIGEST_LEN; i++) {
    actual[i * 2u] = kHex[(digest[i] >> 4) & 0x0fu];
    actual[i * 2u + 1u] = kHex[digest[i] & 0x0fu];
  }
  actual[64] = '\0';
  return strcmp(actual, expected_norm) == 0 ? 1 : 0;
}

static EdrCommandExecutionStatus block_result(const char *id, const char *cmd_type,
                                              const EdrSoarCommandMeta *meta,
                                              const char *sha256, const char *policy_ver,
                                              EdrCommandExecutionStatus status,
                                              int exit_code, const char *reason,
                                              int quarantined) {
  char detail[768];
  int verified = (status == EdrCmdExecOk);
  snprintf(detail, sizeof(detail),
           "{\"schema\":\"edr.hash_block_response.v1\",\"action\":\"%s\","
           "\"sha256\":\"%s\",\"policy_version\":\"%s\","
           "\"active_entries\":%zu,\"target_quarantined\":%s,"
           "\"reason\":\"%s\",\"enforcement_verified\":%s}",
           cmd_type, sha256 ? sha256 : "", policy_ver ? policy_ver : "",
           edr_hash_blocklist_count(), quarantined ? "true" : "false",
           reason ? reason : "", verified ? "true" : "false");
  int persisted = edr_command_emit_always_typed_status(
      id, cmd_type, meta, status, exit_code, detail,
      status == EdrCmdExecOk ? "ok" : status == EdrCmdExecRejected ? "denied" : "failed");
  return persisted == 0 ? status : EdrCmdExecFailed;
}

EdrCommandExecutionStatus edr_command_block_hash(const char *id, const uint8_t *payload,
                                                 size_t payload_len,
                                                 const EdrSoarCommandMeta *meta) {
  char sha_norm[65] = {0};
  char policy_ver[64] = {0};
  char rule_id[64] = "manual_block_hash";
  char reason[128] = {0};
  char target_path[512] = {0};
  int64_t expires_ms = 0;

  cJSON *root = payload ? cJSON_ParseWithLength((const char *)payload, payload_len) : NULL;
  const cJSON *j_sha = cJSON_GetObjectItemCaseSensitive(root, "sha256");
  const cJSON *j_pv = cJSON_GetObjectItemCaseSensitive(root, "policy_version");
  const cJSON *j_rid = cJSON_GetObjectItemCaseSensitive(root, "rule_id");
  const cJSON *j_rsn = cJSON_GetObjectItemCaseSensitive(root, "reason");
  const cJSON *j_path = cJSON_GetObjectItemCaseSensitive(root, "target_path");
  const cJSON *j_ttl = cJSON_GetObjectItemCaseSensitive(root, "ttl_seconds");

  if (!cJSON_IsString(j_sha) ||
      edr_hash_blocklist_normalize_sha256(j_sha->valuestring, sha_norm) != 0) {
    cJSON_Delete(root);
    return block_result(id, "block_hash", meta, "", "", EdrCmdExecRejected, 2,
                        "valid_sha256_required", 0);
  }
  if (cJSON_IsString(j_pv)) snprintf(policy_ver, sizeof(policy_ver), "%s", j_pv->valuestring);
  if (cJSON_IsString(j_rid) && j_rid->valuestring[0]) {
    snprintf(rule_id, sizeof(rule_id), "%s", j_rid->valuestring);
  }
  if (cJSON_IsString(j_rsn)) snprintf(reason, sizeof(reason), "%s", j_rsn->valuestring);
  if (cJSON_IsString(j_path)) snprintf(target_path, sizeof(target_path), "%s", j_path->valuestring);
  if (cJSON_IsNumber(j_ttl) && j_ttl->valuedouble > 0) {
    expires_ms = hb_now_unix_ms() + (int64_t)(j_ttl->valuedouble * 1000.0);
  }
  cJSON_Delete(root);

  if (!edr_command_dangerous_enabled()) {
    return block_result(id, "block_hash", meta, sha_norm, policy_ver, EdrCmdExecRejected, 1,
                        "policy_disabled", 0);
  }
  if (edr_command_cancel_requested(id)) {
    return block_result(id, "block_hash", meta, sha_norm, policy_ver, EdrCmdExecFailed, 130,
                        "cancelled_before_execution", 0);
  }

  int quarantined = 0;
  if (target_path[0]) {
    int match = file_sha256_match(target_path, sha_norm);
    if (match == 0) {
      return block_result(id, "block_hash", meta, sha_norm, policy_ver, EdrCmdExecRejected, 7,
                          "target_path_hash_mismatch", 0);
    }
  }

  if (edr_hash_blocklist_add(sha_norm, policy_ver, rule_id, reason, expires_ms) != 0) {
    return block_result(id, "block_hash", meta, sha_norm, policy_ver, EdrCmdExecFailed, 4,
                        "blocklist_persist_failed", 0);
  }
  return block_result(id, "block_hash", meta, sha_norm, policy_ver, EdrCmdExecOk, 0,
                      "hash_blocklist_enforced", quarantined);
}

EdrCommandExecutionStatus edr_command_unblock_hash(const char *id, const uint8_t *payload,
                                                   size_t payload_len,
                                                   const EdrSoarCommandMeta *meta) {
  char sha_norm[65] = {0};
  cJSON *root = payload ? cJSON_ParseWithLength((const char *)payload, payload_len) : NULL;
  const cJSON *j_sha = cJSON_GetObjectItemCaseSensitive(root, "sha256");
  if (!cJSON_IsString(j_sha) ||
      edr_hash_blocklist_normalize_sha256(j_sha->valuestring, sha_norm) != 0) {
    cJSON_Delete(root);
    return block_result(id, "unblock_hash", meta, "", "", EdrCmdExecRejected, 2,
                        "valid_sha256_required", 0);
  }
  cJSON_Delete(root);
  if (!edr_command_dangerous_enabled()) {
    return block_result(id, "unblock_hash", meta, sha_norm, "", EdrCmdExecRejected, 1,
                        "policy_disabled", 0);
  }
  int rc = edr_hash_blocklist_remove(sha_norm);
  return block_result(id, "unblock_hash", meta, sha_norm, "", EdrCmdExecOk, 0,
                      rc == 0 ? "hash_blocklist_removed" : "hash_not_present", 0);
}
