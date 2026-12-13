#include "edr/p0_deferred_snapshot.h"
#include "edr/storage_queue.h"
#include "edr/process_generation.h"
#include "cJSON.h"
#include <errno.h>
#include <float.h>
#include <limits.h>
#include <math.h>
#include <stddef.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

enum FieldKind { F_TEXT, F_UNSIGNED, F_SIGNED, F_FLOAT, F_MITRE };
typedef struct { const char *name; size_t offset, size; enum FieldKind kind; } Field;
#define FIELD(n,k) {#n, offsetof(EdrBehaviorRecord,n), sizeof(((EdrBehaviorRecord *)0)->n), k},
#define TEXT(n) FIELD(n,F_TEXT)
#define UNSIGNED(n) FIELD(n,F_UNSIGNED)
#define SIGNED(n) FIELD(n,F_SIGNED)
#define FLOAT(n) FIELD(n,F_FLOAT)
#define MITRE(n) FIELD(n,F_MITRE)
static const Field fields[] = {
#include "p0_deferred_fields.inc"
};
#undef MITRE
#undef FLOAT
#undef SIGNED
#undef UNSIGNED
#undef TEXT
#undef FIELD

enum { SNAPSHOT_V2_FIELDS = 7, SNAPSHOT_V3_FIELDS = 2, SNAPSHOT_V4_FIELDS = 1 };
enum { SNAPSHOT_FORK_CREATOR = 6 };
static size_t snapshot_field_count(int schema) {
  size_t count = sizeof(fields)/sizeof(fields[0]);
  if (schema == 1) return count - SNAPSHOT_V2_FIELDS - SNAPSHOT_V3_FIELDS - SNAPSHOT_V4_FIELDS;
  if (schema == 2) return count - SNAPSHOT_V3_FIELDS - SNAPSHOT_V4_FIELDS;
  return schema == 3 ? count - SNAPSHOT_V4_FIELDS : count;
}

static int parent_pid_state_valid(const EdrBehaviorRecord *r) {
  switch (r->parent_pid_state) {
    case EDR_PARENT_PID_KNOWN: return r->ppid != 0u;
    case EDR_PARENT_PID_UNKNOWN:
    case EDR_PARENT_PID_EXPLICIT_ZERO:
    case EDR_PARENT_PID_INVALID: return r->ppid == 0u;
    case EDR_PARENT_PID_CONFLICT: return 1;
    default: return 0;
  }
}

static uint64_t load_unsigned(const void *p, size_t n) {
  uint64_t a; uint32_t b; uint8_t c;
  if (n == sizeof(a)) { memcpy(&a,p,n); return a; }
  if (n == sizeof(b)) { memcpy(&b,p,n); return b; }
  memcpy(&c,p,1); return c;
}
static int64_t load_signed(const void *p, size_t n) {
  int64_t a; int b;
  if (n == sizeof(a)) { memcpy(&a,p,n); return a; }
  memcpy(&b,p,sizeof(b)); return b;
}
static int add_text(cJSON *o, const char *key, const char *s, size_t cap) {
  return memchr(s,0,cap) && cJSON_AddStringToObject(o,key,s) != NULL;
}
static int copy_text(const cJSON *o, const char *key, char *out, size_t cap) {
  const cJSON *v = cJSON_GetObjectItemCaseSensitive(o,key);
  if (!cJSON_IsString(v) || !v->valuestring || strlen(v->valuestring) >= cap) return 0;
  memcpy(out,v->valuestring,strlen(v->valuestring)+1u);
  return 1;
}

static int command_fact_matches(const EdrBehaviorRecord *r, const char *value, int parent) {
  const char *preview = parent ? r->parent_cmdline : r->cmdline;
  if (!value || !value[0]) return 1;
  if (strlen(value) >= EDR_PROCESS_COMMAND_FACT_CAP ||
      !r->process_start_key || !r->process_creation_filetime_100ns ||
      !memchr(preview, 0, EDR_BR_STR_CMDLINE) || strncmp(value, preview, strlen(preview))) return 0;
  return !parent || (r->ppid && r->parent_process_start_key &&
      r->parent_process_creation_filetime_100ns &&
      r->parent_process_creation_filetime_100ns <= r->process_creation_filetime_100ns);
}

int edr_p0_deferred_snapshot_encode_facts(const EdrBehaviorRecord *r,
    const EdrP0RuleIrBinding *b, const char *rule_id, const EdrCommandFacts *facts,
    char **out, size_t *length) {
  cJSON *root = NULL, *record = NULL;
  char *json = NULL;
  int schema;
  if (!out || !length) return 0;
  *out = NULL; *length = 0u;
  if (!r || !b || !rule_id || !rule_id[0] || strlen(rule_id) >= 64u ||
      !r->event_id[0] || !r->endpoint_id[0] || !r->tenant_id[0] ||
      (facts && (!command_fact_matches(r, facts->subject, 0) ||
                 !command_fact_matches(r, facts->parent, 1)))) return 0;
  int limit_marker = edr_has_omission_span(r->source_truncated_fields, EDR_LINUX_DEPTH_LIMIT_MARKER,
                                            sizeof(EDR_LINUX_DEPTH_LIMIT_MARKER)-1);
  if (limit_marker != (r->process_chain_depth_lower_bound != 0)) return 0;
  if (limit_marker &&
      (r->process_chain_depth_lower_bound != 128 || r->process_chain_depth ||
       !r->process_chain_depth_observed || !edr_behavior_parent_context_bound(r) ||
       strcmp(r->syscall_sensor, "ebpf") || strcmp(r->process_generation_source, "linux_task_start_boottime") ||
       strcmp(r->parent_resolution_source, "live_parent_generation"))) return 0;
  /* Ordinary P0 records still use the original format, including across an
   * installer rollback. Only actual new syscall facts need schema 2. */
  schema = r->syscall_name[0] || r->syscall_sensor[0] || r->syscall_result ||
           r->syscall_target_pid || r->syscall_result_known || r->syscall_success ||
           r->syscall_success_known ? 2 : 1;
  if (r->parent_process_start_key || r->parent_process_creation_filetime_100ns ||
      (facts && (facts->subject || facts->parent))) schema = 3;
  /* KNOWN/nonzero and legacy UNKNOWN are already represented by PPID in the
   * supported old layouts. Only provenance that those layouts cannot express
   * needs schema 4; never append a field to schema 1/2/3 or rewrite old bytes. */
  if (r->parent_pid_state != EDR_PARENT_PID_UNKNOWN) {
    if (!parent_pid_state_valid(r)) return 0;
    if (r->parent_pid_state != EDR_PARENT_PID_KNOWN) schema = 4;
  }
#ifdef __linux__
  if (r->linux_audit_fork_creator[0]) {
    if (strcmp(rule_id, EDR_LINUX_FORK_CREATOR_RULE_ID) || !edr_behavior_audit_fork_parent_name(r) ||
        r->parent_name[0] || r->parent_path[0] || r->parent_cmdline[0]) return 0;
    schema = SNAPSHOT_FORK_CREATOR;
  }
#endif
  root = cJSON_CreateObject();
  if (!root || !cJSON_AddNumberToObject(root,"schema",schema) ||
      !cJSON_AddStringToObject(root,"rule_id",rule_id) ||
      !add_text(root,"bundle_version",b->rules_bundle_version,sizeof(b->rules_bundle_version)) ||
      !add_text(root,"bundle_sha256",b->artifact_sha256,sizeof(b->artifact_sha256)) ||
      !(record = cJSON_AddObjectToObject(root,"record"))) goto done;
#ifdef __linux__
  if (schema == SNAPSHOT_FORK_CREATOR &&
      !add_text(root, "fork_creator_name", r->linux_audit_fork_creator,
                sizeof(r->linux_audit_fork_creator))) goto done;
#endif
  for (size_t i=0; i<snapshot_field_count(schema); ++i) {
    const Field *f = &fields[i];
    const void *p = (const char *)r + f->offset;
    char number[32];
    if (f->kind == F_TEXT) {
      if (!add_text(record,f->name,p,f->size)) goto done;
    } else if (f->kind == F_MITRE) {
      cJSON *array = cJSON_AddArrayToObject(record,f->name);
      if (!array) goto done;
      for (size_t j=0; j<EDR_BR_MAX_MITRE; ++j) {
        cJSON *v;
        if (!memchr(r->mitre_ttps[j],0,sizeof(r->mitre_ttps[j]))) goto done;
        v = cJSON_CreateString(r->mitre_ttps[j]);
        if (!v) goto done;
        if (!cJSON_AddItemToArray(array,v)) { cJSON_Delete(v); goto done; }
      }
    } else if (f->kind == F_FLOAT) {
      float value; memcpy(&value,p,sizeof(value));
      if (!isfinite(value) || !cJSON_AddNumberToObject(record,f->name,value)) goto done;
    } else {
      if (f->kind == F_UNSIGNED)
        snprintf(number,sizeof(number),"%llu",(unsigned long long)load_unsigned(p,f->size));
      else snprintf(number,sizeof(number),"%lld",(long long)load_signed(p,f->size));
      if (!cJSON_AddStringToObject(record,f->name,number)) goto done;
    }
  }
  if (schema >= 3) {
    cJSON *values = cJSON_AddObjectToObject(root, "command_facts");
    if (!values || !cJSON_AddStringToObject(values, "subject", facts && facts->subject ? facts->subject : "") ||
        !cJSON_AddStringToObject(values, "parent", facts && facts->parent ? facts->parent : "")) goto done;
  }
  json = cJSON_PrintUnformatted(root);
  if (json && strlen(json) > EDR_STORAGE_QUEUE_P0_DEFERRED_MAX_PAYLOAD_BYTES) {
    cJSON_free(json); json = NULL;
  }
  if (json) { *length = strlen(json); *out = json; }
done:
  cJSON_Delete(root);
  return json != NULL;
}

int edr_p0_deferred_snapshot_decode_facts(const char *json, size_t length,
    EdrBehaviorRecord *r, EdrP0RuleIrBinding *b, char *rule_id, size_t rule_cap,
    EdrCommandFacts *facts) {
  const char *end = NULL;
  cJSON *root = NULL;
  const cJSON *record, *schema;
  int ok = 0;
  size_t field_count;
  if (facts) memset(facts, 0, sizeof(*facts));
  if (!json || !length || length > EDR_STORAGE_QUEUE_P0_DEFERRED_MAX_PAYLOAD_BYTES ||
      !r || !b || !rule_id || !rule_cap) return 0;
  memset(r,0,sizeof(*r)); memset(b,0,sizeof(*b)); rule_id[0]=0;
  root = cJSON_ParseWithLengthOpts(json,length,&end,0);
  if (!root || end != json+length || !cJSON_IsObject(root)) goto done;
  schema=cJSON_GetObjectItemCaseSensitive(root,"schema");
  record=cJSON_GetObjectItemCaseSensitive(root,"record");
  if (!cJSON_IsNumber(schema) || schema->valuedouble != schema->valueint ||
      (schema->valueint < 1 || schema->valueint > 4)) {
#ifdef __linux__
    if (!cJSON_IsNumber(schema) || schema->valuedouble != SNAPSHOT_FORK_CREATOR) goto done;
#else
    goto done;
#endif
  }
  if (cJSON_GetArraySize(root) !=
      (schema->valueint == SNAPSHOT_FORK_CREATOR ? 7 : schema->valueint >= 3 ? 6 : 5)) goto done;
  field_count = snapshot_field_count(schema->valueint);
  if (!cJSON_IsObject(record) || cJSON_GetArraySize(record)!=(int)field_count ||
      !copy_text(root,"rule_id",rule_id,rule_cap) ||
      !copy_text(root,"bundle_version",b->rules_bundle_version,sizeof(b->rules_bundle_version)) ||
      !copy_text(root,"bundle_sha256",b->artifact_sha256,sizeof(b->artifact_sha256))) goto done;
  for (size_t i=0; i<field_count; ++i) {
    const Field *f=&fields[i];
    void *p=(char *)r+f->offset;
    const cJSON *v=cJSON_GetObjectItemCaseSensitive(record,f->name);
    char canonical[32], *tail=NULL;
    if (f->kind==F_TEXT) {
      if (!copy_text(record,f->name,p,f->size)) goto done;
    } else if (f->kind==F_MITRE) {
      if (!cJSON_IsArray(v) || cJSON_GetArraySize(v)!=EDR_BR_MAX_MITRE) goto done;
      for (size_t j=0; j<EDR_BR_MAX_MITRE; ++j) {
        const cJSON *s=cJSON_GetArrayItem(v,(int)j);
        if (!cJSON_IsString(s) || !s->valuestring || strlen(s->valuestring)>=sizeof(r->mitre_ttps[j])) goto done;
        memcpy(r->mitre_ttps[j],s->valuestring,strlen(s->valuestring)+1u);
      }
    } else if (f->kind==F_FLOAT) {
      float value;
      if (!cJSON_IsNumber(v) || !isfinite(v->valuedouble) || fabs(v->valuedouble)>FLT_MAX) goto done;
      value=(float)v->valuedouble; memcpy(p,&value,sizeof(value));
    } else {
      if (!cJSON_IsString(v) || !v->valuestring || !v->valuestring[0]) goto done;
      errno=0;
      if (f->kind==F_UNSIGNED) {
        uint64_t a=(uint64_t)strtoull(v->valuestring,&tail,10);
        snprintf(canonical,sizeof(canonical),"%llu",(unsigned long long)a);
        if (errno || !tail || *tail || strcmp(canonical,v->valuestring)) goto done;
        if (f->size==8u) memcpy(p,&a,8u);
        else if (f->size==4u && a<=UINT32_MAX) { uint32_t n=(uint32_t)a; memcpy(p,&n,4u); }
        else if (f->size==1u && a<=UINT8_MAX) { uint8_t n=(uint8_t)a; memcpy(p,&n,1u); }
        else goto done;
      } else {
        int64_t a=(int64_t)strtoll(v->valuestring,&tail,10);
        snprintf(canonical,sizeof(canonical),"%lld",(long long)a);
        if (errno || !tail || *tail || strcmp(canonical,v->valuestring)) goto done;
        if (f->size==8u) memcpy(p,&a,8u);
        else if (f->size==sizeof(int) && a>=INT_MIN && a<=INT_MAX) { int n=(int)a; memcpy(p,&n,sizeof(n)); }
        else goto done;
      }
    }
  }
  if (!rule_id[0] || !r->event_id[0] || !r->endpoint_id[0] || !r->tenant_id[0] ||
      r->mitre_ttp_count<0 || r->mitre_ttp_count>(int)EDR_BR_MAX_MITRE) goto done;
  if (schema->valueint == 4 && !parent_pid_state_valid(r)) goto done;
#ifdef __linux__
  if (schema->valueint == SNAPSHOT_FORK_CREATOR &&
      (strcmp(rule_id, EDR_LINUX_FORK_CREATOR_RULE_ID) || !parent_pid_state_valid(r) ||
       r->parent_name[0] || r->parent_path[0] || r->parent_cmdline[0] ||
       !copy_text(root, "fork_creator_name", r->linux_audit_fork_creator,
                  sizeof(r->linux_audit_fork_creator)) || !edr_behavior_audit_fork_parent_name(r))) goto done;
#endif
  /* Restore the bounded walk from the same authenticated source snapshot,
   * including both generations. Existing schemas and exact-depth values do
   * not change. A marker alone cannot supply parent identity. */
  if (edr_has_omission_span(r->source_truncated_fields, EDR_LINUX_DEPTH_LIMIT_MARKER, sizeof(EDR_LINUX_DEPTH_LIMIT_MARKER)-1)) {
    if (schema->valueint < 3 || r->type != EDR_EVENT_PROCESS_CREATE || !r->pid ||
        !edr_behavior_parent_pid_usable(r) || r->pid == r->ppid ||
        r->process_chain_depth || !r->parent_process_start_key ||
        r->parent_process_start_key >= r->process_start_key ||
        !r->parent_process_creation_filetime_100ns ||
        r->parent_process_creation_filetime_100ns > r->process_creation_filetime_100ns ||
        strcmp(r->syscall_sensor, "ebpf") ||
        strcmp(r->process_generation_source, "linux_task_start_boottime") ||
        strcmp(r->parent_resolution_source, "live_parent_generation")) goto done;
    r->process_chain_depth_observed = 1;
    r->process_chain_depth_lower_bound = 128;
  }
  if (schema->valueint >= 3) {
    const cJSON *values = cJSON_GetObjectItemCaseSensitive(root, "command_facts");
    const char *names[] = {"subject", "parent"};
    if (!cJSON_IsObject(values) || cJSON_GetArraySize(values) != 2) goto done;
    for (int i = 0; i < 2; ++i) {
      const cJSON *value = cJSON_GetObjectItemCaseSensitive(values, names[i]);
      if (!cJSON_IsString(value) || !command_fact_matches(r, value->valuestring, i)) goto done;
      if (value->valuestring[0]) {
        char *copy;
        if (!facts || !(copy = malloc(strlen(value->valuestring) + 1u))) goto done;
        strcpy(copy, value->valuestring);
        if (i) facts->parent = copy; else facts->subject = copy;
      }
    }
  }
  ok=1;
done:
  cJSON_Delete(root);
  if (!ok) {
    memset(r,0,sizeof(*r)); memset(b,0,sizeof(*b)); rule_id[0]=0;
    if (facts) { free(facts->subject); free(facts->parent); memset(facts, 0, sizeof(*facts)); }
  }
  return ok;
}

int edr_p0_deferred_snapshot_encode(const EdrBehaviorRecord *r,
    const EdrP0RuleIrBinding *b, const char *rule_id, char **out, size_t *length) {
  return edr_p0_deferred_snapshot_encode_facts(r, b, rule_id, NULL, out, length);
}
int edr_p0_deferred_snapshot_decode(const char *json, size_t length,
    EdrBehaviorRecord *r, EdrP0RuleIrBinding *b, char *rule_id, size_t rule_cap) {
  return edr_p0_deferred_snapshot_decode_facts(json, length, r, b, rule_id, rule_cap, NULL);
}
