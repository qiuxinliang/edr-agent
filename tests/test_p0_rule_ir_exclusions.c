/* Exercise the production parser and immutable-snapshot evaluator. Fixtures
 * contain field observations only; no command or fixture path is executed. */
#include "edr/behavior_record.h"
#include "edr/p0_rule_ir.h"

#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#ifdef _WIN32
#include <windows.h>
#else
#include <unistd.h>
#endif

static char s_path[1024];

static int create_fixture(void) {
#ifdef _WIN32
  char directory[MAX_PATH];
  DWORD size = GetTempPathA(sizeof(directory), directory);
  if (!size || size >= sizeof(directory) ||
      !GetTempFileNameA(directory, "p0x", 0u, s_path)) return 0;
  return _putenv_s("EDR_P0_IR_PATH", s_path) == 0 &&
         _putenv_s("EDR_P0_PURPOSE_ARCHIVE_BASE", s_path) == 0;
#else
  snprintf(s_path, sizeof(s_path), "/tmp/edr-p0-exclusions-XXXXXX");
  int fd = mkstemp(s_path);
  if (fd < 0) return 0;
  close(fd);
  return setenv("EDR_P0_IR_PATH", s_path, 1) == 0 &&
         setenv("EDR_P0_PURPOSE_ARCHIVE_BASE", s_path, 1) == 0;
#endif
}

static int write_bundle_rule(unsigned schema, const char *event, const char *condition,
                             const char *effect, const char *id) {
  FILE *file = fopen(s_path, "wb");
  if (!file) return 0;
  int wrote = fprintf(file,
      "{\"kind\":\"" EDR_P0_RULE_IR_BUNDLE_KIND "\",\"ir_schema_version\":%u,"
      "\"rules_bundle_version\":\"exclusion-contract\",\"rule_count\":1,"
      "\"sensor_interest_manifest_sha256\":\"aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa\","
      "\"sensor_interest_manifest_hash_mode\":\"raw-json-v1-p0-artifact-sha256-zeroed\","
      "\"rules\":[{\"effect\":\"%s\",\"id\":\"%s\",\"event_type\":\"%s\",\"condition\":%s}]}",
      schema, effect, id, event, condition);
  int closed = fclose(file);
  return wrote > 0 && closed == 0;
}

static int write_bundle_effect(unsigned schema, const char *event, const char *condition, const char *effect) {
  return write_bundle_rule(schema, event, condition, effect, "test");
}

static int write_bundle(unsigned schema, const char *event, const char *condition) {
  return write_bundle_effect(schema, event, condition, "security_alert");
}

static int load_rule(const char *event, const char *condition) {
  if (!write_bundle(EDR_P0_RULE_IR_SCHEMA_VERSION, event, condition) ||
      !edr_p0_rule_ir_validate_candidate_path(s_path)) return 0;
  edr_p0_rule_ir_reload();
  return edr_p0_rule_ir_is_ready() && edr_p0_rule_ir_rule_count() == 1;
}

static int matches(const EdrBehaviorRecord *record, int expected, const char *label) {
  EdrP0RuleIrEvaluation evaluation;
  if (!edr_p0_rule_ir_evaluate_record(record, NULL, &evaluation)) {
    fprintf(stderr, "unavailable evaluator: %s\n", label);
    return 0;
  }
  int matched = evaluation.match_count == 1u;
  edr_p0_rule_ir_evaluation_free(&evaluation);
  if (matched != expected) {
    fprintf(stderr, "exclusion contract: %s expected=%d actual=%d\n", label, expected, matched);
    return 0;
  }
  return 1;
}

static void record_init(EdrBehaviorRecord *record, EdrEventType type) {
  edr_behavior_record_init(record);
  record->type = type;
  record->ppid = 21u;
  record->parent_pid_state = EDR_PARENT_PID_KNOWN;
  record->net_dport = 1080u;
  snprintf(record->process_name, sizeof(record->process_name), "reader.exe");
  snprintf(record->parent_name, sizeof(record->parent_name), "launcher.exe");
  snprintf(record->cmdline, sizeof(record->cmdline), "reader.exe trigger");
  if (type==EDR_EVENT_SCRIPT_POWERSHELL || type==EDR_EVENT_SCRIPT_WMI)
    snprintf(record->script_snippet,sizeof(record->script_snippet),"reader.exe trigger");
  snprintf(record->exe_path, sizeof(record->exe_path), "C:\\Trusted\\reader.exe");
  snprintf(record->file_path, sizeof(record->file_path), "C:\\protected\\Login Data");
  snprintf(record->network_aux_path, sizeof(record->network_aux_path), "C:\\protected\\Login Data");
}

static int name_exclusions(void) {
  static const struct {
    const char *key;
    const char *values;
    int parent;
  } cases[] = {
    {"process_name_not_in", "[\"browser.exe\"]", 0},
    {"parent_name_not_in", "[\"browser.exe\"]", 1},
    {"process_name_not_regex_any", "[\"(?i)^browser\\\\.exe$\"]", 0},
    {"parent_name_not_regex_any", "[\"(?i)^browser\\\\.exe$\"]", 1},
  };
  static const struct { const char *event; EdrEventType type; } events[] = {
    {"process_create", EDR_EVENT_PROCESS_CREATE},
    {"file_read", EDR_EVENT_FILE_READ},
    {"file_write", EDR_EVENT_FILE_WRITE},
    {"script_powershell", EDR_EVENT_SCRIPT_POWERSHELL},
    {"script_wmi", EDR_EVENT_SCRIPT_WMI},
    {"network_connect", EDR_EVENT_NET_CONNECT},
  };
  for (size_t e = 0u; e < sizeof(events) / sizeof(events[0]); ++e) {
    for (size_t i = 0u; i < sizeof(cases) / sizeof(cases[0]); ++i) {
      if (events[e].type == EDR_EVENT_NET_CONNECT && cases[i].parent) continue;
      char condition[1024];
      const char *positive = events[e].type == EDR_EVENT_NET_CONNECT
          ? "\"remote_port_in\":[1080]"
          : "\"command_regex_any\":[\"trigger\"]";
      snprintf(condition, sizeof(condition), "{%s,\"%s\":%s}", positive, cases[i].key, cases[i].values);
      if (!load_rule(events[e].event, condition)) return 0;
      EdrBehaviorRecord record;
      record_init(&record, events[e].type);
      if (!matches(&record, 1, "unlisted actor remains detected")) return 0;
      char *field = cases[i].parent ? record.parent_name : record.process_name;
      size_t cap = cases[i].parent ? sizeof(record.parent_name) : sizeof(record.process_name);
      snprintf(field, cap, "BROWSER.EXE");
      if (!matches(&record, 0, "matching actual name is excluded")) return 0;
      if (events[e].type == EDR_EVENT_PROCESS_CREATE &&
          edr_p0_rule_ir_matches("test", record.process_name, record.cmdline,
                                 record.parent_name, 0)) return 0;
      const char *marker = cases[i].parent ? "source.parent_name" : "source.process_name";
      edr_behavior_mark_source_truncated(&record, marker);
      /* FileRead independently requires an intact actor name before P0.
       * Keep that source-quality boundary while testing optional exclusions. */
      if (events[e].type != EDR_EVENT_FILE_READ || cases[i].parent) {
        if (!matches(&record, 1, "truncated exclusion cannot grant an exception")) return 0;
      }
      edr_behavior_resolve_source_truncated(&record, marker);
      field[0] = '\0';
      if (!matches(&record, 1, "absent exclusion field retains positive detection")) return 0;
      snprintf(record.cmdline, sizeof(record.cmdline), "browser.exe trigger");
      snprintf(record.file_path, sizeof(record.file_path), "C:\\browser.exe\\Login Data");
      snprintf(record.exe_path, sizeof(record.exe_path), "C:\\browser.exe\\reader.exe");
      if (!matches(&record, 1, "name exclusions ignore other text fields")) return 0;
    }
  }
  return 1;
}

static int empty_and_path_exclusions(void) {
  EdrBehaviorRecord record;
  static const char *keys[] = {"process_name_not_regex_any", "parent_name_not_regex_any", "file_path_not_regex_any"};
  for (size_t i = 0u; i < sizeof(keys) / sizeof(keys[0]); ++i) {
    char condition[1024];
    snprintf(condition, sizeof(condition),
        "{\"command_regex_any\":[\"trigger\"],\"%s\":[\"^$\"]}", keys[i]);
    if (!load_rule("file_write", condition)) return 0;
    record_init(&record, EDR_EVENT_FILE_WRITE);
    record.process_name[0] = record.parent_name[0] = record.file_path[0] = '\0';
    if (!matches(&record, 1, "empty evidence does not match an exclusion regex")) return 0;
  }
  static const struct { const char *event; EdrEventType type; } events[] = {
    {"file_read", EDR_EVENT_FILE_READ}, {"file_write", EDR_EVENT_FILE_WRITE},
    {"network_connect", EDR_EVENT_NET_CONNECT},
  };
  for (size_t i = 0u; i < sizeof(events) / sizeof(events[0]); ++i) {
    char condition[1024];
    const char *positive = events[i].type == EDR_EVENT_NET_CONNECT
        ? "\"remote_port_in\":[1080]" : "\"process_name_in\":[\"reader.exe\"]";
    snprintf(condition, sizeof(condition),
        "{%s,\"file_path_not_regex_any\":[\"(?i)cache\"]}", positive);
    if (!load_rule(events[i].event, condition)) return 0;
    record_init(&record, events[i].type);
    if (!matches(&record, 1, "unlisted path remains detected")) return 0;
    char *field = events[i].type == EDR_EVENT_NET_CONNECT ? record.network_aux_path : record.file_path;
    size_t cap = events[i].type == EDR_EVENT_NET_CONNECT ? sizeof(record.network_aux_path) : sizeof(record.file_path);
    snprintf(field, cap, "C:\\cache\\Login Data");
    if (!matches(&record, 0, "matching observed path is excluded")) return 0;
    const char *marker = events[i].type == EDR_EVENT_NET_CONNECT
        ? "source.network_aux_path" : "source.file_path";
    edr_behavior_mark_source_truncated(&record, marker);
    if (events[i].type != EDR_EVENT_FILE_READ &&
        !matches(&record, 1, "truncated path cannot exempt a positive actor match")) return 0;
    edr_behavior_resolve_source_truncated(&record, marker);
    if (events[i].type == EDR_EVENT_NET_CONNECT) {
      edr_behavior_mark_source_truncated(&record, "source.file_path");
      if (!matches(&record, 0, "unrelated file truncation does not taint network path evidence")) return 0;
      edr_behavior_resolve_source_truncated(&record, "source.file_path");
    }
    field[0] = '\0';
    if (!matches(&record, 1, "missing path does not grant an exception")) return 0;
    snprintf(record.cmdline, sizeof(record.cmdline), "reader.exe cache trigger");
    snprintf(record.exe_path, sizeof(record.exe_path), "C:\\cache\\reader.exe");
    if (!matches(&record, 1, "path exclusion ignores command and image text")) return 0;
  }
  return 1;
}

static int network_positive_path_quality(void) {
  EdrBehaviorRecord record;
  if (!load_rule("network_connect",
      "{\"remote_port_in\":[1080],\"file_path_regex_any\":[\"Login Data$\"]}")) return 0;
  record_init(&record, EDR_EVENT_NET_CONNECT);
  if (!matches(&record, 1, "intact network auxiliary path satisfies positive predicate")) return 0;
  edr_behavior_mark_source_truncated(&record, "source.network_aux_path");
  if (!matches(&record, 0, "positive network path requires its own intact field")) return 0;
  edr_behavior_resolve_source_truncated(&record, "source.network_aux_path");
  edr_behavior_mark_source_truncated(&record, "source.file_path");
  if (!matches(&record, 1, "positive network path ignores unrelated file quality")) return 0;
  record.network_aux_path[0] = '\0';
  return matches(&record, 0, "missing network auxiliary path cannot satisfy positive predicate");
}

static int unknown_source_quality_exclusions(void) {
  static const struct { const char *event; EdrEventType type; } events[] = {
    {"file_write", EDR_EVENT_FILE_WRITE}, {"network_connect", EDR_EVENT_NET_CONNECT},
    {"script_powershell", EDR_EVENT_SCRIPT_POWERSHELL},
    {"script_wmi", EDR_EVENT_SCRIPT_WMI},
  };
  for (size_t i = 0u; i < sizeof(events) / sizeof(events[0]); ++i) {
    EdrBehaviorRecord record;
    char condition[1024];
    const char *positive = events[i].type == EDR_EVENT_NET_CONNECT
        ? "\"remote_port_in\":[1080]" : "\"command_regex_any\":[\"trigger\"]";
    snprintf(condition, sizeof(condition),
        "{%s,\"process_name_not_in\":[\"browser.exe\"]}", positive);
    if (!load_rule(events[i].event, condition)) return 0;
    record_init(&record, events[i].type);
    snprintf(record.process_name, sizeof(record.process_name), "browser.exe");
    if (!matches(&record, 0, "complete observed actor grants configured exception")) return 0;
    snprintf(record.source_completeness, sizeof(record.source_completeness), "NOT_EVALUABLE");
    if (!matches(&record, 1, "not-evaluable source cannot authorize exclusion")) return 0;
    snprintf(record.source_completeness, sizeof(record.source_completeness), "TRUNCATED");
    /* The authoritative consumer already rejects unprojected truncation.
     * The legacy record consumer must also avoid granting an exception. */
    if (!matches(&record, 0, "authoritative consumer retains positive quality boundary") ||
        !edr_p0_rule_ir_br_matches_index(&record, 0)) return 0;
    record.source_completeness[0] = '\0';
    snprintf(record.source_truncated_fields, sizeof(record.source_truncated_fields),
             "source.source_completeness");
    if (!matches(&record, 0, "authoritative consumer rejects unknown quality marker") ||
        !edr_p0_rule_ir_br_matches_index(&record, 0)) return 0;
  }
  return 1;
}

static int script_exclusions_require_observed_names(void) {
  static const struct { const char *event; EdrEventType type; const char *name; } events[] = {
    {"script_powershell", EDR_EVENT_SCRIPT_POWERSHELL, "powershell.exe"},
    {"script_wmi", EDR_EVENT_SCRIPT_WMI, "wmiprvse.exe"},
  };
  for (size_t i = 0u; i < sizeof(events) / sizeof(events[0]); ++i) {
    char condition[1024];
    EdrBehaviorRecord record;
    snprintf(condition, sizeof(condition),
        "{\"process_name_in\":[\"%s\"],\"process_name_not_in\":[\"%s\"]}",
        events[i].name, events[i].name);
    if (!load_rule(events[i].event, condition)) return 0;
    record_init(&record, events[i].type);
    snprintf(record.process_name, sizeof(record.process_name), "%s", events[i].name);
    if (!matches(&record, 0, "observed script actor grants configured exception")) return 0;
    record.process_name[0] = '\0';
    if (!matches(&record, 1, "script default actor satisfies positive but cannot authorize exclusion")) return 0;
  }
  return 1;
}

static int file_process_paths(void) {
  EdrBehaviorRecord record;
  const char *condition = "{\"file_path_regex_any\":[\"Login Data$\"],"
      "\"process_path_regex_any\":[\"(?i)^C:\\\\\\\\Trusted\\\\\\\\reader\\\\.exe$\"]}";
  static const struct { const char *event; EdrEventType type; } events[] = {
    {"file_read", EDR_EVENT_FILE_READ}, {"file_write", EDR_EVENT_FILE_WRITE},
  };
  for (size_t i = 0u; i < sizeof(events) / sizeof(events[0]); ++i) {
    if (!load_rule(events[i].event, condition)) return 0;
    record_init(&record, events[i].type);
    if (!matches(&record, 1, "file rule consumes actor executable path")) return 0;
    edr_behavior_mark_source_truncated(&record, "source.exe_path");
    if (!matches(&record, 0, "positive executable path requires intact evidence")) return 0;
    edr_behavior_resolve_source_truncated(&record, "source.exe_path");
    snprintf(record.exe_path, sizeof(record.exe_path), "C:\\Untrusted\\reader.exe");
    snprintf(record.cmdline, sizeof(record.cmdline), "C:\\Trusted\\reader.exe trigger");
    if (!matches(&record, 0, "command text cannot substitute actor path")) return 0;
    record.exe_path[0] = '\0';
    if (!matches(&record, 0, "missing actor path cannot satisfy positive path predicate")) return 0;
    if (events[i].type == EDR_EVENT_FILE_READ &&
        !edr_p0_rule_ir_file_read_path_may_match(record.file_path, NULL)) return 0;
    if (!load_rule(events[i].event,
        "{\"process_path_regex_any\":[\"(?i)^C:\\\\\\\\Trusted\\\\\\\\reader\\\\.exe$\"]}")) return 0;
    record_init(&record, events[i].type);
    if (!matches(&record, 1, "actor path alone is an evaluable positive constraint")) return 0;
    record.exe_path[0] = '\0';
    if (!matches(&record, 0, "actor path alone still requires its actual field")) return 0;
  }
  return 1;
}

static int rejected_candidate(unsigned schema, const char *event, const char *condition) {
  EdrP0RuleIrBinding before, after;
  if (!edr_p0_rule_ir_get_binding(&before) || !write_bundle(schema, event, condition) ||
      edr_p0_rule_ir_validate_candidate_path(s_path)) return 0;
  edr_p0_rule_ir_reload();
  return edr_p0_rule_ir_get_binding(&after) &&
         before.snapshot_epoch == after.snapshot_epoch &&
         strcmp(before.artifact_sha256, after.artifact_sha256) == 0;
}

static int candidate_contract(void) {
  static const char *new_keys[] = {
    "process_name_not_in", "parent_name_not_in", "process_name_not_regex_any",
    "parent_name_not_regex_any", "file_path_not_regex_any", "process_path_regex_any",
  };
  for (unsigned schema = 2u; schema <= 3u; ++schema) {
    if (!write_bundle(schema, "file_write", "{\"file_path_regex_any\":[\"Login Data$\"]}") ||
        edr_p0_rule_ir_validate_candidate_path(s_path)) return 0;
    for (size_t i = 0u; i < sizeof(new_keys) / sizeof(new_keys[0]); ++i) {
      char condition[1024];
      snprintf(condition, sizeof(condition),
          "{\"file_path_regex_any\":[\"Login Data$\"],\"%s\":[\"browser.exe\"]}", new_keys[i]);
      if (!rejected_candidate(schema, "file_write", condition)) return 0;
    }
  }
  static const char *invalid[] = {
    "{\"process_name_not_in\":[\"browser.exe\"]}",
    "{\"file_path_regex_any\":[\"Login Data$\"],\"process_name_not_in\":null}",
    "{\"file_path_regex_any\":[\"Login Data$\"],\"process_name_not_in\":[]}",
    "{\"file_path_regex_any\":[\"Login Data$\"],\"process_name_not_in\":[\"\"]}",
    "{\"file_path_regex_any\":[\"Login Data$\"],\"process_name_not_regex_any\":[\"[\"]}",
    "{\"file_path_regex_any\":[\"Login Data$\"],\"file_path_not_regex_any\":[\"cache\"],\"file_path_not_regex_any\":[\"other\"]}",
  };
  for (size_t i = 0u; i < sizeof(invalid) / sizeof(invalid[0]); ++i)
    if (!rejected_candidate(EDR_P0_RULE_IR_SCHEMA_VERSION, "file_write", invalid[i])) return 0;
  if (!rejected_candidate(EDR_P0_RULE_IR_SCHEMA_VERSION, "network_connect",
      "{\"remote_port_in\":[1080],\"parent_name_not_in\":[\"launcher.exe\"]}")) return 0;
  char long_name[129], condition[1024];
  memset(long_name, 'a', sizeof(long_name) - 1u); long_name[sizeof(long_name) - 1u] = '\0';
  snprintf(condition, sizeof(condition),
      "{\"file_path_regex_any\":[\"Login Data$\"],\"process_name_not_in\":[\"%s\"]}", long_name);
  if (!rejected_candidate(EDR_P0_RULE_IR_SCHEMA_VERSION, "file_write", condition)) return 0;
  for (int regex = 0; regex <= 1; ++regex) {
    char oversized[2048];
    size_t offset = (size_t)snprintf(oversized, sizeof(oversized),
        "{\"file_path_regex_any\":[\"Login Data$\"],\"%s\":[",
        regex ? "process_name_not_regex_any" : "process_name_not_in");
    for (int i = 0; i < (regex ? 41 : 25); ++i)
      offset += (size_t)snprintf(oversized + offset, sizeof(oversized) - offset,
                                "%s\"browser.exe\"", i ? "," : "");
    snprintf(oversized + offset, sizeof(oversized) - offset, "]}");
    if (!rejected_candidate(EDR_P0_RULE_IR_SCHEMA_VERSION, "file_write", oversized)) return 0;
  }
  return 1;
}

static int parent_predicate_states(void) {
 const char *conditions[]={
  "{\"process_name_in\":[\"tool.exe\"],\"parent_name_in\":[\"launcher.exe\"]}",
  "{\"process_name_in\":[\"tool.exe\"],\"parent_name_not_in\":[\"other.exe\"]}",
  "{\"process_name_in\":[\"tool.exe\"],\"parent_name_regex_any\":[\"^launcher\"]}",
  "{\"process_name_in\":[\"tool.exe\"],\"parent_name_not_regex_any\":[\"^other\"]}",
  "{\"process_name_in\":[\"tool.exe\"],\"process_chain_depth_gt\":1}"};
 for(unsigned schema=7;schema<=8;schema++) for(unsigned i=0;i<sizeof(conditions)/sizeof(conditions[0]);i++) {
  if(!write_bundle(schema,"process_create",conditions[i])||!edr_p0_rule_ir_validate_candidate_path(s_path))return 0;
  edr_p0_rule_ir_reload();
  for(unsigned state=0;state<=EDR_PARENT_PID_CONFLICT;state++) {
   EdrBehaviorRecord r;record_init(&r,EDR_EVENT_PROCESS_CREATE);strcpy(r.process_name,"tool.exe");
   r.parent_pid_state=(uint8_t)state;r.ppid=(state==EDR_PARENT_PID_KNOWN||state==EDR_PARENT_PID_CONFLICT)?21:0;
   r.process_chain_depth=2;
   if(!matches(&r,state==EDR_PARENT_PID_KNOWN,"real parent predicate requires a usable parent observation"))return 0;
  }
 }
 return 1;
}

static int evidence_purposes(void) {
 const char *conditions[]={"{\"process_name_in\":[\"tool.exe\"]}",
  "{\"process_name_in\":[\"tool.exe\"],\"evidence_purposes\":[]}",
  "{\"process_name_in\":[\"tool.exe\"],\"evidence_purposes\":[\"actor_attribution\"]}",
  "{\"process_name_in\":[\"tool.exe\"],\"evidence_purposes\":[\"parent_context\"]}",
  "{\"process_name_in\":[\"tool.exe\"],\"evidence_purposes\":[\"actor_attribution\",\"parent_context\"]}",
  "{\"process_name_in\":[\"tool.exe\"],\"evidence_purposes\":[\"parent_context\",\"actor_attribution\"]}"};
 const uint64_t parent=EDR_EVIDENCE_PARENT_NAME|EDR_EVIDENCE_PARENT_PATH|EDR_EVIDENCE_PARENT_COMMAND;
 const uint64_t expected[]={0,0,EDR_EVIDENCE_USER,parent,EDR_EVIDENCE_USER|parent,EDR_EVIDENCE_USER|parent};
 for(unsigned i=0;i<sizeof(conditions)/sizeof(conditions[0]);i++) {
  if(!load_rule("process_create",conditions[i]))return 0;
  EdrBehaviorRecord r;record_init(&r,EDR_EVENT_PROCESS_CREATE);strcpy(r.process_name,"tool.exe");
  EdrP0RuleIrEvaluation eval;if(!edr_p0_rule_ir_evaluate_record(&r,NULL,&eval) || eval.match_count!=1)return 0;
  EdrP0RuleIrMatch m;int ok=edr_p0_rule_ir_evaluation_get_match(&eval,0,&m) && m.required_evidence_fields==expected[i];
  edr_p0_rule_ir_evaluation_free(&eval);if(!ok)return 0;
  if(i>=3) for(unsigned state=0;state<=EDR_PARENT_PID_CONFLICT;state++) {
   r.parent_pid_state=(uint8_t)state;r.ppid=state==EDR_PARENT_PID_KNOWN?21:0;
   edr_behavior_clear_parent_context(&r);
   if(!matches(&r,1,"optional parent purpose does not require available parent"))return 0;
  }
  for(unsigned schema=7;schema<=8;schema++) if(schema==8 || i<3) {
   if(!write_bundle(schema,"process_create",conditions[i]) || !edr_p0_rule_ir_validate_candidate_path(s_path))return 0;
   edr_p0_rule_ir_reload();
   if(!edr_p0_rule_ir_evaluate_record(&r,NULL,&eval) || eval.match_count!=1)return 0;
   ok=edr_p0_rule_ir_evaluation_get_match(&eval,0,&m) && m.required_evidence_fields==expected[i];
   edr_p0_rule_ir_evaluation_free(&eval);if(!ok)return 0;
  }
  strcpy(r.process_name,"other.exe");if(!matches(&r,0,"purpose does not match without predicate"))return 0;
 }
 const char *bad[]={"{\"evidence_purposes\":[\"actor_attribution\"]}",
  "{\"process_name_in\":[\"tool.exe\"],\"evidence_purposes\":[\"unknown\"]}",
  "{\"process_name_in\":[\"tool.exe\"],\"evidence_purposes\":null}",
  "{\"process_name_in\":[\"tool.exe\"],\"evidence_purposes\":[\"actor_attribution\",\"actor_attribution\"]}",
  "{\"evidence_purposes\":[\"parent_context\"]}",
  "{\"process_name_in\":[\"tool.exe\"],\"evidence_purposes\":[\"parent_context\",\"parent_context\"]}",
  "{\"process_name_in\":[\"tool.exe\"],\"evidence_purposes\":[\"parent_context\",\"actor_attribution\",\"parent_context\"]}",
  "{\"process_name_in\":[\"tool.exe\"],\"evidence_purposes\":[],\"evidence_purposes\":[\"actor_attribution\"]}"};
 for(unsigned i=0;i<sizeof(bad)/sizeof(bad[0]);i++)if(!rejected_candidate(EDR_P0_RULE_IR_SCHEMA_VERSION,"process_create",bad[i]))return 0;
 if(!rejected_candidate(7,"process_create",conditions[3]))return 0;
 if(!write_bundle_effect(8,"process_create",conditions[3],"local_observation") ||
    edr_p0_rule_ir_validate_candidate_path(s_path))return 0;
 puts("IR8 evidence purposes: actor and parent independently scoped; predicates unchanged; unknown/duplicate/purpose-only and IR7 parent purpose rejected, original IR7 masks preserved");return 1;
}
static int subject_command_purpose(void) {
 const char *conditions[]={
  "{\"process_name_in\":[\"tool.exe\"],\"evidence_purposes\":[\"subject_command\"]}",
  "{\"process_name_in\":[\"tool.exe\"],\"evidence_purposes\":[\"subject_command\",\"parent_context\",\"actor_attribution\"]}"};
 const uint64_t parent=EDR_EVIDENCE_PARENT_NAME|EDR_EVIDENCE_PARENT_PATH|EDR_EVIDENCE_PARENT_COMMAND;
 for(unsigned i=0;i<2;i++) {
  if(!load_rule("process_create",conditions[i]))return 0;
  EdrBehaviorRecord r;record_init(&r,EDR_EVENT_PROCESS_CREATE);strcpy(r.process_name,"tool.exe");
  for(unsigned command=0;command<3;command++) {
   r.cmdline[0]=0;r.source_truncated_fields[0]=0;
   if(command)strcpy(r.cmdline,"tool.exe --captured");
   if(command==2)edr_behavior_mark_source_truncated(&r,"source.cmdline");
   EdrP0RuleIrEvaluation eval;if(!edr_p0_rule_ir_evaluate_record(&r,NULL,&eval) || eval.match_count!=1)return 0;
   EdrP0RuleIrMatch m;int ok=edr_p0_rule_ir_evaluation_get_match(&eval,0,&m) &&
     m.required_evidence_fields==(EDR_EVIDENCE_COMMAND|(i?EDR_EVIDENCE_USER|parent:0));
   edr_p0_rule_ir_evaluation_free(&eval);if(!ok)return 0;
  }
  strcpy(r.process_name,"other.exe");if(!matches(&r,0,"command purpose cannot supply a predicate"))return 0;
  for(unsigned schema=7;schema<=8;schema++)if(!rejected_candidate(schema,"process_create",conditions[i]))return 0;
  if(!write_bundle_effect(9,"process_create",conditions[i],"local_observation") || edr_p0_rule_ir_validate_candidate_path(s_path))return 0;
 }
 const char *bad[]={
  "{\"evidence_purposes\":[\"subject_command\"]}",
  "{\"process_name_in\":[\"tool.exe\"],\"evidence_purposes\":[\"subject_command\",\"subject_command\"]}",
  "{\"process_name_in\":[\"tool.exe\"],\"operation\":\"credential_tool_attempt\",\"evidence_purposes\":[\"subject_command\"]}"};
 for(unsigned i=0;i<sizeof(bad)/sizeof(bad[0]);i++)if(!rejected_candidate(9,"process_create",bad[i]))return 0;
 const struct {const char *event,*condition;} other[]={
  {"network_connect","{\"remote_port_in\":[443],\"evidence_purposes\":[\"subject_command\"]}"},
  {"file_write","{\"file_path_regex_any\":[\"test\"],\"evidence_purposes\":[\"subject_command\"]}"},
  {"registry_set","{\"registry_path_regex_any\":[\"test\"],\"evidence_purposes\":[\"subject_command\"]}"}};
 for(unsigned i=0;i<sizeof(other)/sizeof(other[0]);i++)if(!rejected_candidate(9,other[i].event,other[i].condition))return 0;
  puts("IR9 subject command: optional evidence does not change matching; IR7/8, other events, observations, operations and duplicate purposes reject");return 1;
}
static int token_context_purpose(void) {
 const char *cond4="{\"process_name_in\":[\"tool.exe\"],\"evidence_purposes\":[\"actor_attribution\",\"parent_context\",\"subject_command\",\"token_context\"]}";
 if(!load_rule("process_create",cond4))return 0;
 EdrBehaviorRecord r;record_init(&r,EDR_EVENT_PROCESS_CREATE);strcpy(r.process_name,"tool.exe");
 EdrP0RuleIrEvaluation eval;if(!edr_p0_rule_ir_evaluate_record(&r,NULL,&eval)||eval.match_count!=1)return 0;
 EdrP0RuleIrMatch m;
 const uint64_t expected=EDR_EVIDENCE_USER|EDR_EVIDENCE_PARENT_NAME|EDR_EVIDENCE_PARENT_PATH|EDR_EVIDENCE_PARENT_COMMAND|EDR_EVIDENCE_COMMAND|EDR_EVIDENCE_TOKEN;
 int ok=edr_p0_rule_ir_evaluation_get_match(&eval,0,&m)&&m.required_evidence_fields==expected;
 edr_p0_rule_ir_evaluation_free(&eval);if(!ok)return 0;
 for(unsigned schema=7;schema<=10;schema++)if(!rejected_candidate(schema,"process_create",cond4))return 0;
 if(!write_bundle_effect(11,"process_create",cond4,"local_observation")||edr_p0_rule_ir_validate_candidate_path(s_path))return 0;
 const char *bad[]={
  "{\"evidence_purposes\":[\"token_context\"]}",
  "{\"process_name_in\":[\"tool.exe\"],\"evidence_purposes\":[\"token_context\",\"token_context\"]}"};
 for(unsigned i=0;i<sizeof(bad)/sizeof(bad[0]);i++)if(!rejected_candidate(11,"process_create",bad[i]))return 0;
 puts("IR11 token context: 4-purpose combination accepted; IR7..10, observations, sole-condition and duplicate purposes reject");return 1;
}
static int linux_actor_command_contract(void) {
#ifdef __linux__
 /* This independent group must not consume the preceding suite's bounded
  * immutable archive. Production intentionally retains its 64-envelope cap. */
 if(s_path[0])remove(s_path);
 if(!create_fixture())return 0;
 const struct { const char *actor,*cmd;int match; } cases[]={
  {"cp","nmap -sT 127.0.0.1",0},
  {"nmap","/usr/bin/nmap -sT 127.0.0.1",1},
  {"nmap","scanner -sT 127.0.0.1",1},
  {"nmap","\"/opt/space dir/scanner\" -sT 127.0.0.1",1},
  {"cp","\"/opt/space dir/nmap\" -sT 127.0.0.1",0},
  {"bash","/tmp/nmap -sT 127.0.0.1",0},
  {"nmap","\"scanner\"suffix -sT 127.0.0.1",0},
  {"nmap","\"scanner -sT 127.0.0.1",0},
  {"","nmap -sT 127.0.0.1",0}};
 EdrBehaviorRecord r;
 if(!load_rule("process_create","{\"command_regex_any\":[\"^nmap +.*127\\\\.0\\\\.0\\\\.1$\"]}"))return 0;
 for(unsigned i=0;i<sizeof(cases)/sizeof(cases[0]);i++){
  record_init(&r,EDR_EVENT_PROCESS_CREATE);
  strcpy(r.syscall_sensor,"ebpf");strcpy(r.process_generation_source,"linux_task_start_boottime");strcpy(r.image_path_resolution_source,"linux_task_exe_basename");
  r.process_start_key=100;r.process_creation_filetime_100ns=200;
  strcpy(r.process_name,cases[i].actor);strcpy(r.cmdline,cases[i].cmd);
  if(!matches(&r,cases[i].match,"Linux actor replaces only argv0"))return 0;
  if(strcmp(r.cmdline,cases[i].cmd))return 0;
 }
 if(!load_rule("process_create","{\"command_regex_any\":[\"^rclone copy +.+qaweb:proof$\"]}"))return 0;
 record_init(&r,EDR_EVENT_PROCESS_CREATE);strcpy(r.syscall_sensor,"ebpf");strcpy(r.process_generation_source,"linux_task_start_boottime");strcpy(r.image_path_resolution_source,"linux_task_exe_basename");r.process_start_key=100;r.process_creation_filetime_100ns=200;
 strcpy(r.process_name,"rclone");strcpy(r.cmdline,"/root/tools/rclone copy /tmp/proof qaweb:proof");
 if(!matches(&r,1,"actual rclone executable command"))return 0;
 strcpy(r.process_name,"cp");if(!matches(&r,0,"rclone argv0 spoof"))return 0;
 strcpy(r.process_name,"rclone");r.process_start_key=0;if(!matches(&r,0,"missing observed actor generation"))return 0;
 strcpy(r.syscall_sensor,"auditd");strcpy(r.syscall_name,"execve");r.syscall_success_known=1;r.syscall_success=1;
 strcpy(r.image_path_raw,"/usr/bin/cp");strcpy(r.exe_path,"/usr/bin/rclone");strcpy(r.process_name,"rclone");
 if(!matches(&r,0,"audit independent exe defeats spoofed comm and argv0"))return 0;
 strcpy(r.image_path_raw,"/usr/bin/rclone");if(!matches(&r,1,"audit successful executable without birth"))return 0;
 r.syscall_success=0;if(!matches(&r,0,"audit failed exec has no actor authority"))return 0;
 if(!load_rule("process_create","{\"command_regex_any\":[\"Test-NetConnection +localhost +-Port +443\"]}"))return 0;
 record_init(&r,EDR_EVENT_PROCESS_CREATE);strcpy(r.syscall_sensor,"etw");
 strcpy(r.process_name,"powershell.exe");strcpy(r.cmdline,"powershell.exe Test-NetConnection localhost -Port 443");
 if(!matches(&r,1,"Windows Test-NetConnection branch remains unchanged"))return 0;
#endif
 return 1;
}

static int linux_fork_creator_contract(void) {
#ifdef __linux__
  static const char condition[] =
      "{\"process_name_regex_any\":[\"^sh$\"],\"parent_name_regex_any\":[\"^nginx$\"]}";
  if (!write_bundle_rule(EDR_P0_RULE_IR_SCHEMA_VERSION, "process_create", condition,
                         "security_alert", EDR_LINUX_FORK_CREATOR_RULE_ID) ||
      !edr_p0_rule_ir_validate_candidate_path(s_path)) return 0;
  edr_p0_rule_ir_reload();
  if (!edr_p0_rule_ir_fork_child_candidate("sh") ||
      edr_p0_rule_ir_fork_child_candidate("nginx")) return 0;
  EdrBehaviorRecord r;
  record_init(&r, EDR_EVENT_PROCESS_CREATE);
  r.pid = 22;
  r.parent_name[0] = '\0';
  strcpy(r.process_name, "sh");
  strcpy(r.syscall_sensor, "auditd");
  strcpy(r.syscall_name, "execve");
  r.syscall_success = r.syscall_success_known = 1;
  if (!matches(&r, 0, "ordinary child with unknown parent image")) return 0;
  strcpy(r.linux_audit_fork_creator, "nginx");
  EdrP0RuleIrEvaluation evaluation;
  EdrP0RuleIrMatch match;
  if (!edr_p0_rule_ir_evaluate_record(&r, NULL, &evaluation)) return 0;
  int scoped = evaluation.match_count == 1u &&
      edr_p0_rule_ir_evaluation_get_match(&evaluation, 0, &match) &&
      match.uses_fork_creator && !strcmp(match.rule_id, EDR_LINUX_FORK_CREATOR_RULE_ID);
  edr_p0_rule_ir_evaluation_free(&evaluation);
  if (!scoped || r.parent_name[0] || r.process_start_key) return 0;
  r.syscall_success = 0;
  if (!matches(&r, 0, "failed exec cannot hold creator observation")) return 0;
  r.syscall_success = 1;
  strcpy(r.linux_audit_fork_creator, "ordinary-parent");
  if (!matches(&r, 0, "fork creator does not meet signed parent condition")) return 0;
  strcpy(r.linux_audit_fork_creator, "nginx");
  if (!load_rule("process_create", condition) ||
      edr_p0_rule_ir_fork_child_candidate("sh") ||
      !matches(&r, 0, "unrelated rule cannot borrow fork creator")) return 0;
  r.linux_audit_fork_creator[0] = '\0';
  strcpy(r.parent_name, "nginx");
  if (!matches(&r, 1, "unrelated rule still uses its ordinary parent fact")) return 0;
#endif
  return 1;
}

int main(void) {
  int okay = create_fixture() && name_exclusions() && empty_and_path_exclusions() &&
             network_positive_path_quality() && unknown_source_quality_exclusions() &&
             script_exclusions_require_observed_names() && file_process_paths() && candidate_contract() && parent_predicate_states() && evidence_purposes() && subject_command_purpose() && token_context_purpose() && linux_actor_command_contract() &&
             linux_fork_creator_contract();
  edr_p0_rule_ir_shutdown();
  if (s_path[0]) remove(s_path);
  if (!okay) fprintf(stderr, "P0 exclusion/actor-path contract failed\n");
  return okay ? 0 : 1;
}
