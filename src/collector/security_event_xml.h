#ifndef EDR_SECURITY_EVENT_XML_H
#define EDR_SECURITY_EVENT_XML_H

#include <stddef.h>
#include <stdio.h>
#include <string.h>

#include "edr/registry_transition.h"

typedef enum {
  EDR_SECURITY_XML_TEXT_INVALID = -1,
  EDR_SECURITY_XML_TEXT_MISSING = 0,
  EDR_SECURITY_XML_TEXT_COMPLETE = 1,
  EDR_SECURITY_XML_TEXT_TRUNCATED = 2,
} EdrSecurityXmlTextStatus;

/* Security Event XML is already UTF-8 at this boundary. Decode the five XML
 * named entities while measuring the complete decoded source value. The
 * destination remains bounded and always NUL-terminated; callers must retain
 * TRUNCATED as source provenance instead of treating the prefix as complete. */
static EdrSecurityXmlTextStatus edr_security_xml_read_data(
    const char *xml, const char *name, char *out, size_t cap,
    size_t *source_length, int *unresolved_entity, int require_unique) {
  char needle_single[160];
  char needle_double[160];
  const char *p;
  const char *end;
  size_t prefix;
  size_t decoded = 0u;

  if (source_length) *source_length = 0u;
  if (unresolved_entity) *unresolved_entity = 0;
  if (!xml || !name || !name[0] || !out || cap == 0u) {
    return EDR_SECURITY_XML_TEXT_INVALID;
  }
  out[0] = '\0';
  (void)snprintf(needle_single, sizeof(needle_single), "<Data Name='%s'", name);
  (void)snprintf(needle_double, sizeof(needle_double), "<Data Name=\"%s\"", name);
  p = strstr(xml, needle_single);
  prefix = strlen(needle_single);
  if (p && require_unique &&
      (strstr(p + prefix, needle_single) || strstr(xml, needle_double)))
    return EDR_SECURITY_XML_TEXT_INVALID;
  if (!p) {
    p = strstr(xml, needle_double);
    prefix = strlen(needle_double);
    if (p && require_unique && strstr(p + prefix, needle_double))
      return EDR_SECURITY_XML_TEXT_INVALID;
  }
  if (!p) return EDR_SECURITY_XML_TEXT_MISSING;
  p += prefix;
  p += strspn(p, " \t\r\n");
  if (p[0] == '/' && p[1] == '>') return EDR_SECURITY_XML_TEXT_COMPLETE;
  if (*p != '>') return EDR_SECURITY_XML_TEXT_INVALID;
  ++p;
  end = strstr(p, "</Data>");
  if (!end || end < p) return EDR_SECURITY_XML_TEXT_INVALID;

  while (p < end) {
    char c = *p++;
    size_t remaining = (size_t)(end - p);
    if (c == '&') {
      if (remaining >= 4u && memcmp(p, "amp;", 4u) == 0) {
        c = '&'; p += 4u;
      } else if (remaining >= 3u && memcmp(p, "lt;", 3u) == 0) {
        c = '<'; p += 3u;
      } else if (remaining >= 3u && memcmp(p, "gt;", 3u) == 0) {
        c = '>'; p += 3u;
      } else if (remaining >= 5u && memcmp(p, "quot;", 5u) == 0) {
        c = '"'; p += 5u;
      } else if (remaining >= 5u && memcmp(p, "apos;", 5u) == 0) {
        c = '\''; p += 5u;
      } else if (unresolved_entity) {
        *unresolved_entity = 1;
      }
    }
    if (decoded + 1u < cap) out[decoded] = c;
    decoded++;
  }
  out[decoded < cap ? decoded : cap - 1u] = '\0';
  if (source_length) *source_length = decoded;
  return decoded < cap ? EDR_SECURITY_XML_TEXT_COMPLETE
                       : EDR_SECURITY_XML_TEXT_TRUNCATED;
}

static inline EdrSecurityXmlTextStatus edr_security_xml_get_data_utf8(
    const char *xml, const char *name, char *out, size_t cap, size_t *source_length) {
  return edr_security_xml_read_data(xml, name, out, cap, source_length, NULL, 0);
}

/* EventLog renders publisher resource IDs in EventData, independently of
 * the display language. An incomplete or ambiguous ID cannot select an
 * event family: registry_set rules distinguish writes from deletions. */
static inline const char *edr_security_4657_operation(const char *xml, int *old_value_expected) {
  char token[sizeof("%%1906")];
  if (edr_security_xml_read_data(xml, "OperationType", token, sizeof(token),
                                 NULL, NULL, 1) != EDR_SECURITY_XML_TEXT_COMPLETE)
    return NULL;
  /* Creation has no previous value. Deletion has no resulting value. */
  if (old_value_expected) *old_value_expected = strcmp(token, "%%1904") != 0;
  if (!strcmp(token, "%%1904") || !strcmp(token, "%%1905")) return "set_value";
  if (!strcmp(token, "%%1906")) return "delete_value";
  return NULL;
}

/* ETW1's line sanitizer replaces CR/LF with spaces. Preserve the preview,
 * but mark fields whose original text cannot be recovered from that preview. */
static inline int edr_security_4657_read_text(
    const char *xml, const char *name, char *out, size_t cap,
    int require_unique, int expected, EdrRegistryTransitionSide *side) {
  size_t source_length;
  int unresolved_entity;
  EdrSecurityXmlTextStatus status = edr_security_xml_read_data(
      xml, name, out, cap, &source_length, &unresolved_entity, require_unique);
  if (status == EDR_SECURITY_XML_TEXT_TRUNCATED && cap > 1u) {
    /* EvtRender supplied valid UTF-8. Keep every complete scalar in the
     * prefix so a split final character cannot invalidate the entire fact. */
    size_t start = cap - 2u;
    while (start && ((unsigned char)out[start] & 0xc0u) == 0x80u) --start;
    unsigned char lead = (unsigned char)out[start];
    size_t width = lead < 0x80u ? 1u : lead < 0xe0u ? 2u : lead < 0xf0u ? 3u : 4u;
    if (width > cap - 1u - start) out[start] = '\0';
  }
  const int normalized = strpbrk(out, "\r\n") != NULL;
  if (side) {
    if (!expected)
      side->status = EDR_REG_TEXT_NOT_APPLICABLE;
    else if (status == EDR_SECURITY_XML_TEXT_MISSING)
      side->status = EDR_REG_TEXT_MISSING;
    else if (status == EDR_SECURITY_XML_TEXT_INVALID || unresolved_entity ||
             source_length > EDR_REG_SOURCE_TEXT_MAX)
      side->status = EDR_REG_TEXT_UNAVAILABLE;
    else {
      side->source_text_bytes = (uint32_t)source_length;
      side->captured_text_bytes = (uint16_t)strlen(out);
      if (status == EDR_SECURITY_XML_TEXT_TRUNCATED)
        side->status = EDR_REG_TEXT_TRUNCATED;
      else if (normalized)
        side->status = EDR_REG_TEXT_NORMALIZED;
      else
        side->status = source_length ? EDR_REG_TEXT_COMPLETE : EDR_REG_TEXT_EMPTY;
    }
  }
  if (status == EDR_SECURITY_XML_TEXT_MISSING) return expected;
  return status != EDR_SECURITY_XML_TEXT_COMPLETE || unresolved_entity || normalized;
}

static inline int edr_security_4657_text_incomplete(
    const char *xml, const char *name, char *out, size_t cap,
    int require_unique, int expected) {
  return edr_security_4657_read_text(xml, name, out, cap, require_unique, expected, NULL);
}

static inline int edr_security_4657_identity_incomplete(
    const char *xml, const char *name, char *out, size_t cap) {
  return edr_security_4657_text_incomplete(xml, name, out, cap, 0, 1);
}

/* The Event Log renderer emits a single System header using these exact
 * element names. EventData cannot supply a fallback for a missing header. */
static inline uint64_t edr_security_4657_record_id(const char *xml) {
  const char system_open[] = "<System>";
  const char id_open[] = "<EventRecordID>";
  const char *event = xml + strspn(xml, " \t\r\n");
  if (!strncmp(event, "<?xml ", 6)) {
    event = strstr(event, "?>");
    if (!event) return 0;
    event += 2;
    event += strspn(event, " \t\r\n");
  }
  if (strncmp(event, "<Event", 6) ||
      (event[6] != '>' && (event[6] == '\0' || !strchr(" \t\r\n", event[6]))))
    return 0;
  const char *system = strchr(event, '>');
  if (!system) return 0;
  ++system;
  system += strspn(system, " \t\r\n");
  if (strncmp(system, system_open, sizeof(system_open) - 1u)) return 0;
  const char *system_end = strstr(system, "</System>");
  if (!system_end) return 0;
  const char *id = strstr(system, id_open);
  if (!id || id >= system_end) return 0;
  id += sizeof(id_open) - 1u;
  const char *end = strstr(id, "</EventRecordID>");
  if (!end || end >= system_end) return 0;
  for (const char *p = end; system_end - p >= (ptrdiff_t)(sizeof(id_open) - 1u); ++p)
    if (*p == '<' && !memcmp(p, id_open, sizeof(id_open) - 1u)) return 0;
  return edr_registry_transition_decimal(id, (size_t)(end - id));
}

static inline uint8_t edr_security_4657_type_index(const char *xml, const char *name) {
  char token[sizeof("%%1872")];
  if (edr_security_xml_read_data(xml, name, token, sizeof(token), NULL, NULL, 1) !=
      EDR_SECURITY_XML_TEXT_COMPLETE || strncmp(token, "%%", 2) != 0)
    return 0;
  uint64_t type = edr_registry_transition_decimal(token + 2, strlen(token + 2));
  return type >= EDR_REG_TYPE_TOKEN_FIRST && type <= EDR_REG_TYPE_TOKEN_LAST
      ? (uint8_t)(type - EDR_REG_TYPE_TOKEN_FIRST + 1u) : 0;
}

typedef struct {
  uint32_t logon_type;
  char target_logon_id[64];
  char target_user_sid[256];
  char target_username[256];
  char target_domain[256];
  char ip_address[64];
  char workstation_name[128];
  char logon_process[64];
  char subject_logon_id[64];
  uint8_t truncated;
} EdrSecurity4624Event;

typedef struct {
  char service_name[256];
  char image_path[1024];
  char service_type[64];
  char start_type[64];
  char account_name[256];
  char subject_logon_id[64];
  char subject_user_sid[256];
  uint8_t is_system_7045;
  uint8_t truncated;
} EdrSecurityServiceInstallEvent;

typedef struct {
  uint32_t event_id;
  char op[16];
  char task_name[512];
  char task_instance_id[64];
  char action_command[1024];
  char task_content_sha256[65];
  size_t task_content_bytes;
  char subject_logon_id[64];
  char subject_user_sid[256];
  uint8_t task_content_complete;
  uint8_t truncated;
} EdrSecurityTaskEvent;

static inline void edr_security_xml_extract_tag(
    const char *xml, const char *tag, char *out, size_t cap, uint8_t *truncated) {
  char open_tag[96], close_tag[96];
  if (!out || cap == 0u) return;
  out[0] = '\0';
  if (!xml || !tag || !tag[0]) return;
  snprintf(open_tag, sizeof(open_tag), "<%s>", tag);
  snprintf(close_tag, sizeof(close_tag), "</%s>", tag);
  const char *p = strstr(xml, open_tag);
  if (!p) return;
  p += strlen(open_tag);
  const char *end = strstr(p, close_tag);
  if (!end || end < p) return;
  size_t len = (size_t)(end - p);
  if (len >= cap) {
    if (truncated) *truncated = 1u;
    len = cap - 1u;
  }
  memcpy(out, p, len);
  out[len] = '\0';
}

static inline int edr_security_parse_4624(const char *xml, EdrSecurity4624Event *out) {
  if (!xml || !out) return -1;
  memset(out, 0, sizeof(*out));
  char lt[16] = "";
  EdrSecurityXmlTextStatus st = edr_security_xml_read_data(
      xml, "LogonType", lt, sizeof(lt), NULL, NULL, 1);
  if (st != EDR_SECURITY_XML_TEXT_COMPLETE) return -1;
  uint64_t parsed_lt = edr_registry_transition_decimal(lt, strlen(lt));
  if (parsed_lt == 0u || parsed_lt > UINT32_MAX) return -1;
  out->logon_type = (uint32_t)parsed_lt;
  if (edr_security_xml_get_data_utf8(xml, "TargetLogonId", out->target_logon_id,
                                     sizeof(out->target_logon_id), NULL) == EDR_SECURITY_XML_TEXT_TRUNCATED)
    out->truncated = 1u;
  if (edr_security_xml_get_data_utf8(xml, "TargetUserSid", out->target_user_sid,
                                     sizeof(out->target_user_sid), NULL) == EDR_SECURITY_XML_TEXT_TRUNCATED)
    out->truncated = 1u;
  if (edr_security_xml_get_data_utf8(xml, "TargetUserName", out->target_username,
                                     sizeof(out->target_username), NULL) == EDR_SECURITY_XML_TEXT_TRUNCATED)
    out->truncated = 1u;
  if (edr_security_xml_get_data_utf8(xml, "TargetDomainName", out->target_domain,
                                     sizeof(out->target_domain), NULL) == EDR_SECURITY_XML_TEXT_TRUNCATED)
    out->truncated = 1u;
  if (edr_security_xml_get_data_utf8(xml, "IpAddress", out->ip_address,
                                     sizeof(out->ip_address), NULL) == EDR_SECURITY_XML_TEXT_TRUNCATED)
    out->truncated = 1u;
  if (edr_security_xml_get_data_utf8(xml, "WorkstationName", out->workstation_name,
                                     sizeof(out->workstation_name), NULL) == EDR_SECURITY_XML_TEXT_TRUNCATED)
    out->truncated = 1u;
  if (edr_security_xml_get_data_utf8(xml, "LogonProcessName", out->logon_process,
                                     sizeof(out->logon_process), NULL) == EDR_SECURITY_XML_TEXT_TRUNCATED)
    out->truncated = 1u;
  if (edr_security_xml_get_data_utf8(xml, "SubjectLogonId", out->subject_logon_id,
                                     sizeof(out->subject_logon_id), NULL) == EDR_SECURITY_XML_TEXT_TRUNCATED)
    out->truncated = 1u;
  return 0;
}

static inline int edr_security_parse_service_install(
    const char *xml, int is_system_7045, EdrSecurityServiceInstallEvent *out) {
  if (!xml || !out) return -1;
  memset(out, 0, sizeof(*out));
  out->is_system_7045 = is_system_7045 ? 1u : 0u;
  EdrSecurityXmlTextStatus sn = edr_security_xml_get_data_utf8(
      xml, "ServiceName", out->service_name, sizeof(out->service_name), NULL);
  if (sn == EDR_SECURITY_XML_TEXT_MISSING || sn == EDR_SECURITY_XML_TEXT_INVALID) return -1;
  if (sn == EDR_SECURITY_XML_TEXT_TRUNCATED) out->truncated = 1u;
  if (edr_security_xml_get_data_utf8(xml, "ImagePath", out->image_path,
                                     sizeof(out->image_path), NULL) == EDR_SECURITY_XML_TEXT_TRUNCATED)
    out->truncated = 1u;
  if (edr_security_xml_get_data_utf8(xml, "ServiceType", out->service_type,
                                     sizeof(out->service_type), NULL) == EDR_SECURITY_XML_TEXT_TRUNCATED)
    out->truncated = 1u;
  if (edr_security_xml_get_data_utf8(xml, "StartType", out->start_type,
                                     sizeof(out->start_type), NULL) == EDR_SECURITY_XML_TEXT_TRUNCATED)
    out->truncated = 1u;
  if (edr_security_xml_get_data_utf8(xml, "AccountName", out->account_name,
                                     sizeof(out->account_name), NULL) == EDR_SECURITY_XML_TEXT_TRUNCATED)
    out->truncated = 1u;
  if (!is_system_7045) {
    if (edr_security_xml_get_data_utf8(xml, "SubjectLogonId", out->subject_logon_id,
                                       sizeof(out->subject_logon_id), NULL) == EDR_SECURITY_XML_TEXT_TRUNCATED)
      out->truncated = 1u;
    if (edr_security_xml_get_data_utf8(xml, "SubjectUserSid", out->subject_user_sid,
                                       sizeof(out->subject_user_sid), NULL) == EDR_SECURITY_XML_TEXT_TRUNCATED)
      out->truncated = 1u;
  }
  return 0;
}

static inline int edr_security_parse_task_event(
    const char *xml, uint32_t event_id, EdrSecurityTaskEvent *out) {
  if (!xml || !out) return -1;
  memset(out, 0, sizeof(*out));
  out->event_id = event_id;
  if (event_id == 4698u || event_id == 106u) snprintf(out->op, sizeof(out->op), "create");
  else if (event_id == 4702u || event_id == 140u) snprintf(out->op, sizeof(out->op), "update");
  else if (event_id == 4699u || event_id == 141u) snprintf(out->op, sizeof(out->op), "delete");
  else if (event_id == 100u || event_id == 200u) snprintf(out->op, sizeof(out->op), "exec_start");
  else if (event_id == 201u) snprintf(out->op, sizeof(out->op), "exec_done");
  else return -1;

  EdrSecurityXmlTextStatus tn = edr_security_xml_get_data_utf8(
      xml, "TaskName", out->task_name, sizeof(out->task_name), NULL);
  if (tn == EDR_SECURITY_XML_TEXT_MISSING || tn == EDR_SECURITY_XML_TEXT_INVALID) return -1;
  if (tn == EDR_SECURITY_XML_TEXT_TRUNCATED) out->truncated = 1u;

  if (edr_security_xml_get_data_utf8(xml, "InstanceId", out->task_instance_id,
                                     sizeof(out->task_instance_id), NULL) == EDR_SECURITY_XML_TEXT_TRUNCATED)
    out->truncated = 1u;
  if (edr_security_xml_get_data_utf8(xml, "SubjectLogonId", out->subject_logon_id,
                                     sizeof(out->subject_logon_id), NULL) == EDR_SECURITY_XML_TEXT_TRUNCATED)
    out->truncated = 1u;
  if (edr_security_xml_get_data_utf8(xml, "SubjectUserSid", out->subject_user_sid,
                                     sizeof(out->subject_user_sid), NULL) == EDR_SECURITY_XML_TEXT_TRUNCATED)
    out->truncated = 1u;

  if (event_id == 200u || event_id == 201u) {
    if (edr_security_xml_get_data_utf8(xml, "ActionName", out->action_command,
                                       sizeof(out->action_command), NULL) == EDR_SECURITY_XML_TEXT_TRUNCATED)
      out->truncated = 1u;
  } else if (event_id == 4698u || event_id == 4702u) {
    char content[4096];
    size_t content_len = 0u;
    EdrSecurityXmlTextStatus cs = edr_security_xml_get_data_utf8(
        xml, "TaskContent", content, sizeof(content), &content_len);
    if (cs == EDR_SECURITY_XML_TEXT_MISSING) {
      cs = edr_security_xml_get_data_utf8(xml, "TaskContentNew", content,
                                          sizeof(content), &content_len);
    }
    out->task_content_bytes = content_len;
    if (cs == EDR_SECURITY_XML_TEXT_COMPLETE && content_len > 0u) {
      out->task_content_complete = 1u;
      /* Caller with sha256 linkage (e.g. collector_win.c) hashes TaskContent if needed;
       * keep security_event_xml.h header-only for standalone XML tests. */
    } else if (cs == EDR_SECURITY_XML_TEXT_TRUNCATED) {
      out->truncated = 1u;
    }
    if (content[0]) {
      char cmd[768] = "", args[256] = "";
      edr_security_xml_extract_tag(content, "Command", cmd, sizeof(cmd), &out->truncated);
      edr_security_xml_extract_tag(content, "Arguments", args, sizeof(args), &out->truncated);
      if (cmd[0] && args[0]) {
        int n = snprintf(out->action_command, sizeof(out->action_command), "%s %s", cmd, args);
        if (n < 0 || (size_t)n >= sizeof(out->action_command)) out->truncated = 1u;
      } else if (cmd[0]) {
        snprintf(out->action_command, sizeof(out->action_command), "%s", cmd);
      }
    }
  }
  return 0;
}

#endif
