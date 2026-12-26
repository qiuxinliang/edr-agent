#ifndef EDR_SECURITY_EVENT_XML_H
#define EDR_SECURITY_EVENT_XML_H

#include <stddef.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#include "edr/registry_transition.h"
#include "etw_slot_text.h"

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
static inline EdrSecurityXmlTextStatus edr_security_xml_decode_span(
    const char *p, const char *end, char *out, size_t cap,
    size_t *source_length, int *unresolved_entity) {
  size_t decoded = 0u;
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

static EdrSecurityXmlTextStatus edr_security_xml_read_data(
    const char *xml, const char *name, char *out, size_t cap,
    size_t *source_length, int *unresolved_entity, int require_unique) {
  char needle_single[160];
  char needle_double[160];
  const char *p;
  const char *end;
  size_t prefix;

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
  return edr_security_xml_decode_span(p, end, out, cap, source_length, unresolved_entity);
}

static inline EdrSecurityXmlTextStatus edr_security_xml_read_tag(
    const char *xml, const char *tag, char *out, size_t cap, int after_system) {
  char open_pat[96], close_pat[96];
  if (!xml || !tag || !tag[0] || !out || cap == 0u) return EDR_SECURITY_XML_TEXT_INVALID;
  out[0] = '\0';
  const char *search = xml;
  if (after_system) {
    const char *sys_end = strstr(xml, "</System>");
    if (sys_end) search = sys_end + sizeof("</System>") - 1u;
  }
  (void)snprintf(open_pat, sizeof(open_pat), "<%s", tag);
  (void)snprintf(close_pat, sizeof(close_pat), "</%s>", tag);
  size_t open_len = strlen(open_pat);
  const char *p = search;
  while ((p = strstr(p, open_pat)) != NULL) {
    char next = p[open_len];
    if (next == '>' || next == '/' || next == ' ' || next == '\t' || next == '\r' || next == '\n') {
      const char *gt = strchr(p + open_len, '>');
      if (!gt) return EDR_SECURITY_XML_TEXT_INVALID;
      if (gt > p && gt[-1] == '/') return EDR_SECURITY_XML_TEXT_COMPLETE;
      const char *val = gt + 1;
      const char *end = strstr(val, close_pat);
      if (!end || end < val) return EDR_SECURITY_XML_TEXT_INVALID;
      return edr_security_xml_decode_span(val, end, out, cap, NULL, NULL);
    }
    p += open_len;
  }
  return EDR_SECURITY_XML_TEXT_MISSING;
}

static inline EdrSecurityXmlTextStatus edr_security_xml_read_attr(
    const char *xml, const char *tag, const char *attr, char *out, size_t cap) {
  char open_pat[96], attr_single[96], attr_double[96];
  if (!xml || !tag || !attr || !out || cap == 0u) return EDR_SECURITY_XML_TEXT_INVALID;
  out[0] = '\0';
  (void)snprintf(open_pat, sizeof(open_pat), "<%s", tag);
  (void)snprintf(attr_single, sizeof(attr_single), "%s='", attr);
  (void)snprintf(attr_double, sizeof(attr_double), "%s=\"", attr);
  const char *p = strstr(xml, open_pat);
  if (!p) return EDR_SECURITY_XML_TEXT_MISSING;
  const char *gt = strchr(p, '>');
  if (!gt) return EDR_SECURITY_XML_TEXT_INVALID;
  const char *a = strstr(p, attr_single);
  char quote = '\'';
  size_t alen = strlen(attr_single);
  if (!a || a > gt) {
    a = strstr(p, attr_double);
    quote = '"';
    alen = strlen(attr_double);
  }
  if (!a || a > gt) return EDR_SECURITY_XML_TEXT_MISSING;
  a += alen;
  const char *end = strchr(a, quote);
  if (!end || end > gt) return EDR_SECURITY_XML_TEXT_INVALID;
  return edr_security_xml_decode_span(a, end, out, cap, NULL, NULL);
}

static inline EdrSecurityXmlTextStatus edr_security_xml_get_data_or_tag(
    const char *xml, const char *name, char *out, size_t cap, int after_system) {
  EdrSecurityXmlTextStatus st =
      edr_security_xml_read_data(xml, name, out, cap, NULL, NULL, 0);
  if (st != EDR_SECURITY_XML_TEXT_MISSING) return st;
  return edr_security_xml_read_tag(xml, name, out, cap, after_system);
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
  uint32_t logon_type;
  char target_username[256];
  char target_domain[256];
  char ip_address[64];
  char workstation_name[128];
  char status[32];
  char sub_status[32];
  char failure_reason[64];
  char logon_process[64];
  char subject_logon_id[64];
  uint8_t truncated;
} EdrSecurity4625Event;

typedef struct {
  char process_id[32];
  char process_name[512];
  char user_sid[256];
  char user_name[256];
  char provider_name[256];
  char change_type[64];
  char filter_name[256];
  char layer_name[128];
  char callout_name[256];
  uint8_t truncated;
} EdrSecurityWfp5447Event;

typedef struct {
  uint32_t event_id;
  char subject_username[256];
  char subject_domain[256];
  char subject_user_sid[256];
  char subject_logon_id[64];
  char ip_address[64];
  char share_name[256];
  char share_local_path[512];
  char relative_target_name[512];
  char access_list[256];
  char access_mask[64];
  uint8_t truncated;
} EdrSecuritySmbShareEvent;

typedef struct {
  char subject_username[256];
  char subject_domain[256];
  char subject_logon_id[64];
  char target_username[256];
  char target_domain[256];
  char target_server_name[256];
  char ip_address[64];
  char process_name[512];
  uint8_t truncated;
} EdrSecurity4648Event;

typedef struct {
  char subject_user_sid[256];
  char subject_username[256];
  char subject_domain[256];
  char subject_logon_id[64];
  char privilege_list[1024];
  uint8_t truncated;
} EdrSecurity4672Event;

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

static inline int edr_security_parse_4625(const char *xml, EdrSecurity4625Event *out) {
  if (!xml || !out) return -1;
  memset(out, 0, sizeof(*out));
  char lt[16] = "";
  EdrSecurityXmlTextStatus st = edr_security_xml_read_data(
      xml, "LogonType", lt, sizeof(lt), NULL, NULL, 1);
  if (st == EDR_SECURITY_XML_TEXT_COMPLETE) {
    out->logon_type = (uint32_t)edr_registry_transition_decimal(lt, strlen(lt));
  }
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
  if (edr_security_xml_get_data_utf8(xml, "Status", out->status,
                                     sizeof(out->status), NULL) == EDR_SECURITY_XML_TEXT_TRUNCATED)
    out->truncated = 1u;
  if (edr_security_xml_get_data_utf8(xml, "SubStatus", out->sub_status,
                                     sizeof(out->sub_status), NULL) == EDR_SECURITY_XML_TEXT_TRUNCATED)
    out->truncated = 1u;
  if (edr_security_xml_get_data_utf8(xml, "FailureReason", out->failure_reason,
                                     sizeof(out->failure_reason), NULL) == EDR_SECURITY_XML_TEXT_TRUNCATED)
    out->truncated = 1u;
  if (edr_security_xml_get_data_utf8(xml, "LogonProcessName", out->logon_process,
                                     sizeof(out->logon_process), NULL) == EDR_SECURITY_XML_TEXT_TRUNCATED)
    out->truncated = 1u;
  if (edr_security_xml_get_data_utf8(xml, "SubjectLogonId", out->subject_logon_id,
                                     sizeof(out->subject_logon_id), NULL) == EDR_SECURITY_XML_TEXT_TRUNCATED)
    out->truncated = 1u;
  return out->target_username[0] || out->ip_address[0] ? 0 : -1;
}

static inline int edr_security_parse_4648(const char *xml, EdrSecurity4648Event *out) {
  if (!xml || !out) return -1;
  memset(out, 0, sizeof(*out));
  if (edr_security_xml_get_data_utf8(xml, "SubjectUserName", out->subject_username,
                                     sizeof(out->subject_username), NULL) == EDR_SECURITY_XML_TEXT_TRUNCATED)
    out->truncated = 1u;
  if (edr_security_xml_get_data_utf8(xml, "SubjectDomainName", out->subject_domain,
                                     sizeof(out->subject_domain), NULL) == EDR_SECURITY_XML_TEXT_TRUNCATED)
    out->truncated = 1u;
  if (edr_security_xml_get_data_utf8(xml, "SubjectLogonId", out->subject_logon_id,
                                     sizeof(out->subject_logon_id), NULL) == EDR_SECURITY_XML_TEXT_TRUNCATED)
    out->truncated = 1u;
  if (edr_security_xml_get_data_utf8(xml, "TargetUserName", out->target_username,
                                     sizeof(out->target_username), NULL) == EDR_SECURITY_XML_TEXT_TRUNCATED)
    out->truncated = 1u;
  if (edr_security_xml_get_data_utf8(xml, "TargetDomainName", out->target_domain,
                                     sizeof(out->target_domain), NULL) == EDR_SECURITY_XML_TEXT_TRUNCATED)
    out->truncated = 1u;
  if (edr_security_xml_get_data_utf8(xml, "TargetServerName", out->target_server_name,
                                     sizeof(out->target_server_name), NULL) == EDR_SECURITY_XML_TEXT_TRUNCATED)
    out->truncated = 1u;
  if (edr_security_xml_get_data_utf8(xml, "IpAddress", out->ip_address,
                                     sizeof(out->ip_address), NULL) == EDR_SECURITY_XML_TEXT_TRUNCATED)
    out->truncated = 1u;
  if (edr_security_xml_get_data_utf8(xml, "ProcessName", out->process_name,
                                     sizeof(out->process_name), NULL) == EDR_SECURITY_XML_TEXT_TRUNCATED)
    out->truncated = 1u;
  return out->target_username[0] || out->target_server_name[0] ? 0 : -1;
}

static inline int edr_security_parse_4672(const char *xml, EdrSecurity4672Event *out) {
  if (!xml || !out) return -1;
  memset(out, 0, sizeof(*out));
  if (edr_security_xml_get_data_utf8(xml, "SubjectUserSid", out->subject_user_sid,
                                     sizeof(out->subject_user_sid), NULL) == EDR_SECURITY_XML_TEXT_TRUNCATED)
    out->truncated = 1u;
  if (edr_security_xml_get_data_utf8(xml, "SubjectUserName", out->subject_username,
                                     sizeof(out->subject_username), NULL) == EDR_SECURITY_XML_TEXT_TRUNCATED)
    out->truncated = 1u;
  if (edr_security_xml_get_data_utf8(xml, "SubjectDomainName", out->subject_domain,
                                     sizeof(out->subject_domain), NULL) == EDR_SECURITY_XML_TEXT_TRUNCATED)
    out->truncated = 1u;
  if (edr_security_xml_get_data_utf8(xml, "SubjectLogonId", out->subject_logon_id,
                                     sizeof(out->subject_logon_id), NULL) == EDR_SECURITY_XML_TEXT_TRUNCATED)
    out->truncated = 1u;
  if (edr_security_xml_get_data_utf8(xml, "PrivilegeList", out->privilege_list,
                                     sizeof(out->privilege_list), NULL) == EDR_SECURITY_XML_TEXT_TRUNCATED)
    out->truncated = 1u;
  return out->subject_username[0] || out->subject_user_sid[0] ? 0 : -1;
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

typedef struct {
  uint32_t event_id;
  char subject_username[256];
  char subject_domain[256];
  char subject_user_sid[256];
  char subject_logon_id[64];
  char channel[256];
  uint8_t truncated;
} EdrSecurityLogClearedEvent;

typedef struct {
  char wmi_namespace[512];
  char ess[512];
  char consumer[1024];
  char possible_cause[1024];
  uint8_t truncated;
} EdrSecurityWmi5861Event;

typedef struct {
  uint32_t event_id;
  char threat_name[256];
  char path[1024];
  char old_value[512];
  char new_value[512];
  char action_name[128];
  uint8_t truncated;
} EdrSecurityDefenderEvent;

static inline void edr_security_event_append_kv_text(
    char *dst, size_t cap, size_t *off, const char *key, const char *val,
    uint8_t *truncated) {
  if (!dst || !off || !key || !key[0] || !val || !val[0] || *off + 2u >= cap) return;
  size_t pos = *off;
  if (pos > 0u) dst[pos++] = ' ';
  for (const char *k = key; *k && pos + 1u < cap; ++k) dst[pos++] = *k;
  if (pos + 1u < cap) dst[pos++] = '=';
  for (const char *v = val; *v; ++v) {
    char c = (*v == '\r' || *v == '\n' || *v == '\t') ? ' ' : *v;
    if (pos + 1u < cap) {
      dst[pos++] = c;
    } else if (truncated) {
      *truncated = 1u;
      break;
    }
  }
  dst[pos] = '\0';
  *off = pos;
}

static inline int edr_security_parse_log_cleared(
    const char *xml, uint32_t event_id, const char *default_channel,
    EdrSecurityLogClearedEvent *out) {
  if (!xml || !out || (event_id != 1102u && event_id != 104u)) return -1;
  memset(out, 0, sizeof(*out));
  out->event_id = event_id;
  if (edr_security_xml_get_data_or_tag(xml, "SubjectUserName", out->subject_username,
                                       sizeof(out->subject_username), 1) == EDR_SECURITY_XML_TEXT_TRUNCATED)
    out->truncated = 1u;
  if (edr_security_xml_get_data_or_tag(xml, "SubjectDomainName", out->subject_domain,
                                       sizeof(out->subject_domain), 1) == EDR_SECURITY_XML_TEXT_TRUNCATED)
    out->truncated = 1u;
  EdrSecurityXmlTextStatus sid_st = edr_security_xml_get_data_or_tag(
      xml, "SubjectUserSid", out->subject_user_sid, sizeof(out->subject_user_sid), 1);
  if (sid_st == EDR_SECURITY_XML_TEXT_TRUNCATED) out->truncated = 1u;
  if (!out->subject_user_sid[0]) {
    if (edr_security_xml_read_attr(xml, "Security", "UserID", out->subject_user_sid,
                                   sizeof(out->subject_user_sid)) == EDR_SECURITY_XML_TEXT_TRUNCATED)
      out->truncated = 1u;
  }
  if (edr_security_xml_get_data_or_tag(xml, "SubjectLogonId", out->subject_logon_id,
                                       sizeof(out->subject_logon_id), 1) == EDR_SECURITY_XML_TEXT_TRUNCATED)
    out->truncated = 1u;
  if (edr_security_xml_get_data_or_tag(xml, "Channel", out->channel,
                                       sizeof(out->channel), 1) == EDR_SECURITY_XML_TEXT_TRUNCATED)
    out->truncated = 1u;
  if (!out->channel[0] && default_channel && default_channel[0]) {
    (void)snprintf(out->channel, sizeof(out->channel), "%s", default_channel);
  }
  return 0;
}

static inline int edr_security_parse_wmi_5861(
    const char *xml, EdrSecurityWmi5861Event *out) {
  if (!xml || !out) return -1;
  memset(out, 0, sizeof(*out));
  if (edr_security_xml_get_data_or_tag(xml, "Namespace", out->wmi_namespace,
                                       sizeof(out->wmi_namespace), 1) == EDR_SECURITY_XML_TEXT_TRUNCATED)
    out->truncated = 1u;
  if (edr_security_xml_get_data_or_tag(xml, "ESS", out->ess,
                                       sizeof(out->ess), 1) == EDR_SECURITY_XML_TEXT_TRUNCATED)
    out->truncated = 1u;
  EdrSecurityXmlTextStatus cst = edr_security_xml_get_data_or_tag(
      xml, "CONSUMER", out->consumer, sizeof(out->consumer), 1);
  if (cst == EDR_SECURITY_XML_TEXT_MISSING) {
    cst = edr_security_xml_get_data_or_tag(xml, "Consumer", out->consumer,
                                           sizeof(out->consumer), 1);
  }
  if (cst == EDR_SECURITY_XML_TEXT_TRUNCATED) out->truncated = 1u;
  if (edr_security_xml_get_data_or_tag(xml, "PossibleCause", out->possible_cause,
                                       sizeof(out->possible_cause), 1) == EDR_SECURITY_XML_TEXT_TRUNCATED)
    out->truncated = 1u;
  if (!out->wmi_namespace[0] && !out->ess[0] && !out->consumer[0] && !out->possible_cause[0])
    return -1;
  return 0;
}

static inline int edr_security_parse_defender_event(
    const char *xml, uint32_t event_id, EdrSecurityDefenderEvent *out) {
  if (!xml || !out) return -1;
  if (event_id != 1116u && event_id != 1117u && event_id != 5001u &&
      event_id != 5007u && event_id != 5010u && event_id != 5012u) {
    return -1;
  }
  memset(out, 0, sizeof(*out));
  out->event_id = event_id;
  EdrSecurityXmlTextStatus st = edr_security_xml_get_data_or_tag(
      xml, "Threat Name", out->threat_name, sizeof(out->threat_name), 1);
  if (st == EDR_SECURITY_XML_TEXT_MISSING)
    st = edr_security_xml_get_data_or_tag(xml, "ThreatName", out->threat_name, sizeof(out->threat_name), 1);
  if (st == EDR_SECURITY_XML_TEXT_TRUNCATED) out->truncated = 1u;

  if (edr_security_xml_get_data_or_tag(xml, "Path", out->path,
                                       sizeof(out->path), 1) == EDR_SECURITY_XML_TEXT_TRUNCATED)
    out->truncated = 1u;

  st = edr_security_xml_get_data_or_tag(xml, "Old Value", out->old_value, sizeof(out->old_value), 1);
  if (st == EDR_SECURITY_XML_TEXT_MISSING)
    st = edr_security_xml_get_data_or_tag(xml, "OldValue", out->old_value, sizeof(out->old_value), 1);
  if (st == EDR_SECURITY_XML_TEXT_TRUNCATED) out->truncated = 1u;

  st = edr_security_xml_get_data_or_tag(xml, "New Value", out->new_value, sizeof(out->new_value), 1);
  if (st == EDR_SECURITY_XML_TEXT_MISSING)
    st = edr_security_xml_get_data_or_tag(xml, "NewValue", out->new_value, sizeof(out->new_value), 1);
  if (st == EDR_SECURITY_XML_TEXT_TRUNCATED) out->truncated = 1u;

  st = edr_security_xml_get_data_or_tag(xml, "Action Name", out->action_name, sizeof(out->action_name), 1);
  if (st == EDR_SECURITY_XML_TEXT_MISSING)
    st = edr_security_xml_get_data_or_tag(xml, "ActionName", out->action_name, sizeof(out->action_name), 1);
  if (st == EDR_SECURITY_XML_TEXT_TRUNCATED) out->truncated = 1u;
  return 0;
}

static inline int edr_security_build_log_cleared_slot(
    const char *xml, uint32_t event_id, const char *default_channel,
    uint64_t timestamp_ns, EdrEventSlot *slot) {
  EdrSecurityLogClearedEvent ev;
  if (!slot || edr_security_parse_log_cleared(xml, event_id, default_channel, &ev) != 0)
    return -1;
  memset(slot, 0, sizeof(*slot));
  slot->timestamp_ns = timestamp_ns;
  slot->type = EDR_EVENT_LOG_CLEARED;
  slot->priority = 0u;
  slot->p0_critical = 1u;
  (void)snprintf((char *)slot->data, sizeof(slot->data),
                 "ETW1\nprov=%s\neid=%u\nop=0\n",
                 event_id == 1102u ? "sec" : "sys", event_id);
  slot->size = (uint32_t)strlen((const char *)slot->data);
  (void)edr_collector_slot_append_kv(slot, "source", "eventlog_log_cleared");
  if (ev.subject_username[0]) (void)edr_collector_slot_append_kv(slot, "user", ev.subject_username);
  if (ev.subject_domain[0]) (void)edr_collector_slot_append_kv(slot, "user_domain", ev.subject_domain);
  if (ev.subject_user_sid[0]) (void)edr_collector_slot_append_kv(slot, "user_sid", ev.subject_user_sid);
  if (ev.subject_logon_id[0]) (void)edr_collector_slot_append_kv(slot, "logon_id", ev.subject_logon_id);
  char eid_buf[16];
  char script_buf[768] = "";
  size_t off = 0u;
  (void)snprintf(eid_buf, sizeof(eid_buf), "%u", event_id);
  edr_security_event_append_kv_text(script_buf, sizeof(script_buf), &off, "event_id", eid_buf, &ev.truncated);
  edr_security_event_append_kv_text(script_buf, sizeof(script_buf), &off, "channel", ev.channel, &ev.truncated);
  if (script_buf[0] && edr_collector_slot_append_kv(slot, "script", script_buf) != EDR_SLOT_KV_APPENDED)
    ev.truncated = 1u;
  if (ev.truncated) (void)edr_collector_slot_append_kv(slot, "source_truncated", "1");
  return 0;
}

static inline int edr_security_build_wmi_5861_slot(
    const char *xml, uint64_t timestamp_ns, EdrEventSlot *slot) {
  EdrSecurityWmi5861Event ev;
  if (!slot || edr_security_parse_wmi_5861(xml, &ev) != 0) return -1;
  memset(slot, 0, sizeof(*slot));
  slot->timestamp_ns = timestamp_ns;
  slot->type = EDR_EVENT_SCRIPT_WMI;
  slot->priority = 0u;
  slot->p0_critical = 1u;
  (void)snprintf((char *)slot->data, sizeof(slot->data), "ETW1\nprov=wmi\neid=5861\nop=0\n");
  slot->size = (uint32_t)strlen((const char *)slot->data);
  (void)edr_collector_slot_append_kv(slot, "source", "eventlog_wmi_5861");
  char script_buf[2048] = "";
  size_t off = 0u;
  edr_security_event_append_kv_text(script_buf, sizeof(script_buf), &off, "namespace", ev.wmi_namespace, &ev.truncated);
  edr_security_event_append_kv_text(script_buf, sizeof(script_buf), &off, "ess", ev.ess, &ev.truncated);
  edr_security_event_append_kv_text(script_buf, sizeof(script_buf), &off, "consumer", ev.consumer, &ev.truncated);
  edr_security_event_append_kv_text(script_buf, sizeof(script_buf), &off, "possible_cause", ev.possible_cause, &ev.truncated);
  if (script_buf[0] && edr_collector_slot_append_kv(slot, "script", script_buf) != EDR_SLOT_KV_APPENDED)
    ev.truncated = 1u;
  if (ev.truncated) (void)edr_collector_slot_append_kv(slot, "source_truncated", "1");
  return 0;
}

static inline int edr_security_build_defender_slot(
    const char *xml, uint32_t event_id, uint64_t timestamp_ns, EdrEventSlot *slot) {
  EdrSecurityDefenderEvent ev;
  if (!slot || edr_security_parse_defender_event(xml, event_id, &ev) != 0) return -1;
  memset(slot, 0, sizeof(*slot));
  slot->timestamp_ns = timestamp_ns;
  slot->type = EDR_EVENT_DEFENDER_ALERT;
  slot->priority = 0u;
  slot->p0_critical = 1u;
  (void)snprintf((char *)slot->data, sizeof(slot->data),
                 "ETW1\nprov=defender\neid=%u\nop=0\n", event_id);
  slot->size = (uint32_t)strlen((const char *)slot->data);
  (void)edr_collector_slot_append_kv(slot, "source", "eventlog_defender");
  if (ev.path[0]) {
    if (edr_collector_slot_append_kv(slot, "path", ev.path) != EDR_SLOT_KV_APPENDED)
      ev.truncated = 1u;
  }
  char eid_buf[16];
  char script_buf[2048] = "";
  size_t off = 0u;
  (void)snprintf(eid_buf, sizeof(eid_buf), "%u", event_id);
  edr_security_event_append_kv_text(script_buf, sizeof(script_buf), &off, "event_id", eid_buf, &ev.truncated);
  edr_security_event_append_kv_text(script_buf, sizeof(script_buf), &off, "threat_name", ev.threat_name, &ev.truncated);
  edr_security_event_append_kv_text(script_buf, sizeof(script_buf), &off, "action_name", ev.action_name, &ev.truncated);
  edr_security_event_append_kv_text(script_buf, sizeof(script_buf), &off, "old_value", ev.old_value, &ev.truncated);
  edr_security_event_append_kv_text(script_buf, sizeof(script_buf), &off, "new_value", ev.new_value, &ev.truncated);
  if (script_buf[0] && edr_collector_slot_append_kv(slot, "script", script_buf) != EDR_SLOT_KV_APPENDED)
    ev.truncated = 1u;
  if (ev.truncated) (void)edr_collector_slot_append_kv(slot, "source_truncated", "1");
  return 0;
}

static inline int edr_security_parse_wfp_5447(const char *xml, EdrSecurityWfp5447Event *out) {
  if (!xml || !out) return -1;
  memset(out, 0, sizeof(*out));
  if (edr_security_xml_get_data_or_tag(xml, "ProcessId", out->process_id,
                                       sizeof(out->process_id), 1) == EDR_SECURITY_XML_TEXT_TRUNCATED)
    out->truncated = 1u;
  if (edr_security_xml_get_data_or_tag(xml, "ProcessName", out->process_name,
                                       sizeof(out->process_name), 1) == EDR_SECURITY_XML_TEXT_TRUNCATED)
    out->truncated = 1u;
  if (edr_security_xml_get_data_or_tag(xml, "UserSid", out->user_sid,
                                       sizeof(out->user_sid), 1) == EDR_SECURITY_XML_TEXT_TRUNCATED)
    out->truncated = 1u;
  if (edr_security_xml_get_data_or_tag(xml, "UserName", out->user_name,
                                       sizeof(out->user_name), 1) == EDR_SECURITY_XML_TEXT_TRUNCATED)
    out->truncated = 1u;
  if (edr_security_xml_get_data_or_tag(xml, "ProviderName", out->provider_name,
                                       sizeof(out->provider_name), 1) == EDR_SECURITY_XML_TEXT_TRUNCATED)
    out->truncated = 1u;
  if (edr_security_xml_get_data_or_tag(xml, "ChangeType", out->change_type,
                                       sizeof(out->change_type), 1) == EDR_SECURITY_XML_TEXT_TRUNCATED)
    out->truncated = 1u;
  if (edr_security_xml_get_data_or_tag(xml, "FilterName", out->filter_name,
                                       sizeof(out->filter_name), 1) == EDR_SECURITY_XML_TEXT_TRUNCATED)
    out->truncated = 1u;
  if (edr_security_xml_get_data_or_tag(xml, "LayerName", out->layer_name,
                                       sizeof(out->layer_name), 1) == EDR_SECURITY_XML_TEXT_TRUNCATED)
    out->truncated = 1u;
  if (edr_security_xml_get_data_or_tag(xml, "CalloutName", out->callout_name,
                                       sizeof(out->callout_name), 1) == EDR_SECURITY_XML_TEXT_TRUNCATED)
    out->truncated = 1u;
  if (!out->filter_name[0] && !out->layer_name[0] && !out->provider_name[0] &&
      !out->change_type[0] && !out->process_name[0]) {
    return -1;
  }
  return 0;
}

static inline int edr_security_build_wfp_5447_slot(
    const char *xml, uint64_t timestamp_ns, EdrEventSlot *slot) {
  EdrSecurityWfp5447Event ev;
  if (!slot || edr_security_parse_wfp_5447(xml, &ev) != 0) return -1;
  memset(slot, 0, sizeof(*slot));
  slot->timestamp_ns = timestamp_ns;
  slot->type = EDR_EVENT_FIREWALL_RULE_CHANGE;
  slot->priority = 0u;
  slot->p0_critical = 1u;
  uint32_t parsed_pid_u32 = 0u;
  if (ev.process_id[0]) {
    char *end = NULL;
    unsigned long parsed_pid = strtoul(ev.process_id, &end, 0);
    if (end && *end == '\0' && parsed_pid > 0ul && parsed_pid <= UINT32_MAX) {
      parsed_pid_u32 = (uint32_t)parsed_pid;
    }
  }
  if (parsed_pid_u32 > 0u) {
    (void)snprintf((char *)slot->data, sizeof(slot->data),
                   "ETW1\nprov=sec\npid=%u\neid=5447\nop=0\n", parsed_pid_u32);
  } else {
    (void)snprintf((char *)slot->data, sizeof(slot->data), "ETW1\nprov=sec\neid=5447\nop=0\n");
  }
  slot->size = (uint32_t)strlen((const char *)slot->data);
  (void)edr_collector_slot_append_kv(slot, "source", "eventlog_wfp_5447");
  if (ev.process_name[0]) {
    if (edr_collector_slot_append_kv(slot, "path", ev.process_name) != EDR_SLOT_KV_APPENDED)
      ev.truncated = 1u;
  }
  if (ev.user_name[0]) (void)edr_collector_slot_append_kv(slot, "user", ev.user_name);
  if (ev.user_sid[0]) (void)edr_collector_slot_append_kv(slot, "user_sid", ev.user_sid);
  char script_buf[2048] = "";
  size_t off = 0u;
  edr_security_event_append_kv_text(script_buf, sizeof(script_buf), &off, "event_id", "5447", &ev.truncated);
  edr_security_event_append_kv_text(script_buf, sizeof(script_buf), &off, "process_id", ev.process_id, &ev.truncated);
  edr_security_event_append_kv_text(script_buf, sizeof(script_buf), &off, "process_name", ev.process_name, &ev.truncated);
  edr_security_event_append_kv_text(script_buf, sizeof(script_buf), &off, "change_type", ev.change_type, &ev.truncated);
  edr_security_event_append_kv_text(script_buf, sizeof(script_buf), &off, "provider_name", ev.provider_name, &ev.truncated);
  edr_security_event_append_kv_text(script_buf, sizeof(script_buf), &off, "filter_name", ev.filter_name, &ev.truncated);
  edr_security_event_append_kv_text(script_buf, sizeof(script_buf), &off, "layer_name", ev.layer_name, &ev.truncated);
  edr_security_event_append_kv_text(script_buf, sizeof(script_buf), &off, "callout_name", ev.callout_name, &ev.truncated);
  if (script_buf[0] && edr_collector_slot_append_kv(slot, "script", script_buf) != EDR_SLOT_KV_APPENDED)
    ev.truncated = 1u;
  if (ev.truncated) (void)edr_collector_slot_append_kv(slot, "source_truncated", "1");
  return 0;
}

typedef struct {
  char application[512];
  char dest_ip[64];
  char dest_port[16];
  char filter_rtid[32];
  char process_id[32];
  uint8_t truncated;
} EdrSecurityWfp5157Event;

static inline int edr_security_text_contains_ci(const char *hay, const char *needle) {
  if (!hay || !needle || !needle[0]) return 0;
  size_t nlen = strlen(needle);
  for (const char *p = hay; *p; p++) {
    size_t i = 0u;
    while (i < nlen && p[i]) {
      unsigned char a = (unsigned char)p[i];
      unsigned char b = (unsigned char)needle[i];
      if (a >= 'A' && a <= 'Z') a = (unsigned char)(a + ('a' - 'A'));
      if (b >= 'A' && b <= 'Z') b = (unsigned char)(b + ('a' - 'A'));
      if (a != b) break;
      i++;
    }
    if (i == nlen) return 1;
  }
  return 0;
}

static inline int edr_security_parse_wfp_5157(const char *xml, EdrSecurityWfp5157Event *out) {
  if (!xml || !out) return -1;
  memset(out, 0, sizeof(*out));
  if (edr_security_xml_get_data_or_tag(xml, "Application", out->application,
                                       sizeof(out->application), 1) == EDR_SECURITY_XML_TEXT_TRUNCATED)
    out->truncated = 1u;
  /* Strict self-filter: only emit 5157 when our own Agent binary was blocked. */
  if (!edr_security_text_contains_ci(out->application, "fdsensor.exe") &&
      !edr_security_text_contains_ci(out->application, "edr_agent.exe")) {
    return -1;
  }
  if (edr_security_xml_get_data_or_tag(xml, "DestAddress", out->dest_ip,
                                       sizeof(out->dest_ip), 1) == EDR_SECURITY_XML_TEXT_TRUNCATED)
    out->truncated = 1u;
  if (edr_security_xml_get_data_or_tag(xml, "DestPort", out->dest_port,
                                       sizeof(out->dest_port), 1) == EDR_SECURITY_XML_TEXT_TRUNCATED)
    out->truncated = 1u;
  if (edr_security_xml_get_data_or_tag(xml, "FilterRTID", out->filter_rtid,
                                       sizeof(out->filter_rtid), 1) == EDR_SECURITY_XML_TEXT_TRUNCATED)
    out->truncated = 1u;
  if (edr_security_xml_get_data_or_tag(xml, "ProcessID", out->process_id,
                                       sizeof(out->process_id), 1) == EDR_SECURITY_XML_TEXT_TRUNCATED)
    out->truncated = 1u;
  return 0;
}

static inline int edr_security_build_wfp_5157_slot(
    const char *xml, uint64_t timestamp_ns, EdrEventSlot *slot) {
  EdrSecurityWfp5157Event ev;
  if (!slot || edr_security_parse_wfp_5157(xml, &ev) != 0) return -1;
  memset(slot, 0, sizeof(*slot));
  slot->timestamp_ns = timestamp_ns;
  slot->type = EDR_EVENT_FIREWALL_RULE_CHANGE;
  slot->priority = 0u;
  slot->p0_critical = 1u;
  uint32_t parsed_pid_u32 = 0u;
  if (ev.process_id[0]) {
    char *end = NULL;
    unsigned long parsed_pid = strtoul(ev.process_id, &end, 0);
    if (end && *end == '\0' && parsed_pid > 0ul && parsed_pid <= UINT32_MAX) {
      parsed_pid_u32 = (uint32_t)parsed_pid;
    }
  }
  if (parsed_pid_u32 > 0u) {
    (void)snprintf((char *)slot->data, sizeof(slot->data),
                   "ETW1\nprov=sec\npid=%u\neid=5157\nop=0\n", parsed_pid_u32);
  } else {
    (void)snprintf((char *)slot->data, sizeof(slot->data), "ETW1\nprov=sec\neid=5157\nop=0\n");
  }
  slot->size = (uint32_t)strlen((const char *)slot->data);
  (void)edr_collector_slot_append_kv(slot, "source", "eventlog_wfp_5157");
  if (ev.application[0]) (void)edr_collector_slot_append_kv(slot, "path", ev.application);
  char script_buf[1024] = "";
  size_t off = 0u;
  edr_security_event_append_kv_text(script_buf, sizeof(script_buf), &off, "event_id", "5157", &ev.truncated);
  edr_security_event_append_kv_text(script_buf, sizeof(script_buf), &off, "application", ev.application, &ev.truncated);
  edr_security_event_append_kv_text(script_buf, sizeof(script_buf), &off, "dest_ip", ev.dest_ip, &ev.truncated);
  edr_security_event_append_kv_text(script_buf, sizeof(script_buf), &off, "dest_port", ev.dest_port, &ev.truncated);
  edr_security_event_append_kv_text(script_buf, sizeof(script_buf), &off, "filter_rtid", ev.filter_rtid, &ev.truncated);
  if (script_buf[0]) (void)edr_collector_slot_append_kv(slot, "script", script_buf);
  return 0;
}

static inline unsigned char edr_smb_fold_ascii(unsigned char c) {
  if (c >= 'A' && c <= 'Z') return (unsigned char)(c + ('a' - 'A'));
  return c;
}

static inline int edr_smb_contains_ci(const char *hay, const char *needle) {
  if (!hay || !needle || !needle[0]) return 0;
  for (; *hay; ++hay) {
    const char *a = hay;
    const char *b = needle;
    while (*a && *b &&
           edr_smb_fold_ascii((unsigned char)*a) == edr_smb_fold_ascii((unsigned char)*b)) {
      ++a;
      ++b;
    }
    if (!*b) return 1;
  }
  return 0;
}

static inline int edr_security_smb_is_loopback_ip(const char *ip) {
  if (!ip || !ip[0] || (ip[0] == '-' && ip[1] == '\0')) return 1;
  if (strcmp(ip, "::1") == 0 || strcmp(ip, "127.0.0.1") == 0) return 1;
  if (strncmp(ip, "127.", 4) == 0) return 1;
  if (strlen(ip) >= 11u &&
      edr_smb_contains_ci(ip, "::ffff:127.") &&
      (strncmp(ip, "::", 2) == 0)) {
    return 1;
  }
  return 0;
}

static inline int edr_security_smb_is_ipc_share(const char *share) {
  if (!share || !share[0]) return 0;
  size_t len = strlen(share);
  if (len < 4u) return 0;
  const char *tail = share + len - 4u;
  if (tail != share && tail[-1] != '\\' && tail[-1] != '/') return 0;
  return edr_smb_fold_ascii((unsigned char)tail[0]) == 'i' &&
         edr_smb_fold_ascii((unsigned char)tail[1]) == 'p' &&
         edr_smb_fold_ascii((unsigned char)tail[2]) == 'c' &&
         tail[3] == '$';
}

static inline int edr_security_smb_has_write_or_delete_access(
    const char *access_list, const char *access_mask, int *delete_only_out) {
  int has_write = 0;
  int has_delete = 0;
  if (delete_only_out) *delete_only_out = 0;
  if (access_list && access_list[0]) {
    if (edr_smb_contains_ci(access_list, "writedata") ||
        edr_smb_contains_ci(access_list, "appenddata") ||
        strstr(access_list, "%%4417") != NULL ||
        strstr(access_list, "%%4418") != NULL) {
      has_write = 1;
    }
    if (edr_smb_contains_ci(access_list, "delete") ||
        strstr(access_list, "%%1537") != NULL) {
      has_delete = 1;
    }
  }
  if (access_mask && access_mask[0]) {
    char *end = NULL;
    unsigned long mask = strtoul(access_mask, &end, 0);
    if (end && end != access_mask && *end == '\0') {
      if ((mask & (0x2ul | 0x4ul)) != 0ul) has_write = 1;
      if ((mask & 0x10000ul) != 0ul) has_delete = 1;
    }
  }
  if (delete_only_out) *delete_only_out = (has_delete && !has_write) ? 1 : 0;
  return (has_write || has_delete) ? 1 : 0;
}

static inline int edr_security_smb_normalize_local_path(
    const char *share_local, const char *relative, char *out, size_t cap) {
  if (!out || cap < 2u) return 0;
  out[0] = '\0';
  const char *base = share_local ? share_local : "";
  if (strncmp(base, "\\??\\", 4) == 0) base += 4;
  char sep = (base[0] == '/') ? '/' : '\\';
  size_t blen = strlen(base);
  while (blen > 0u && (base[blen - 1u] == '\\' || base[blen - 1u] == '/')) {
    --blen;
  }
  if (blen == 0u || blen + 1u >= cap) return 0;
  for (size_t i = 0; i < blen; ++i) {
    out[i] = (base[i] == '/' || base[i] == '\\') ? sep : base[i];
  }
  size_t used = blen;
  if (relative && relative[0] && !(relative[0] == '-' && relative[1] == '\0')) {
    while (*relative == '\\' || *relative == '/') ++relative;
    size_t rlen = strlen(relative);
    if (rlen > 0u) {
      if (used + 1u + rlen >= cap) {
        out[0] = '\0';
        return 0;
      }
      out[used++] = sep;
      for (size_t i = 0; i < rlen; ++i) {
        out[used++] = (relative[i] == '/' || relative[i] == '\\') ? sep : relative[i];
      }
    }
  }
  out[used] = '\0';
  return used > 0u ? 1 : 0;
}

static inline int edr_security_parse_smb_share(
    const char *xml, uint32_t event_id, EdrSecuritySmbShareEvent *out) {
  if (!xml || !out || (event_id != 5140u && event_id != 5145u)) return -1;
  memset(out, 0, sizeof(*out));
  out->event_id = event_id;
  if (edr_security_xml_get_data_or_tag(xml, "SubjectUserName", out->subject_username,
                                       sizeof(out->subject_username), 1) == EDR_SECURITY_XML_TEXT_TRUNCATED)
    out->truncated = 1u;
  if (edr_security_xml_get_data_or_tag(xml, "SubjectDomainName", out->subject_domain,
                                       sizeof(out->subject_domain), 1) == EDR_SECURITY_XML_TEXT_TRUNCATED)
    out->truncated = 1u;
  if (edr_security_xml_get_data_or_tag(xml, "SubjectUserSid", out->subject_user_sid,
                                       sizeof(out->subject_user_sid), 1) == EDR_SECURITY_XML_TEXT_TRUNCATED)
    out->truncated = 1u;
  if (edr_security_xml_get_data_or_tag(xml, "SubjectLogonId", out->subject_logon_id,
                                       sizeof(out->subject_logon_id), 1) == EDR_SECURITY_XML_TEXT_TRUNCATED)
    out->truncated = 1u;
  if (edr_security_xml_get_data_or_tag(xml, "IpAddress", out->ip_address,
                                       sizeof(out->ip_address), 1) == EDR_SECURITY_XML_TEXT_TRUNCATED)
    out->truncated = 1u;
  if (edr_security_xml_get_data_or_tag(xml, "ShareName", out->share_name,
                                       sizeof(out->share_name), 1) == EDR_SECURITY_XML_TEXT_TRUNCATED)
    out->truncated = 1u;
  if (edr_security_xml_get_data_or_tag(xml, "ShareLocalPath", out->share_local_path,
                                       sizeof(out->share_local_path), 1) == EDR_SECURITY_XML_TEXT_TRUNCATED)
    out->truncated = 1u;
  if (event_id == 5145u) {
    if (edr_security_xml_get_data_or_tag(xml, "RelativeTargetName", out->relative_target_name,
                                         sizeof(out->relative_target_name), 1) == EDR_SECURITY_XML_TEXT_TRUNCATED)
      out->truncated = 1u;
    if (edr_security_xml_get_data_or_tag(xml, "AccessList", out->access_list,
                                         sizeof(out->access_list), 1) == EDR_SECURITY_XML_TEXT_TRUNCATED)
      out->truncated = 1u;
    if (edr_security_xml_get_data_or_tag(xml, "AccessMask", out->access_mask,
                                         sizeof(out->access_mask), 1) == EDR_SECURITY_XML_TEXT_TRUNCATED)
      out->truncated = 1u;
  }
  if (!out->ip_address[0] || !out->share_name[0]) return -1;
  return 0;
}

static inline int edr_security_build_smb_share_slot(
    const char *xml, uint32_t event_id, uint64_t timestamp_ns, EdrEventSlot *slot) {
  EdrSecuritySmbShareEvent ev;
  if (!slot || edr_security_parse_smb_share(xml, event_id, &ev) != 0) return -1;
  if (edr_security_smb_is_loopback_ip(ev.ip_address) ||
      edr_security_smb_is_ipc_share(ev.share_name)) {
    return -1;
  }
  int delete_only = 0;
  if (event_id == 5145u &&
      !edr_security_smb_has_write_or_delete_access(ev.access_list, ev.access_mask, &delete_only)) {
    return -1;
  }
  char local_path[1024] = "";
  (void)edr_security_smb_normalize_local_path(
      ev.share_local_path, event_id == 5145u ? ev.relative_target_name : "",
      local_path, sizeof(local_path));
  memset(slot, 0, sizeof(*slot));
  slot->timestamp_ns = timestamp_ns;
  slot->type = (event_id == 5140u) ? EDR_EVENT_FILE_CREATE
             : (delete_only ? EDR_EVENT_FILE_DELETE : EDR_EVENT_FILE_WRITE);
  slot->priority = 1u;
  (void)snprintf((char *)slot->data, sizeof(slot->data),
                 "ETW1\nprov=sec\neid=%u\nop=0\n", (unsigned)event_id);
  slot->size = (uint32_t)strlen((const char *)slot->data);
  const char *source = (event_id == 5140u) ? "eventlog_smb_5140" : "eventlog_smb_5145";
  (void)edr_collector_slot_append_kv(slot, "source", source);
  if (local_path[0]) {
    if (edr_collector_slot_append_kv(slot, "file", local_path) != EDR_SLOT_KV_APPENDED)
      ev.truncated = 1u;
  }
  (void)edr_collector_slot_append_kv(slot, "src", ev.ip_address);
  if (ev.subject_username[0]) (void)edr_collector_slot_append_kv(slot, "user", ev.subject_username);
  if (ev.subject_user_sid[0]) (void)edr_collector_slot_append_kv(slot, "user_sid", ev.subject_user_sid);
  if (ev.subject_logon_id[0]) (void)edr_collector_slot_append_kv(slot, "logon_id", ev.subject_logon_id);
  char eid_buf[16];
  (void)snprintf(eid_buf, sizeof(eid_buf), "%u", (unsigned)event_id);
  char script_buf[2048] = "";
  size_t off = 0u;
  edr_security_event_append_kv_text(script_buf, sizeof(script_buf), &off, "source", source, &ev.truncated);
  edr_security_event_append_kv_text(script_buf, sizeof(script_buf), &off, "event_id", eid_buf, &ev.truncated);
  edr_security_event_append_kv_text(script_buf, sizeof(script_buf), &off, "smb_remote_ip", ev.ip_address, &ev.truncated);
  edr_security_event_append_kv_text(script_buf, sizeof(script_buf), &off, "smb_share", ev.share_name, &ev.truncated);
  edr_security_event_append_kv_text(script_buf, sizeof(script_buf), &off, "smb_local_path", local_path, &ev.truncated);
  edr_security_event_append_kv_text(script_buf, sizeof(script_buf), &off, "smb_user", ev.subject_username, &ev.truncated);
  const char *access = ev.access_mask[0] ? ev.access_mask : ev.access_list;
  if (access[0]) {
    edr_security_event_append_kv_text(script_buf, sizeof(script_buf), &off, "smb_access", access, &ev.truncated);
  }
  if (script_buf[0] && edr_collector_slot_append_kv(slot, "script", script_buf) != EDR_SLOT_KV_APPENDED)
    ev.truncated = 1u;
  if (ev.truncated) (void)edr_collector_slot_append_kv(slot, "source_truncated", "1");
  return 0;
}

#endif
