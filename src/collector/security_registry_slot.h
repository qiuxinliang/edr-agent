#ifndef EDR_SECURITY_REGISTRY_SLOT_H
#define EDR_SECURITY_REGISTRY_SLOT_H

#include <stdlib.h>
#ifdef EDR_ENABLE_REGISTRY_CONTENT_PILOT
#include <errno.h>
#endif
#ifndef _WIN32
#include <strings.h>
#endif

#include "etw_slot_text.h"
#include "registry_name_observation.h"
#include "security_event_xml.h"

#ifdef _WIN32
#define EDR_SECURITY_REGISTRY_PATH_COMPARE _strnicmp
#else
#define EDR_SECURITY_REGISTRY_PATH_COMPARE strncasecmp
#endif

typedef enum {
  EDR_SECURITY_4657_READY,
  EDR_SECURITY_4657_UNSUPPORTED,
  EDR_SECURITY_4657_PAYLOAD_MISSING,
} EdrSecurity4657SlotResult;

static inline void edr_registry_normalize_security_path(char *out, size_t out_cap,
                                                 const char *path) {
  static const char machine_prefix[] = "\\REGISTRY\\MACHINE\\";
  static const char user_prefix[] = "\\REGISTRY\\USER\\";
  if (!out || out_cap == 0u) {
    return;
  }
  out[0] = '\0';
  if (!path) {
    return;
  }
  if (EDR_SECURITY_REGISTRY_PATH_COMPARE(path, machine_prefix, sizeof(machine_prefix) - 1u) == 0) {
    snprintf(out, out_cap, "HKLM\\%s", path + sizeof(machine_prefix) - 1u);
  } else if (EDR_SECURITY_REGISTRY_PATH_COMPARE(path, user_prefix, sizeof(user_prefix) - 1u) == 0) {
    snprintf(out, out_cap, "HKU\\%s", path + sizeof(user_prefix) - 1u);
  } else {
    snprintf(out, out_cap, "%s", path);
  }
}

#ifdef EDR_ENABLE_REGISTRY_CONTENT_PILOT
static inline uint32_t edr_security_4657_content_actor(const char *xml,
    char *pid, size_t pid_size, char *image, size_t image_size) {
  if (edr_security_4657_text_incomplete(xml, "ProcessId", pid, pid_size, 1, 1) ||
      edr_security_4657_text_incomplete(xml, "ProcessName", image, image_size, 1, 1) ||
      !image[0] || pid[0] < '0' || pid[0] > '9') return 0;
  char *end = NULL;
  errno = 0;
  const unsigned long value = strtoul(pid, &end, 0);
  return !errno && end && !*end && value && value <= UINT32_MAX ? (uint32_t)value : 0u;
}
#endif

/* Build the production ETW1 envelope before collector policy admission. */
static inline EdrSecurity4657SlotResult edr_security_build_registry_4657(
    const char *xml, uint64_t event_time_ns, EdrEventSlot *slot,
    int *has_process_id) {
  char pid[64];
  char img[1024];
  char key_raw[2048];
  char key[2048];
  char value_name[512];
  char old_value[1024];
  char new_value[1024];
  char user[256];
  char domain[256];
  char safe_img[1024];
  char safe_key[2048];
  char safe_name[512];
  char safe_old[1024];
  char safe_new[1024];
  int n;
  int old_value_expected;
  const char *operation = edr_security_4657_operation(xml, &old_value_expected);
  if (!operation) {
    return EDR_SECURITY_4657_UNSUPPORTED;
  }
  memset(slot, 0, sizeof(*slot));
  (void)edr_security_xml_get_data_utf8(xml, "ProcessId", pid, sizeof(pid), NULL);
  (void)edr_security_xml_get_data_utf8(xml, "ProcessName", img, sizeof(img), NULL);
  slot->registry_key_incomplete = edr_security_4657_identity_incomplete(
      xml, "ObjectName", key_raw, sizeof(key_raw));
  slot->registry_value_name_incomplete = edr_security_4657_identity_incomplete(
      xml, "ObjectValueName", value_name, sizeof(value_name));

  EdrRegistryTransition *transition = &slot->registry_transition;
  slot->registry_old_value_data_incomplete = edr_security_4657_read_text(
      xml, "OldValue", old_value, sizeof(old_value), 1, old_value_expected, &transition->before);
  slot->registry_value_data_incomplete = edr_security_4657_read_text(
      xml, "NewValue", new_value, sizeof(new_value), 1, strcmp(operation, "delete_value") != 0,
      &transition->after);
  (void)edr_security_xml_get_data_utf8(xml, "SubjectUserName", user, sizeof(user), NULL);
  (void)edr_security_xml_get_data_utf8(xml, "SubjectDomainName", domain, sizeof(domain), NULL);
  *has_process_id = pid[0] && strtoul(pid, NULL, 0) > 0u;
  edr_registry_normalize_security_path(key, sizeof(key), key_raw);
  if (!key[0]) {
    return EDR_SECURITY_4657_PAYLOAD_MISSING;
  }
  edr_etw1_sanitize_value(safe_img, sizeof(safe_img), img);
  edr_etw1_sanitize_value(safe_key, sizeof(safe_key), key);
  edr_etw1_sanitize_value(safe_name, sizeof(safe_name), value_name);
  slot->registry_name_observation = edr_registry_captured_name_observation(
      value_name, safe_name, !slot->registry_value_name_incomplete);
  edr_etw1_sanitize_value(safe_old, sizeof(safe_old), old_value);
  edr_etw1_sanitize_value(safe_new, sizeof(safe_new), new_value);

  slot->timestamp_ns = event_time_ns;
  slot->type = !strcmp(operation, "delete_value") ? EDR_EVENT_REG_DELETE_KEY : EDR_EVENT_REG_SET_VALUE;
  /* The provider already identifies 4657. Removing its duplicate ID pays
   * for the longer delete operation. Reserve the unused bytes so the same
   * variable fields still fit, and oversize inputs are still rejected. */
  const size_t capacity = sizeof(slot->data) - (sizeof("eid=4657\n") - 1u) +
      (slot->type == EDR_EVENT_REG_DELETE_KEY ? sizeof("delete_value") - sizeof("set_value") : 0u);
  n = snprintf((char *)slot->data, capacity,
               "ETW1\nprov=security_4657\npid=%s\nimg=%s\nuser=%s\n"
               "user_domain=%s\nregkey=%s\nregname=%s\nregold=%s\nregdata=%s\n"
               "regop=%s\nregistry_source=security_4657\n"
               "registry_attribution=%s\nregistry_detail_status=captured\n",
               pid[0] ? pid : "0", safe_img, user, domain, safe_key, safe_name,
               safe_old, safe_new, operation, *has_process_id ? "process_id" : "unavailable");
  if (n <= 0 || (size_t)n >= capacity) {
    return EDR_SECURITY_4657_PAYLOAD_MISSING;
  }
  transition->record_id = edr_security_4657_record_id(xml);
#ifdef EDR_ENABLE_REGISTRY_CONTENT_PILOT
  if (edr_registry_content_key_equal(getenv(EDR_REGISTRY_CONTENT_KEY_ENV), key) &&
      !slot->registry_key_incomplete && !slot->registry_value_name_incomplete) {
    /* Keep legacy XML handling and mark exact, unique, lossless identity
     * separately for the signed content reader. */
    transition->content_identity_observed =
        !edr_security_4657_text_incomplete(xml, "ObjectName", key_raw, sizeof(key_raw), 1, 1) &&
        !edr_security_4657_text_incomplete(xml, "ObjectValueName", value_name, sizeof(value_name), 1, 1);
    /* The legacy subject strings are interpolated without line sanitizing.
     * A private actor proof cannot allow one of them to replace img or pid. */
    if (transition->content_identity_observed && !strpbrk(user, "\r\n") && !strpbrk(domain, "\r\n"))
      transition->content_actor_pid = edr_security_4657_content_actor(
          xml, pid, sizeof(pid), img, sizeof(img));
  }
#endif
  if (slot->registry_name_observation == EDR_REG_NAME_DEFAULT) {
    char empty[1];
    transition->default_name_observed = edr_security_xml_read_data(
        xml, "ObjectValueName", empty, sizeof(empty), NULL, NULL, 1) == EDR_SECURITY_XML_TEXT_COMPLETE;
  }
  if (transition->before.status != EDR_REG_TEXT_NOT_APPLICABLE)
    transition->before.type_index = edr_security_4657_type_index(xml, "OldValueType");
  if (transition->after.status != EDR_REG_TEXT_NOT_APPLICABLE)
    transition->after.type_index = edr_security_4657_type_index(xml, "NewValueType");
  if (transition->before.type_index && transition->before.type_index == transition->after.type_index &&
      edr_registry_text_complete(transition->before.status) && edr_registry_text_complete(transition->after.status))
    transition->comparison = strcmp(old_value, new_value)
        ? EDR_REG_TEXT_RELATION_DIFFERENT : EDR_REG_TEXT_RELATION_SAME;
  slot->size = (uint32_t)n + 1u;
  return EDR_SECURITY_4657_READY;
}

#undef EDR_SECURITY_REGISTRY_PATH_COMPARE

#endif
