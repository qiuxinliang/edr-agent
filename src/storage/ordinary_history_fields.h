#ifndef EDR_ORDINARY_HISTORY_FIELDS_H
#define EDR_ORDINARY_HISTORY_FIELDS_H
#include "edr/behavior_record.h"

/* Capacity includes the terminator. The legacy cleartext buffer is smaller
 * than the writer input. A v2 snapshot requires an exact projection. */
#define ORDINARY_CMDLINE_CAP 2200u
#define ORDINARY_REG_CAP sizeof(((EdrBehaviorRecord *)0)->reg_key_path)
#define ORDINARY_TASK_CAP sizeof(((EdrBehaviorRecord *)0)->scheduled_task_path)

/* The sidecar writer and private result projection share the event allowlist. */
static inline int ordinary_history_type_selected(uint32_t type) {
  switch (type) {
    case EDR_EVENT_PROCESS_CREATE:
    case EDR_EVENT_PROCESS_TERMINATE:
    case EDR_EVENT_FILE_CREATE:
    case EDR_EVENT_FILE_WRITE:
    case EDR_EVENT_FILE_RENAME:
    case EDR_EVENT_FILE_DELETE:
    case EDR_EVENT_REG_CREATE_KEY:
    case EDR_EVENT_REG_SET_VALUE:
    case EDR_EVENT_REG_DELETE_KEY:
    case EDR_EVENT_SERVICE_CREATE:
    case EDR_EVENT_SCHEDULED_TASK_CREATE:
    case EDR_EVENT_AUTH_LOGIN:
    case EDR_EVENT_NET_DNS_QUERY:
    case EDR_EVENT_NET_CONNECT:
    case EDR_EVENT_SCRIPT_POWERSHELL:
    case EDR_EVENT_SCRIPT_WMI:
    case EDR_EVENT_LOG_CLEARED:
    case EDR_EVENT_DEFENDER_ALERT:
    case EDR_EVENT_DLL_LOAD:
      return 1;
    default:
      return 0;
  }
}

#endif
