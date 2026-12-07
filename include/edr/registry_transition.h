#ifndef EDR_REGISTRY_TRANSITION_H
#define EDR_REGISTRY_TRANSITION_H

#include <stddef.h>
#include <stdint.h>
#include <string.h>

/* Metadata from the Security 4657 audit presentation. No value, prefix,
 * digest, or physical registry storage size crosses this boundary. */
enum {
  EDR_REG_TEXT_UNOBSERVED = 0,
  EDR_REG_TEXT_MISSING,
  EDR_REG_TEXT_NOT_APPLICABLE,
  EDR_REG_TEXT_UNAVAILABLE,
  EDR_REG_TEXT_EMPTY,
  EDR_REG_TEXT_COMPLETE,
  EDR_REG_TEXT_TRUNCATED,
  EDR_REG_TEXT_NORMALIZED
};

enum {
  EDR_REG_TEXT_RELATION_UNKNOWN = 0,
  EDR_REG_TEXT_RELATION_SAME,
  EDR_REG_TEXT_RELATION_DIFFERENT
};

#define EDR_REG_TYPE_TOKEN_FIRST 1872u
#define EDR_REG_TYPE_TOKEN_LAST 1883u
/* EvtRender permits 262144 UTF-16 bytes; UTF-8 cannot exceed 3 bytes/unit.
 * The existing ETW1 value buffer is 1024 bytes including its terminator. */
#define EDR_REG_SOURCE_TEXT_MAX 393216u
#define EDR_REG_CAPTURE_TEXT_MAX 1023u

typedef struct {
  uint32_t source_text_bytes;
  uint16_t captured_text_bytes;
  uint8_t type_index;  /* 0 unknown, otherwise the offset from the first token plus one */
  uint8_t status;
} EdrRegistryTransitionSide;

typedef struct {
  uint64_t record_id;  /* 0 when the source System header has no proven record ID */
  EdrRegistryTransitionSide before;
  EdrRegistryTransitionSide after;
  uint8_t comparison;
  uint8_t default_name_observed;
  uint8_t content_identity_observed;  /* pilot only; never serialized in metadata */
  uint32_t content_actor_pid;  /* One unique, lossless native ProcessId and ProcessName. */
} EdrRegistryTransition;

static inline int edr_registry_text_complete(uint8_t status) {
  return status == EDR_REG_TEXT_EMPTY || status == EDR_REG_TEXT_COMPLETE;
}

static inline uint64_t edr_registry_transition_decimal(const char *text, size_t size) {
  if (!text || !size || size > 20 || *text < '1' || *text > '9') return 0;
  uint64_t value = 0;
  for (size_t i = 0; i < size; ++i) {
    unsigned digit = (unsigned char)text[i] - (unsigned)'0';
    if (digit > 9u || value > (UINT64_MAX - digit) / 10u) return 0;
    value = value * 10u + digit;
  }
  return value;
}


#ifdef EDR_ENABLE_REGISTRY_CONTENT_PILOT
#define EDR_REGISTRY_CONTENT_KEY_ENV "EDR_REGISTRY_CONTENT_PILOT_KEY"
#define EDR_REGISTRY_CONTENT_KIND "registry_transition_content"
#define EDR_REGISTRY_CONTENT_SCHEMA "edr.registry-transition-content.v1"
#define EDR_REGISTRY_CONTENT_KEY_MAX 512u

static inline unsigned char edr_registry_key_fold(unsigned char c) {
  return c >= 'A' && c <= 'Z' ? (unsigned char)(c + 'a' - 'A') : c;
}

static inline int edr_registry_content_key_valid(const char *key) {
  if (!key) return 0;
  /* This local pilot uses one exact canonical ASCII key below HKLM or HKU. */
  size_t length = 0, separators = 0;
  for (; length <= EDR_REGISTRY_CONTENT_KEY_MAX && key[length]; ++length) {
    unsigned char c = (unsigned char)key[length];
    if (c < 0x20u || c > 0x7eu || c == '*' || c == '?' || c == '/') return 0;
    if (c == '\\') {
      if (!length || !key[length + 1] || key[length + 1] == '\\') return 0;
      ++separators;
    }
  }
  return length <= EDR_REGISTRY_CONTENT_KEY_MAX && separators >= 2u &&
      (!strncmp(key, "HKLM\\", 5u) || !strncmp(key, "HKU\\", 4u));
}

static inline int edr_registry_content_key_equal(const char *a, const char *b) {
  if (!a || !b) return 0;
  while (*a && edr_registry_key_fold((unsigned char)*a) == edr_registry_key_fold((unsigned char)*b)) {
    ++a;
    ++b;
  }
  return *a == *b;
}

static inline int edr_registry_key_contains_ci(const char *hay, const char *needle) {
  if (!hay || !needle || !needle[0]) return 0;
  size_t nlen = strlen(needle);
  for (; *hay; ++hay) {
    size_t i = 0u;
    while (i < nlen && hay[i] &&
           edr_registry_key_fold((unsigned char)hay[i]) ==
               edr_registry_key_fold((unsigned char)needle[i])) {
      ++i;
    }
    if (i == nlen) return 1;
  }
  return 0;
}

/* WP6: match either an exact configured key or the THR-driven core registry
 * persistence/defense-evasion key classes when policy_spec == "@core_classes". */
static inline int edr_registry_content_key_matches_policy(const char *policy_spec,
                                                          const char *key) {
  static const char *const core_classes[] = {
      "\\software\\microsoft\\windows\\currentversion\\run",
      "\\software\\microsoft\\windows\\currentversion\\runonce",
      "\\software\\wow6432node\\microsoft\\windows\\currentversion\\run",
      "\\system\\currentcontrolset\\services\\",
      "\\windows nt\\currentversion\\winlogon",
      "\\image file execution options\\",
      "\\silentprocessexit\\",
      "\\windows nt\\currentversion\\windows",
      "\\windows defender",
      "\\firewallpolicy\\",
      "\\control\\lsa",
      "\\wdigest",
      "\\terminal server",
  };
  if (!policy_spec || !policy_spec[0] || !key || !key[0]) return 0;
  if (strcmp(policy_spec, "@core_classes") == 0) {
    for (size_t i = 0u; i < sizeof(core_classes) / sizeof(core_classes[0]); ++i) {
      if (edr_registry_key_contains_ci(key, core_classes[i])) return 1;
    }
    return 0;
  }
  return edr_registry_content_key_equal(policy_spec, key);
}
#endif

#endif
