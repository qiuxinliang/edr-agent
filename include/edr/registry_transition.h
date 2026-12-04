#ifndef EDR_REGISTRY_TRANSITION_H
#define EDR_REGISTRY_TRANSITION_H

#include <stddef.h>
#include <stdint.h>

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

#endif
