#ifndef EDR_ETW_SLOT_TEXT_H
#define EDR_ETW_SLOT_TEXT_H

#include "edr/types.h"
#include <stdio.h>
#include <string.h>

typedef enum { EDR_SLOT_KV_APPENDED, EDR_SLOT_KV_EMPTY, EDR_SLOT_KV_NO_SPACE,
               EDR_SLOT_KV_VALUE_TOO_LONG } EdrSlotKvResult;

/* Shared production ETW1 boundary, also exercised without a Windows session. */
static inline void edr_etw1_sanitize_value(char *dst, size_t cap, const char *src) {
  size_t off = 0u;
  if (!dst || !cap) return;
  dst[0] = '\0';
  if (!src) return;
  while (*src && off + 1u < cap) {
    unsigned char c = (unsigned char)*src++;
    dst[off++] = (c == '\r' || c == '\n') ? ' ' : (char)c;
  }
  dst[off] = '\0';
}

static inline EdrSlotKvResult edr_collector_slot_append_kv(
    EdrEventSlot *slot, const char *key, const char *value) {
  /* The event envelope is the capacity authority. An unrelated 2 KiB
   * scratch limit rejected commands that fit both the envelope and record. */
  if (!slot || !key || !key[0] || !value || !value[0]) return EDR_SLOT_KV_EMPTY;
  const size_t cap = sizeof(slot->data);
  size_t used = strnlen((const char *)slot->data, cap);
  if (used >= cap - 4u) return EDR_SLOT_KV_NO_SPACE;
  const size_t value_len = strnlen(value, cap);
  if (value_len == cap) return EDR_SLOT_KV_VALUE_TOO_LONG;
  const size_t key_len = strnlen(key, cap);
  const int newline = used && slot->data[used - 1u] != '\n';
  /* Preflight the whole line, including '=', LF and NUL, before touching
   * the slot. Sanitizing CR/LF preserves byte length. */
  if (used + newline + key_len + value_len + 3u > cap) return EDR_SLOT_KV_NO_SPACE;
  char *field = (char *)slot->data + used + newline;
  edr_etw1_sanitize_value(field + key_len + 1u, value_len + 1u, value);
  memcpy(field, key, key_len);
  field[key_len] = '=';
  if (newline) slot->data[used++] = '\n';
  used += key_len + 1u + value_len;
  slot->data[used++] = '\n';
  slot->data[used++] = '\0';
  slot->size = (uint32_t)used;
  return EDR_SLOT_KV_APPENDED;
}

#endif
