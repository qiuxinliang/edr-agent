#ifndef EDR_HASH_BLOCKLIST_H
#define EDR_HASH_BLOCKLIST_H

#include "edr/command.h"

#include <stddef.h>
#include <stdint.h>

#ifdef __cplusplus
extern "C" {
#endif

#define EDR_HASH_BLOCKLIST_MAX_ENTRIES 1024u

typedef struct EdrHashBlockEntry {
  char sha256[65];
  char policy_version[64];
  char rule_id[64];
  char reason[128];
  int64_t created_unix_ms;
  int64_t expires_unix_ms; /* 0 = no TTL expiry */
  uint64_t hit_count;
  uint8_t active;
} EdrHashBlockEntry;

/** Initialize global blocklist (loads from storage_path if non-empty) and register hook. */
int edr_hash_blocklist_init(const char *storage_path);
void edr_hash_blocklist_shutdown(void);

int edr_hash_blocklist_normalize_sha256(const char *raw, char out65[65]);
int edr_hash_blocklist_add(const char *sha256, const char *policy_version,
                           const char *rule_id, const char *reason,
                           int64_t expires_unix_ms);
int edr_hash_blocklist_remove(const char *sha256);

/** Returns 1 if blocked (and increments hit_count), 0 otherwise. */
int edr_hash_blocklist_is_blocked(const char *sha256, int64_t now_unix_ms,
                                  char *out_rule_id, size_t out_rule_cap);
size_t edr_hash_blocklist_count(void);
void edr_hash_blocklist_clear_for_test(void);

EdrCommandExecutionStatus edr_command_block_hash(const char *id,
                                                 const uint8_t *payload,
                                                 size_t payload_len,
                                                 const EdrSoarCommandMeta *meta);
EdrCommandExecutionStatus edr_command_unblock_hash(const char *id,
                                                   const uint8_t *payload,
                                                   size_t payload_len,
                                                   const EdrSoarCommandMeta *meta);

#ifdef __cplusplus
}
#endif

#endif
