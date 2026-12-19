#ifndef EDR_RTQ_CONTRACT_H
#define EDR_RTQ_CONTRACT_H

#include <ctype.h>
#include <stddef.h>
#include <stdint.h>
#include <stdio.h>
#include <string.h>

// cJSON strings use NUL termination. Reject encoded NUL before decoding so a
// signed predicate cannot be shortened by string consumers after validation.
static inline int rtq_payload_text_valid(const uint8_t *payload, size_t length) {
  for (size_t i = 0; i < length; i++) {
    unsigned char first = payload[i];
    if (!first) return 0;
    if (first < 0x80u) continue;
    size_t extra = first >= 0xc2u && first <= 0xdfu ? 1u :
                   first >= 0xe0u && first <= 0xefu ? 2u :
                   first >= 0xf0u && first <= 0xf4u ? 3u : 0u;
    if (!extra || i + extra >= length) return 0;
    unsigned char second = payload[i + 1u];
    if ((first == 0xe0u && second < 0xa0u) || (first == 0xedu && second >= 0xa0u) ||
        (first == 0xf0u && second < 0x90u) || (first == 0xf4u && second >= 0x90u)) return 0;
    for (size_t j = 1u; j <= extra; j++) {
      if ((payload[i + j] & 0xc0u) != 0x80u) return 0;
    }
    i += extra;
  }
  for (size_t i = 0; i + 1u < length; i++) {
    if (payload[i] != '\\') continue;
    if (i + 5u < length && payload[i + 1u] == 'u' &&
        !memcmp(payload + i + 2u, "0000", 4u)) return 0;
    i++; // Skip escaped backslashes, including literal "\\\\u0000" text.
  }
  return 1;
}

#define EDR_RTQ_PROCESS_BATCH_SCHEMA "edr.rtq.process-batch.v1"

#define EDR_RTQ_EVENTLOG_BATCH_SCHEMA "edr.rtq.eventlog-batch.v1"

/* The validator, live collector and signed result projection share the same
 * state spelling. The signed request itself is never rewritten. */
static inline int edr_rtq_network_state_normalize(const char *input, char *out, size_t cap) {
    if (!input || !out || strlen(input) >= cap) return 0;
    size_t i = 0;
    for (; input[i]; i++) out[i] = input[i] == '-' ? '_' : (char)toupper((unsigned char)input[i]);
    out[i] = '\0';
    const char *alias = !strcmp(out, "ESTAB") ? "ESTABLISHED" :
                        !strcmp(out, "SYN_RECV") ? "SYN_RCVD" :
                        !strcmp(out, "FIN_WAIT_1") ? "FIN_WAIT1" :
                        !strcmp(out, "FIN_WAIT_2") ? "FIN_WAIT2" :
                        !strcmp(out, "CLOSE") ? "CLOSED" : NULL;
    if (alias) {
        if (strlen(alias) >= cap) return 0;
        snprintf(out, cap, "%s", alias);
    }
    return 1;
}

static inline int edr_rtq_network_state_supported(const char *input) {
    static const char *const states[] = {
        "CLOSED", "LISTEN", "SYN_SENT", "SYN_RCVD", "ESTABLISHED", "FIN_WAIT1",
        "FIN_WAIT2", "CLOSE_WAIT", "CLOSING", "LAST_ACK", "TIME_WAIT", "DELETE_TCB", "UNCONN", "UNKNOWN"
    };
    char state[32];
    if (!edr_rtq_network_state_normalize(input, state, sizeof(state))) return 0;
    for (size_t i = 0; i < sizeof(states) / sizeof(states[0]); i++) if (!strcmp(state, states[i])) return 1;
    return 0;
}

/* Additive Phase 2 resource guardrail contract shared across collectors and
 * server/UI consumers. Existing readers ignore unknown meta.guardrail fields. */
#define EDR_RTQ_GUARDRAIL_STD_CPU_PCT         5
#define EDR_RTQ_GUARDRAIL_STD_CPU_CORES       1
#define EDR_RTQ_GUARDRAIL_STD_MEM_MB          200u
#define EDR_RTQ_GUARDRAIL_STD_IOPS            120u
#define EDR_RTQ_GUARDRAIL_STD_TIMEOUT_SEC     60

#define EDR_RTQ_GUARDRAIL_STRICT_CPU_PCT      3
#define EDR_RTQ_GUARDRAIL_STRICT_MEM_MB       100u
#define EDR_RTQ_GUARDRAIL_STRICT_IOPS         50u
#define EDR_RTQ_GUARDRAIL_STRICT_TIMEOUT_SEC  30

/* User-mode adversarial domain identifiers (driver-free). */
#define EDR_RTQ_DOMAIN_KERNEL_DRIVER          "kernel_driver"
#define EDR_RTQ_DOMAIN_PERSISTENCE            "persistence"
#define EDR_RTQ_DOMAIN_ARTIFACT               "artifact"
#define EDR_RTQ_DOMAIN_ARTIFACT_RUNMRU        "artifact_runmru"
#define EDR_RTQ_DOMAIN_ARTIFACT_TYPEDPATHS    "artifact_typedpaths"
#define EDR_RTQ_DOMAIN_MEMORY_REGION          "memory_region"
#define EDR_RTQ_DOMAIN_NETWORK_JA4            "network_ja4"

typedef enum edr_rtq_guardrail_state {
    EDR_RTQ_GUARD_OK = 0,
    EDR_RTQ_GUARD_THROTTLED = 1,
    EDR_RTQ_GUARD_WATCHDOG_KILLED = 2
} edr_rtq_guardrail_state;

/* Returns a core-aware percentage of total host CPU capacity implementing:
 *   standard: min(5% * cores, 1.0 core) / cores
 *   strict:   min(3% * cores, 0.5 core) / cores
 * Always clamped to [1, 100]. */
static inline int edr_rtq_core_aware_cpu_cap_pct(int logical_cores, int strict_profile) {
    if (logical_cores <= 0) logical_cores = 1;
    int pct_cap = strict_profile ? EDR_RTQ_GUARDRAIL_STRICT_CPU_PCT : EDR_RTQ_GUARDRAIL_STD_CPU_PCT;
    /* One logical core expressed as percent of total capacity (strict = 0.5 core = 50 / cores). */
    int core_cap_pct = strict_profile ? (50 / logical_cores) : (100 / logical_cores);
    if (core_cap_pct < 1) core_cap_pct = 1;
    int effective = pct_cap < core_cap_pct ? pct_cap : core_cap_pct;
    if (effective < 1) effective = 1;
    if (effective > 100) effective = 100;
    return effective;
}

static inline edr_rtq_guardrail_state edr_rtq_eval_guardrail(uint64_t rss_mb, int elapsed_sec, int strict_profile) {
    uint64_t mem_limit = strict_profile ? EDR_RTQ_GUARDRAIL_STRICT_MEM_MB : EDR_RTQ_GUARDRAIL_STD_MEM_MB;
    int timeout_limit = strict_profile ? EDR_RTQ_GUARDRAIL_STRICT_TIMEOUT_SEC : EDR_RTQ_GUARDRAIL_STD_TIMEOUT_SEC;
    if (rss_mb > mem_limit || elapsed_sec > timeout_limit) {
        return EDR_RTQ_GUARD_WATCHDOG_KILLED;
    }
    if (rss_mb >= (mem_limit * 80u) / 100u || elapsed_sec >= (timeout_limit * 80) / 100) {
        return EDR_RTQ_GUARD_THROTTLED;
    }
    return EDR_RTQ_GUARD_OK;
}

static inline const char *edr_rtq_guardrail_state_name(edr_rtq_guardrail_state state) {
    switch (state) {
        case EDR_RTQ_GUARD_THROTTLED: return "throttled_completed";
        case EDR_RTQ_GUARD_WATCHDOG_KILLED: return "watchdog_killed";
        default: return "ok";
    }
}
#endif
