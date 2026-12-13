#include "edr/amsi_etw_context.h"

#include <ctype.h>
#include <stdio.h>
#include <string.h>

#ifdef _WIN32
#include <windows.h>
#else
#include <pthread.h>
#endif

#ifdef _WIN32
static CRITICAL_SECTION s_ac_cs;
static volatile LONG s_ac_init;
static void ac_lock(void) {
  if (InterlockedCompareExchange(&s_ac_init, 1, 0) == 0) {
    InitializeCriticalSection(&s_ac_cs);
    InterlockedExchange(&s_ac_init, 2);
  }
  while (InterlockedCompareExchange(&s_ac_init, 2, 2) != 2) Sleep(0);
  EnterCriticalSection(&s_ac_cs);
}
static void ac_unlock(void) { LeaveCriticalSection(&s_ac_cs); }
#else
static pthread_mutex_t s_ac_mu = PTHREAD_MUTEX_INITIALIZER;
static void ac_lock(void) { pthread_mutex_lock(&s_ac_mu); }
static void ac_unlock(void) { pthread_mutex_unlock(&s_ac_mu); }
#endif

static EdrAmsiEtwObservation s_ring[EDR_AMSI_CTX_RING_CAP];
static size_t s_ring_head = 0u;
static size_t s_ring_count = 0u;

static void sanitize_preview(const char *src, char *dst, size_t cap) {
  if (!dst || cap == 0u) return;
  if (!src) {
    dst[0] = '\0';
    return;
  }
  size_t pos = 0u;
  for (size_t i = 0u; src[i] && pos + 1u < cap; i++) {
    unsigned char c = (unsigned char)src[i];
    if (c == '\r' || c == '\n' || c == '\t') c = ' ';
    if (c == '"' || c == '\\') c = '\'';
    if (c >= 0x20u && c != 0x7fu) {
      dst[pos++] = (char)c;
    }
  }
  dst[pos] = '\0';
}

void edr_amsi_etw_context_reset(void) {
  ac_lock();
  memset(s_ring, 0, sizeof(s_ring));
  s_ring_head = 0u;
  s_ring_count = 0u;
  ac_unlock();
}

int edr_amsi_etw_record(uint32_t pid, uint64_t creation_100ns,
                        uint32_t amsi_result, const char *app_name,
                        const char *content_name, const char *script_hash,
                        const char *snippet_preview) {
  if (pid == 0u || creation_100ns == 0u) return -1;
  ac_lock();
  /* Reuse matching live generation entry or evict oldest on wraparound. */
  EdrAmsiEtwObservation *target = NULL;
  for (size_t i = 0u; i < s_ring_count; i++) {
    if (s_ring[i].pid == pid && s_ring[i].process_creation_filetime_100ns == creation_100ns) {
      target = &s_ring[i];
      break;
    }
  }
  if (!target) {
    target = &s_ring[s_ring_head % EDR_AMSI_CTX_RING_CAP];
    s_ring_head++;
    if (s_ring_count < EDR_AMSI_CTX_RING_CAP) s_ring_count++;
  }
  /* This reader exposes the latest observation, not accumulated facts
   * about the process. Even identical content can be executed again. */
  memset(target, 0, sizeof(*target));
  target->pid = pid;
  target->process_creation_filetime_100ns = creation_100ns;
  target->amsi_result = amsi_result;
  if (app_name && app_name[0]) {
    sanitize_preview(app_name, target->app_name, sizeof(target->app_name));
  }
  if (content_name && content_name[0]) {
    sanitize_preview(content_name, target->content_name, sizeof(target->content_name));
  }
  if (script_hash && script_hash[0]) {
    snprintf(target->script_hash, sizeof(target->script_hash), "%s", script_hash);
  }
  if (snippet_preview && snippet_preview[0]) {
    sanitize_preview(snippet_preview, target->snippet_preview, sizeof(target->snippet_preview));
  }
  ac_unlock();
  return 0;
}

int edr_amsi_etw_correlate_ps4104(uint32_t pid, uint64_t creation_100ns,
                                  const char *script_block_id,
                                  const char *ps4104_text) {
  if (!pid || !creation_100ns || !script_block_id || !*script_block_id ||
      strlen(script_block_id) >= sizeof(s_ring[0].script_block_id)) return -1;
  ac_lock();
  int matched = 0;
  for (size_t i = 0u; i < s_ring_count; i++) {
    if (s_ring[i].pid == pid && s_ring[i].process_creation_filetime_100ns == creation_100ns) {
      snprintf(s_ring[i].script_block_id, sizeof(s_ring[i].script_block_id), "%s", script_block_id);
      if ((!s_ring[i].snippet_preview[0]) && ps4104_text && ps4104_text[0]) {
        sanitize_preview(ps4104_text, s_ring[i].snippet_preview, sizeof(s_ring[i].snippet_preview));
      }
      s_ring[i].has_ps4104_match = 1u;
      matched = 1;
      break;
    }
  }
  ac_unlock();
  return matched ? 0 : 1;
}

int edr_amsi_etw_lookup(uint32_t pid, uint64_t creation_100ns,
                        EdrAmsiEtwObservation *out) {
  if (pid == 0u || creation_100ns == 0u || !out) return -1;
  ac_lock();
  for (size_t i = 0u; i < s_ring_count; i++) {
    if (s_ring[i].pid == pid && s_ring[i].process_creation_filetime_100ns == creation_100ns) {
      *out = s_ring[i];
      ac_unlock();
      return 0;
    }
  }
  ac_unlock();
  return -1;
}

size_t edr_amsi_etw_format_json(uint32_t pid, uint64_t creation_100ns,
                                char *out, size_t out_cap) {
  if (!out || out_cap < 32u) return 0u;
  EdrAmsiEtwObservation obs;
  if (edr_amsi_etw_lookup(pid, creation_100ns, &obs) != 0) {
    out[0] = '\0';
    return 0u;
  }
  int n = snprintf(out, out_cap,
                   "{\"schema\":\"edr.amsi_etw_context.v1\",\"pid\":%u,"
                   "\"process_creation_filetime_100ns\":\"%llu\","
                   "\"amsi_result\":%u,\"app_name\":\"%s\",\"content_name\":\"%s\","
                   "\"script_hash\":\"%s\",\"script_block_id\":\"%s\","
                   "\"has_ps4104_match\":%s,\"snippet\":\"%s\"}",
                   (unsigned)obs.pid,
                   (unsigned long long)obs.process_creation_filetime_100ns,
                   (unsigned)obs.amsi_result, obs.app_name, obs.content_name,
                   obs.script_hash, obs.script_block_id,
                   obs.has_ps4104_match ? "true" : "false", obs.snippet_preview);
  return (n > 0 && (size_t)n < out_cap) ? (size_t)n : 0u;
}
