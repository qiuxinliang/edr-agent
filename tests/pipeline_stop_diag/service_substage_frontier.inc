/* Diagnostic target only. The preprocess thread alone publishes frontiers;
 * GetCurrentThreadId is used only for that writer gate, preserving LastError
 * and errno. The two cost probes below use the cache clock owner; no allocation,
 * lock, new thread or per-call output. Frontier sampling remains independent. */
#include <errno.h>
typedef enum {
  PREPROCESS_SUBSTAGE_UNKNOWN = 0,
  PREPROCESS_SUBSTAGE_DECODE = 1,
  PREPROCESS_SUBSTAGE_GENERATION = 2,
  PREPROCESS_SUBSTAGE_TOKEN = 3,
  PREPROCESS_SUBSTAGE_CACHE = 4,
  PREPROCESS_SUBSTAGE_EVIDENCE = 5,
  PREPROCESS_SUBSTAGE_P0 = 6,
  PREPROCESS_SUBSTAGE_CORRELATION = 7,
  PREPROCESS_SUBSTAGE_RECORD = 8
} PreprocessWorkerSubstage;
static atomic_uint s_worker_substage;
static atomic_uint s_worker_callsite;
#ifdef _WIN32
static atomic_uint s_worker_probe_thread_id;
static int preprocess_substage_is_worker(void) {
  const int saved_errno = errno;
  const DWORD saved_error = GetLastError();
  const DWORD current = GetCurrentThreadId();
  const unsigned owner = atomic_load_explicit(&s_worker_probe_thread_id, memory_order_relaxed);
  SetLastError(saved_error); errno = saved_errno;
  return owner != 0u && current == owner;
}
static void preprocess_substage_worker_enter(void) {
  const int saved_errno = errno;
  const DWORD saved_error = GetLastError();
  atomic_store_explicit(&s_worker_probe_thread_id, GetCurrentThreadId(), memory_order_relaxed);
  atomic_store_explicit(&s_worker_substage, 0u, memory_order_relaxed);
  atomic_store_explicit(&s_worker_callsite, 0u, memory_order_relaxed);
  SetLastError(saved_error); errno = saved_errno;
}
#else
static int preprocess_substage_is_worker(void) { return 0; }
#endif
static void preprocess_substage_clear(void) {
  if (!preprocess_substage_is_worker()) return;
  atomic_store_explicit(&s_worker_substage, 0u, memory_order_relaxed);
  atomic_store_explicit(&s_worker_callsite, 0u, memory_order_relaxed);
}
#ifdef _WIN32
static void preprocess_substage_worker_exit(void) {
  if (!preprocess_substage_is_worker()) return;
  preprocess_substage_clear();
  atomic_store_explicit(&s_worker_probe_thread_id, 0u, memory_order_relaxed);
}
#endif
uint64_t preprocess_substage_enter(unsigned substage, unsigned callsite) {
  uint64_t previous;
  if (!preprocess_substage_is_worker()) return UINT64_MAX;
  previous = ((uint64_t)atomic_load_explicit(&s_worker_substage, memory_order_relaxed) << 32) |
      atomic_load_explicit(&s_worker_callsite, memory_order_relaxed);
  atomic_store_explicit(&s_worker_substage, substage, memory_order_relaxed);
  atomic_store_explicit(&s_worker_callsite, callsite, memory_order_relaxed);
  return previous;
}
void preprocess_substage_leave(uint64_t previous) {
  if (previous == UINT64_MAX || !preprocess_substage_is_worker()) return;
  atomic_store_explicit(&s_worker_substage, (unsigned)(previous >> 32), memory_order_relaxed);
  atomic_store_explicit(&s_worker_callsite, (unsigned)previous, memory_order_relaxed);
}
static int preprocess_substage_int_leave(uint64_t previous, int result) {
  preprocess_substage_leave(previous);
  return result;
}
#define PREPROCESS_SUBSTAGE_VOID(stage, site, previous, call) \
  ((previous) = preprocess_substage_enter(stage, site), (call), preprocess_substage_leave(previous))
#define PREPROCESS_SUBSTAGE_INT(stage, site, previous, call) \
  ((previous) = preprocess_substage_enter(stage, site), preprocess_substage_int_leave((previous), (call)))

#ifdef _WIN32
#define PREPROCESS_JOIN_SAMPLE_CAP 6001u
#define PREPROCESS_JOIN_PHASE_BINS 13u
#define PREPROCESS_JOIN_CALLSITE_BINS 138u
typedef struct {
  unsigned samples, capped;
  unsigned phase_hits[PREPROCESS_JOIN_PHASE_BINS];
  unsigned callsite_hits[PREPROCESS_JOIN_CALLSITE_BINS];
} PreprocessJoinSamples;
static DWORD preprocess_join_sampled_wait(HANDLE thread, DWORD *wait_error,
                                          PreprocessJoinSamples *samples) {
  const int saved_errno = errno;
  const DWORD saved_error = GetLastError();
  const uint64_t deadline = edr_monotonic_ns() + UINT64_C(60000000000);
  DWORD result = WAIT_TIMEOUT;
  *wait_error = 0u;
  memset(samples, 0, sizeof(*samples));
  while (samples->samples < PREPROCESS_JOIN_SAMPLE_CAP) {
    const uint64_t now = edr_monotonic_ns();
    uint64_t milliseconds;
    unsigned phase, site;
    if (now >= deadline) break;
    milliseconds = (deadline - now + UINT64_C(999999)) / UINT64_C(1000000);
    if (milliseconds > 10u) milliseconds = 10u;
    result = WaitForSingleObject(thread, (DWORD)milliseconds);
    if (result == WAIT_FAILED) { *wait_error = GetLastError(); break; }
    if (edr_monotonic_ns() >= deadline) { result = WAIT_TIMEOUT; break; }
    if (result != WAIT_TIMEOUT) break;
    phase = atomic_load_explicit(&s_worker_phase, memory_order_relaxed);
    site = atomic_load_explicit(&s_worker_callsite, memory_order_relaxed);
    samples->phase_hits[phase < PREPROCESS_JOIN_PHASE_BINS ? phase : 0u]++;
    samples->callsite_hits[site < PREPROCESS_JOIN_CALLSITE_BINS ? site : 0u]++;
    samples->samples++;
    if (samples->samples == PREPROCESS_JOIN_SAMPLE_CAP) samples->capped = 1u;
  }
  /* Observer deadline: late scheduling can conservatively reject an earlier exit.
   * No final zero-wait and no frontier sample at or after the deadline. */
  SetLastError(result == WAIT_FAILED ? *wait_error : saved_error);
  errno = saved_errno;
  return result;
}
/* Cost accounting is separate from the v4 frontier population. */
#define SERVICE_COST_FIELDS 16u
#define SERVICE_COST_SITES 2u
#define SERVICE_COST_SNAPSHOT_TRIES 3u
/* flags: 1=count saturation, 2=duration sum saturation, 4=same-site nesting.
 * Snapshot fields per site, in order:
 * flags,started,completed,inflight,timed,invalid,total_ns,max_ns,
 * rc0,rc_minus1,rc5,rc6,rc_other,rc_unknown,inflight_age_valid,inflight_age_ns.
 * rc_unknown is precisely inflight, not an invented completed return code. */
enum { COST_FLAGS, COST_STARTED, COST_COMPLETED, COST_INFLIGHT, COST_TIMED,
       COST_INVALID, COST_TOTAL, COST_MAX, COST_RC0, COST_RC_MINUS1, COST_RC5,
       COST_RC6, COST_RC_OTHER, COST_RC_UNKNOWN, COST_AGE_VALID, COST_AGE };
typedef struct {
  atomic_ullong value[SERVICE_COST_FIELDS];
  atomic_ullong active_start;
} ServiceCostSite;
typedef struct {
  unsigned known;
  uint64_t value[SERVICE_COST_SITES][SERVICE_COST_FIELDS];
} ServiceCostSnapshot;
_Static_assert(ATOMIC_LLONG_LOCK_FREE == 2, "cost diagnostic requires lock-free 64-bit atomics");
static ServiceCostSite s_service_cost[SERVICE_COST_SITES];
static atomic_ullong s_service_cost_sequence;
static atomic_uint s_service_cost_disabled;
/* Single registered writer only; no reset at stop or worker unregistration. */
static uint64_t s_service_cost_last_ns;
extern uint64_t service_diag_cache_clock_ns(void);
static int service_cost_index(unsigned site) {
  return site == 132u ? 0 : site == 137u ? 1 : -1;
}
static uint64_t service_cost_clock(void) {
  uint64_t now = service_diag_cache_clock_ns();
  if (!now || now < s_service_cost_last_ns) return 0u;
  s_service_cost_last_ns = now;
  return now;
}
static void service_cost_flag(ServiceCostSite *s, uint64_t flag) {
  atomic_fetch_or(&s->value[COST_FLAGS], flag);
}
static void service_cost_add(ServiceCostSite *s, unsigned field, uint64_t amount) {
  uint64_t old = atomic_load(&s->value[field]);
  if (UINT64_MAX - old < amount) {
    atomic_store(&s->value[field], UINT64_MAX);
    service_cost_flag(s, field == COST_TOTAL ? 2u : 1u);
  } else atomic_store(&s->value[field], old + amount);
}
static int service_cost_write_begin(void) {
  const uint64_t sequence = atomic_load(&s_service_cost_sequence);
  /* Never wrap the sequence and risk an ABA snapshot. Permanent unknown on
   * exhaustion, without changing the call, its return, or stop behavior. */
  if (atomic_load(&s_service_cost_disabled)) return 0;
  if (sequence >= UINT64_MAX - 1u) {
    atomic_store(&s_service_cost_disabled, 1u); return 0;
  }
  atomic_store(&s_service_cost_sequence, sequence + 1u);
  return 1;
}
static void service_cost_write_end(void) {
  atomic_fetch_add(&s_service_cost_sequence, 1u);
}
uint64_t preprocess_site_cost_begin(unsigned site) {
  const int saved_errno = errno;
  const DWORD saved_error = GetLastError();
  const int index = service_cost_index(site);
  uint64_t started = 0u;
  if (index >= 0 && preprocess_substage_is_worker()) {
    ServiceCostSite *s = &s_service_cost[index];
    started = service_cost_clock();
    if (service_cost_write_begin()) {
      if (atomic_load(&s->value[COST_INFLIGHT]) == 0u)
        atomic_store(&s->active_start, started);
      else service_cost_flag(s, 4u);
      service_cost_add(s, COST_STARTED, 1u);
      service_cost_add(s, COST_INFLIGHT, 1u);
      service_cost_write_end();
    }
  }
  SetLastError(saved_error); errno = saved_errno;
  return started;
}
int preprocess_site_cost_leave(unsigned site, uint64_t started, int result) {
  /* Save the ORIGINAL expression's error state before gate, clock or atomics. */
  const int saved_errno = errno;
  const DWORD saved_error = GetLastError();
  const int index = service_cost_index(site);
  if (index >= 0 && preprocess_substage_is_worker()) {
    ServiceCostSite *s = &s_service_cost[index];
    const uint64_t ended = service_cost_clock();
    if (service_cost_write_begin()) {
      const uint64_t inflight = atomic_load(&s->value[COST_INFLIGHT]);
      const unsigned bucket = result == 0 ? COST_RC0 : result == -1 ? COST_RC_MINUS1 :
                              result == 5 ? COST_RC5 : result == 6 ? COST_RC6 : COST_RC_OTHER;
      if (inflight) atomic_store(&s->value[COST_INFLIGHT], inflight - 1u);
      else service_cost_flag(s, 1u);
      if (inflight <= 1u) atomic_store(&s->active_start, 0u);
      service_cost_add(s, COST_COMPLETED, 1u);
      service_cost_add(s, bucket, 1u); /* Actual raw rc, even when timing is invalid. */
      if (started && ended && ended >= started) {
        const uint64_t elapsed = ended - started;
        service_cost_add(s, COST_TIMED, 1u);
        service_cost_add(s, COST_TOTAL, elapsed);
        if (elapsed > atomic_load(&s->value[COST_MAX])) atomic_store(&s->value[COST_MAX], elapsed);
      } else service_cost_add(s, COST_INVALID, 1u);
      service_cost_write_end();
    }
  }
  SetLastError(saved_error); errno = saved_errno;
  return result;
}
static void service_cost_snapshot(ServiceCostSnapshot *out) {
  const int saved_errno = errno;
  const DWORD saved_error = GetLastError();
  memset(out, 0, sizeof(*out));
  /* seq_cst payload AND sequence: no non-atomic seqlock data race or relaxed
   * read reorder. The sequence is never odd across the measured call itself.
   * Three immediate attempts, never a wait/yield/join/retry until the writer. */
  for (unsigned attempt = 0u; attempt < SERVICE_COST_SNAPSHOT_TRIES; ++attempt) {
    uint64_t active[SERVICE_COST_SITES], now, sequence = atomic_load(&s_service_cost_sequence);
    if (atomic_load(&s_service_cost_disabled)) break;
    if (sequence & 1u) continue;
    for (unsigned i = 0u; i < SERVICE_COST_SITES; ++i) {
      for (unsigned j = 0u; j < SERVICE_COST_FIELDS; ++j)
        out->value[i][j] = atomic_load(&s_service_cost[i].value[j]);
      active[i] = atomic_load(&s_service_cost[i].active_start);
    }
    now = service_diag_cache_clock_ns();
    if (atomic_load(&s_service_cost_sequence) != sequence || atomic_load(&s_service_cost_disabled)) continue;
    for (unsigned i = 0u; i < SERVICE_COST_SITES; ++i) {
      out->value[i][COST_RC_UNKNOWN] = out->value[i][COST_INFLIGHT];
      if (out->value[i][COST_INFLIGHT] && active[i] && now && now >= active[i]) {
        out->value[i][COST_AGE_VALID] = 1u;
        out->value[i][COST_AGE] = now - active[i];
      }
    }
    out->known = 1u; break;
  }
  if (!out->known) memset(out, 0, sizeof(*out));
  SetLastError(saved_error); errno = saved_errno;
}
static void service_cost_print(const ServiceCostSnapshot *before, const ServiceCostSnapshot *after) {
  char line[2048];
  size_t used = 0u;
  const int saved_errno = errno;
  const DWORD saved_error = GetLastError();
  int n = snprintf(line, sizeof(line), "[preprocess] worker site costs version=1 scope=1 before_known=%u before=", before->known);
  if (n < 0 || (size_t)n >= sizeof(line)) goto done;
  used = (size_t)n;
  for (unsigned side = 0u; side < 2u; ++side) {
    const ServiceCostSnapshot *s = side ? after : before;
    if (side) {
      n = snprintf(line + used, sizeof(line) - used, " after_known=%u after=", s->known);
      if (n < 0 || (size_t)n >= sizeof(line) - used) goto done;
      used += (size_t)n;
    }
    for (unsigned i = 0u; i < SERVICE_COST_SITES; ++i) {
      for (unsigned j = 0u; j < SERVICE_COST_FIELDS; ++j) {
        n = snprintf(line + used, sizeof(line) - used, "%s%llu", (i || j) ? "," : "",
                     (unsigned long long)s->value[i][j]);
        if (n < 0 || (size_t)n >= sizeof(line) - used) goto done;
        used += (size_t)n;
      }
    }
  }
  if (used + 1u >= sizeof(line)) goto done;
  line[used++] = '\n'; line[used] = '\0';
  fputs(line, stderr); fflush(stderr);
 done:
  SetLastError(saved_error); errno = saved_errno;
}
static void preprocess_join_samples_print(const PreprocessJoinSamples *samples) {
  char line[4096];
  size_t used;
  int n, saved_errno = errno;
  DWORD saved_error = GetLastError();
  n = snprintf(line, sizeof(line), "[preprocess] worker join samples version=4 interval_ms=10 samples=%u capped=%u phase_hits=",
               samples->samples, samples->capped);
  if (n < 0 || (size_t)n >= sizeof(line)) goto done;
  used = (size_t)n;
  for (unsigned i = 0u; i < PREPROCESS_JOIN_PHASE_BINS; ++i) {
    n = snprintf(line + used, sizeof(line) - used, "%s%u", i ? "," : "", samples->phase_hits[i]);
    if (n < 0 || (size_t)n >= sizeof(line) - used) goto done;
    used += (size_t)n;
  }
  n = snprintf(line + used, sizeof(line) - used, " callsite_hits=");
  if (n < 0 || (size_t)n >= sizeof(line) - used) goto done;
  used += (size_t)n;
  for (unsigned i = 0u; i < PREPROCESS_JOIN_CALLSITE_BINS; ++i) {
    n = snprintf(line + used, sizeof(line) - used, "%s%u", i ? "," : "", samples->callsite_hits[i]);
    if (n < 0 || (size_t)n >= sizeof(line) - used) goto done;
    used += (size_t)n;
  }
  if (used + 1u >= sizeof(line)) goto done;
  line[used++] = '\n'; line[used] = '\0';
  fputs(line, stderr); fflush(stderr);
done:
  SetLastError(saved_error); errno = saved_errno;
}
#endif
