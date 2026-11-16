#include "edr/config.h"
#include "edr/resource.h"

#include <assert.h>
#include <stdint.h>
#include <string.h>

#ifdef _WIN32
#include <windows.h>
static void wait_for_sample_window(void) { Sleep(650); }
#else
#include <time.h>
#ifdef __linux__
#include <sys/mman.h>
#include <stdio.h>
#endif
static void wait_for_sample_window(void) {
  struct timespec delay = {0, 650000000L};
  nanosleep(&delay, NULL);
}
#endif

int main(void) {
  EdrConfig cfg;
  EdrResourceSample first;
  EdrResourceSample after_same_config;
  EdrResourceSample after_reenable;

  memset(&cfg, 0, sizeof(cfg));
  cfg.resource_limit.cpu_limit_percent = 80u;
  cfg.resource_limit.emergency_cpu_limit = 95u;

  edr_resource_init(&cfg);
  wait_for_sample_window();
  edr_resource_poll();
  edr_resource_get_sample(&first);
  assert(first.sample_count == 1u);
  assert(first.sampler_reset_count == 1u);
  assert(first.process_id != 0u);
#ifdef _WIN32
  FILETIME created, exited, kernel, user;
  assert(GetProcessTimes(GetCurrentProcess(), &created, &exited, &kernel, &user));
  uint64_t ticks = ((uint64_t)created.dwHighDateTime << 32u) | created.dwLowDateTime;
  assert(first.process_start_unix_ms == (ticks - 116444736000000000ULL) / 10000ULL);
  assert(first.process_start_unix_ms != 0u);
#elif defined(__linux__)
  assert(first.process_start_unix_ms > 0u);
  assert(first.memory_sample_valid && first.thread_sample_valid);
  assert(first.thread_count >= 1u);
#else
  assert(first.process_start_unix_ms == 0u); /* No guessed birth on this platform. */
#endif
  assert(first.logical_processor_count != 0u);
  assert(first.cpu_sample_window_ms >= 500u);
  assert(first.cpu_avg_10s_x100 <= first.cpu_max_60s_x100);
  assert(first.cpu_avg_60s_x100 <= first.cpu_max_60s_x100);

#ifdef __linux__
  /* Current RSS must fall after releasing touched pages, unlike ru_maxrss. */
  size_t bytes = 64u * 1024u * 1024u;
  void *pages = mmap(NULL, bytes, PROT_READ | PROT_WRITE,
                     MAP_PRIVATE | MAP_ANONYMOUS, -1, 0);
  assert(pages != MAP_FAILED);
  memset(pages, 0x5a, bytes);
  wait_for_sample_window(); edr_resource_poll();
  EdrResourceSample loaded, released;
  edr_resource_get_sample(&loaded);
  assert(loaded.rss_mb >= first.rss_mb + 50u);
  assert(munmap(pages, bytes) == 0);
  wait_for_sample_window(); edr_resource_poll();
  edr_resource_get_sample(&released);
  assert(released.rss_mb + 50u <= loaded.rss_mb);
  assert(released.peak_rss_mb >= loaded.peak_rss_mb);
  FILE *status = fopen("/proc/self/status", "r");
  assert(status);
  char line[512]; unsigned threads = 0; unsigned long long kb = 0;
  while (fgets(line, sizeof(line), status)) {
    unsigned long long value;
    if (sscanf(line, "VmRSS: %llu kB", &value) == 1) kb = value;
    (void)sscanf(line, "Threads: %u", &threads);
  }
  fclose(status);
  assert(released.thread_count == threads);
  assert(released.rss_mb == kb / 1024u);
  first = released;
#endif

  edr_resource_reconfigure(&cfg);
  wait_for_sample_window();
  edr_resource_poll();
  edr_resource_get_sample(&after_same_config);
  assert(after_same_config.sample_count == first.sample_count + 1u);
  assert(after_same_config.sampler_reset_count == first.sampler_reset_count);
  assert(after_same_config.process_start_unix_ms == first.process_start_unix_ms);
#ifdef _WIN32
  assert(after_same_config.thread_sample_count == first.thread_sample_count);
  assert(after_same_config.thread_sample_age_ms >= 500u);
#endif

  cfg.resource_limit.cpu_limit_percent = 0u;
  edr_resource_reconfigure(&cfg);
  cfg.resource_limit.cpu_limit_percent = 80u;
  edr_resource_reconfigure(&cfg);
  edr_resource_get_sample(&after_reenable);
  assert(after_reenable.sample_count == after_same_config.sample_count);
  assert(after_reenable.sampler_reset_count == first.sampler_reset_count + 1u);
  assert(after_reenable.process_start_unix_ms == first.process_start_unix_ms);

  edr_resource_shutdown();
  edr_resource_init(&cfg);
  edr_resource_get_sample(&after_reenable);
  assert(after_reenable.process_start_unix_ms == first.process_start_unix_ms);
  assert(after_reenable.process_id == first.process_id);

  edr_resource_shutdown();
  return 0;
}
