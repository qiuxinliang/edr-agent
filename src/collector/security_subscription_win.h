#ifndef EDR_SECURITY_SUBSCRIPTION_WIN_H
#define EDR_SECURITY_SUBSCRIPTION_WIN_H

#include <windows.h>
#include <winevt.h>
#include <stdint.h>
#include <stdio.h>

/* Runtime notifications do not establish an audit policy failure or an
 * exact loss count. A stale result is a gap, not proof of disconnection. */
typedef struct {
  volatile LONG pending;
  volatile LONG episodes;
} EdrSecuritySubscription;

static inline int edr_security_subscription_deliver(EdrSecuritySubscription *s,
    EVT_SUBSCRIBE_NOTIFY_ACTION action, EVT_HANDLE event) {
  if (action == EvtSubscribeActionError) {
    /* In this action the argument is the status value, never an event handle. */
    DWORD error = (DWORD)(uintptr_t)event;
    LONG kind = error == ERROR_EVT_QUERY_RESULT_STALE ? 1 : 2;
    if (!(InterlockedOr(&s->pending, kind) & kind)) {
      DWORD n = (DWORD)InterlockedIncrement(&s->episodes);
      if (n <= 3u || (n & (n - 1u)) == 0u)
        fprintf(stderr, "[collector] Security 4688/4657 %s err=%lu episodes=%lu\n",
                kind == 1 ? "result gap" : "subscription error",
                (unsigned long)error, (unsigned long)n);
    }
    return 0;
  }
  if (action != EvtSubscribeActionDeliver || !event) return 0;
  /* The service has resumed delivery. Rendering and admission failures
   * remain independently accounted. Never manufacture a recovered event. */
  InterlockedExchange(&s->pending, 0);
  return 1;
}

static inline int edr_security_subscription_ready(EdrSecuritySubscription *s, int opened) {
  return opened && !InterlockedCompareExchange(&s->pending, 0, 0);
}
#endif
