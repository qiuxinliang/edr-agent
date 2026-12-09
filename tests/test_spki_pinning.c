#include "edr/spki_pinning.h"

#include <assert.h>
#include <stdio.h>
#include <string.h>

int main(void) {
  const char *pin1 = "1111111111111111111111111111111111111111111111111111111111111111";
  const char *pin2 = "2222222222222222222222222222222222222222222222222222222222222222";
  const char *pin3 = "3333333333333333333333333333333333333333333333333333333333333333";
  const char *emerg = "eeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeee";
  const char *mitm = "deadbeefdeadbeefdeadbeefdeadbeefdeadbeefdeadbeefdeadbeefdeadbeef";

  EdrSpkiPinSet set;
  /* Single identical pin must be rejected */
  assert(edr_spki_pinset_init(&set, pin1, pin1, 1) == EDR_SPKI_ERR_SINGLE_PIN_FORBIDDEN);
  /* Dual distinct pins succeed */
  assert(edr_spki_pinset_init(&set, pin1, pin2, 1) == 0);
  assert(edr_spki_verify_peer_digest(&set, pin1) == EDR_SPKI_OK_PRIMARY);
  assert(edr_spki_verify_peer_digest(&set, pin2) == EDR_SPKI_OK_BACKUP);
  /* Unknown MITM certificate blocked fail-closed */
  assert(edr_spki_verify_peer_digest(&set, mitm) == EDR_SPKI_ERR_MITM_MISMATCH);

  /* Emergency recovery pin accepted when configured */
  assert(edr_spki_pinset_set_emergency(&set, emerg) == 0);
  assert(edr_spki_verify_peer_digest(&set, emerg) == EDR_SPKI_OK_EMERGENCY);

  /* Rotation promotes pin2 -> primary and stages pin3 -> backup */
  assert(edr_spki_pinset_rotate(&set, pin3, 2, 1765000000ULL) == 0);
  assert(edr_spki_verify_peer_digest(&set, pin2) == EDR_SPKI_OK_PRIMARY);
  assert(edr_spki_verify_peer_digest(&set, pin3) == EDR_SPKI_OK_BACKUP);
  assert(edr_spki_verify_peer_digest(&set, pin1) == EDR_SPKI_ERR_MITM_MISMATCH);

  /* 30-day cert renewal trigger must fall in [Day 19, Day 21] */
  uint64_t issued = 1765000000ULL;
  uint64_t expires = issued + 30ULL * 86400ULL;
  uint64_t trigger = edr_cert_renewal_trigger_unix_sec(issued, expires, 42ULL);
  uint64_t trigger2 = edr_cert_renewal_trigger_unix_sec(issued, expires, 99991ULL);
  assert(trigger >= issued + 19ULL * 86400ULL && trigger <= issued + 21ULL * 86400ULL);
  assert(trigger2 >= issued + 19ULL * 86400ULL && trigger2 <= issued + 21ULL * 86400ULL);
  assert(trigger != trigger2);
  assert(!edr_cert_renewal_is_due(issued, expires, issued + 18ULL * 86400ULL, 42ULL));
  assert(edr_cert_renewal_is_due(issued, expires, issued + 22ULL * 86400ULL, 42ULL));

  char backend[64] = {0};
  assert(edr_tpm_cng_probe_backend(backend, sizeof(backend)) == 0);
  assert(backend[0] != '\0');

  char curl_pins[256];
  assert(edr_spki_format_curl_pins(&set, curl_pins, sizeof(curl_pins)) == 0);
  assert(strncmp(curl_pins, "sha256//", 8) == 0);
  assert(strstr(curl_pins, ";sha256//") != NULL);

  printf("PASS: test_spki_pinning (backend=%s, curl_pins_len=%zu)\n", backend, strlen(curl_pins));
  return 0;
}
