#ifndef EDR_SPKI_PINNING_H
#define EDR_SPKI_PINNING_H

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>

#ifdef __cplusplus
extern "C" {
#endif

#define EDR_CERT_LIFETIME_DAYS 30ULL
#define EDR_CERT_RENEW_TARGET_DAY 20ULL
#define EDR_CERT_RENEW_JITTER_HOURS 24ULL
#define EDR_SPKI_PRE_STAGE_DAYS 90ULL

typedef enum {
  EDR_SPKI_OK_PRIMARY = 0,
  EDR_SPKI_OK_BACKUP = 1,
  EDR_SPKI_OK_EMERGENCY = 2,
  EDR_SPKI_ERR_INVALID = -1,
  EDR_SPKI_ERR_MITM_MISMATCH = -2,
  EDR_SPKI_ERR_SINGLE_PIN_FORBIDDEN = -3
} EdrSpkiVerifyResult;

typedef struct {
  char primary_sha256[65];
  char backup_sha256[65];
  char emergency_sha256[65]; /* optional offline-signed recovery pin */
  uint64_t pinset_version;
  uint64_t backup_activated_unix_sec;
} EdrSpkiPinSet;

int edr_spki_pinset_init(EdrSpkiPinSet *set,
                         const char *primary_hex,
                         const char *backup_hex,
                         uint64_t version);
int edr_spki_pinset_set_emergency(EdrSpkiPinSet *set, const char *emergency_hex);
int edr_spki_pinset_rotate(EdrSpkiPinSet *set,
                           const char *new_backup_hex,
                           uint64_t new_version,
                           uint64_t now_unix_sec);
EdrSpkiVerifyResult edr_spki_verify_peer_digest(const EdrSpkiPinSet *set,
                                                const char *peer_spki_sha256_hex);

/* Computes deterministic Day-20 (+/- 24h) renewal timestamp in Unix seconds. */
uint64_t edr_cert_renewal_trigger_unix_sec(uint64_t issued_unix_sec,
                                           uint64_t expires_unix_sec,
                                           uint64_t endpoint_seed);
bool edr_cert_renewal_is_due(uint64_t issued_unix_sec,
                             uint64_t expires_unix_sec,
                             uint64_t now_unix_sec,
                             uint64_t endpoint_seed);

/* Formats primary + backup (+ optional emergency) SHA-256 hex pins into libcurl
 * CURLOPT_PINNEDPUBLICKEY format: "sha256//<b64>;sha256//<b64>[;sha256//<b64>]".
 * Returns 0 on success, -1 on invalid pinset or insufficient buffer. */
int edr_spki_format_curl_pins(const EdrSpkiPinSet *set, char *out, size_t out_cap);

/* Probes native hardware/OS key storage backend (Windows TPM/CNG ncrypt vs Linux keyring). */
int edr_tpm_cng_probe_backend(char *out_name, size_t out_cap);

#ifdef __cplusplus
}
#endif

#endif /* EDR_SPKI_PINNING_H */
