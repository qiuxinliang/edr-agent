#include "edr/spki_pinning.h"

#include <ctype.h>
#include <stdio.h>
#include <string.h>

#ifdef _WIN32
#include <windows.h>
#include <ncrypt.h>
#endif

static bool is_valid_sha256_hex(const char *s) {
  if (!s) return false;
  for (size_t i = 0; i < 64u; i++) {
    if (!isxdigit((unsigned char)s[i])) return false;
  }
  return s[64] == '\0';
}

static bool hex64_eq_ci(const char *a, const char *b) {
  if (!is_valid_sha256_hex(a) || !is_valid_sha256_hex(b)) return false;
  for (size_t i = 0; i < 64u; i++) {
    if (tolower((unsigned char)a[i]) != tolower((unsigned char)b[i])) return false;
  }
  return true;
}

int edr_spki_pinset_init(EdrSpkiPinSet *set,
                         const char *primary_hex,
                         const char *backup_hex,
                         uint64_t version) {
  if (!set || !is_valid_sha256_hex(primary_hex) || !is_valid_sha256_hex(backup_hex)) {
    return EDR_SPKI_ERR_INVALID;
  }
  /* Enforce dual distinct pins (primary + hot-standby backup) to prevent fleet lockout */
  if (hex64_eq_ci(primary_hex, backup_hex)) {
    return EDR_SPKI_ERR_SINGLE_PIN_FORBIDDEN;
  }
  memset(set, 0, sizeof(*set));
  memcpy(set->primary_sha256, primary_hex, 65u);
  memcpy(set->backup_sha256, backup_hex, 65u);
  set->pinset_version = version;
  return 0;
}

int edr_spki_pinset_set_emergency(EdrSpkiPinSet *set, const char *emergency_hex) {
  if (!set || !is_valid_sha256_hex(emergency_hex)) {
    return EDR_SPKI_ERR_INVALID;
  }
  memcpy(set->emergency_sha256, emergency_hex, 65u);
  return 0;
}

int edr_spki_pinset_rotate(EdrSpkiPinSet *set,
                           const char *new_backup_hex,
                           uint64_t new_version,
                           uint64_t now_unix_sec) {
  if (!set || !is_valid_sha256_hex(new_backup_hex)) {
    return EDR_SPKI_ERR_INVALID;
  }
  if (new_version <= set->pinset_version) {
    return EDR_SPKI_ERR_INVALID; /* monotonic version check */
  }
  if (hex64_eq_ci(set->backup_sha256, new_backup_hex)) {
    return EDR_SPKI_ERR_SINGLE_PIN_FORBIDDEN;
  }
  /* Promote pre-staged backup -> primary, install new backup */
  memcpy(set->primary_sha256, set->backup_sha256, 65u);
  memcpy(set->backup_sha256, new_backup_hex, 65u);
  set->pinset_version = new_version;
  set->backup_activated_unix_sec = now_unix_sec;
  return 0;
}

EdrSpkiVerifyResult edr_spki_verify_peer_digest(const EdrSpkiPinSet *set,
                                                const char *peer_spki_sha256_hex) {
  if (!set || !is_valid_sha256_hex(peer_spki_sha256_hex)) {
    return EDR_SPKI_ERR_INVALID;
  }
  if (hex64_eq_ci(set->primary_sha256, peer_spki_sha256_hex)) {
    return EDR_SPKI_OK_PRIMARY;
  }
  if (hex64_eq_ci(set->backup_sha256, peer_spki_sha256_hex)) {
    return EDR_SPKI_OK_BACKUP;
  }
  if (set->emergency_sha256[0] != '\0' &&
      hex64_eq_ci(set->emergency_sha256, peer_spki_sha256_hex)) {
    return EDR_SPKI_OK_EMERGENCY;
  }
  return EDR_SPKI_ERR_MITM_MISMATCH;
}

uint64_t edr_cert_renewal_trigger_unix_sec(uint64_t issued_unix_sec,
                                           uint64_t expires_unix_sec,
                                           uint64_t endpoint_seed) {
  if (expires_unix_sec <= issued_unix_sec) {
    return issued_unix_sec;
  }
  uint64_t lifetime = expires_unix_sec - issued_unix_sec;
  /* Default target: 2/3 of lifetime (Day 20 of 30-day cert) */
  uint64_t target = issued_unix_sec + (lifetime * EDR_CERT_RENEW_TARGET_DAY) / EDR_CERT_LIFETIME_DAYS;
  uint64_t jitter_span = EDR_CERT_RENEW_JITTER_HOURS * 3600ULL; /* 24h */
  if (jitter_span * 2ULL >= lifetime) {
    jitter_span = lifetime / 6ULL;
  }
  /* Deterministic hash in [-jitter_span, +jitter_span] */
  uint64_t h = endpoint_seed ^ 0x9E3779B97F4A7C15ULL;
  h ^= h >> 30;
  h *= 0xBF58476D1CE4E5B9ULL;
  h ^= h >> 27;
  uint64_t offset = (jitter_span > 0ULL) ? (h % (jitter_span * 2ULL + 1ULL)) : 0ULL;
  if (offset >= jitter_span) {
    return target + (offset - jitter_span);
  }
  return target - (jitter_span - offset);
}

bool edr_cert_renewal_is_due(uint64_t issued_unix_sec,
                             uint64_t expires_unix_sec,
                             uint64_t now_unix_sec,
                             uint64_t endpoint_seed) {
  return now_unix_sec >= edr_cert_renewal_trigger_unix_sec(issued_unix_sec, expires_unix_sec, endpoint_seed);
}

static int hex_nibble(char c) {
  if (c >= '0' && c <= '9') return c - '0';
  if (c >= 'a' && c <= 'f') return 10 + (c - 'a');
  if (c >= 'A' && c <= 'F') return 10 + (c - 'A');
  return -1;
}

static int sha256_hex_to_base64(const char *hex64, char out_b64[45]) {
  static const char b64[] = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
  unsigned char raw[32];
  if (!hex64 || strlen(hex64) != 64u) return -1;
  for (size_t i = 0u; i < 32u; ++i) {
    int hi = hex_nibble(hex64[i * 2u]);
    int lo = hex_nibble(hex64[i * 2u + 1u]);
    if (hi < 0 || lo < 0) return -1;
    raw[i] = (unsigned char)((hi << 4) | lo);
  }
  size_t oi = 0u;
  for (size_t i = 0u; i < 32u; i += 3u) {
    unsigned int v = ((unsigned int)raw[i]) << 16;
    if (i + 1u < 32u) v |= ((unsigned int)raw[i + 1u]) << 8;
    if (i + 2u < 32u) v |= (unsigned int)raw[i + 2u];
    out_b64[oi++] = b64[(v >> 18) & 0x3Fu];
    out_b64[oi++] = b64[(v >> 12) & 0x3Fu];
    out_b64[oi++] = (i + 1u < 32u) ? b64[(v >> 6) & 0x3Fu] : '=';
    out_b64[oi++] = (i + 2u < 32u) ? b64[v & 0x3Fu] : '=';
  }
  out_b64[oi] = '\0';
  return 0;
}

int edr_spki_format_curl_pins(const EdrSpkiPinSet *set, char *out, size_t out_cap) {
  char p1[45], p2[45], p3[45];
  int n;
  if (!set || !out || out_cap == 0u) return -1;
  if (sha256_hex_to_base64(set->primary_sha256, p1) != 0 ||
      sha256_hex_to_base64(set->backup_sha256, p2) != 0) {
    out[0] = '\0';
    return -1;
  }
  if (set->emergency_sha256[0] && sha256_hex_to_base64(set->emergency_sha256, p3) == 0) {
    n = snprintf(out, out_cap, "sha256//%s;sha256//%s;sha256//%s", p1, p2, p3);
  } else {
    n = snprintf(out, out_cap, "sha256//%s;sha256//%s", p1, p2);
  }
  if (n <= 0 || (size_t)n >= out_cap) {
    out[0] = '\0';
    return -1;
  }
  return 0;
}

int edr_tpm_cng_probe_backend(char *out_name, size_t out_cap) {
  if (!out_name || out_cap == 0u) return -1;
#ifdef _WIN32
  NCRYPT_PROV_HANDLE hProv = 0;
  if (NCryptOpenStorageProvider(&hProv, MS_PLATFORM_CRYPTO_PROVIDER, 0) == ERROR_SUCCESS) {
    NCryptFreeObject(hProv);
    snprintf(out_name, out_cap, "win-tpm2-cng-pcp");
    return 0;
  }
  if (NCryptOpenStorageProvider(&hProv, MS_KEY_STORAGE_PROVIDER, 0) == ERROR_SUCCESS) {
    NCryptFreeObject(hProv);
    snprintf(out_name, out_cap, "win-cng-ksp");
    return 0;
  }
  snprintf(out_name, out_cap, "win-cng-unavailable");
  return -2;
#else
  snprintf(out_name, out_cap, "posix-keyring-or-pem");
  return 0;
#endif
}
