#include "edr/loldrivers_db.h"
#include "edr/sha256.h"
#include "cJSON.h"

#include <ctype.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#ifdef _WIN32
#include <windows.h>
#else
#include <pthread.h>
#endif

#define LOLDRV_MAX_HASHES 256u
#define LOLDRV_MAX_NAMES  256u
#define LOLDRV_MAX_SIGNERS 64u
#define LOLDRV_MAX_FILE_BYTES (16u * 1024u * 1024u)

static const char *const k_builtin_sha256[] = {
    "01aa278b07b58dc46c84bd0b1b5c8e9ee4e62ea0bf7a695862444af32e87f1fd", /* RTCore64.sys */
    "0296e2ce999e67c76352613a718e11516fe1b0efc3ffdb8918fc999dd76a73a5", /* DBUtil_2_3.sys */
    "31f4cfb4c71da44120752721103a16512444c13c2ac2d857a7e6f13cb679b427", /* gdrv.sys */
};

static const char *const k_builtin_names[] = {
    "rwdrv.sys", "hlpdrv.sys", "poisonx.sys", "throttlestop.sys", "k7rkscan.sys",
    "bdapiutil.sys", "ene.sys", "eneio64.sys", "tfsysmon.sys", "rtcore64.sys",
    "dbutil_2_3.sys", "gdrv.sys", "iqvw64e.sys", "aswarpot.sys", "mhyprot2.sys",
    "procexp152.sys", "truesight.sys", "amsdk.sys", "wamsdk.sys", "wsftprm.sys",
    "nseckrnl.sys", "gamedriverx64.sys", "viragt64.sys", "zam64.sys", "zamguard64.sys",
    "zamguard.sys", "kavg.sys", "atszio.sys", "atszio64.sys", "winio.sys", "winio64.sys",
    "winring0x64.sys", "speedfan.sys", "asrdrv.sys", "asrdrv106.sys",
};

static const char *const k_builtin_signers[] = {
    "zemana ltd.",
    "micro-star int'l",
    "throttlestop",
    "k7 computing",
    "rweverything",
    "ene technology",
};

typedef struct {
  char hashes[LOLDRV_MAX_HASHES][65];
  size_t hash_count;
  char names[LOLDRV_MAX_NAMES][64];
  size_t name_count;
  char signers[LOLDRV_MAX_SIGNERS][96];
  size_t signer_count;
} LolDriverDynamicDb;

static LolDriverDynamicDb g_dyn_db;
static int g_env_checked = 0;

#ifdef _WIN32
static INIT_ONCE g_lock_once = INIT_ONCE_STATIC_INIT;
static CRITICAL_SECTION g_lock;
static BOOL CALLBACK init_lock_cb(PINIT_ONCE once, PVOID param, PVOID *ctx) {
  (void)once; (void)param; (void)ctx;
  InitializeCriticalSection(&g_lock);
  return TRUE;
}
static void db_lock(void) {
  InitOnceExecuteOnce(&g_lock_once, init_lock_cb, NULL, NULL);
  EnterCriticalSection(&g_lock);
}
static void db_unlock(void) { LeaveCriticalSection(&g_lock); }
#else
static pthread_mutex_t g_lock = PTHREAD_MUTEX_INITIALIZER;
static void db_lock(void) { (void)pthread_mutex_lock(&g_lock); }
static void db_unlock(void) { (void)pthread_mutex_unlock(&g_lock); }
#endif

static int eq_ci(const char *a, const char *b) {
  if (!a || !b) return 0;
  while (*a && *b) {
    if (tolower((unsigned char)*a) != tolower((unsigned char)*b)) return 0;
    a++; b++;
  }
  return *a == '\0' && *b == '\0';
}

static int contains_ci(const char *haystack, const char *needle) {
  if (!haystack || !needle || !needle[0]) return 0;
  size_t nlen = strlen(needle);
  for (const char *p = haystack; *p; p++) {
    size_t i = 0;
    while (i < nlen && p[i] &&
           tolower((unsigned char)p[i]) == tolower((unsigned char)needle[i])) {
      i++;
    }
    if (i == nlen) return 1;
  }
  return 0;
}

static const char *driver_base(const char *path) {
  if (!path) return "";
  const char *b = path;
  for (const char *p = path; *p; p++) {
    if (*p == '\\' || *p == '/') b = p + 1;
  }
  return b;
}

static int valid_sha256_hex(const char *s, char out[65]) {
  if (!s || strlen(s) != 64u) return 0;
  for (size_t i = 0; i < 64u; i++) {
    unsigned char ch = (unsigned char)s[i];
    if (!isxdigit(ch)) return 0;
    out[i] = (char)tolower(ch);
  }
  out[64] = '\0';
  return 1;
}

static int hash_disk_file(const char *path, char out[65]) {
  if (!path || !path[0]) return -1;
  FILE *fp = fopen(path, "rb");
  if (!fp) return -1;
  if (fseek(fp, 0, SEEK_END) != 0) {
    fclose(fp);
    return -1;
  }
  long sz = ftell(fp);
  if (sz <= 0 || (unsigned long)sz > LOLDRV_MAX_FILE_BYTES || fseek(fp, 0, SEEK_SET) != 0) {
    fclose(fp);
    return -1;
  }
  EdrSha256Ctx ctx;
  edr_sha256_init(&ctx);
  uint8_t buf[8192];
  size_t n;
  while ((n = fread(buf, 1, sizeof(buf), fp)) > 0u) {
    edr_sha256_update(&ctx, buf, n);
  }
  int bad = ferror(fp);
  fclose(fp);
  if (bad) return -1;
  uint8_t digest[EDR_SHA256_DIGEST_LEN];
  edr_sha256_final(&ctx, digest);
  static const char hex[] = "0123456789abcdef";
  for (size_t i = 0; i < EDR_SHA256_DIGEST_LEN; i++) {
    out[i * 2u] = hex[(digest[i] >> 4) & 0xf];
    out[i * 2u + 1u] = hex[digest[i] & 0xf];
  }
  out[64] = '\0';
  return 0;
}

static int load_file_locked(const char *path) {
  if (!path || !path[0]) return -1;
  FILE *fp = fopen(path, "rb");
  if (!fp) return -1;
  if (fseek(fp, 0, SEEK_END) != 0) { fclose(fp); return -1; }
  long sz = ftell(fp);
  if (sz <= 0 || sz > 4 * 1024 * 1024 || fseek(fp, 0, SEEK_SET) != 0) {
    fclose(fp);
    return -1;
  }
  char *buf = (char *)malloc((size_t)sz + 1u);
  if (!buf) { fclose(fp); return -1; }
  size_t got = fread(buf, 1, (size_t)sz, fp);
  fclose(fp);
  buf[got] = '\0';

  cJSON *root = cJSON_ParseWithLength(buf, got);
  free(buf);
  if (!root || !cJSON_IsObject(root)) {
    cJSON_Delete(root);
    return -1;
  }
  const cJSON *schema = cJSON_GetObjectItemCaseSensitive(root, "schema");
  if (!cJSON_IsString(schema) || !schema->valuestring ||
      strcmp(schema->valuestring, "edr.loldrivers.v1") != 0) {
    cJSON_Delete(root);
    return -1;
  }

  LolDriverDynamicDb next;
  memset(&next, 0, sizeof(next));

  const cJSON *drivers = cJSON_GetObjectItemCaseSensitive(root, "drivers");
  if (cJSON_IsArray(drivers)) {
    const cJSON *item = NULL;
    cJSON_ArrayForEach(item, drivers) {
      if (!cJSON_IsObject(item)) continue;
      const cJSON *h = cJSON_GetObjectItemCaseSensitive(item, "sha256");
      const cJSON *n = cJSON_GetObjectItemCaseSensitive(item, "name");
      if (cJSON_IsString(h) && next.hash_count < LOLDRV_MAX_HASHES) {
        char norm[65];
        if (valid_sha256_hex(h->valuestring, norm)) {
          memcpy(next.hashes[next.hash_count++], norm, 65);
        }
      }
      if (cJSON_IsString(n) && n->valuestring && n->valuestring[0] &&
          next.name_count < LOLDRV_MAX_NAMES) {
        snprintf(next.names[next.name_count++], sizeof(next.names[0]), "%s",
                 driver_base(n->valuestring));
      }
    }
  }
  const cJSON *signers = cJSON_GetObjectItemCaseSensitive(root, "abused_signers");
  if (cJSON_IsArray(signers)) {
    const cJSON *item = NULL;
    cJSON_ArrayForEach(item, signers) {
      if (cJSON_IsString(item) && item->valuestring && item->valuestring[0] &&
          next.signer_count < LOLDRV_MAX_SIGNERS) {
        snprintf(next.signers[next.signer_count++], sizeof(next.signers[0]), "%s",
                 item->valuestring);
      }
    }
  }
  cJSON_Delete(root);
  g_dyn_db = next;
  return 0;
}

int edr_loldrivers_load_file(const char *path) {
  db_lock();
  int rc = load_file_locked(path);
  db_unlock();
  return rc;
}

int edr_loldrivers_match_record(const char *sha256, const char *file_path,
                                const char *signer, char *basis_out,
                                size_t basis_cap) {
  char hash[65] = {0};
  if (!valid_sha256_hex(sha256, hash) && file_path && file_path[0]) {
    (void)hash_disk_file(file_path, hash);
  }
  const char *base = driver_base(file_path);

  db_lock();
  if (!g_env_checked) {
    g_env_checked = 1;
    const char *env_path = getenv("EDR_LOLDRIVERS_DB_PATH");
    if (env_path && env_path[0]) {
      (void)load_file_locked(env_path);
    }
  }
  int matched = 0;
  const char *basis = "";

  if (hash[0]) {
    for (size_t i = 0; i < g_dyn_db.hash_count && !matched; i++) {
      if (strcmp(hash, g_dyn_db.hashes[i]) == 0) { matched = 1; basis = "sha256"; }
    }
    for (size_t i = 0; i < sizeof(k_builtin_sha256) / sizeof(k_builtin_sha256[0]) && !matched; i++) {
      if (strcmp(hash, k_builtin_sha256[i]) == 0) { matched = 1; basis = "sha256"; }
    }
  }
  if (!matched && base[0]) {
    for (size_t i = 0; i < g_dyn_db.name_count && !matched; i++) {
      if (eq_ci(base, g_dyn_db.names[i])) { matched = 1; basis = "name"; }
    }
    for (size_t i = 0; i < sizeof(k_builtin_names) / sizeof(k_builtin_names[0]) && !matched; i++) {
      if (eq_ci(base, k_builtin_names[i])) { matched = 1; basis = "name"; }
    }
  }
  if (!matched && signer && signer[0]) {
    for (size_t i = 0; i < g_dyn_db.signer_count && !matched; i++) {
      if (contains_ci(signer, g_dyn_db.signers[i])) { matched = 1; basis = "signer"; }
    }
    for (size_t i = 0; i < sizeof(k_builtin_signers) / sizeof(k_builtin_signers[0]) && !matched; i++) {
      if (contains_ci(signer, k_builtin_signers[i])) { matched = 1; basis = "signer"; }
    }
  }
  db_unlock();

  if (matched && basis_out && basis_cap > 0u) {
    snprintf(basis_out, basis_cap, "%s", basis);
  }
  return matched;
}

int edr_loldrivers_match_text(const char *text, char *basis_out, size_t basis_cap) {
  if (!text || !text[0]) return 0;
  db_lock();
  if (!g_env_checked) {
    g_env_checked = 1;
    const char *env_path = getenv("EDR_LOLDRIVERS_DB_PATH");
    if (env_path && env_path[0]) {
      (void)load_file_locked(env_path);
    }
  }
  int matched = 0;
  for (size_t i = 0; i < g_dyn_db.name_count && !matched; i++) {
    if (contains_ci(text, g_dyn_db.names[i])) matched = 1;
  }
  for (size_t i = 0; i < sizeof(k_builtin_names) / sizeof(k_builtin_names[0]) && !matched; i++) {
    if (contains_ci(text, k_builtin_names[i])) matched = 1;
  }
  db_unlock();
  if (matched && basis_out && basis_cap > 0u) {
    snprintf(basis_out, basis_cap, "name");
  }
  return matched;
}
