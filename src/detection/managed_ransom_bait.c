#include "edr/managed_ransom_bait.h"
#include "edr/forensic_path.h"
#include "edr/sha256.h"

#include <ctype.h>
#include <inttypes.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/stat.h>

#ifdef _WIN32
#include <windows.h>
#include <io.h>
#else
#include <fcntl.h>
#include <pthread.h>
#include <unistd.h>
#endif

#define EDR_BAIT_RICH_MIN_BYTES 65536u

/* Stable contents permit recovery after creation but before the receipt was
 * committed. The file contains no host identity, user data, or executable code. */
static const char bait_contents[] = "Office supplies\nPaper, envelopes, folders\n";

/* ---- Thread-safe active Canary path registry ---- */
static char g_active_canary_paths[EDR_BAIT_LOCATIONS_MAX][1024];
static size_t g_active_canary_count = 0u;
#ifdef _WIN32
static INIT_ONCE g_canary_lock_once = INIT_ONCE_STATIC_INIT;
static CRITICAL_SECTION g_canary_lock;
static BOOL CALLBACK canary_lock_init_cb(PINIT_ONCE o, PVOID p, PVOID *c) {
  (void)o; (void)p; (void)c;
  InitializeCriticalSection(&g_canary_lock);
  return TRUE;
}
static void canary_lock(void) {
  InitOnceExecuteOnce(&g_canary_lock_once, canary_lock_init_cb, NULL, NULL);
  EnterCriticalSection(&g_canary_lock);
}
static void canary_unlock(void) { LeaveCriticalSection(&g_canary_lock); }
#else
static pthread_mutex_t g_canary_lock = PTHREAD_MUTEX_INITIALIZER;
static void canary_lock(void) { (void)pthread_mutex_lock(&g_canary_lock); }
static void canary_unlock(void) { (void)pthread_mutex_unlock(&g_canary_lock); }
#endif

void edr_managed_bait_register_canary_paths(const char *const *paths, size_t count) {
  canary_lock();
  g_active_canary_count = 0u;
  for (size_t i = 0u; i < count && g_active_canary_count < EDR_BAIT_LOCATIONS_MAX; ++i) {
    if (!paths || !paths[i] || !paths[i][0]) continue;
    size_t len = strlen(paths[i]);
    if (len >= sizeof(g_active_canary_paths[0])) continue;
    memcpy(g_active_canary_paths[g_active_canary_count], paths[i], len + 1u);
    g_active_canary_count++;
  }
  canary_unlock();
}

int edr_managed_bait_is_active_canary_path(const char *path) {
  if (!path || !path[0]) return 0;
  int found = 0;
  canary_lock();
  for (size_t i = 0u; i < g_active_canary_count; ++i) {
#ifdef _WIN32
    if (_stricmp(g_active_canary_paths[i], path) == 0) { found = 1; break; }
#else
    if (strcmp(g_active_canary_paths[i], path) == 0) { found = 1; break; }
#endif
  }
  canary_unlock();
  return found;
}

/* ---- Deterministic >=64KB rich document templates (.pdf / .docx / .xlsx) ---- */
static uint32_t bait_crc32(const uint8_t *data, size_t len) {
  uint32_t crc = 0xffffffffu;
  for (size_t i = 0u; i < len; ++i) {
    crc ^= data[i];
    for (int b = 0; b < 8; ++b) {
      crc = (crc & 1u) ? ((crc >> 1) ^ 0xedb88320u) : (crc >> 1);
    }
  }
  return ~crc;
}

static void put_le16(uint8_t *p, uint16_t v) {
  p[0] = (uint8_t)(v & 0xffu);
  p[1] = (uint8_t)((v >> 8) & 0xffu);
}

static void put_le32(uint8_t *p, uint32_t v) {
  p[0] = (uint8_t)(v & 0xffu);
  p[1] = (uint8_t)((v >> 8) & 0xffu);
  p[2] = (uint8_t)((v >> 16) & 0xffu);
  p[3] = (uint8_t)((v >> 24) & 0xffu);
}

static int buf_append(uint8_t **buf, size_t *len, size_t *cap, const void *src, size_t n) {
  if (*len + n > *cap) {
    size_t next = (*cap ? *cap : 8192u) * 2u;
    while (next < *len + n) next *= 2u;
    uint8_t *p = (uint8_t *)realloc(*buf, next);
    if (!p) return -1;
    *buf = p;
    *cap = next;
  }
  if (n > 0u) memcpy(*buf + *len, src, n);
  *len += n;
  return 0;
}

static int buf_append_str(uint8_t **buf, size_t *len, size_t *cap, const char *s) {
  return buf_append(buf, len, cap, s, strlen(s));
}

typedef struct {
  const char *name;
  const uint8_t *data;
  size_t len;
  uint32_t crc;
  uint32_t offset;
} ZipEntry;

static int build_stored_zip(const ZipEntry *entries, size_t count,
                            uint8_t **out_buf, size_t *out_len) {
  uint8_t *buf = NULL;
  size_t len = 0u, cap = 0u;
  uint32_t offsets[8];
  uint32_t crcs[8];
  if (count > 8u) return -1;
  for (size_t i = 0u; i < count; ++i) {
    uint8_t lh[30];
    size_t nlen = strlen(entries[i].name);
    offsets[i] = (uint32_t)len;
    crcs[i] = bait_crc32(entries[i].data, entries[i].len);
    memset(lh, 0, sizeof(lh));
    put_le32(lh + 0, 0x04034b50u);
    put_le16(lh + 4, 20u);
    put_le32(lh + 14, crcs[i]);
    put_le32(lh + 18, (uint32_t)entries[i].len);
    put_le32(lh + 22, (uint32_t)entries[i].len);
    put_le16(lh + 26, (uint16_t)nlen);
    if (buf_append(&buf, &len, &cap, lh, sizeof(lh)) != 0 ||
        buf_append(&buf, &len, &cap, entries[i].name, nlen) != 0 ||
        buf_append(&buf, &len, &cap, entries[i].data, entries[i].len) != 0) {
      free(buf);
      return -1;
    }
  }
  uint32_t cd_offset = (uint32_t)len;
  for (size_t i = 0u; i < count; ++i) {
    uint8_t ch[46];
    size_t nlen = strlen(entries[i].name);
    memset(ch, 0, sizeof(ch));
    put_le32(ch + 0, 0x02014b50u);
    put_le16(ch + 4, 20u);
    put_le16(ch + 6, 20u);
    put_le32(ch + 16, crcs[i]);
    put_le32(ch + 20, (uint32_t)entries[i].len);
    put_le32(ch + 24, (uint32_t)entries[i].len);
    put_le16(ch + 28, (uint16_t)nlen);
    put_le32(ch + 42, offsets[i]);
    if (buf_append(&buf, &len, &cap, ch, sizeof(ch)) != 0 ||
        buf_append(&buf, &len, &cap, entries[i].name, nlen) != 0) {
      free(buf);
      return -1;
    }
  }
  uint32_t cd_size = (uint32_t)len - cd_offset;
  uint8_t eocd[22];
  memset(eocd, 0, sizeof(eocd));
  put_le32(eocd + 0, 0x06054b50u);
  put_le16(eocd + 8, (uint16_t)count);
  put_le16(eocd + 10, (uint16_t)count);
  put_le32(eocd + 12, cd_size);
  put_le32(eocd + 16, cd_offset);
  if (buf_append(&buf, &len, &cap, eocd, sizeof(eocd)) != 0) {
    free(buf);
    return -1;
  }
  *out_buf = buf;
  *out_len = len;
  return 0;
}

static int ext_is_ci(const char *path, const char *ext) {
  if (!path || !ext) return 0;
  size_t plen = strlen(path), elen = strlen(ext);
  if (plen < elen) return 0;
  const char *s = path + plen - elen;
  for (size_t i = 0u; i < elen; ++i) {
    if (tolower((unsigned char)s[i]) != tolower((unsigned char)ext[i])) return 0;
  }
  return 1;
}

static int build_padded_xml_body(const char *head, const char *tail, uint8_t **out, size_t *out_len) {
  uint8_t *buf = NULL;
  size_t len = 0u, cap = 0u;
  static const char row[] =
      "Quarterly Archive Entry: Budget Reconciliation / Vendor Ledger / Office Operations\n";
  if (buf_append_str(&buf, &len, &cap, head) != 0 ||
      buf_append_str(&buf, &len, &cap, "<!--\n") != 0) {
    free(buf);
    return -1;
  }
  while (len < EDR_BAIT_RICH_MIN_BYTES + 2048u) {
    if (buf_append_str(&buf, &len, &cap, row) != 0) {
      free(buf);
      return -1;
    }
  }
  if (buf_append_str(&buf, &len, &cap, "-->\n") != 0 ||
      buf_append_str(&buf, &len, &cap, tail) != 0) {
    free(buf);
    return -1;
  }
  *out = buf;
  *out_len = len;
  return 0;
}

static int build_pdf_template(uint8_t **out_buf, size_t *out_len) {
  uint8_t *buf = NULL;
  size_t len = 0u, cap = 0u;
  size_t off[6] = {0};
  const char *stream = "BT /F1 12 Tf 72 720 Td (Annual Finance Summary - Office Archive) Tj ET\n";
  char obj4_hdr[128];
  snprintf(obj4_hdr, sizeof(obj4_hdr), "4 0 obj\n<< /Length %zu >>\nstream\n", strlen(stream));

  if (buf_append_str(&buf, &len, &cap, "%PDF-1.4\n") != 0) goto fail;
  off[1] = len;
  if (buf_append_str(&buf, &len, &cap, "1 0 obj\n<< /Type /Catalog /Pages 2 0 R >>\nendobj\n") != 0) goto fail;
  off[2] = len;
  if (buf_append_str(&buf, &len, &cap, "2 0 obj\n<< /Type /Pages /Kids [3 0 R] /Count 1 >>\nendobj\n") != 0) goto fail;
  off[3] = len;
  if (buf_append_str(&buf, &len, &cap,
                     "3 0 obj\n<< /Type /Page /Parent 2 0 R /MediaBox [0 0 612 792] "
                     "/Resources << /Font << /F1 5 0 R >> >> /Contents 4 0 R >>\nendobj\n") != 0) goto fail;
  off[4] = len;
  if (buf_append_str(&buf, &len, &cap, obj4_hdr) != 0 ||
      buf_append_str(&buf, &len, &cap, stream) != 0 ||
      buf_append_str(&buf, &len, &cap, "endstream\nendobj\n") != 0) goto fail;
  off[5] = len;
  if (buf_append_str(&buf, &len, &cap,
                     "5 0 obj\n<< /Type /Font /Subtype /Type1 /BaseFont /Helvetica >>\nendobj\n") != 0) goto fail;
  static const char pad_line[] =
      "% Office Archive Ledger Row - Standard Quarterly Reconciliation Record\n";
  while (len < EDR_BAIT_RICH_MIN_BYTES + 2048u) {
    if (buf_append_str(&buf, &len, &cap, pad_line) != 0) goto fail;
  }
  size_t xref_off = len;
  char xref[512];
  int xn = snprintf(xref, sizeof(xref),
                    "xref\n0 6\n"
                    "0000000000 65535 f \n"
                    "%010zu 00000 n \n"
                    "%010zu 00000 n \n"
                    "%010zu 00000 n \n"
                    "%010zu 00000 n \n"
                    "%010zu 00000 n \n"
                    "trailer\n<< /Size 6 /Root 1 0 R >>\n"
                    "startxref\n%zu\n%%%%EOF\n",
                    off[1], off[2], off[3], off[4], off[5], xref_off);
  if (xn <= 0 || buf_append(&buf, &len, &cap, xref, (size_t)xn) != 0) goto fail;
  *out_buf = buf;
  *out_len = len;
  return 0;
fail:
  free(buf);
  return -1;
}

int edr_managed_bait_build_template(const char *path, uint8_t **out_buf, size_t *out_len) {
  if (!out_buf || !out_len) return -1;
  *out_buf = NULL;
  *out_len = 0u;
  if (ext_is_ci(path, ".pdf")) {
    return build_pdf_template(out_buf, out_len);
  }
  if (ext_is_ci(path, ".docx")) {
    static const char ct[] =
        "<?xml version=\"1.0\" encoding=\"UTF-8\"?>"
        "<Types xmlns=\"http://schemas.openxmlformats.org/package/2006/content-types\">"
        "<Default Extension=\"rels\" ContentType=\"application/vnd.openxmlformats-package.relationships+xml\"/>"
        "<Default Extension=\"xml\" ContentType=\"application/xml\"/>"
        "<Override PartName=\"/word/document.xml\" ContentType=\"application/vnd.openxmlformats-officedocument.wordprocessingml.document.main+xml\"/>"
        "</Types>";
    static const char rels[] =
        "<?xml version=\"1.0\" encoding=\"UTF-8\"?>"
        "<Relationships xmlns=\"http://schemas.openxmlformats.org/package/2006/relationships\">"
        "<Relationship Id=\"rId1\" Type=\"http://schemas.openxmlformats.org/officeDocument/2006/relationships/officeDocument\" Target=\"word/document.xml\"/>"
        "</Relationships>";
    uint8_t *doc = NULL;
    size_t doc_len = 0u;
    if (build_padded_xml_body(
            "<?xml version=\"1.0\" encoding=\"UTF-8\"?>"
            "<w:document xmlns:w=\"http://schemas.openxmlformats.org/wordprocessingml/2006/main\">"
            "<w:body><w:p><w:r><w:t>Contract Archive Summary</w:t></w:r></w:p>",
            "</w:body></w:document>", &doc, &doc_len) != 0) return -1;
    ZipEntry entries[3] = {
        {"[Content_Types].xml", (const uint8_t *)ct, sizeof(ct) - 1u, 0, 0},
        {"_rels/.rels", (const uint8_t *)rels, sizeof(rels) - 1u, 0, 0},
        {"word/document.xml", doc, doc_len, 0, 0},
    };
    int rc = build_stored_zip(entries, 3u, out_buf, out_len);
    free(doc);
    return rc;
  }
  if (ext_is_ci(path, ".xlsx")) {
    static const char ct[] =
        "<?xml version=\"1.0\" encoding=\"UTF-8\"?>"
        "<Types xmlns=\"http://schemas.openxmlformats.org/package/2006/content-types\">"
        "<Default Extension=\"rels\" ContentType=\"application/vnd.openxmlformats-package.relationships+xml\"/>"
        "<Default Extension=\"xml\" ContentType=\"application/xml\"/>"
        "<Override PartName=\"/xl/workbook.xml\" ContentType=\"application/vnd.openxmlformats-officedocument.spreadsheetml.sheet.main+xml\"/>"
        "<Override PartName=\"/xl/worksheets/sheet1.xml\" ContentType=\"application/vnd.openxmlformats-officedocument.spreadsheetml.worksheet+xml\"/>"
        "</Types>";
    static const char rels[] =
        "<?xml version=\"1.0\" encoding=\"UTF-8\"?>"
        "<Relationships xmlns=\"http://schemas.openxmlformats.org/package/2006/relationships\">"
        "<Relationship Id=\"rId1\" Type=\"http://schemas.openxmlformats.org/officeDocument/2006/relationships/officeDocument\" Target=\"xl/workbook.xml\"/>"
        "</Relationships>";
    static const char wb[] =
        "<?xml version=\"1.0\" encoding=\"UTF-8\"?>"
        "<workbook xmlns=\"http://schemas.openxmlformats.org/spreadsheetml/2006/main\">"
        "<sheets><sheet name=\"Summary\" sheetId=\"1\" r:id=\"rId1\" xmlns:r=\"http://schemas.openxmlformats.org/officeDocument/2006/relationships\"/></sheets>"
        "</workbook>";
    uint8_t *sh = NULL;
    size_t sh_len = 0u;
    if (build_padded_xml_body(
            "<?xml version=\"1.0\" encoding=\"UTF-8\"?>"
            "<worksheet xmlns=\"http://schemas.openxmlformats.org/spreadsheetml/2006/main\">"
            "<sheetData><row r=\"1\"><c r=\"A1\" t=\"inlineStr\"><is><t>Finance Summary</t></is></c></row></sheetData>",
            "</worksheet>", &sh, &sh_len) != 0) return -1;
    ZipEntry entries[4] = {
        {"[Content_Types].xml", (const uint8_t *)ct, sizeof(ct) - 1u, 0, 0},
        {"_rels/.rels", (const uint8_t *)rels, sizeof(rels) - 1u, 0, 0},
        {"xl/workbook.xml", (const uint8_t *)wb, sizeof(wb) - 1u, 0, 0},
        {"xl/worksheets/sheet1.xml", sh, sh_len, 0, 0},
    };
    int rc = build_stored_zip(entries, 4u, out_buf, out_len);
    free(sh);
    return rc;
  }
  uint8_t *legacy = (uint8_t *)malloc(sizeof(bait_contents) - 1u);
  if (!legacy) return -1;
  memcpy(legacy, bait_contents, sizeof(bait_contents) - 1u);
  *out_buf = legacy;
  *out_len = sizeof(bait_contents) - 1u;
  return 0;
}

static int dir_is_writable(const char *dir) {
  if (!dir || !dir[0]) return 0;
#ifdef _WIN32
  DWORD attr = GetFileAttributesA(dir);
  return attr != INVALID_FILE_ATTRIBUTES && (attr & FILE_ATTRIBUTE_DIRECTORY) != 0;
#else
  struct stat st;
  return stat(dir, &st) == 0 && S_ISDIR(st.st_mode) && access(dir, W_OK) == 0;
#endif
}

#ifndef _WIN32
static int linux_scope_safe_for_bait(const char *dir) {
  if (!dir || dir[0] != '/' || dir[1] == '\0') return 0;
  size_t n = strlen(dir);
  if (n >= 512u || dir[n - 1u] == '/' || strstr(dir, "//") || strstr(dir, "/./") || strstr(dir, "/../"))
    return 0;
  if (n >= 3u && strcmp(dir + n - 3u, "/..") == 0) return 0;
  static const char *const k_excluded[] = {
      "/proc", "/sys", "/dev", "/run", "/etc", "/boot", "/usr", "/bin", "/sbin",
      "/lib", "/lib64", "/var/lib/mysql", "/var/lib/postgresql", "/var/lib/clickhouse",
      "/var/lib/kafka", "/var/lib/neo4j", "/var/lib/minio", "/var/lib/docker",
      "/var/lib/containerd",
  };
  for (size_t i = 0u; i < sizeof(k_excluded) / sizeof(k_excluded[0]); ++i) {
    size_t elen = strlen(k_excluded[i]);
    if (strcmp(dir, k_excluded[i]) == 0 ||
        (strncmp(dir, k_excluded[i], elen) == 0 && dir[elen] == '/')) {
      return 0;
    }
  }
  struct stat st;
  if (lstat(dir, &st) != 0 || S_ISLNK(st.st_mode) || !S_ISDIR(st.st_mode)) return 0;
  return access(dir, W_OK) == 0;
}

static size_t discover_linux_data_mount_dirs(char dirs[][512], size_t max_dirs) {
  size_t count = 0u;
  if (!dirs || max_dirs == 0u) return 0u;
  const char *env_scopes = getenv("EDR_EBPF_WRITER_SCOPES");
  const int has_override = (env_scopes && env_scopes[0] != '\0');
  const char *scopes_path = has_override ? env_scopes : "/etc/edr-agent/file-write.scopes";
  int fd = open(scopes_path, O_RDONLY | O_CLOEXEC | O_NOFOLLOW);
  if (fd >= 0) {
    struct stat st;
    int trusted = fstat(fd, &st) == 0 && S_ISREG(st.st_mode) &&
                  (st.st_mode & (S_IWGRP | S_IWOTH)) == 0 &&
                  (st.st_uid == 0 || (has_override && st.st_uid == geteuid())) &&
                  st.st_size > 0 && st.st_size <= 8192;
    if (trusted) {
      char buf[8193];
      ssize_t got = read(fd, buf, (size_t)st.st_size);
      close(fd);
      if (got > 0 && memchr(buf, 0, (size_t)got) == NULL) {
        buf[got] = '\0';
        char *save = NULL;
        for (char *line = strtok_r(buf, "\n", &save); line && count < max_dirs;
             line = strtok_r(NULL, "\n", &save)) {
          size_t len = strlen(line);
          while (len > 0 && (line[len - 1u] == '\r' || line[len - 1u] == ' ' || line[len - 1u] == '\t')) {
            line[--len] = '\0';
          }
          if (!linux_scope_safe_for_bait(line)) continue;
          int dup = 0;
          for (size_t i = 0u; i < count; ++i) {
            if (strcmp(dirs[i], line) == 0) { dup = 1; break; }
          }
          if (!dup) snprintf(dirs[count++], 512u, "%s", line);
        }
        if (count > 0u) return count;
      }
    } else {
      close(fd);
    }
  }
  static const char *const k_fallbacks[] = {
      "/data", "/data1", "/data2", "/data3", "/data4",
      "/data5", "/data6", "/data7", "/data8", "/data9",
  };
  for (size_t i = 0u; i < sizeof(k_fallbacks) / sizeof(k_fallbacks[0]) && count < max_dirs; ++i) {
    if (linux_scope_safe_for_bait(k_fallbacks[i])) {
      snprintf(dirs[count++], 512u, "%s", k_fallbacks[i]);
    }
  }
  return count;
}
#endif

#ifdef _WIN32
static int win_contains_ci(const char *hay, const char *needle) {
  if (!hay || !needle || !needle[0]) return 0;
  size_t nlen = strlen(needle);
  for (const char *p = hay; *p; ++p) {
    size_t i = 0u;
    while (i < nlen && p[i] &&
           tolower((unsigned char)p[i]) == tolower((unsigned char)needle[i])) {
      i++;
    }
    if (i == nlen) return 1;
  }
  return 0;
}

static int win_is_service_profile(const char *up) {
  if (!up || !up[0]) return 1;
  return win_contains_ci(up, "\\systemprofile") ||
         win_contains_ci(up, "\\localservice") ||
         win_contains_ci(up, "\\networkservice") ||
         win_contains_ci(up, "\\system32\\config\\");
}

static int win_is_dir_no_reparse(const char *path) {
  if (!path || !path[0]) return 0;
  DWORD attrs = GetFileAttributesA(path);
  return attrs != INVALID_FILE_ATTRIBUTES &&
         (attrs & FILE_ATTRIBUTE_DIRECTORY) != 0 &&
         (attrs & FILE_ATTRIBUTE_REPARSE_POINT) == 0;
}

static int win_skip_user_dir(const char *name) {
  static const char *const k_skip[] = {
      ".", "..", "Public", "Default", "Default User", "All Users", "DefaultAppPool",
  };
  for (size_t i = 0u; i < sizeof(k_skip) / sizeof(k_skip[0]); ++i) {
    if (_stricmp(name, k_skip[i]) == 0) return 1;
  }
  return 0;
}

static int win_discover_interactive_user_root(char *out, size_t out_cap) {
  if (!out || out_cap == 0u) return 0;
  out[0] = '\0';
  const char *sysdrive = getenv("SystemDrive");
  char users_root[64];
  if (sysdrive && sysdrive[0] && sysdrive[1] == ':' && sysdrive[2] == '\0') {
    snprintf(users_root, sizeof(users_root), "%s\\Users", sysdrive);
  } else {
    snprintf(users_root, sizeof(users_root), "C:\\Users");
  }
  if (!win_is_dir_no_reparse(users_root)) return 0;
  char pattern[128];
  snprintf(pattern, sizeof(pattern), "%s\\*", users_root);
  WIN32_FIND_DATAA fd;
  HANDLE h = FindFirstFileA(pattern, &fd);
  if (h == INVALID_HANDLE_VALUE) return 0;
  char best[512] = {0};
  do {
    if ((fd.dwFileAttributes & FILE_ATTRIBUTE_DIRECTORY) == 0) continue;
    if ((fd.dwFileAttributes & FILE_ATTRIBUTE_REPARSE_POINT) != 0) continue;
    if (win_skip_user_dir(fd.cFileName)) continue;
    char cand[512], cand_desk[560], cand_docs[560];
    int n = snprintf(cand, sizeof(cand), "%s\\%s", users_root, fd.cFileName);
    if (n <= 0 || (size_t)n >= sizeof(cand)) continue;
    snprintf(cand_desk, sizeof(cand_desk), "%s\\Desktop", cand);
    snprintf(cand_docs, sizeof(cand_docs), "%s\\Documents", cand);
    int desk_ok = win_is_dir_no_reparse(cand_desk) && dir_is_writable(cand_desk);
    int docs_ok = win_is_dir_no_reparse(cand_docs) && dir_is_writable(cand_docs);
    if (!desk_ok && !docs_ok) continue;
    if (!best[0] || _stricmp(cand, best) < 0) {
      snprintf(best, sizeof(best), "%s", cand);
    }
  } while (FindNextFileA(h, &fd));
  FindClose(h);
  if (!best[0]) return 0;
  snprintf(out, out_cap, "%s", best);
  return 1;
}
#endif

int edr_managed_bait_auto_discover_mapping(char *out, size_t out_cap) {
  if (!out || out_cap == 0u) return 0;
  out[0] = '\0';
  struct Candidate {
    const char *id;
    const char *dir;
    const char *filename;
  };
  char desktop_dir[560] = {0}, docs_dir[560] = {0}, proj_dir[560] = {0}, pub_dir[560] = {0};
#ifdef _WIN32
  char resolved_user[512] = {0};
  const char *up = getenv("USERPROFILE");
  const char *pub = getenv("PUBLIC");
  const char *user_root = NULL;
  if (!win_is_service_profile(up)) {
    user_root = up;
  } else if (win_discover_interactive_user_root(resolved_user, sizeof(resolved_user))) {
    user_root = resolved_user;
  }
  if (user_root && user_root[0]) {
    int n1 = snprintf(desktop_dir, sizeof(desktop_dir), "%s\\Desktop", user_root);
    int n2 = snprintf(docs_dir, sizeof(docs_dir), "%s\\Documents", user_root);
    int n3 = snprintf(proj_dir, sizeof(proj_dir), "%s\\Projects", user_root);
    if (n1 <= 0 || (size_t)n1 >= sizeof(desktop_dir)) desktop_dir[0] = '\0';
    if (n2 <= 0 || (size_t)n2 >= sizeof(docs_dir)) docs_dir[0] = '\0';
    if (n3 <= 0 || (size_t)n3 >= sizeof(proj_dir)) proj_dir[0] = '\0';
  }
  if (pub && pub[0]) {
    int np = snprintf(pub_dir, sizeof(pub_dir), "%s\\Documents", pub);
    if (np <= 0 || (size_t)np >= sizeof(pub_dir)) pub_dir[0] = '\0';
  } else {
    snprintf(pub_dir, sizeof(pub_dir), "C:\\Users\\Public\\Documents");
  }
  const char sep = '\\';
  const char *office_proj_dir = (proj_dir[0] && win_is_dir_no_reparse(proj_dir) && dir_is_writable(proj_dir))
      ? proj_dir
      : desktop_dir;
  struct Candidate list[6] = {
      {"desktop", desktop_dir, "!00_Finance_Summary.xlsx"},
      {"docs", docs_dir, "!00_Contract_Archive.docx"},
      {"projects", proj_dir, "!00_Audit_Report.pdf"},
      {"public", pub_dir, "!00_Shared_Ledger.xlsx"},
      {"office-documents", docs_dir, "!00_Contract_Archive.docx"},
      {"office-projects", office_proj_dir, "!00_Audit_Report.pdf"},
  };
  const size_t list_len = 6u;
#else
  const char *home = getenv("HOME");
  if (home && home[0]) {
    snprintf(desktop_dir, sizeof(desktop_dir), "%s/Desktop", home);
    snprintf(docs_dir, sizeof(docs_dir), "%s/Documents", home);
  }
  snprintf(proj_dir, sizeof(proj_dir), "/srv");
  snprintf(pub_dir, sizeof(pub_dir), "/var/backups");
  const char sep = '/';
  struct Candidate list[4] = {
      {"desktop", desktop_dir, "!00_Finance_Summary.xlsx"},
      {"docs", docs_dir, "!00_Contract_Archive.docx"},
      {"projects", proj_dir, "!00_Audit_Report.pdf"},
      {"public", pub_dir, "!00_Shared_Ledger.xlsx"},
  };
  const size_t list_len = 4u;
#endif
  size_t pos = 0u;
  int count = 0;
  for (size_t i = 0u; i < list_len; ++i) {
#ifdef _WIN32
    if (!win_is_dir_no_reparse(list[i].dir) || !dir_is_writable(list[i].dir)) continue;
#else
    if (!dir_is_writable(list[i].dir)) continue;
#endif
    int n = snprintf(out + pos, out_cap - pos, "%s%s=%s%c%s",
                     pos ? ";" : "", list[i].id, list[i].dir, sep, list[i].filename);
    if (n <= 0 || pos + (size_t)n >= out_cap) break;
    pos += (size_t)n;
    count++;
  }
  return count;
}

typedef struct {
  char bait_id[65];
  char file_id[65];
  uint64_t last_trigger_ms;
  unsigned last_mutation;
  unsigned active_mutation;
} BaitState;

enum { BAIT_INTACT, BAIT_MODIFIED, BAIT_MISSING, BAIT_REPLACED };

static int local_absolute_path(const char *path) {
  if (!path || !path[0] || strlen(path) >= 1024u) return 0;
#ifdef _WIN32
  if (strlen(path) < 4u || path[1] != ':' || (path[2] != '\\' && path[2] != '/')) return 0;
  char root[] = {path[0], ':', '\\', 0};
  return GetDriveTypeA(root) == DRIVE_FIXED;
#else
  return path[0] == '/';
#endif
}

static int finish_write(FILE *file, int written) {
  int ok = written && fflush(file) == 0;
#ifdef _WIN32
  if (ok) ok = _commit(_fileno(file)) == 0;
#else
  if (ok) ok = fsync(fileno(file)) == 0;
#endif
  return fclose(file) == 0 && ok;
}

/* Returns 1 for absent state, 0 for a valid record and -1 on I/O or an
 * invalid record. A corrupt record must never authorize redeployment. */
static int read_state(EdrForensicPath *path, BaitState *state, int track_identity) {
  uint64_t size;
  int rc = edr_forensic_path_size(path, &size);
  if (rc != 0) return rc;
  char data[200];
  if (!size || size >= sizeof(data)) return -1;
  FILE *file = edr_forensic_path_file(path, "rb");
  if (!file) return -1;
  size_t read = fread(data, 1, sizeof(data) - 1, file);
  int ok = !ferror(file) && read == size && feof(file);
  if (fclose(file) != 0 || !ok) return -1;
  data[read] = 0;
  int parsed = 0;
  int count = track_identity
      ? sscanf(data, "v2 %64[0-9a-f] %64[0-9a-f] %" SCNu64 " %u %u\n%n", state->bait_id, state->file_id,
               &state->last_trigger_ms, &state->last_mutation, &state->active_mutation, &parsed)
      : sscanf(data, "v1 %64[0-9a-f] %" SCNu64 " %u %u\n%n", state->bait_id,
               &state->last_trigger_ms, &state->last_mutation, &state->active_mutation, &parsed);
  unsigned last_kind = track_identity ? BAIT_REPLACED : BAIT_MISSING;
  if (count != (track_identity ? 5 : 4) || (size_t)parsed != read ||
      strlen(state->bait_id) != 64u || (track_identity && strlen(state->file_id) != 64u) ||
      state->last_mutation > last_kind || state->active_mutation > last_kind ||
      (state->last_trigger_ms == 0u) != (state->last_mutation == BAIT_INTACT) ||
      (state->active_mutation && state->active_mutation != state->last_mutation)) return -1;
  return 0;
}

static int save_state(EdrForensicPath *path, const char *state_path, const BaitState *state) {
  char temporary_path[1100];
  int len = snprintf(temporary_path, sizeof(temporary_path), "%s.tmp", state_path);
  EdrForensicPath *temporary = NULL;
  if (len <= 0 || (size_t)len >= sizeof(temporary_path) ||
      edr_forensic_path_acquire(temporary_path, 0, &temporary) != 0) return 0;
  /* Only the Agent's private state directory contains this scratch file. */
  (void)edr_forensic_path_remove_temp(temporary);
  FILE *file = edr_forensic_path_file(temporary, "wbx");
  const int created = file != NULL;
  int ok = 0;
  if (file) {
    const int header = state->file_id[0] ? fprintf(file, "v2 %s %s", state->bait_id, state->file_id)
                                        : fprintf(file, "v1 %s", state->bait_id);
    const int tail = fprintf(file, " %" PRIu64 " %u %u\n", state->last_trigger_ms,
                             state->last_mutation, state->active_mutation);
    ok = finish_write(file, header > 0 && tail > 0);
  }
  if (ok) ok = edr_forensic_path_move(temporary, path, 1) == 0;
  if (!ok && created) (void)edr_forensic_path_remove_temp(temporary);
  edr_forensic_path_release(temporary);
  return ok;
}

static int fingerprint_file(FILE *file, char id[65]) {
  uint64_t identity[2];
#ifdef _WIN32
  BY_HANDLE_FILE_INFORMATION info;
  if (!GetFileInformationByHandle((HANDLE)_get_osfhandle(_fileno(file)), &info)) return -1;
  identity[0] = info.dwVolumeSerialNumber;
  identity[1] = ((uint64_t)info.nFileIndexHigh << 32) | info.nFileIndexLow;
#else
  struct stat info;
  if (fstat(fileno(file), &info) != 0) return -1;
  identity[0] = (uint64_t)info.st_dev;
  identity[1] = (uint64_t)info.st_ino;
#endif
  return edr_sha256_hex((const uint8_t *)identity, sizeof(identity), id);
}

static int inspect_bait(EdrForensicPath *target, const uint8_t *expected, size_t expected_len,
                        char *file_id) {
  uint64_t bytes;
  int rc = edr_forensic_path_size(target, &bytes);
  if (rc != 0) return rc == 1 ? BAIT_MISSING : -1;
  if (!file_id && bytes != expected_len) return BAIT_MODIFIED;
  FILE *file = edr_forensic_path_file(target, "rb");
  if (!file) return -1;
  int matches = (bytes == expected_len);
  size_t offset = 0u;
  uint8_t chunk[4096];
  while (offset < expected_len && matches) {
    size_t want = expected_len - offset;
    if (want > sizeof(chunk)) want = sizeof(chunk);
    size_t got = fread(chunk, 1, want, file);
    if (got != want || memcmp(chunk, expected + offset, want) != 0) {
      matches = 0;
    }
    offset += got;
  }
  if (matches) {
    uint8_t extra;
    if (fread(&extra, 1, 1, file) != 0) matches = 0;
  }
  int ok = !ferror(file) && (!file_id || fingerprint_file(file, file_id) == 0);
  if (fclose(file) != 0 || !ok) return -1;
  return matches ? BAIT_INTACT : BAIT_MODIFIED;
}

static const char *mutation_name(unsigned mutation) {
  if (mutation == BAIT_REPLACED) return "replaced";
  return mutation == BAIT_MISSING ? "missing" : mutation == BAIT_MODIFIED ? "modified" : "";
}

static void check_bait(EdrManagedRansomBait *result, const char *path, const char *state_path,
                       const char *tenant_id, const char *endpoint_id, uint64_t now_ms,
                       int track_identity) {
  *result = (EdrManagedRansomBait){.status = "not_configured", .last_mutation = "", .checked_at_ms = now_ms};
  if (!path || !path[0]) return;
  result->status = "invalid_location";
  EdrForensicPath *target = NULL, *receipt = NULL;
  if (!local_absolute_path(path) || edr_forensic_path_acquire(path, 0, &target) != 0) return;
  const char *target_path = edr_forensic_path_text(target);
  char id[65];
  char identity[1400];
  int identity_len = snprintf(identity, sizeof(identity), "%s%c%s%c%s", tenant_id, 0, endpoint_id, 0, target_path);
  result->status = "state_unavailable";
  /* Re-enrollment must not expose a prior tenant or endpoint's observations. */
  if (identity_len < 0 || (size_t)identity_len >= sizeof(identity) ||
      edr_sha256_hex((const uint8_t *)identity, (size_t)identity_len, id) != 0 ||
      edr_forensic_path_acquire(state_path, 0, &receipt) != 0) goto done;
  /* Pin the state parent while publishing a durable change. A placement may
   * never occupy either the receipt or its reserved temporary pathname. */
  edr_forensic_path_pin(receipt);
  const char *receipt_path = edr_forensic_path_text(receipt);
  size_t receipt_len = strlen(receipt_path);
#ifdef _WIN32
  int reserved = _stricmp(target_path, receipt_path) == 0 ||
      (_strnicmp(target_path, receipt_path, receipt_len) == 0 && _stricmp(target_path + receipt_len, ".tmp") == 0);
  const char *separator = strrchr(receipt_path, '\\');
  if (track_identity && separator && _strnicmp(target_path, receipt_path, (size_t)(separator - receipt_path) + 1u) == 0)
    reserved = 1;
#else
  int reserved = strcmp(target_path, receipt_path) == 0 ||
      (strncmp(target_path, receipt_path, receipt_len) == 0 && strcmp(target_path + receipt_len, ".tmp") == 0);
  const char *separator = strrchr(receipt_path, '/');
  if (track_identity && separator && strncmp(target_path, receipt_path, (size_t)(separator - receipt_path) + 1u) == 0)
    reserved = 1;
#endif
  if (reserved) goto done;
  BaitState state = {0};
  int state_rc = read_state(receipt, &state, track_identity);
  if (state_rc < 0) goto done;
  int new_location = state_rc == 1 || strcmp(id, state.bait_id) != 0;
  result->status = "check_unavailable";
  uint8_t *expected_buf = NULL;
  size_t expected_len = 0u;
  if (edr_managed_bait_build_template(target_path, &expected_buf, &expected_len) != 0) goto done;
  char file_id[65] = "";
  int observed = inspect_bait(target, expected_buf, expected_len, track_identity ? file_id : NULL);
  if (observed < 0) { free(expected_buf); goto done; }
  if (new_location) {
    result->status = "location_conflict";
    if (observed == BAIT_MODIFIED) { free(expected_buf); goto done; }
    if (observed == BAIT_MISSING) {
      result->status = "create_failed";
      FILE *file = edr_forensic_path_file(target, "wbx");
      if (!file || !finish_write(file, fwrite(expected_buf, 1, expected_len, file) ==
                                 expected_len) ||
#ifndef _WIN32
          (chmod(target_path, 0644) != 0 && 0) ||
#endif
          edr_forensic_path_sync_parent(target) != 0 ||
          inspect_bait(target, expected_buf, expected_len, track_identity ? file_id : NULL) != BAIT_INTACT) {
        free(expected_buf);
        goto done;
      }
      observed = BAIT_INTACT;
    }
    memset(&state, 0, sizeof(state));
    memcpy(state.bait_id, id, sizeof(id));
    memcpy(state.file_id, file_id, sizeof(file_id));
  } else if (track_identity && observed != BAIT_MISSING && strcmp(file_id, state.file_id) != 0) {
    observed = BAIT_REPLACED;
  }
  free(expected_buf);
  int changed = state.active_mutation != (unsigned)observed;
  if (changed && observed != BAIT_INTACT) {
    state.last_mutation = (unsigned)observed;
    state.last_trigger_ms = now_ms;
  }
  state.active_mutation = (unsigned)observed;
  if (new_location || changed) {
    result->status = "state_unavailable";
    if (!save_state(receipt, state_path, &state)) goto done;
  }
  memcpy(result->bait_id, id, sizeof(id));
  result->status = observed == BAIT_INTACT ? "monitoring" : mutation_name((unsigned)observed);
  result->last_trigger_ms = state.last_trigger_ms;
  result->last_mutation = mutation_name(state.last_mutation);
done:
  edr_forensic_path_release(receipt);
  edr_forensic_path_release(target);
}

void edr_managed_ransom_bait_check(EdrManagedRansomBait *result, const char *path,
                                 const char *state_path, const char *tenant_id,
                                 const char *endpoint_id, uint64_t now_ms) {
  check_bait(result, path, state_path, tenant_id, endpoint_id, now_ms, 0);
}

static size_t parse_selection(EdrManagedBaitLocation *results, const char *selection) {
  size_t count = 0;
  while (selection && *selection) {
    size_t len = strcspn(selection, ",");
    if (count == EDR_BAIT_LOCATIONS_MAX || !edr_bait_location_id_valid(selection, len)) return 0;
    for (size_t i = 0; i < count; ++i)
      if (strlen(results[i].id) == len && memcmp(results[i].id, selection, len) == 0) return 0;
    memcpy(results[count].id, selection, len);
    results[count++].id[len] = '\0';
    selection += len;
    if (!*selection) return count;
    ++selection;
  }
  return 0;
}

/* Keep the administrator's path mapping bounded. Unknown IDs cannot create
 * files, and an ambiguous mapping cannot arm any placement. */
static int selected_paths(const char *mapping, const EdrManagedBaitLocation *results,
                          size_t count, char paths[EDR_BAIT_LOCATIONS_MAX][1024]) {
  for (unsigned n = 0; mapping && *mapping; ++n) {
    const size_t len = strcspn(mapping, ";");
    const char *equals = memchr(mapping, '=', len);
    if (n == EDR_BAIT_LOCAL_MAPPINGS_MAX || !equals ||
        !edr_bait_location_id_valid(mapping, (size_t)(equals - mapping))) return 0;
    const size_t id_len = (size_t)(equals - mapping);
    const size_t path_len = len - id_len - 1u;
    if (!path_len || path_len >= sizeof(paths[0])) return 0;
    for (size_t i = 0; i < count; ++i) {
      if (strlen(results[i].id) != id_len || memcmp(results[i].id, mapping, id_len) != 0) continue;
      if (paths[i][0]) return 0;
      memcpy(paths[i], equals + 1, path_len);
      paths[i][path_len] = '\0';
    }
    mapping += len + (mapping[len] == ';');
  }
  for (size_t i = 0; i < count; ++i) {
    if (!paths[i][0]) continue;
#ifdef _WIN32
    for (char *p = paths[i]; *p; ++p) if (*p == '/') *p = '\\';
#endif
    for (size_t j = 0; j < i; ++j) {
#ifdef _WIN32
      if (_stricmp(paths[i], paths[j]) == 0) return 0;
#else
      if (strcmp(paths[i], paths[j]) == 0) return 0;
#endif
    }
  }
  return 1;
}

size_t edr_managed_bait_locations_check(EdrManagedBaitLocation results[EDR_BAIT_LOCATIONS_MAX],
                                       const char *selection, const char *local_mapping,
                                       const char *state_prefix,
                                       const char *tenant_id, const char *endpoint_id, uint64_t now_ms) {
  size_t count = parse_selection(results, selection);
  if (!count) return 0;
  char paths[EDR_BAIT_LOCATIONS_MAX][1024] = {{0}};
  const int valid = selected_paths(local_mapping, results, count, paths);
#ifndef _WIN32
  if (valid) {
    int dm_idx = -1;
    for (size_t i = 0; i < count; ++i) {
      if (strcmp(results[i].id, "data_mounts") == 0 && !paths[i][0]) {
        dm_idx = (int)i;
        break;
      }
    }
    if (dm_idx >= 0) {
      static const char *const k_names[4] = {
          "!00_Finance_Summary.xlsx",
          "!00_Contract_Archive.docx",
          "!00_Audit_Report.pdf",
          "!00_Shared_Ledger.xlsx",
      };
      char covered_dirs[EDR_BAIT_LOCATIONS_MAX][512];
      size_t covered_n = 0u;
      for (size_t i = 0; i < count; ++i) {
        if (!paths[i][0]) continue;
        const char *sl = strrchr(paths[i], '/');
        if (sl && sl > paths[i] && (size_t)(sl - paths[i]) < sizeof(covered_dirs[0])) {
          size_t dlen = (size_t)(sl - paths[i]);
          memcpy(covered_dirs[covered_n], paths[i], dlen);
          covered_dirs[covered_n++][dlen] = '\0';
        }
      }
      char auto_dirs[EDR_BAIT_LOCATIONS_MAX][512];
      size_t auto_n = discover_linux_data_mount_dirs(auto_dirs, EDR_BAIT_LOCATIONS_MAX);
      char new_ids[EDR_BAIT_LOCATIONS_MAX][EDR_BAIT_LOCATION_ID_MAX + 1u];
      char new_paths[EDR_BAIT_LOCATIONS_MAX][1024];
      size_t new_n = 0u;
      for (size_t i = 0; i < count; ++i) {
        if ((int)i == dm_idx) continue;
        snprintf(new_ids[new_n], sizeof(new_ids[new_n]), "%s", results[i].id);
        snprintf(new_paths[new_n], sizeof(new_paths[new_n]), "%s", paths[i]);
        new_n++;
      }
      size_t added = 0u;
      for (size_t d = 0; d < auto_n && new_n < EDR_BAIT_LOCATIONS_MAX; ++d) {
        int dup = 0;
        for (size_t c = 0; c < covered_n; ++c) {
          if (strcmp(covered_dirs[c], auto_dirs[d]) == 0) { dup = 1; break; }
        }
        if (dup) continue;
        snprintf(new_ids[new_n], sizeof(new_ids[new_n]), "data_mount_%zu", added);
        int pn = snprintf(new_paths[new_n], sizeof(new_paths[new_n]), "%s/%s",
                          auto_dirs[d], k_names[added % 4u]);
        if (pn > 0 && (size_t)pn < sizeof(new_paths[new_n])) {
          new_n++;
          added++;
        }
      }
      if (added > 0u) {
        memset(results, 0, sizeof(EdrManagedBaitLocation) * EDR_BAIT_LOCATIONS_MAX);
        memset(paths, 0, sizeof(paths));
        count = new_n;
        for (size_t i = 0; i < count; ++i) {
          snprintf(results[i].id, sizeof(results[i].id), "%s", new_ids[i]);
          snprintf(paths[i], sizeof(paths[i]), "%s", new_paths[i]);
        }
      }
    }
  }
#endif
  for (size_t i = 0; i < count; ++i) {
    char state_path[1024];
    int len = snprintf(state_path, sizeof(state_path), "%s.%s.v2", state_prefix, results[i].id);
    if (!valid || len < 0 || (size_t)len >= sizeof(state_path)) {
      results[i].bait = (EdrManagedRansomBait){.status = valid ? "state_unavailable" : "invalid_location",
                                             .last_mutation = "", .checked_at_ms = now_ms};
      continue;
    }
    if (valid && paths[i][0]) {
      snprintf(results[i].resolved_path, sizeof(results[i].resolved_path), "%s", paths[i]);
    } else {
      results[i].resolved_path[0] = '\0';
    }
    check_bait(&results[i].bait, paths[i], state_path, tenant_id, endpoint_id, now_ms, 1);
  }
  return count;
}

size_t edr_managed_bait_cleanup_locations(const EdrManagedBaitLocation *locations,
                                          size_t count,
                                          const char *state_prefix,
                                          const char *tenant_id,
                                          const char *endpoint_id) {
  if (!locations || !count || !state_prefix || !state_prefix[0] || !tenant_id || !endpoint_id) return 0u;
  size_t cleaned = 0u;
  for (size_t i = 0u; i < count; ++i) {
    if (!locations[i].id[0] || !locations[i].resolved_path[0]) continue;
    char state_path[1024];
    int slen = snprintf(state_path, sizeof(state_path), "%s.%s.v2", state_prefix, locations[i].id);
    if (slen <= 0 || (size_t)slen >= sizeof(state_path)) continue;
    EdrForensicPath *target = NULL, *receipt = NULL;
    if (!local_absolute_path(locations[i].resolved_path) ||
        edr_forensic_path_acquire(locations[i].resolved_path, 0, &target) != 0) {
      continue;
    }
    if (edr_forensic_path_acquire(state_path, 0, &receipt) != 0) {
      edr_forensic_path_release(target);
      continue;
    }
    const char *target_path = edr_forensic_path_text(target);
    char expected_id[65], identity[1400];
    int id_len = snprintf(identity, sizeof(identity), "%s%c%s%c%s", tenant_id, 0, endpoint_id, 0, target_path);
    BaitState state = {0};
    uint8_t *expected_buf = NULL;
    size_t expected_len = 0u;
    char live_file_id[65] = "";
    if (id_len > 0 && (size_t)id_len < sizeof(identity) &&
        edr_sha256_hex((const uint8_t *)identity, (size_t)id_len, expected_id) == 0 &&
        read_state(receipt, &state, 1) == 0 &&
        strcmp(expected_id, state.bait_id) == 0 &&
        edr_managed_bait_build_template(target_path, &expected_buf, &expected_len) == 0) {
      int observed = inspect_bait(target, expected_buf, expected_len, live_file_id);
      if (observed == BAIT_INTACT && strcmp(live_file_id, state.file_id) == 0) {
        if (edr_forensic_path_remove_temp(target) == 0) {
          (void)edr_forensic_path_remove_temp(receipt);
          (void)edr_forensic_path_sync_parent(target);
          cleaned++;
        }
      }
    }
    free(expected_buf);
    edr_forensic_path_release(receipt);
    edr_forensic_path_release(target);
  }
  return cleaned;
}
