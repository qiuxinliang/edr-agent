#ifndef EDR_LINUX_AUTH_PARSE_H
#define EDR_LINUX_AUTH_PARSE_H

#include "edr/types.h"

#include <ctype.h>
#include <stdio.h>
#include <string.h>

typedef struct {
  EdrEventType event_type;
  char kind[24];      /* ssh_login | ssh_failure | ssh_end */
  char outcome[16];   /* success | failed | closed */
  char user[128];
  char src_ip[64];
  uint16_t src_port;
  char exe[256];
  char session[64];
  char auid[64];
  char method[32];    /* password | publickey | pam | auditd */
} EdrLinuxAuthParsed;

static inline void la_copy_tok(const char *start, size_t len, char *out, size_t cap) {
  if (!out || cap == 0u) return;
  if (len >= cap) len = cap - 1u;
  memcpy(out, start, len);
  out[len] = '\0';
}

static inline int la_extract_kv(const char *line, const char *key, char *out, size_t cap) {
  if (!line || !key || !out || cap == 0u) return 0;
  out[0] = '\0';
  size_t kl = strlen(key);
  const char *p = line;
  while ((p = strstr(p, key)) != NULL) {
    if (p > line && !isspace((unsigned char)p[-1])) {
      p += kl;
      continue;
    }
    const char *v = p + kl;
    if (*v == '"') {
      v++;
      const char *end = strchr(v, '"');
      if (!end) return 0;
      la_copy_tok(v, (size_t)(end - v), out, cap);
      return 1;
    }
    const char *end = v;
    while (*end && !isspace((unsigned char)*end) && *end != '\n' && *end != '\r' && *end != ')' && *end != '\'' && *end != ',') end++;
    la_copy_tok(v, (size_t)(end - v), out, cap);
    return 1;
  }
  return 0;
}

static inline int la_valid_ip_token(const char *s) {
  if (!s || !s[0] || strcmp(s, "?") == 0 || strcmp(s, "-") == 0) return 0;
  return strchr(s, '.') != NULL || strchr(s, ':') != NULL;
}

/**
 * Parse Linux auditd authentication lines (type=USER_AUTH / USER_LOGIN / USER_END).
 * Returns 0 on recognized event, -1 otherwise.
 */
static inline int edr_linux_parse_audit_auth_line(const char *line, EdrLinuxAuthParsed *out) {
  if (!line || !out) return -1;
  memset(out, 0, sizeof(*out));
  int is_auth = strstr(line, "type=USER_AUTH") != NULL;
  int is_login = strstr(line, "type=USER_LOGIN") != NULL;
  int is_end = strstr(line, "type=USER_END") != NULL;
  if (!is_auth && !is_login && !is_end) return -1;

  char res[32] = "";
  (void)la_extract_kv(line, "res=", res, sizeof(res));
  if (is_auth && strcmp(res, "success") == 0) {
    /* USER_LOGIN already follows successful PAM auth; avoid duplicate success noise. */
    return -1;
  }
  (void)la_extract_kv(line, "acct=", out->user, sizeof(out->user));
  (void)la_extract_kv(line, "addr=", out->src_ip, sizeof(out->src_ip));
  if (!la_valid_ip_token(out->src_ip)) out->src_ip[0] = '\0';
  (void)la_extract_kv(line, "exe=", out->exe, sizeof(out->exe));
  (void)la_extract_kv(line, "ses=", out->session, sizeof(out->session));
  (void)la_extract_kv(line, "auid=", out->auid, sizeof(out->auid));
  snprintf(out->method, sizeof(out->method), "%s", "auditd");
  out->src_port = 22u;

  if (is_end) {
    out->event_type = EDR_EVENT_AUTH_LOGOUT;
    snprintf(out->kind, sizeof(out->kind), "%s", "ssh_end");
    snprintf(out->outcome, sizeof(out->outcome), "%s", "closed");
    return 0;
  }
  if (strcmp(res, "failed") == 0) {
    out->event_type = EDR_EVENT_AUTH_FAILED;
    snprintf(out->kind, sizeof(out->kind), "%s", "ssh_failure");
    snprintf(out->outcome, sizeof(out->outcome), "%s", "failed");
    return 0;
  }
  out->event_type = EDR_EVENT_AUTH_LOGIN;
  snprintf(out->kind, sizeof(out->kind), "%s", "ssh_login");
  snprintf(out->outcome, sizeof(out->outcome), "%s", "success");
  return 0;
}

/**
 * Parse sshd syslog line (Accepted / Failed password / Invalid user / session closed).
 * Returns 0 on recognized SSH/PAM auth event, -1 otherwise.
 */
static inline int edr_linux_parse_sshd_log_line(const char *line, EdrLinuxAuthParsed *out) {
  if (!line || !out) return -1;
  if (!strstr(line, "sshd")) return -1;
  memset(out, 0, sizeof(*out));
  out->src_port = 22u;
  snprintf(out->exe, sizeof(out->exe), "%s",
           strstr(line, "sshd-session") ? "/usr/libexec/openssh/sshd-session" : "/usr/sbin/sshd");

  const char *p = NULL;
  if ((p = strstr(line, "Failed password for ")) != NULL ||
      (p = strstr(line, "Failed keyboard-interactive/pam for ")) != NULL) {
    const char *u = strstr(p, " for ");
    if (!u) return -1;
    u += 5;
    if (strncmp(u, "invalid user ", 13) == 0) u += 13;
    const char *from = strstr(u, " from ");
    if (!from || from <= u) return -1;
    la_copy_tok(u, (size_t)(from - u), out->user, sizeof(out->user));
    from += 6;
    const char *ip_end = from;
    while (*ip_end && !isspace((unsigned char)*ip_end)) ip_end++;
    la_copy_tok(from, (size_t)(ip_end - from), out->src_ip, sizeof(out->src_ip));
    if (!la_valid_ip_token(out->src_ip)) return -1;
    out->event_type = EDR_EVENT_AUTH_FAILED;
    snprintf(out->kind, sizeof(out->kind), "%s", "ssh_failure");
    snprintf(out->outcome, sizeof(out->outcome), "%s", "failed");
    snprintf(out->method, sizeof(out->method), "%s", "password");
    return 0;
  }

  if ((p = strstr(line, "Accepted ")) != NULL) {
    p += 9;
    const char *for_kw = strstr(p, " for ");
    if (!for_kw || for_kw <= p) return -1;
    la_copy_tok(p, (size_t)(for_kw - p), out->method, sizeof(out->method));
    const char *u = for_kw + 5;
    const char *from = strstr(u, " from ");
    if (!from || from <= u) return -1;
    la_copy_tok(u, (size_t)(from - u), out->user, sizeof(out->user));
    from += 6;
    const char *ip_end = from;
    while (*ip_end && !isspace((unsigned char)*ip_end)) ip_end++;
    la_copy_tok(from, (size_t)(ip_end - from), out->src_ip, sizeof(out->src_ip));
    if (!la_valid_ip_token(out->src_ip)) return -1;
    out->event_type = EDR_EVENT_AUTH_LOGIN;
    snprintf(out->kind, sizeof(out->kind), "%s", "ssh_login");
    snprintf(out->outcome, sizeof(out->outcome), "%s", "success");
    return 0;
  }

  if ((p = strstr(line, "Invalid user ")) != NULL) {
    const char *u = p + strlen("Invalid user ");
    const char *from = strstr(u, " from ");
    if (!from || from <= u) return -1;
    la_copy_tok(u, (size_t)(from - u), out->user, sizeof(out->user));
    from += 6;
    const char *ip_end = from;
    while (*ip_end && !isspace((unsigned char)*ip_end)) ip_end++;
    la_copy_tok(from, (size_t)(ip_end - from), out->src_ip, sizeof(out->src_ip));
    if (!la_valid_ip_token(out->src_ip)) return -1;
    out->event_type = EDR_EVENT_AUTH_FAILED;
    snprintf(out->kind, sizeof(out->kind), "%s", "ssh_failure");
    snprintf(out->outcome, sizeof(out->outcome), "%s", "failed");
    snprintf(out->method, sizeof(out->method), "%s", "invalid_user");
    return 0;
  }

  if ((p = strstr(line, "session closed for user ")) != NULL) {
    const char *u = p + strlen("session closed for user ");
    const char *end = u;
    while (*end && !isspace((unsigned char)*end)) end++;
    if (end <= u) return -1;
    la_copy_tok(u, (size_t)(end - u), out->user, sizeof(out->user));
    out->event_type = EDR_EVENT_AUTH_LOGOUT;
    snprintf(out->kind, sizeof(out->kind), "%s", "ssh_end");
    snprintf(out->outcome, sizeof(out->outcome), "%s", "closed");
    snprintf(out->method, sizeof(out->method), "%s", "pam");
    return 0;
  }

  return -1;
}

#endif /* EDR_LINUX_AUTH_PARSE_H */
