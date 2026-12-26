#include "../src/collector/linux_auth_parse.h"

#include <stdio.h>
#include <string.h>

int main(void) {
  EdrLinuxAuthParsed out;

  /* 1. auditd USER_AUTH failed */
  const char *a_fail =
      "type=USER_AUTH msg=audit(1730000000.123:45): pid=1234 uid=0 auid=4294967295 ses=4294967295 "
      "msg='op=PAM:authentication grantors=? acct=\"opsadmin\" exe=\"/usr/sbin/sshd\" "
      "hostname=? addr=10.8.9.10 terminal=ssh res=failed'";
  if (edr_linux_parse_audit_auth_line(a_fail, &out) != 0 ||
      out.event_type != EDR_EVENT_AUTH_FAILED ||
      strcmp(out.user, "opsadmin") != 0 ||
      strcmp(out.src_ip, "10.8.9.10") != 0 ||
      strcmp(out.outcome, "failed") != 0) {
    fprintf(stderr, "FAIL audit failed\n");
    return 1;
  }

  /* 2. auditd USER_AUTH success suppressed in favor of USER_LOGIN */
  const char *a_auth_ok =
      "type=USER_AUTH msg=audit(1730000000.123:46): acct=\"alice\" addr=10.1.2.3 res=success";
  if (edr_linux_parse_audit_auth_line(a_auth_ok, &out) == 0) {
    fprintf(stderr, "FAIL audit auth ok should be suppressed\n");
    return 1;
  }

  /* 3. auditd USER_LOGIN success */
  const char *a_login =
      "type=USER_LOGIN msg=audit(1730000001.000:47): pid=1235 uid=0 auid=1001 ses=9 "
      "msg='op=login id=1001 exe=\"/usr/sbin/sshd\" acct=\"alice\" addr=10.1.2.3 res=success'";
  if (edr_linux_parse_audit_auth_line(a_login, &out) != 0 ||
      out.event_type != EDR_EVENT_AUTH_LOGIN ||
      strcmp(out.user, "alice") != 0 ||
      strcmp(out.src_ip, "10.1.2.3") != 0 ||
      strcmp(out.session, "9") != 0) {
    fprintf(stderr, "FAIL audit login\n");
    return 1;
  }

  /* 4. auditd USER_END logout */
  const char *a_end =
      "type=USER_END msg=audit(1730000100.000:55): auid=1001 ses=9 acct=\"alice\" addr=10.1.2.3 res=success";
  if (edr_linux_parse_audit_auth_line(a_end, &out) != 0 ||
      out.event_type != EDR_EVENT_AUTH_LOGOUT ||
      strcmp(out.kind, "ssh_end") != 0) {
    fprintf(stderr, "FAIL audit logout\n");
    return 1;
  }

  /* 5. sshd Failed password for invalid user */
  const char *s_fail =
      "Dec  9 10:15:02 web01 sshd[4412]: Failed password for invalid user deploy from 192.168.50.99 port 51234 ssh2";
  if (edr_linux_parse_sshd_log_line(s_fail, &out) != 0 ||
      out.event_type != EDR_EVENT_AUTH_FAILED ||
      strcmp(out.user, "deploy") != 0 ||
      strcmp(out.src_ip, "192.168.50.99") != 0) {
    fprintf(stderr, "FAIL sshd failed password\n");
    return 1;
  }

  /* 6. sshd Accepted publickey */
  const char *s_ok =
      "Dec  9 10:16:12 db01 sshd[4490]: Accepted publickey for root from 10.0.10.5 port 40210 ssh2";
  if (edr_linux_parse_sshd_log_line(s_ok, &out) != 0 ||
      out.event_type != EDR_EVENT_AUTH_LOGIN ||
      strcmp(out.user, "root") != 0 ||
      strcmp(out.src_ip, "10.0.10.5") != 0 ||
      strcmp(out.method, "publickey") != 0) {
    fprintf(stderr, "FAIL sshd accepted publickey\n");
    return 1;
  }

  /* 7. sshd session closed */
  const char *s_close =
      "Dec  9 10:20:01 db01 sshd[4490]: pam_unix(sshd:session): session closed for user root";
  if (edr_linux_parse_sshd_log_line(s_close, &out) != 0 ||
      out.event_type != EDR_EVENT_AUTH_LOGOUT ||
      strcmp(out.user, "root") != 0) {
    fprintf(stderr, "FAIL sshd session closed\n");
    return 1;
  }

  /* 8. OpenSSH 9.8+ sshd-session Invalid user standalone failure */
  const char *s_invalid =
      "Dec 26 13:10:00 kf-res02 sshd-session[8821]: Invalid user testuser from 10.9.8.7 port 52222";
  if (edr_linux_parse_sshd_log_line(s_invalid, &out) != 0 ||
      out.event_type != EDR_EVENT_AUTH_FAILED ||
      strcmp(out.user, "testuser") != 0 ||
      strcmp(out.src_ip, "10.9.8.7") != 0 ||
      strcmp(out.method, "invalid_user") != 0 ||
      strcmp(out.exe, "/usr/libexec/openssh/sshd-session") != 0) {
    fprintf(stderr, "FAIL sshd-session invalid user\n");
    return 1;
  }

  printf("PASS test_linux_auth_parse\n");
  return 0;
}
