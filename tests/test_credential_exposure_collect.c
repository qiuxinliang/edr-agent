#include "edr/credential_exposure_collect.h"

#include <stdio.h>
#include <string.h>

int main(void) {
  /* 1. Unencrypted vs Encrypted RSA & OpenSSH keys */
  const char *rsa_plain =
      "-----BEGIN RSA PRIVATE KEY-----\n"
      "MIIEowIBAAKCAQEA0Z3VS5JJcds3xfn/ygWyF...\n"
      "-----END RSA PRIVATE KEY-----\n";
  if (edr_cred_exposure_classify_ssh_key_header(rsa_plain, strlen(rsa_plain)) != 1) {
    fprintf(stderr, "FAIL rsa_plain should be classified unencrypted\n");
    return 1;
  }

  const char *rsa_enc =
      "-----BEGIN RSA PRIVATE KEY-----\n"
      "Proc-Type: 4,ENCRYPTED\n"
      "DEK-Info: AES-128-CBC,11223344556677889900AABBCCDDEEFF\n";
  if (edr_cred_exposure_classify_ssh_key_header(rsa_enc, strlen(rsa_enc)) != 0) {
    fprintf(stderr, "FAIL rsa_enc should NOT be classified unencrypted\n");
    return 1;
  }

  /* "openssh-key-v1\0" (15B) + \x00\x00\x00\x04 + "none\0" -> base64: b3BlbnNzaC1rZXktdjEAAAAABG5vbmUA */
  const char *openssh_plain =
      "-----BEGIN OPENSSH PRIVATE KEY-----\n"
      "b3BlbnNzaC1rZXktdjEAAAAABG5vbmUA\n"
      "-----END OPENSSH PRIVATE KEY-----\n";
  if (edr_cred_exposure_classify_ssh_key_header(openssh_plain, strlen(openssh_plain)) != 1) {
    fprintf(stderr, "FAIL openssh_plain should be classified unencrypted\n");
    return 1;
  }

  /* "openssh-key-v1\0" (15B) + \x00\x00\x00\x0a + "aes256-ctr\0" -> base64: b3BlbnNzaC1rZXktdjEAAAAACmFlczI1Ni1jdHIA */
  const char *openssh_enc =
      "-----BEGIN OPENSSH PRIVATE KEY-----\n"
      "b3BlbnNzaC1rZXktdjEAAAAACmFlczI1Ni1jdHIA\n"
      "-----END OPENSSH PRIVATE KEY-----\n";
  if (edr_cred_exposure_classify_ssh_key_header(openssh_enc, strlen(openssh_enc)) != 0) {
    fprintf(stderr, "FAIL openssh_enc should NOT be classified unencrypted\n");
    return 1;
  }

  /* 2. Windows LSA / Credential Guard / WDigest flag evaluation & JSON serialization */
  EdrCredExposureSnap snap;
  memset(&snap, 0, sizeof(snap));
  edr_cred_exposure_eval_win_lsa_flags(1u, 1, 0u, 1, 1u, 1, 10, 1, &snap);
  if (!snap.lsass_ppl_known || !snap.lsass_ppl_enabled ||
      !snap.cred_guard_known || snap.cred_guard_enabled ||
      !snap.wdigest_known || !snap.wdigest_cleartext_enabled ||
      !snap.cached_logons_known || snap.cached_logons_count != 10) {
    fprintf(stderr, "FAIL eval win lsa flags\n");
    return 1;
  }

  snap.session_count = 1;
  snprintf(snap.sessions[0].user, sizeof(snap.sessions[0].user), "DomainAdmin");
  snprintf(snap.sessions[0].domain, sizeof(snap.sessions[0].domain), "CORP");
  snprintf(snap.sessions[0].logon_type, sizeof(snap.sessions[0].logon_type), "RemoteInteractive");
  snprintf(snap.sessions[0].auth_package, sizeof(snap.sessions[0].auth_package), "Kerberos");
  snprintf(snap.sessions[0].source, sizeof(snap.sessions[0].source), "lsa");
  snap.sessions[0].is_domain = 1;
  snap.sessions[0].is_privileged = 1;

  FILE *tmp = tmpfile();
  if (!tmp) return 1;
  edr_cred_exposure_write_json(tmp, &snap);
  rewind(tmp);
  char json[4096];
  size_t nr = fread(json, 1u, sizeof(json) - 1u, tmp);
  json[nr] = '\0';
  fclose(tmp);

  if (strstr(json, "\"lsassPplEnabled\":true") == NULL ||
      strstr(json, "\"credentialGuardEnabled\":false") == NULL ||
      strstr(json, "\"wdigestCleartextEnabled\":true") == NULL ||
      strstr(json, "\"cachedLogonsCount\":10") == NULL ||
      strstr(json, "\"DomainAdmin\"") == NULL ||
      strstr(json, "\"indicators\":[]") == NULL) {
    fprintf(stderr, "FAIL json serialization: %s\n", json);
    return 1;
  }

  printf("PASS test_credential_exposure_collect\n");
  return 0;
}
