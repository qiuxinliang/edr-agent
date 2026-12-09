#ifndef EDR_CREDENTIAL_EXPOSURE_COLLECT_H
#define EDR_CREDENTIAL_EXPOSURE_COLLECT_H

#include <stddef.h>
#include <stdint.h>
#include <stdio.h>

#ifdef __cplusplus
extern "C" {
#endif

#define EDR_CRED_MAX_SESSIONS 64u
#define EDR_CRED_MAX_INDICATORS 32u

typedef struct {
  char user[96];
  char domain[96];
  char logon_type[32];   /* Interactive | RemoteInteractive | Network | Batch | SSH | Console */
  char auth_package[32]; /* Kerberos | Negotiate | NTLM | PAM | SSH */
  char source[16];       /* lsa | utmp */
  int is_domain;
  int is_privileged;
} EdrCredActiveSession;

typedef struct {
  char kind[32];  /* ssh_unencrypted_key | ssh_agent_socket | krb5_ccache | cloud_cred_file */
  char path[256]; /* file or socket path (never contents) */
  char owner[64];
  char risk[16];  /* high | medium */
} EdrCredExposureIndicator;

typedef struct {
  int lsass_ppl_known;
  int lsass_ppl_enabled;
  int cred_guard_known;
  int cred_guard_enabled;
  int wdigest_known;
  int wdigest_cleartext_enabled;
  int cached_logons_known;
  int cached_logons_count;

  size_t session_count;
  EdrCredActiveSession sessions[EDR_CRED_MAX_SESSIONS];

  size_t indicator_count;
  EdrCredExposureIndicator indicators[EDR_CRED_MAX_INDICATORS];
} EdrCredExposureSnap;

void edr_cred_exposure_snap_collect(EdrCredExposureSnap *out);
void edr_cred_exposure_write_json(FILE *f, const EdrCredExposureSnap *s);

/* Pure testable helpers */
int edr_cred_exposure_classify_ssh_key_header(const char *header_buf, size_t len);
void edr_cred_exposure_eval_win_lsa_flags(
    uint32_t run_as_ppl, int ppl_ok,
    uint32_t lsa_cfg_flags, int cg_ok,
    uint32_t wdigest_use_logon, int wd_ok,
    int cached_logons, int cached_ok,
    EdrCredExposureSnap *out);

#ifdef __cplusplus
}
#endif

#endif /* EDR_CREDENTIAL_EXPOSURE_COLLECT_H */
