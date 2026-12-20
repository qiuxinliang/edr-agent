/**
 * response/ 公共工具 — 取证文件复制、目录创建、TAR 打包、参数拆分、Hook 执行。
 */
#ifndef EDR_RESPONSE_UTILS_H
#define EDR_RESPONSE_UTILS_H

#include <stddef.h>
#include <stdint.h>

#ifdef __cplusplus
extern "C" {
#endif

int response_forensic_copy_paths_enabled(void);
int response_forensic_copy_one_file(const char *src, const char *dst);
/* Bounded copy failures are carried into the command's terminal diagnosis.
 * No path or file content is included in these finite cause codes. */
#define EDR_RESPONSE_COPY_IDENTITY_CHANGED (-22)
#define EDR_RESPONSE_COPY_SOURCE_UNAVAILABLE (-23)
#define EDR_RESPONSE_COPY_DESTINATION_FAILED (-24)
typedef int (*EdrResponseCancelCheck)(void *user);
/* Consume the caller's remaining command budget at I/O checkpoints. OS calls
 * themselves can still block; this is not a hard kernel-I/O deadline. */
int response_forensic_copy_lines(const char *jobdir, const uint8_t *pl, size_t len,
                                 uint32_t *remaining_ms, EdrResponseCancelCheck cancel, void *cancel_user);
void response_sanitize_job_name(const char *src, char *dst, size_t cap);
/* Build the exact request/artifact arguments for an external collector.
 * A nonzero return clears every output; callers must not execute a partially
 * formatted action. */
int response_forensic_build_collector_paths(const char *outdir, char separator,
                                            const char *scope, const char *job,
                                            long long timestamp, const char *artifact_ext,
                                            char *reqpath, size_t reqpath_cap,
                                            char *artifact, size_t artifact_cap,
                                            char *extra_args, size_t extra_args_cap);
/* Bounds/integrity failures must not fall back to another forensic action. */
int response_forensic_external_failure_must_not_fallback(int collector_rc);
/* Only a structured, non-contradictory OS-effect receipt is success. */
int response_isolation_status_verified(const char *json, int expect_isolated);
/* Valid observation includes unknown; it is never a restore completion proof. */
int response_isolation_observation_valid(const char *json);
typedef struct EdrResponseFileSecurity {
  char dacl[8192];
  uint32_t attributes;
  uint32_t mode;
  uint32_t uid;
  uint32_t gid;
} EdrResponseFileSecurity;
int response_file_security_snapshot(const char *path, EdrResponseFileSecurity *out);
int response_file_security_lock(const char *path, int directory);
int response_file_security_restore(const char *path, const EdrResponseFileSecurity *saved);
int response_mkdir_p(const char *path);
/* Reuse the 300s forensic ceiling. Timeout/cancel return existing collector
 * codes; unconfirmed termination keeps the owner's growth reservation. */
#define EDR_RESPONSE_WRITER_UNCONFIRMED (-20)
#define EDR_RESPONSE_BYTE_BUDGET_EXCEEDED (-21)
int response_make_tar_bundle(const char *dir, const char *bundle_path, uint32_t timeout_ms,
                             EdrResponseCancelCheck cancel, void *cancel_user);
#ifdef EDR_RESPONSE_TAR_TESTING
void response_tar_test_set_binary(const char *path);
#endif
/* Private self-exec worker: descendants share its killable process group. */
void response_tar_set_worker_group(void);
int response_split_args(char *buf, char *argv[], size_t argv_cap);
int response_run_hook_no_shell(const char *hook_cmdline);

#ifdef __cplusplus
}
#endif

#endif
