#ifndef EDR_LINUX_FILE_WRITE_SHARED_H
#define EDR_LINUX_FILE_WRITE_SHARED_H
#include <linux/types.h>
#define EDR_WRITER_SCOPES_MAX 32
#define EDR_WRITER_PATH_MAX 256
struct event {
  __u64 start_ns, task_start_ns, event_ns, inode, dev;
  __s64 bytes;
  __u32 pid, tid, operation, path_len, exe_len;
  char path[256], exe[64];
};
/* All reference identities must originate from anchored /proc/1, not self. */
struct control {
  __u32 ready, scope_count, sequence_offset, check_only;
  __u64 rename_addr, mount_addr, root_dev, root_ino;
  __u32 ns_inum, mnt_id;
};
struct scope {
  __u32 length;
  char path[256];
};
enum writer_stat {
  EMITTED,
  PENDING_FAILED,
  RING_FAILED,
  CALL_FAILED,
  UNPAIRED_SUCCESS,
  GUARD_DROP,
  PATH_DROP,
  MOUNT_COVERED,
  UNCLASSIFIED,
  ROOT_QUERY_LIMIT,
  ROOT_QUERY_FAILED,
  ROOT_COVERED,
  STAT_COUNT
};
/* stats ARRAY keys writer_stat => __u64, all atomic cumulative.
 * External dropped: PENDING_FAILED+RING_FAILED+CALL_FAILED+
 * UNPAIRED_SUCCESS+GUARD_DROP+PATH_DROP+MOUNT_COVERED.
 * UNCLASSIFIED means successful regular-file write rejected before scope
 * could be proven; surface uncertainty/degraded, do not invent zero/healthy.
 * Do not include ordinary proven out-of-scope/socket/pipe in dropped.
 */
#endif
