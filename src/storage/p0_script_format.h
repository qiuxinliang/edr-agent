#ifndef EDR_P0_SCRIPT_FORMAT_H
#define EDR_P0_SCRIPT_FORMAT_H

/* A prefix can block a downgrade. It never authorizes a read. */
#define P0_CAS_MAGIC "EDR:P0:CAS:1"
#define P0_CAS_SQL "CAST('" P0_CAS_MAGIC "' AS BLOB)"

/* Process-anchored 4104 originals require the post-only reader. */
#define P0_POST_MAGIC "EDR:P0:4104:1"
#define P0_POST_SQL "CAST('" P0_POST_MAGIC "' AS BLOB)"

/* Content-addressed process-anchored 4104 originals (opt-in pool). */
#define P0_POST_CAS_MAGIC "EDR:P0:41C:1"
#define P0_POST_CAS_SQL "CAST('" P0_POST_CAS_MAGIC "' AS BLOB)"

/* Dropping the target table can leave a retirement trigger on the owner.
 * Such a cache can still list zero references but cannot safely retire rows. */
#define P0_SCRIPT_INVALID_SCHEMA_SQL \
  "SELECT count(*) FROM main.sqlite_master WHERE " \
  "(name COLLATE NOCASE IN ('p0_script_cas','p0_script_post_cas','p0_script_evidence') AND type<>'table') OR " \
  "(name='p0_script_cas_retire' COLLATE NOCASE AND NOT EXISTS(" \
  "SELECT 1 FROM main.sqlite_master WHERE name='p0_script_cas' COLLATE NOCASE)) OR " \
  "(name='p0_script_post_cas_retire' COLLATE NOCASE AND NOT EXISTS(" \
  "SELECT 1 FROM main.sqlite_master WHERE name='p0_script_post_cas' COLLATE NOCASE)) OR " \
  "(name='p0_script_evidence_retire' COLLATE NOCASE AND NOT EXISTS(" \
  "SELECT 1 FROM main.sqlite_master WHERE name='p0_script_evidence' COLLATE NOCASE))"

#endif
