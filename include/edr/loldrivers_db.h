#ifndef EDR_LOLDRIVERS_DB_H
#define EDR_LOLDRIVERS_DB_H

#include <stddef.h>

/* Load or refresh vulnerable driver hashes, names, and signers from a
 * loldrivers_v1.json file. Returns 0 on success, -1 on error (preserving
 * the previously loaded entries and built-in baseline). */
int edr_loldrivers_load_file(const char *path);

/* Match a driver event against the LOLDrivers baseline + optional loaded JSON.
 * Order: SHA-256 (provided or hashed from disk when <= 16MB), filename basename,
 * then abused vulnerable signer substring.
 * Returns 1 on match and writes "sha256", "name", or "signer" into basis_out. */
int edr_loldrivers_match_record(const char *sha256, const char *file_path,
                                const char *signer, char *basis_out,
                                size_t basis_cap);

/* Substring match against known vulnerable driver filenames (for full cmdlines
 * or event snippets that contain additional arguments after the .sys path). */
int edr_loldrivers_match_text(const char *text, char *basis_out, size_t basis_cap);

#endif
