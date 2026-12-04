/* The row and owner have already passed the usual identity/integrity checks.
 * Lookup is an exact stable tuple, so a recycled PID, adjacent key or two
 * writes of the same rendered value cannot lend this row their content. */
static int registry_content_window_row(const AlertWindowRead *read, sqlite3 *db, cJSON *row,
                                       int64_t cutoff) {
  const EdrAlertWindowQuery *q = read->query;
  const cJSON *metadata = cJSON_GetObjectItemCaseSensitive(row, EDR_REGISTRY_TRANSITION_KIND);
  uint64_t audit_id = edr_registry_transition_order_number(metadata, "record_id");
  uint64_t timestamp = edr_registry_transition_order_number(row, "event_time_ns");
  uint8_t plain[sizeof(((RegistryContentSample *)0)->body)] = {0};
  int bytes = 0;
  if (db && audit_id && timestamp >= (uint64_t)cutoff) {
    uint8_t identity[EDR_SHA256_DIGEST_LEN];
    registry_content_identity(identity, q->tenant_id, q->endpoint_id, q->pid, q->process_start_key,
        q->process_creation_filetime_100ns, (int64_t)timestamp, audit_id,
        parent_context_text(row, "registry_key"), parent_context_text(row, "registry_value"),
        parent_context_text(row, "registry_op"));
    bytes = registry_content_get(db, identity, (int64_t)timestamp, plain, sizeof(plain));
    if (bytes < 0) return EDR_PARENT_CONTEXT_ERROR_INTEGRITY;
  }
  int result = EDR_PARENT_CONTEXT_ERROR_STORAGE;
  cJSON *content = cJSON_AddObjectToObject(row, "registry_content");
  if (!content || !cJSON_AddStringToObject(content, "representation", "security_4657_audit_utf8"))
    goto done;
  unsigned offset = 4u;
  const char *const sides[] = {"before", "after"};
  const char *const fields[] = {"before_text", "after_text"};
  for (unsigned i = 0u; i < 2u; ++i) {
    const unsigned length = (unsigned)plain[2u * i] | ((unsigned)plain[2u * i + 1u] << 8);
    if (!bytes || length == REGISTRY_CONTENT_MISSING) {
      if (!cJSON_AddNullToObject(content, fields[i])) goto done;
      continue;
    }
    EdrRegistryTransitionSide side;
    if (length > EDR_REG_CAPTURE_TEXT_MAX || offset + length > (unsigned)bytes ||
        !edr_registry_transition_side_read(cJSON_GetObjectItemCaseSensitive(metadata, sides[i]), &side) ||
        !edr_registry_text_complete(side.status) ||
        side.captured_text_bytes != length || side.source_text_bytes != length ||
        !edr_utf8_text_valid((const char *)plain + offset, length) ||
        memchr(plain + offset, '\r', length) || memchr(plain + offset, '\n', length)) {
      result = EDR_PARENT_CONTEXT_ERROR_INTEGRITY;
      goto done;
    }
    char text[EDR_REG_CAPTURE_TEXT_MAX + 1u];
    memcpy(text, plain + offset, length);
    text[length] = 0;
    const int added = cJSON_AddStringToObject(content, fields[i], text) != NULL;
    memset(text, 0, sizeof(text));
    if (!added) goto done;
    offset += length;
  }
  result = bytes && offset != (unsigned)bytes ? EDR_PARENT_CONTEXT_ERROR_INTEGRITY : 0;
done:
  memset(plain, 0, sizeof(plain));
  return result;
}

static int registry_content_window(AlertWindowRead *read, cJSON *root) {
  cJSON *scope = cJSON_GetObjectItemCaseSensitive(root, "scope");
  if (!cJSON_SetValuestring(cJSON_GetObjectItemCaseSensitive(root, "schema"), EDR_REGISTRY_CONTENT_SCHEMA) ||
      !cJSON_SetValuestring(cJSON_GetObjectItemCaseSensitive(scope, "kind"), EDR_REGISTRY_CONTENT_KIND) ||
      !cJSON_AddStringToObject(scope, "registry_key", read->registry_content_key))
    return EDR_PARENT_CONTEXT_ERROR_STORAGE;
  if (!read->rows->child) return 0;
  sqlite3 *db = NULL;
  int rc = 0;
  const uint64_t bytes = path_size_bytes(s_registry_content.path);
  if (bytes > REGISTRY_CONTENT_MAX_DB) return EDR_PARENT_CONTEXT_ERROR_INTEGRITY;
  if (bytes && (!registry_content_open_db(&db, 0) || sqlite3_exec(db, "BEGIN", NULL, NULL, NULL) != SQLITE_OK))
    rc = EDR_PARENT_CONTEXT_ERROR_STORAGE;
  const int64_t now = now_unix_ns();
  if (now <= REGISTRY_CONTENT_TTL_NS) rc = EDR_PARENT_CONTEXT_ERROR_STORAGE;
  const int64_t cutoff = now - REGISTRY_CONTENT_TTL_NS;
  for (cJSON *row = read->rows->child; !rc && row; row = row->next)
    rc = registry_content_window_row(read, db, row, cutoff);
  if (db) sqlite3_close(db);
  return rc;
}
