/* Original auditd records keep the syscall return independent from the destination. */
static void check_audit_network_result(const char *success, int result, unsigned port) {
  char input[768];
  unsigned count = captured_count;
  auparse_state_t *au = auparse_init(AUSOURCE_FEED, NULL);
  assert(au != NULL);
  auparse_add_callback(au, audit_event_ready, NULL, NULL);
  int n = snprintf(input, sizeof(input),
      "type=SYSCALL msg=audit(1700000000.123:701): arch=c000003e syscall=42 "
      "success=%s exit=%d ppid=641 pid=642 exe=\"/usr/bin/test-client\"\n"
      "type=SOCKADDR msg=audit(1700000000.123:701): saddr=0200%04X7F0000010000000000000000\n"
      "type=EOE msg=audit(1700000000.123:701):\n", success, result, port);
  assert(n > 0 && (size_t)n < sizeof(input));
  assert(auparse_feed(au, input, (size_t)n) == 0);
  auparse_flush_feed(au);
  auparse_destroy(au);
  assert(captured_count == count + 1u);
  static EdrBehaviorRecord record;
  edr_behavior_from_slot(&captured, &record);
  assert(record.type == EDR_EVENT_NET_CONNECT && record.pid == 642u);
  assert(!strcmp(record.net_dst, "127.0.0.1") && record.net_dport == port);
  assert(!strcmp(record.syscall_name, "connect") && record.syscall_result_known);
  assert(record.syscall_result == result && record.syscall_success_known);
  assert(record.syscall_success == (result == 0));
}
