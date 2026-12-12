/* Fixed generated file events. The cached identities and times never come from a host. */
static EdrEventSlot *pair_input;
static uint64_t pair_start, pair_finished, pair_late;
static atomic_int pair_go;

static DWORD WINAPI pair_produce(LPVOID arg) {
  while (!atomic_load(&pair_go)) SwitchToThread();
  for (unsigned i = 0; i < diag_input_slots; ++i) {
    uint64_t due = pair_start + (uint64_t)i * 7530000000ULL / 6862u;
    uint64_t now;
    while ((now = edr_monotonic_ns()) < due) SwitchToThread();
    if (now - due > pair_late) pair_late = now - due;
    assert(edr_event_bus_try_push((EdrEventBus *)arg, &pair_input[i]));
  }
  pair_finished = edr_monotonic_ns();
  atomic_store(&pair_done, 1);
  return 0;
}

static void pair_inputs(EdrSha256Ctx *offered, uint32_t pid, uint32_t ppid,
                        const char *image, uint64_t key, uint64_t ft, uint64_t birth) {
  const uint64_t alive = birth + 8000000000ULL;
  assert(!edr_pt_cache_put_generation(ppid,0,"lab-parent.exe","","C:\\PublicFixture\\lab-parent.exe",
                                      "",birth-1000000000ULL,key-1,ft-10000000ULL));
  assert(!edr_pt_cache_mark_alive_generation(ppid,key-1,ft-10000000ULL,alive));
  assert(!edr_pt_cache_put_generation(pid,ppid,"diag-child.exe","",image,"lab-parent.exe",birth,key,ft));
  assert(!edr_pt_cache_mark_alive_generation(pid,key,ft,alive));
  ProcessTreeEntry snapshot = {0};
  assert(!edr_pt_cache_snapshot_generation_at(pid,key,birth,&snapshot) && snapshot.ppid==ppid);
  assert(!edr_pt_cache_snapshot_generation_at(pid,key,birth+7530000000ULL,&snapshot) &&
         snapshot.creation_filetime_100ns==ft && !strcmp(snapshot.exe_path,image));
  assert(!edr_pt_cache_snapshot_parent_at(ppid,birth,&snapshot) && snapshot.process_start_key==key-1);
  pair_input = calloc(diag_input_slots, sizeof(*pair_input));
  assert(pair_input);
  for (unsigned i=0; i<diag_input_slots; ++i) {
    EdrEventSlot *slot = &pair_input[i];
    unsigned j = i < 6630 ? i/2 : i-6630;
    slot->type = i < 6630 && !(i%2) ? EDR_EVENT_FILE_CREATE : EDR_EVENT_FILE_WRITE;
    slot->priority = 1;
    slot->timestamp_ns = birth + (uint64_t)i*7530000000ULL/6862ULL;
    int n = snprintf((char *)slot->data, sizeof(slot->data),
      "ETW1\nprov=kfile\npid=%u\nppid=%u\nimg=%s\nprocess_start_key=%llu\n"
      "process_creation_filetime_100ns=%llu\nfile=C:\\Windows\\%s\\sample-%u.dat\nfile_key=%u\n",
      pid,ppid,image,(unsigned long long)key,(unsigned long long)ft,
      j>=233 && j<3282 ? "WinSxS" : "PublicFixture",j,j+1);
    assert(n > 0 && (size_t)n < sizeof(slot->data));
    slot->size = (uint32_t)n;
    EdrBehaviorRecord br = {0};
    edr_behavior_from_slot(slot, &br);
    assert(br.type==slot->type && br.process_start_key==key && br.process_creation_filetime_100ns==ft && br.file_path[0]);
    int pr = edr_behavior_file_activity_priority(&br);
    assert(pr>=0);
    slot->priority = (uint8_t)pr;
    slot->p0_critical = pr==0;
    slot->ransom_sample_process_start_key = br.ransom_sample_process_start_key;
    slot->ransom_content = br.ransom_content;
    slot->ransom_content_sampled = br.ransom_content_sampled;
    edr_sha256_update(offered,(const uint8_t *)slot,sizeof(*slot));
  }
}

extern void pair_commit_dump(void);
static void pair_finish(HANDLE feeder, EdrEventBus *bus, uint64_t elapsed) {
  assert(WaitForSingleObject(feeder, 5000)==WAIT_OBJECT_0 && CloseHandle(feeder));
  assert(edr_event_bus_pushed_total(bus)==diag_input_slots && edr_event_bus_dropped_total(bus)==0);
  assert(pair_start + elapsed >= pair_finished);
  printf("{\"kind\":\"cache_feed\",\"feed_ns\":%llu,\"drain_ns\":%llu,\"max_late_ns\":%llu,"
         "\"subjournal_bytes\":%llu,\"sqlite\":%d}\n",
         (unsigned long long)(pair_finished-pair_start),(unsigned long long)(pair_start+elapsed-pair_finished),
         (unsigned long long)pair_late,(unsigned long long)pair_subjournal,sqlite3_libversion_number());
  pair_commit_dump();
  FILE *f=fopen("sync.ns","wx");
  assert(f && pair_sync_count);
  for (unsigned i=0; i<pair_sync_count; ++i) fprintf(f,"%llu\n",(unsigned long long)pair_sync[i]);
  assert(!fclose(f));
  free(pair_input);
}
