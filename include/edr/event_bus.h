/**
 * 事件总线（§1.2、§2.3）
 * A4.1：定长 **MPMC** 无互斥环表（每槽 `turn` 世代 + 单调 `head`/`tail` 位标；与 LMAX / rigtorp
 * 类 `turn(·)*2` 可发布语义同构）。**多**路 `edr_event_bus_try_push`（ETW/WinDivert/PMFE/…）与
 * 预处理线程的 `try_pop* **并发安全**；不为严格 SPSC 专用。
 */
#ifndef EDR_EVENT_BUS_H
#define EDR_EVENT_BUS_H

#include "types.h"

#include <stdint.h>

typedef struct EdrEventBus EdrEventBus;

/* Numeric EdrEventType keys; bucket 0 includes out-of-range types. Counters
 * measure rejected push attempts, not distinct events or durable loss. */
#define EDR_EVENT_BUS_REJECTION_TYPES (EDR_EVENT_CAPABILITY_AUDIT + 1u)
typedef struct {
  uint64_t ordinary[EDR_EVENT_BUS_REJECTION_TYPES];
  uint64_t p0[EDR_EVENT_BUS_REJECTION_TYPES];
} EdrEventBusRejections;
void edr_event_bus_rejection_snapshot(EdrEventBus *bus, EdrEventBusRejections *out);

EdrEventBus *edr_event_bus_create(uint32_t slot_count);
void edr_event_bus_destroy(EdrEventBus *bus);
#ifdef _WIN32
/* The Windows collector adds eight spill slots for admitted important file
 * writes. The configured capacity and P0 quota still govern ordinary pushes. */
#define EDR_EVENT_BUS_FILE_SPILL_SLOTS 8u
EdrEventBus *edr_event_bus_create_windows_collector(uint32_t configured_slots);
uint32_t edr_event_bus_configured_capacity(const EdrEventBus *bus);
bool edr_event_bus_publish_file(EdrEventBus *bus, const EdrEventSlot *slot, bool *used_spill);
#endif

/**
 * Nonblocking push.  Slots marked `p0_critical` use the logical P0 reserve;
 * ordinary producers cannot consume that reserve.  A false result always
 * means the caller must account for the rejected subject rather than silently
 * treating it as an ordinary sample drop.
 */
bool edr_event_bus_try_push(EdrEventBus *bus, const EdrEventSlot *slot);

/**
 * 弹出一条待处理事件；无事件返回 false。
 */
bool edr_event_bus_try_pop(EdrEventBus *bus, EdrEventSlot *out_slot);

/**
 * 等待总线出现数据或超时。返回 true 表示调用方应再次尝试 pop；
 * false 表示超时。Windows 使用条件变量，由 push 精确唤醒消费者；
 * 其他平台保留有界休眠，避免改变无锁 MPMC 数据路径。
 */
bool edr_event_bus_wait(EdrEventBus *bus, uint32_t timeout_ms);

/** 唤醒等待中的消费者，用于受控停机。 */
void edr_event_bus_wake(EdrEventBus *bus);

/**
 * 批量弹出最多 max_count 条事件，返回实际弹出数量；0 表示当前无事件。
 * 用于减少高频加锁开销（处理顺序与单条 pop 一致）。
 */
uint32_t edr_event_bus_try_pop_many(EdrEventBus *bus, EdrEventSlot *out_slots, uint32_t max_count);

uint32_t edr_event_bus_capacity(const EdrEventBus *bus);
uint32_t edr_event_bus_used_approx(EdrEventBus *bus);

/* Read-only diagnostics and Windows workbench FIFO progress. Windows uses one non-waiting try-lock;
 * POSIX reads existing relaxed atomics and is approximate across fields.
 * False means unavailable (including lock busy), never an empty queue.
 * On false, out is untouched. This does not seal or alter admission. */
typedef struct {
  uint32_t used;
  uint64_t pushed;
  uint64_t dropped;
  uint64_t high_water_hits;
  uint64_t ordinary_rejected;
  uint64_t p0_rejected;
} EdrEventBusSnapshot;
bool edr_event_bus_try_snapshot(EdrEventBus *bus, EdrEventBusSnapshot *out);

uint32_t edr_event_bus_p0_reserved_slots(const EdrEventBus *bus);
uint64_t edr_event_bus_ordinary_reserve_rejected_total(EdrEventBus *bus);
uint64_t edr_event_bus_p0_reserve_rejected_total(EdrEventBus *bus);
uint64_t edr_event_bus_dropped_total(EdrEventBus *bus);
uint64_t edr_event_bus_static_bytes(const EdrEventBus *bus);

/** 成功入队总次数（与 dropped 对读可估算背压下推送尝试分布） */
uint64_t edr_event_bus_pushed_total(EdrEventBus *bus);

/** 占用槽位 ≥ 容量 80% 时的累计命中次数（§2.3 背压观测） */
uint64_t edr_event_bus_high_water_hits(EdrEventBus *bus);

typedef enum {
    EDR_BUS_TYPE_NORMAL = 0,
    EDR_BUS_TYPE_HIGH_PRIORITY = 1,
    EDR_BUS_TYPE_LOW_PRIORITY = 2,
} EdrBusType;

int edr_dual_bus_enabled(void);

EdrEventBus *edr_event_bus_create_dual(uint32_t high_priority_slot_count, uint32_t low_priority_slot_count);

int edr_event_bus_try_push_dual(EdrBusType bus_type, const EdrEventSlot *slot);

bool edr_event_bus_try_pop_high_priority(EdrEventBus *bus, EdrEventSlot *out_slot);

bool edr_event_bus_try_pop_low_priority(EdrEventBus *bus, EdrEventSlot *out_slot);

uint32_t edr_event_bus_used_approx_high_priority(EdrEventBus *bus);

uint32_t edr_event_bus_used_approx_low_priority(EdrEventBus *bus);

uint64_t edr_event_bus_dropped_total_high_priority(EdrEventBus *bus);

uint64_t edr_event_bus_dropped_total_low_priority(EdrEventBus *bus);

#endif
