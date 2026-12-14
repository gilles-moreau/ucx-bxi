#ifndef UCP_SCHED_CACHED_H_
#define UCP_SCHED_CACHED_H_

/*
 * Cached UCP collective scheduler (software-only learning/replay phase).
 *
 * A plan is immutable after sealing; an invocation contains all request,
 * buffer, endpoint and execution state. The cache belongs to one UCP worker.
 *
 * This is a proposed API replacement for the supplied ucp_sched.h; associated
 * UCP/UCC call sites must be adapted as documented in the integration notes.
 */
#include <ucp/api/ucp.h>
#include <ucs/datastruct/khash.h>
#include <ucs/datastruct/list.h>
#include <ucs/datastruct/mpool.h>
#include <ucs/type/status.h>

#include <stddef.h>
#include <stdint.h>

typedef struct ucp_request     ucp_request_t;
typedef struct ucp_sched       ucp_sched_t;
typedef struct ucp_sched_plan  ucp_sched_plan_t;
typedef struct ucp_sched_task  ucp_sched_task_t;
typedef struct ucp_sched_cache ucp_sched_cache_t;

#define ucp_sched_hash(_ptr) kh_int64_hash_func((uintptr_t)(_ptr))
KHASH_INIT(ucp_sched_hash, ucp_sched_h, char, 0, ucp_sched_hash,
           kh_int64_hash_equal);

typedef enum {
  UCP_SCHED_TASK_TYPE_SEND,
  UCP_SCHED_TASK_TYPE_RECV
} ucp_sched_task_type_t;

/* Symbolic, invocation-independent operation layout, supplied by UCC.
 * Region IDs and offsets identify address-equivalent regions in the UCC
 * collective, e.g. sendbuf=1 and recvbuf=2; in-place uses the SAME ID.
 * A recv operation writes out; a send reads in. No raw address is cached.
 * peer_slot is a communicator-relative rank/role; tag_slot identifies the
 * schedule's matching role, not the changing runtime UCX tag value.
 */
typedef struct {
  ucp_sched_task_type_t type;
  uint32_t              peer_slot;
  uint32_t              tag_slot;
  size_t                length;
  uint64_t              flags;
} ucp_sched_op_desc_t;

/* Immutable operation in cached DAG. Successors are stored in plan->succ[]
 * with CSR (compressed sparse row) indexing after the first invocation.
 */
typedef struct {
  ucp_sched_op_desc_t desc;
  size_t              indegree;
  size_t              succ_first;
  size_t              succ_count;
} ucp_sched_op_t;

typedef struct {
  uint32_t from;
  uint32_t to;
} ucp_sched_edge_id_t;

struct ucp_sched_plan {
  ucp_sched_key_t      key;
  ucs_list_link_t      cache_link;
  ucs_list_link_t      idle_link;
  ucp_sched_op_t      *ops;
  uint32_t            *succ; /* Sealed, outgoing dependency adjacency */
  ucp_sched_edge_id_t *building_edges; /* Only during first invocation */
  size_t               num_ops, ops_capacity;
  size_t               num_edges, edges_capacity;
  size_t               footprint;  /* Physical retained cache charge in bytes */
  unsigned             references; /* Active invocations, including a builder */
  unsigned             cached;     /* Included in cache size/count limits */
  unsigned             sealed;
};

/* A cache has a bounded number of templates and a bounded byte footprint.
 * Plans currently referenced by an invocation are pinned (not evictable).
 * 'idle' is LRU order, oldest at the head. All mutations require the usual
 * UCP worker serialization; the cache is not independently thread safe.
 */
struct ucp_sched_cache {
  ucp_worker_h    worker;
  ucs_list_link_t plans;
  ucs_list_link_t idle;
  ucs_mpool_t     task_mp;
  size_t          max_entries, max_bytes;
  size_t          entries, bytes;
  size_t          active_invocations;
  unsigned        initialized;
};

enum {
  UCP_SCHED_TASK_FLAG_REGISTERED = UCS_BIT(0),
  UCP_SCHED_TASK_FLAG_READY      = UCS_BIT(1),
  UCP_SCHED_TASK_FLAG_STARTED    = UCS_BIT(2),
  UCP_SCHED_TASK_FLAG_COMPLETED  = UCS_BIT(3),
  UCP_SCHED_TASK_FLAG_FAILED     = UCS_BIT(4)
};

/* Invocation state: NEVER persisted in a plan or in the cache. */
struct ucp_sched_task {
  ucp_sched_t                   *sched;
  ucp_request_t                 *req;
  ucp_ep_h                       ep;
  const void                    *in;
  void                          *out;
  uint32_t                       id;
  unsigned                       flags;
  size_t                         remaining_deps;
  ucs_status_t                   status;
  ucs_list_link_t                elem;
  ucs_list_link_t                ready_elem;
};

/* An invocation binds requests to a cached plan. */
struct ucp_sched {
  ucp_sched_cache_t *cache;
  ucp_sched_plan_t  *plan;
  ucp_worker_h       worker;
  ucp_sched_task_t **tasks_by_id;
  size_t             tasks_capacity;
  size_t             count;
  size_t             completed;
  ucs_list_link_t    tasks;
  ucs_list_link_t    ready;
  int                progress_id;
  unsigned           learning;
  unsigned           committed;
  unsigned           failed;
  unsigned           progressing;
  unsigned           closing;
};

ucs_status_t ucp_sched_worker_init(ucp_worker_h worker);
void         ucp_sched_worker_cleanup(ucp_worker_h worker);

/* Worker lifetime: init once at worker creation, cleanup before worker pools. */
ucs_status_t ucp_sched_cache_init(ucp_worker_h worker, size_t max_entries,
                                  size_t              max_bytes,
                                  ucp_sched_cache_t **cache_p);
ucs_status_t ucp_sched_cache_set_limits(ucp_sched_cache_t *cache,
                                        size_t max_entries, size_t max_bytes);
ucs_status_t ucp_sched_cache_invalidate(ucp_sched_cache_t     *cache,
                                        const ucp_sched_key_t *key);
ucs_status_t ucp_sched_cache_cleanup(ucp_sched_cache_t *cache);

/* Create and bind, then call task_schedule() for each operation. The caller
 * supplies a receive progress function that really posts/progresses its UCP
 * receive; leaving progress=NULL is supported only for SEND (defaults to
 * ucp_request_send). An operation must not be posted before commit() unless
 * the caller provides its own synchronization semantics.
 */
ucs_status_t ucp_sched_task_create(ucp_sched_h sched, ucp_request_t *req,
                                   const ucp_sched_op_desc_t *desc,
                                   const void *in, void *out, ucp_ep_h ep,
                                   ucp_sched_task_progress_func_t progress,
                                   ucp_sched_task_t             **task_p);
ucs_status_t ucp_sched_task_schedule(ucp_sched_task_t *task);
/* Roll back an invocation that has not been committed/started. Detaches
 * requests but does NOT complete or free those requests. */
ucs_status_t ucp_sched_abort(ucp_sched_h sched);

/* Called at actual UCP request completion; MUST precede request free. */
ucs_status_t ucp_sched_task_complete(ucp_sched_task_t *task,
                                     ucs_status_t      status);
unsigned     ucp_sched_progress_cb(void *arg);

/* Snapshot the immutable graph (after commit or on a cache hit). */
ucs_status_t ucp_sched_dump_dot(ucp_sched_h sched, const char *path);

#define ucp_sched_task_create_param(_param, _req, _type, _in, _out, _count,    \
                                    _ep, _failed)                              \
  ({                                                                           \
    ucp_sched_task_t *__task = NULL;                                           \
    size_t            __size;                                                  \
    ucs_status_t      __status;                                                \
    if ((_param)->op_attr_mask & UCP_OP_ATTR_FIELD_SCHED) {                    \
      ucs_assert((_param)->datatype == UCP_DATATYPE_CONTIG);                   \
      __size   = ucp_contig_dt_length((_param)->datatype, _count);             \
      __status = ucp_sched_task_create((_param)->sched, _req, _type, _in,      \
                                       _out, __size, _ep, &(__task));          \
                                                                               \
      if (__status != UCS_OK) {                                                \
        _failed;                                                               \
      }                                                                        \
                                                                               \
      if (_ep != NULL &&                                                       \
          ucp_ep_config_key_has_tag_lane(&ucp_ep_config(_ep)->key)) {          \
        ((ucp_request_param_t *)_param)->op_attr_mask |=                       \
                UCP_OP_ATTR_FLAG_OP_OFFLOAD;                                   \
      }                                                                        \
    }                                                                          \
    __task;                                                                    \
  })
#endif
