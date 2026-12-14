#include "ucp_sched.h"

#include <ucp/core/ucp_ep.h>
#include <ucp/core/ucp_request.h>
#include <ucp/core/ucp_request.inl>
#include <ucp/core/ucp_worker.h>
#include <ucs/datastruct/mpool.inl>
#include <ucs/debug/log.h>

#include <inttypes.h>
#include <limits.h>
#include <stdio.h>
#include <string.h>

#define UCP_SCHED_PROGRESS_BUDGET 32
#define UCP_SCHED_TASK_MP_CHUNK   64

static ucs_mpool_ops_t ucp_sched_task_mpool_ops = {
        .chunk_alloc   = ucs_mpool_chunk_malloc,
        .chunk_release = ucs_mpool_chunk_free,
        .obj_init      = NULL,
        .obj_cleanup   = NULL,
        .obj_str       = NULL};

static int ucp_sched_key_equal(const ucp_sched_key_t *a,
                               const ucp_sched_key_t *b)
{
  return (a->team_cookie == b->team_cookie) &&
         (a->team_epoch == b->team_epoch) && (a->scope_id == b->scope_id) &&
         (a->algorithm_id == b->algorithm_id) &&
         (a->shape_hash == b->shape_hash) && (a->scope == b->scope) &&
         (a->collective_type == b->collective_type);
}

static int ucp_sched_desc_equal(const ucp_sched_op_desc_t *a,
                                const ucp_sched_op_desc_t *b)
{
  return (a->type == b->type) && (a->peer_slot == b->peer_slot) &&
         (a->tag_slot == b->tag_slot) && (a->length == b->length) &&
         (a->flags == b->flags);
}

static void ucp_sched_plan_destroy(ucp_sched_plan_t *plan)
{
  ucs_free(plan->succ);
  ucs_free(plan->building_edges);
  ucs_free(plan->ops);
  ucs_free(plan);
}

static size_t ucp_sched_plan_footprint(const ucp_sched_plan_t *plan)
{
  return sizeof(*plan) + plan->ops_capacity * sizeof(*plan->ops) +
         plan->edges_capacity * sizeof(*plan->building_edges) +
         (plan->sealed ? plan->num_edges * sizeof(*plan->succ) : 0);
}

static ucp_sched_plan_t *ucp_sched_cache_find(ucp_sched_cache_t     *cache,
                                              const ucp_sched_key_t *key)
{
  ucp_sched_plan_t *plan;

  ucs_list_for_each (plan, &cache->plans, cache_link) {
    if (ucp_sched_key_equal(&plan->key, key)) {
      return plan;
    }
  }
  return NULL;
}

static void ucp_sched_cache_evict(ucp_sched_cache_t *cache,
                                  ucp_sched_plan_t  *plan)
{
  ucs_assert(plan->cached && (plan->references == 0));
  ucs_assert(cache->entries > 0);
  ucs_assert(cache->bytes >= plan->footprint);
  ucs_list_del(&plan->idle_link);
  ucs_list_del(&plan->cache_link);
  --cache->entries;
  cache->bytes -= plan->footprint;
  plan->cached  = 0;
  ucp_sched_plan_destroy(plan);
}

/* Return UCS_ERR_BUSY if pinning prevents enforcing smaller limits. */
static ucs_status_t ucp_sched_cache_trim(ucp_sched_cache_t *cache)
{
  ucp_sched_plan_t *victim;

  while (((cache->entries > cache->max_entries) ||
          (cache->bytes > cache->max_bytes)) &&
         !ucs_list_is_empty(&cache->idle)) {
    victim = ucs_list_head(&cache->idle, ucp_sched_plan_t, idle_link);
    ucp_sched_cache_evict(cache, victim);
  }
  return ((cache->entries > cache->max_entries) ||
          (cache->bytes > cache->max_bytes)) ?
                 UCS_ERR_BUSY :
                 UCS_OK;
}

ucs_status_t ucp_sched_cache_init(ucp_worker_h worker, size_t max_entries,
                                  size_t max_bytes, ucp_sched_cache_t **cache_p)
{
  ucs_mpool_params_t params;
  ucs_status_t       status;
  ucp_sched_cache_t *cache;

  cache = ucs_malloc(sizeof(ucp_sched_cache_t), "sched-cache");
  if (cache == NULL) {
    return UCS_ERR_NO_MEMORY;
  }

  memset(cache, 0, sizeof(*cache));
  cache->worker      = worker;
  cache->max_entries = max_entries;
  cache->max_bytes   = max_bytes;
  ucs_list_head_init(&cache->plans);
  ucs_list_head_init(&cache->idle);

  ucs_mpool_params_reset(&params);
  params.elem_size       = sizeof(ucp_sched_task_t);
  params.alignment       = sizeof(void *);
  params.elems_per_chunk = UCP_SCHED_TASK_MP_CHUNK;
  params.grow_factor     = 2.0;
  params.ops             = &ucp_sched_task_mpool_ops;
  params.name            = "ucp_sched_run_tasks";
  status                 = ucs_mpool_init(&params, &cache->task_mp);
  if (status != UCS_OK) {
    ucs_free(cache);
    return status;
  }
  cache->initialized = 1;

  *cache_p = cache;

  return UCS_OK;
}

ucs_status_t ucp_sched_cache_set_limits(ucp_sched_cache_t *cache,
                                        size_t max_entries, size_t max_bytes)
{
  cache->max_entries = max_entries;
  cache->max_bytes   = max_bytes;
  return ucp_sched_cache_trim(cache);
}

ucs_status_t ucp_sched_cache_invalidate(ucp_sched_cache_t     *cache,
                                        const ucp_sched_key_t *key)
{
  ucp_sched_plan_t *plan = ucp_sched_cache_find(cache, key);

  if (plan == NULL) {
    return UCS_OK;
  }
  if (plan->references != 0) {
    return UCS_ERR_BUSY;
  }
  ucp_sched_cache_evict(cache, plan);
  return UCS_OK;
}

ucs_status_t ucp_sched_cache_cleanup(ucp_sched_cache_t *cache)
{
  ucp_sched_plan_t *plan, *tmp;

  if (!cache->initialized) {
    return UCS_OK;
  }
  if (cache->active_invocations != 0) {
    return UCS_ERR_BUSY;
  }
  ucs_list_for_each_safe (plan, tmp, &cache->plans, cache_link) {
    if (plan->references != 0) {
      return UCS_ERR_BUSY;
    }
    ucp_sched_cache_evict(cache, plan);
  }
  ucs_mpool_cleanup(&cache->task_mp, 1);
  cache->initialized = 0;
  return UCS_OK;
}

static ucs_status_t ucp_sched_plan_reserve_ops(ucp_sched_plan_t *plan,
                                               size_t            needed)
{
  ucp_sched_op_t *ops;
  size_t          capacity = plan->ops_capacity ? plan->ops_capacity : 16;

  if (needed <= plan->ops_capacity) {
    return UCS_OK;
  }
  while (capacity < needed) {
    if (capacity > SIZE_MAX / 2) {
      return UCS_ERR_NO_MEMORY;
    }
    capacity *= 2;
  }
  if (capacity > SIZE_MAX / sizeof(*ops)) {
    return UCS_ERR_NO_MEMORY;
  }
  ops = ucs_realloc(plan->ops, capacity * sizeof(*ops), "sched cached ops");
  if (ops == NULL) {
    return UCS_ERR_NO_MEMORY;
  }
  plan->ops          = ops;
  plan->ops_capacity = capacity;
  return UCS_OK;
}

static ucs_status_t ucp_sched_plan_add_edge(ucp_sched_plan_t *plan,
                                            uint32_t from, uint32_t to)
{
  ucp_sched_edge_id_t *edges;
  size_t               capacity;

  if (plan->num_edges == plan->edges_capacity) {
    capacity = plan->edges_capacity ? plan->edges_capacity * 2 : 32;
    if ((capacity < plan->edges_capacity) ||
        (capacity > SIZE_MAX / sizeof(*edges))) {
      return UCS_ERR_NO_MEMORY;
    }
    edges = ucs_realloc(plan->building_edges, capacity * sizeof(*edges),
                        "sched cached edges");
    if (edges == NULL) {
      return UCS_ERR_NO_MEMORY;
    }
    plan->building_edges = edges;
    plan->edges_capacity = capacity;
  }
  plan->building_edges[plan->num_edges].from = from;
  plan->building_edges[plan->num_edges].to   = to;
  ++plan->num_edges;
  ++plan->ops[to].indegree;
  return UCS_OK;
}

/* Seal once, replacing mutable edges with compact immutable CSR adjacency. */
static ucs_status_t ucp_sched_plan_seal(ucp_sched_plan_t *plan)
{
  size_t   *cursor = NULL;
  uint32_t *succ   = NULL;
  size_t    i, offset = 0;

  if (plan->sealed) {
    return UCS_OK;
  }
  if (plan->num_ops > SIZE_MAX / sizeof(*cursor)) {
    return UCS_ERR_NO_MEMORY;
  }
  if (plan->num_edges != 0) {
    succ = ucs_malloc(plan->num_edges * sizeof(*succ), "sched successors");
    if (succ == NULL) {
      return UCS_ERR_NO_MEMORY;
    }
  }
  if (plan->num_ops != 0) {
    cursor = ucs_malloc(plan->num_ops * sizeof(*cursor), "sched csr cursor");
    if (cursor == NULL) {
      ucs_free(succ);
      return UCS_ERR_NO_MEMORY;
    }
  }
  for (i = 0; i < plan->num_ops; ++i) {
    plan->ops[i].succ_first = 0;
    plan->ops[i].succ_count = 0;
  }
  for (i = 0; i < plan->num_edges; ++i) {
    ++plan->ops[plan->building_edges[i].from].succ_count;
  }
  for (i = 0; i < plan->num_ops; ++i) {
    plan->ops[i].succ_first  = offset;
    cursor[i]                = offset;
    offset                  += plan->ops[i].succ_count;
  }
  for (i = 0; i < plan->num_edges; ++i) {
    ucp_sched_edge_id_t *edge  = &plan->building_edges[i];
    succ[cursor[edge->from]++] = edge->to;
  }
  ucs_free(cursor);
  ucs_free(plan->building_edges);
  plan->building_edges = NULL;
  plan->edges_capacity = 0;
  plan->succ           = succ;
  plan->sealed         = 1;
  plan->footprint      = ucp_sched_plan_footprint(plan);
  return UCS_OK;
}

static void ucp_sched_cache_admit(ucp_sched_cache_t *cache,
                                  ucp_sched_plan_t  *plan)
{
  ucp_sched_plan_t *victim;

  /* A parallel first invocation may have cached an identical key already. */
  if (!plan->sealed || plan->cached ||
      (ucp_sched_cache_find(cache, &plan->key) != NULL) ||
      (cache->max_entries == 0) || (plan->footprint > cache->max_bytes)) {
    return;
  }

  while (!ucs_list_is_empty(&cache->idle) &&
         ((cache->entries >= cache->max_entries) ||
          (cache->bytes > cache->max_bytes - plan->footprint))) {
    victim = ucs_list_head(&cache->idle, ucp_sched_plan_t, idle_link);
    ucp_sched_cache_evict(cache, victim);
  }
  if ((cache->entries >= cache->max_entries) ||
      (cache->bytes > cache->max_bytes - plan->footprint)) {
    return; /* All available eviction victims are pinned. */
  }
  ucs_list_add_tail(&cache->plans, &plan->cache_link);
  plan->cached = 1;
  ++cache->entries;
  cache->bytes += plan->footprint;
}

static int ucp_sched_check_overlap(const void *a_buf, size_t a_size,
                                   const void *b_buf, size_t b_size)
{
  uintptr_t a = (uintptr_t)a_buf;
  uintptr_t b = (uintptr_t)b_buf;

  if (!a_buf || !b_buf || !a_size || !b_size) {
    return 0;
  }
  return (a <= b) ? ((b - a) < a_size) : ((a - b) < b_size);
}

/* Preserved from the uploaded scheduler. Only called on a cache MISS. */
static int ucp_sched_depends_on(const ucp_sched_task_t *task,
                                const ucp_sched_task_t *prev)
{
  const ucp_sched_op_desc_t *t = &task->sched->plan->ops[task->id].desc;
  const ucp_sched_op_desc_t *p = &task->sched->plan->ops[prev->id].desc;

  if (t->type == UCP_SCHED_TASK_TYPE_RECV) {
    return ucp_sched_check_overlap(task->out, t->length, prev->in, p->length);
  }
  if (ucp_sched_check_overlap(task->in, t->length, prev->out, p->length) ||
      ucp_sched_check_overlap(task->out, t->length, prev->in, p->length) ||
      ((p->type == UCP_SCHED_TASK_TYPE_RECV) &&
       ucp_sched_check_overlap(task->out, t->length, prev->out, p->length))) {
    return 1;
  }
  if ((t->type == UCP_SCHED_TASK_TYPE_SEND) &&
      (p->type == UCP_SCHED_TASK_TYPE_SEND) && (task->ep == prev->ep) &&
      (task->ep != NULL) &&
      !(ucp_ep_config(task->ep)->key.flags & UCP_EP_CONFIG_KEY_FLAG_SELF)) {
    return 1;
  }
  return 0;
}

static ucs_status_t ucp_sched_send_progress(ucp_sched_task_t *task)
{
  ucp_request_send(task->req);
  return UCS_OK;
}

ucs_status_t ucp_sched_create(ucp_worker_h worker, const ucp_sched_key_t *key,
                              ucp_sched_h *sched_p)
{
  ucp_sched_t       *sched;
  ucp_sched_plan_t  *plan;
  ucp_sched_cache_t *cache = worker->sched.cache;

  if (!cache->initialized || !key || !sched_p) {
    return UCS_ERR_INVALID_PARAM;
  }
  sched = ucs_mpool_get(&worker->sched.mp);
  if (sched == NULL) {
    return UCS_ERR_NO_MEMORY;
  }
  memset(sched, 0, sizeof(*sched));
  sched->cache       = cache;
  sched->worker      = cache->worker;
  sched->progress_id = UCS_CALLBACKQ_ID_NULL;
  ucs_list_head_init(&sched->tasks);
  ucs_list_head_init(&sched->ready);

  plan = ucp_sched_cache_find(cache, key);
  if (plan != NULL) {
    if (plan->references == 0) {
      ucs_list_del(&plan->idle_link);
    }
    ++plan->references;
    sched->learning = 0;
    if (plan->num_ops > SIZE_MAX / sizeof(*sched->tasks_by_id)) {
      --plan->references;
      if (plan->references == 0) {
        ucs_list_add_tail(&cache->idle, &plan->idle_link);
      }
      ucs_mpool_put(sched);
      return UCS_ERR_NO_MEMORY;
    }
    if (plan->num_ops != 0) {
      sched->tasks_by_id =
              ucs_calloc(plan->num_ops, sizeof(*sched->tasks_by_id),
                         "sched invocation task index");
      if (sched->tasks_by_id == NULL) {
        --plan->references;
        if (plan->references == 0) {
          ucs_list_add_tail(&cache->idle, &plan->idle_link);
        }
        ucs_mpool_put(sched);
        return UCS_ERR_NO_MEMORY;
      }
      sched->tasks_capacity = plan->num_ops;
    }
  } else {
    plan = ucs_calloc(1, sizeof(*plan), "sched learning plan");
    if (plan == NULL) {
      ucs_mpool_put(sched);
      return UCS_ERR_NO_MEMORY;
    }
    plan->key        = *key;
    plan->references = 1;
    sched->learning  = 1;
  }
  sched->plan = plan;
  ++cache->active_invocations;
  *sched_p = sched;
  return UCS_OK;
}

static ucs_status_t ucp_sched_reserve_task_slots(ucp_sched_t *sched,
                                                 size_t       needed)
{
  ucp_sched_task_t **new_tasks;
  size_t             new_cap;

  if (needed <= sched->tasks_capacity) {
    return UCS_OK;
  }
  if (!sched->learning) {
    return UCS_ERR_INVALID_PARAM;
  }
  new_cap = sched->tasks_capacity ? sched->tasks_capacity * 2 : 16;
  while (new_cap < needed) {
    if (new_cap > SIZE_MAX / 2) {
      return UCS_ERR_NO_MEMORY;
    }
    new_cap *= 2;
  }
  if (new_cap > SIZE_MAX / sizeof(*new_tasks)) {
    return UCS_ERR_NO_MEMORY;
  }
  new_tasks = ucs_realloc(sched->tasks_by_id, new_cap * sizeof(*new_tasks),
                          "sched task index");
  if (new_tasks == NULL) {
    return UCS_ERR_NO_MEMORY;
  }
  sched->tasks_by_id    = new_tasks;
  sched->tasks_capacity = new_cap;
  return UCS_OK;
}

ucs_status_t ucp_sched_task_create(ucp_sched_h sched, ucp_request_t *req,
                                   const ucp_sched_op_desc_t *desc,
                                   const void *in, void *out, ucp_ep_h ep,
                                   ucp_sched_task_t             **task_p)
{
  ucp_sched_task_t *task;
  ucs_status_t      status;
  size_t            id;

  if (sched->committed || sched->failed || !desc || !req || !task_p ||
      (desc->type > UCP_SCHED_TASK_TYPE_RECV) ||
      ((desc->type == UCP_SCHED_TASK_TYPE_RECV))) {
    return UCS_ERR_INVALID_PARAM;
  }
  id = sched->count;
  if (id >= UINT32_MAX) {
    return UCS_ERR_EXCEEDS_LIMIT;
  }
  if (!sched->learning) {
    if ((id >= sched->plan->num_ops) ||
        !ucp_sched_desc_equal(desc, &sched->plan->ops[id].desc)) {
      sched->failed = 1; /* A mismatched cache key must never replay. */
      return UCS_ERR_INVALID_PARAM;
    }
  }
  status = ucp_sched_reserve_task_slots(sched, id + 1);
  if (status != UCS_OK) {
    return status;
  }
  if (sched->learning) {
    status = ucp_sched_plan_reserve_ops(sched->plan, id + 1);
    if (status != UCS_OK) {
      return status;
    }
  }
  task = ucs_mpool_get_inline(&sched->cache->task_mp);
  if (task == NULL) {
    return UCS_ERR_NO_MEMORY;
  }
  memset(task, 0, sizeof(*task));
  task->sched    = sched;
  task->id       = (uint32_t)id;
  task->req      = req;
  task->ep       = ep;
  task->in       = in;
  task->out      = out;
  task->status   = UCS_INPROGRESS;
  if (sched->learning) {
    ucp_sched_op_t *op = &sched->plan->ops[id];
    memset(op, 0, sizeof(*op));
    op->desc = *desc;
    ++sched->plan->num_ops;
  }
  sched->tasks_by_id[id] = task;
  ++sched->count;
  req->task = task;
  *task_p   = task;
  return UCS_OK;
}

ucs_status_t ucp_sched_task_schedule(ucp_sched_task_t *task)
{
  ucp_sched_t      *sched = task->sched;
  ucp_sched_task_t *prev;
  ucs_status_t      status;

  if (sched->committed || sched->failed ||
      (task->flags & UCP_SCHED_TASK_FLAG_REGISTERED)) {
    return UCS_ERR_INVALID_PARAM;
  }
  if (sched->learning) {
    ucs_list_for_each (prev, &sched->tasks, elem) {
      if (ucp_sched_depends_on(task, prev)) {
        status = ucp_sched_plan_add_edge(sched->plan, prev->id, task->id);
        if (status != UCS_OK) {
          sched->failed = 1; /* Construction is now partial. */
          return status;
        }
      }
    }
  }
  ucs_list_add_tail(&sched->tasks, &task->elem);
  task->flags |= UCP_SCHED_TASK_FLAG_REGISTERED;
  return UCS_OK;
}

static void ucp_sched_make_ready(ucp_sched_t *sched, ucp_sched_task_t *task)
{
  if ((task->remaining_deps != 0) ||
      (task->flags &
       (UCP_SCHED_TASK_FLAG_READY | UCP_SCHED_TASK_FLAG_STARTED |
        UCP_SCHED_TASK_FLAG_COMPLETED | UCP_SCHED_TASK_FLAG_FAILED))) {
    return;
  }
  task->flags |= UCP_SCHED_TASK_FLAG_READY;
  ucs_list_add_tail(&sched->ready, &task->ready_elem);
}

ucs_status_t ucp_sched_commit(ucp_sched_h sched)
{
  ucs_status_t      status;
  ucp_sched_task_t *task;
  size_t            i;

  if (sched->committed || sched->failed ||
      (sched->count != sched->plan->num_ops)) {
    return UCS_ERR_INVALID_PARAM;
  }
  for (i = 0; i < sched->count; ++i) {
    task = sched->tasks_by_id[i];
    if (!(task->flags & UCP_SCHED_TASK_FLAG_REGISTERED)) {
      return UCS_ERR_INVALID_PARAM;
    }
  }
  if (sched->learning) {
    status = ucp_sched_plan_seal(sched->plan);
    if (status != UCS_OK) {
      sched->failed = 1;
      return status;
    }
  }
  for (i = 0; i < sched->count; ++i) {
    task                 = sched->tasks_by_id[i];
    task->remaining_deps = sched->plan->ops[i].indegree;
    ucp_sched_make_ready(sched, task);
  }
  /* The callback is only registered while an invocation is active. */
  if (!ucs_list_is_empty(&sched->ready)) {
    sched->progress_id = ucs_callbackq_add_safe(&sched->worker->uct->progress_q,
                                                ucp_sched_progress_cb, sched);
    if (sched->progress_id == UCS_CALLBACKQ_ID_NULL) {
      sched->failed = 1;
      return UCS_ERR_NO_MEMORY;
    }
  }
  sched->committed = 1;
  return UCS_OK;
}

ucs_status_t ucp_sched_task_complete(ucp_sched_task_t *task,
                                     ucs_status_t      status)
{
  ucp_sched_t    *sched = task->sched;
  ucp_sched_op_t *op    = &sched->plan->ops[task->id];
  size_t          i;

  if (!sched->committed || (task->flags & (UCP_SCHED_TASK_FLAG_COMPLETED |
                                           UCP_SCHED_TASK_FLAG_FAILED))) {
    return UCS_ERR_INVALID_PARAM;
  }
  if (task->flags & UCP_SCHED_TASK_FLAG_READY) {
    ucs_list_del(&task->ready_elem);
    task->flags &= ~UCP_SCHED_TASK_FLAG_READY;
  }
  task->status = status;
  if (status == UCS_OK) {
    task->flags |= UCP_SCHED_TASK_FLAG_COMPLETED;
    if (!sched->failed) {
      for (i = op->succ_first; i < op->succ_first + op->succ_count; ++i) {
        ucp_sched_task_t *child = sched->tasks_by_id[sched->plan->succ[i]];
        ucs_assert(child->remaining_deps != 0);
        --child->remaining_deps;
        ucp_sched_make_ready(sched, child);
      }
    }
  } else {
    task->flags   |= UCP_SCHED_TASK_FLAG_FAILED;
    sched->failed  = 1; /* A failed producer must not release successors. */
  }
  ++sched->completed;
  if (task->req != NULL) {
    task->req->task = NULL;
    task->req       = NULL;
  }
  return UCS_OK;
}

unsigned ucp_sched_progress_cb(void *arg)
{
  ucp_sched_t      *sched = arg;
  ucp_sched_task_t *task;
  ucs_status_t      status;
  unsigned          progressed = 0;

  ucs_assert(!sched->progressing);
  sched->progressing = 1;
  while (!sched->failed && !sched->closing &&
         !ucs_list_is_empty(&sched->ready) &&
         (progressed < UCP_SCHED_PROGRESS_BUDGET)) {
    task = ucs_list_extract_head(&sched->ready, ucp_sched_task_t, ready_elem);
    task->flags &= ~UCP_SCHED_TASK_FLAG_READY;
    task->flags |= UCP_SCHED_TASK_FLAG_STARTED;
    status       = task->progress(task);
    if (status != UCS_OK) {
      /* This is a posting failure, NOT a completed UCP request.
             * Caller must cancel/complete outstanding requests before fini.
             */
      sched->failed = 1;
      ucs_error("SCHED: task start failed: %s", ucs_status_string(status));
      break;
    }
    ++progressed;
  }
  sched->progressing = 0;
  if (sched->closing) {
    /* The caller has already checked that no request is live. */
    ucp_sched_fini(sched);
  }
  return progressed;
}

static void ucp_sched_destroy_invocation(ucp_sched_t *sched)
{
  ucp_sched_task_t  *task;
  ucp_sched_plan_t  *plan  = sched->plan;
  ucp_sched_cache_t *cache = sched->cache;

  if (sched->progress_id != UCS_CALLBACKQ_ID_NULL) {
    ucs_callbackq_remove_safe(&sched->worker->uct->progress_q,
                              sched->progress_id);
    sched->progress_id = UCS_CALLBACKQ_ID_NULL;
  }
  /* Admit after successful learning, never after failed/canceled execution. */
  if (sched->learning && sched->committed && !sched->failed &&
      (sched->completed == sched->count)) {
    ucp_sched_cache_admit(cache, plan);
  }
  /* Return each task exactly once; a checked-in mpool object is no longer
     * safe to inspect (it may already be reused as a freelist link).
     */
  for (size_t i = 0; i < sched->count; ++i) {
    task = sched->tasks_by_id[i];
    if (task->flags & UCP_SCHED_TASK_FLAG_READY) {
      ucs_list_del(&task->ready_elem);
    }
    if (task->flags & UCP_SCHED_TASK_FLAG_REGISTERED) {
      ucs_list_del(&task->elem);
    }
    ucs_mpool_put_inline(task);
  }
  ucs_free(sched->tasks_by_id);
  ucs_assert(plan->references != 0);
  --plan->references;
  if (plan->references == 0) {
    if (plan->cached) {
      ucs_list_add_tail(&cache->idle, &plan->idle_link);
    } else {
      ucp_sched_plan_destroy(plan);
    }
  }
  --cache->active_invocations;
  (void)ucp_sched_cache_trim(cache);
  ucs_mpool_put(sched);
}

ucs_status_t ucp_sched_abort(ucp_sched_h sched)
{
  size_t i;

  /* Safe only before UCP operations have been submitted. After commit,
     * cancel active UCP requests and let their completion hooks detach them.
     */
  if (sched->committed || sched->progressing) {
    return UCS_ERR_BUSY;
  }
  sched->failed = 1;
  for (i = 0; i < sched->count; ++i) {
    ucp_sched_task_t *task = sched->tasks_by_id[i];
    if (task->req != NULL) {
      task->req->task = NULL;
      task->req       = NULL;
    }
  }
  ucp_sched_destroy_invocation(sched);
  return UCS_OK;
}

void ucp_sched_fini(ucp_sched_h sched)
{
  size_t i;

  if (sched->progressing) {
    sched->closing = 1;
    return;
  }
  for (i = 0; i < sched->count; ++i) {
    if (sched->tasks_by_id[i]->req != NULL) {
      ucs_error("SCHED: cannot destroy with live request (task %zu)", i);
      return;
    }
  }
  ucp_sched_destroy_invocation(sched);
}

static ucs_mpool_ops_t ucp_sched_mpool_ops = {
        .chunk_alloc   = ucs_mpool_chunk_malloc,
        .chunk_release = ucs_mpool_chunk_free,
        .obj_init      = NULL,
        .obj_cleanup   = NULL,
        .obj_str       = NULL};

ucs_status_t ucp_sched_worker_init(ucp_worker_h worker)
{
  ucs_status_t       status;
  ucs_mpool_params_t mp_params;

  kh_init_inplace(ucp_sched_hash, &worker->sched.hash);

  ucs_mpool_params_reset(&mp_params);
  mp_params.max_chunk_size  = 1024 * 1024;
  mp_params.elems_per_chunk = 128;
  mp_params.elem_size       = sizeof(ucp_sched_t);
  mp_params.max_elems       = 128;
  mp_params.alignment       = UCS_SYS_CACHE_LINE_SIZE;
  mp_params.ops             = &ucp_sched_mpool_ops;
  mp_params.name            = "sched-mp";
  mp_params.grow_factor     = 1;

  status = ucs_mpool_init(&mp_params, &worker->sched.mp);
  if (status != UCS_OK) {
    goto err;
  }

  status = ucp_sched_cache_init(worker, 64, 16 * 1024 * 1024,
                                &worker->sched.cache);
  if (status != UCS_OK) {
    goto err_release_mp;
  }

  return status;
err_release_mp:
  ucs_mpool_cleanup(&worker->sched.mp, 0);
err:
  return status;
}

void ucp_sched_worker_cleanup(ucp_worker_h worker)
{
  ucs_mpool_cleanup(&worker->sched.mp, 0);

  kh_destroy_inplace(ucp_sched_hash, &worker->sched.hash);

  ucp_sched_cache_cleanup(worker->sched.cache);
}

ucs_status_t ucp_sched_dump_dot(ucp_sched_h sched, const char *path)
{
  FILE             *f;
  size_t            i, j;
  ucp_sched_plan_t *p = sched->plan;

  f = fopen(path, "w");
  if (f == NULL) {
    return UCS_ERR_IO_ERROR;
  }
  fprintf(f, "digraph schedule {\n  rankdir=LR;\n  node [shape=box];\n");
  for (i = 0; i < p->num_ops; ++i) {
    fprintf(f,
            "  n%zu [label=\"#%zu %s\\n%zu bytes, peer=%u\\n",
            i, i,
            p->ops[i].desc.type == UCP_SCHED_TASK_TYPE_SEND ? "send" : "recv",
            p->ops[i].desc.length, p->ops[i].desc.peer_slot,
  }
  if (p->sealed) {
    for (i = 0; i < p->num_ops; ++i) {
      for (j = p->ops[i].succ_first;
           j < p->ops[i].succ_first + p->ops[i].succ_count; ++j) {
        fprintf(f, "  n%zu -> n%u;\n", i, p->succ[j]);
      }
    }
  } else {
    for (i = 0; i < p->num_edges; ++i) {
      fprintf(f, "  n%u -> n%u;\n", p->building_edges[i].from,
              p->building_edges[i].to);
    }
  }
  fprintf(f, "}\n");
  if (fclose(f) != 0) {
    return UCS_ERR_IO_ERROR;
  }
  return UCS_OK;
}
