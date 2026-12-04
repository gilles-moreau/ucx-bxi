#include "ucp_sched.h"

#include <ucp/core/ucp_request.inl>
#include <ucp/dt/datatype_iter.inl>
#include <ucp/tag/tag_match.inl>
#include <ucs/datastruct/mpool.inl>

#include <ucp/core/ucp_worker.h>
#include <ucs/datastruct/khash.h>

#define UCP_SCHED_INITIAL_TASKS   32
#define UCP_SCHED_INITIAL_EDGES   128
#define UCP_SCHED_INITIAL_UNPACK  32
#define UCP_SCHED_MAX_DEPS        16
#define UCP_SCHED_PROGRESS_BUDGET 32

static const char *ucp_sched_type_to_str[UCP_SCHED_TASK_TYPE_LAST] = {
        [UCP_SCHED_TASK_TYPE_SEND] = "send",
        [UCP_SCHED_TASK_TYPE_RECV] = "recv"};

static ucs_mpool_ops_t ucp_sched_mpool_ops = {
        .chunk_alloc   = ucs_mpool_chunk_malloc,
        .chunk_release = ucs_mpool_chunk_free,
        .obj_init      = NULL,
        .obj_cleanup   = NULL,
        .obj_str       = NULL};

static ucp_sched_task_ops_t recv_ops;

static ucs_status_t ucp_sched_mpool_init(ucs_mpool_t *mp, size_t elem_size,
                                         unsigned    initial_size,
                                         const char *name)
{
  ucs_mpool_params_t params;

  ucs_mpool_params_reset(&params);
  params.elem_size       = elem_size;
  params.alignment       = sizeof(void *);
  params.elems_per_chunk = initial_size;
  params.grow_factor     = 2.0;
  params.ops             = &ucp_sched_mpool_ops;
  params.name            = name;
  return ucs_mpool_init(&params, mp);
}

static ucs_status_t ucp_sched_task_alloc(ucp_sched_h        sched,
                                         ucp_sched_task_t **task_p)
{
  ucs_status_t      status = UCS_OK;
  ucp_sched_task_t *task;

  task = ucs_mpool_get_inline(&sched->task_mp);
  if (task == NULL) {
    status = UCS_ERR_NO_MEMORY;
    goto err;
  }

  ++sched->count;

  *task_p = task;
err:
  return status;
}

/* Used only before publishing the task in the schedule. */
static void ucp_sched_task_unalloc(ucp_sched_h sched, ucp_sched_task_t *task)
{
  ucs_assert(sched->count != 0);
  --sched->count;
  ucs_mpool_put_inline(task);
}

static ucp_sched_edge_t *ucp_sched_edge_alloc(ucp_sched_h sched)
{
  return ucs_mpool_get_inline(&sched->edge_mp);
}

static void ucp_sched_edge_del(ucp_sched_h sched, ucp_sched_edge_t *edge)
{
  ucs_list_del(&edge->from_link);
  ucs_list_del(&edge->to_link);

  ucs_assert(edge->to->num_deps != 0);
  --edge->to->num_deps;
  if (!(edge->from->flags & UCP_SCHED_TASK_FLAG_COMPLETED)) {
    ucs_assert(edge->to->remaining_deps != 0);
    --edge->to->remaining_deps;
  }

  ucs_mpool_put_inline(edge);
}

static void ucp_sched_remove_incoming(ucp_sched_h sched, ucp_sched_task_t *task)
{
  ucp_sched_edge_t *edge, *tmp;

  ucs_list_for_each_safe (edge, tmp, &task->predecessors, to_link) {
    ucp_sched_edge_del(sched, edge);
  }
}

static ucs_status_t ucp_sched_edge_add(ucp_sched_h       sched,
                                       ucp_sched_task_t *from,
                                       ucp_sched_task_t *to)
{
  ucp_sched_edge_t *edge = ucp_sched_edge_alloc(sched);

  if (edge == NULL) {
    return UCS_ERR_NO_MEMORY;
  }

  edge->from = from;
  edge->to   = to;
  ucs_list_add_tail(&from->successors, &edge->from_link);
  ucs_list_add_tail(&to->predecessors, &edge->to_link);
  ++to->num_deps;

  if (!(from->flags & UCP_SCHED_TASK_FLAG_COMPLETED)) {
    ++to->remaining_deps;
  }

  return UCS_OK;
}

static ucs_status_t ucp_sched_task_send_progress(ucp_sched_task_t *task)
{
  ucp_request_send(task->req);
  return UCS_OK;
}

static ucp_sched_task_ops_t send_ops = {.progress =
                                                ucp_sched_task_send_progress};

static ucs_status_t ucp_sched_task_recv_progress(ucp_sched_task_t *task)
{
  ucs_status_t        status = UCS_OK;
  ucp_request_t      *req    = task->req;
  ucp_sched_unpack_t *unpack;

  while (!ucs_list_is_empty(&task->unpacks)) {
    unpack = ucs_list_extract_head(&task->unpacks, ucp_sched_unpack_t, elem);

    status = ucp_datatype_iter_unpack(&req->recv.dt_iter, task->sched->worker,
                                      unpack->rdesc->length, unpack->offset,
                                      unpack->rdesc + 1);

    ucs_debug("src[0]=%d, src[1]=%d, src[2]=%d",
              ((uint32_t *)req->recv.dt_iter.type.contig.buffer)[0],
              ((uint32_t *)req->recv.dt_iter.type.contig.buffer)[1],
              ((uint32_t *)req->recv.dt_iter.type.contig.buffer)[2]);

    if (unpack->last || (status != UCS_OK)) {
      ucp_datatype_iter_cleanup(&req->recv.dt_iter, 0, UCP_DT_MASK_ALL);

      req->flags &= ~UCP_REQUEST_FLAG_SCHED_COMPLETION;
      ucp_request_complete_tag_recv(req, status);
    }

    ucp_recv_desc_release(unpack->rdesc);
  }

  if (task->rndv) {
    ucp_request_send(req);
  }

  return status;
}

void ucp_sched_task_swap_req(ucp_sched_task_t *task, ucp_request_t *old,
                             ucp_request_t *new)
{
  task->req = new;
  new->task = task;
}

void ucp_sched_task_rndv_add(ucp_sched_task_t *task)
{
  task->rndv = 1;
}

//TODO: implementation of offloaded unpack:
//      copy to late buffer provided by tag_recv_zcopy + trigger manually the 
//      already offloaded get. But is it necessary?
//      For now, leave it non offloaded.
ucs_status_t ucp_sched_task_unpack_add(ucp_sched_task_t *task, const void *data,
                                       size_t length, size_t offset, int dereg,
                                       int last)
{
  ucs_status_t        status = UCS_OK;
  ucp_worker_t       *worker = task->sched->worker;
  ucp_sched_unpack_t *unpack;

  unpack = ucs_mpool_get_inline(&task->sched->unpack_mp);
  if (unpack == NULL) {
    return UCS_ERR_NO_MEMORY;
  }

  status = ucp_recv_desc_init(worker, (void *)data, length, 0, 0, 0, 0, 0, 1,
                              "sched-desc", &unpack->rdesc);
  if (status != UCS_OK) {
    return status;
  }

  ucs_debug("src[0]=%d, src[1]=%d, src[2]=%d", ((uint32_t *)data)[0],
            ((uint32_t *)data)[1], ((uint32_t *)data)[2]);

  unpack->last   = last;
  unpack->offset = offset;
  unpack->dereg  = dereg;

  ucs_list_add_tail(&task->unpacks, &unpack->elem);

  /* Scheduler takes ownership of request completion */
  task->req->flags |= UCP_REQUEST_FLAG_SCHED_COMPLETION;

  return status;
}

static ucp_sched_task_ops_t recv_ops = {.progress =
                                                ucp_sched_task_recv_progress};

ucs_status_t ucp_sched_task_create(ucp_sched_t *sched, ucp_request_t *req,
                                   ucp_sched_task_type_t type, void *in,
                                   void *out, size_t size, ucp_ep_h ep,
                                   ucp_sched_task_t **task_p)
{
  ucs_status_t      status;
  ucp_sched_task_t *task;

  status = ucp_sched_task_alloc(sched, &task);
  if (status != UCS_OK) {
    return status;
  }

  task->sched          = sched;
  task->num_deps       = 0;
  task->remaining_deps = 0;
  ucs_list_head_init(&task->predecessors);
  ucs_list_head_init(&task->successors);

  task->req_status = UCS_INPROGRESS;
  task->flags      = 0;
  task->type       = type;
  task->in         = in;
  task->out        = out;
  task->size       = size;
  task->ep         = ep;
  task->req        = req;
  task->rndv       = 0;
  ucs_list_head_init(&task->unpacks);

  switch (type) {
  case UCP_SCHED_TASK_TYPE_RECV:
    task->ops = recv_ops;
    break;
  case UCP_SCHED_TASK_TYPE_SEND:
    task->ops = send_ops;
    break;
  case UCP_SCHED_TASK_TYPE_LAST:
    break;
  }

  *task_p = task;

  return status;
}

static UCS_F_ALWAYS_INLINE int ucp_sched_check_overlap(const void *a_buf,
                                                       size_t      a_size,
                                                       const void *b_buf,
                                                       size_t      b_size)
{
  uintptr_t a = (uintptr_t)a_buf;
  uintptr_t b = (uintptr_t)b_buf;

  if ((a_size == 0) || (b_size == 0) || (a_buf == NULL) || (b_buf == NULL)) {
    return 0;
  }

  return (a <= b) ? ((b - a) < a_size) : ((a - b) < b_size);
}

static int ucp_sched_depends_on(const ucp_sched_task_t *task,
                                const ucp_sched_task_t *prev)
{
  if (task->type == UCP_SCHED_TASK_TYPE_RECV) {
    /* Receive task cannot be executed if a previous task's input buffer 
     * overlap. Otherwise, it may overwrite its data before prev task has 
     * been executed. */
    if (ucp_sched_check_overlap(task->out, task->size, prev->in, prev->size)) {
      return 1;
    }
  } else {
    /* Input buffer overlaps with output buffer. Typically, recv -> send. */
    if (ucp_sched_check_overlap(task->in, task->size, prev->out, prev->size)) {
      return 1;
    }

    /* Output buffer overlaps with input buffer. Typically, send -> amo. Reduction 
     * cannot overwrite input buffer of send operation before it completed. */
    if (ucp_sched_check_overlap(task->out, task->size, prev->in, prev->size)) {
      return 1;
    }

    /* Output buffer overlaps with output buffer. Typically, recv -> atomic 
     * during reduction. Then operation is local. */
    if (prev->type == UCP_SCHED_TASK_TYPE_RECV &&
        ucp_sched_check_overlap(task->out, task->size, prev->out, prev->size)) {
      return 1;
    }

    if (!(ucp_ep_config(task->ep)->key.flags & UCP_EP_CONFIG_KEY_FLAG_SELF) &&
        (task->type == UCP_SCHED_TASK_TYPE_SEND) &&
        (prev->type == UCP_SCHED_TASK_TYPE_SEND) && (task->ep == prev->ep)) {
      return 1;
    }
  }

  return 0;
}

static ucs_status_t ucp_sched_comp_add(ucp_sched_t      *sched,
                                       ucp_sched_task_t *task)
{
  ucs_status_t        status = UCS_OK;
  ucp_worker_iface_t *iface  = sched->worker->tm.offload.iface;
  uct_sched_comp_h    prevs[UCP_SCHED_MAX_DEPS];
  size_t              prev_cnt;
  ucp_sched_edge_t   *edge;

  if (!(sched->flags & UCP_SCHED_OFFLOAD_ENABLED)) {
    task->comp = NULL;
    /* No completion to offload. */
    return status;
  }

  prev_cnt = 0;
  ucs_list_for_each (edge, &task->predecessors, to_link) {
    prevs[prev_cnt] = edge->from->comp;
    prev_cnt++;
  }

  status = uct_iface_sched_comp_add(iface->iface, prevs, prev_cnt, &task->comp);
  if (status != UCS_OK) {
    return status;
  }

  task->flags |= UCP_SCHED_TASK_FLAG_OFFLOADED;
  return status;
}

void ucp_sched_task_arm_comp(ucp_sched_task_t *task)
{
  if ((task->flags & UCP_SCHED_TASK_FLAG_OFFLOADED) &&
      !(task->comp->flags & UCT_TAG_COMP_ARMED)) {
    uct_iface_sched_comp_comp(task->sched->worker->tm.offload.iface->iface,
                              task->comp);
  }
  return;
}

ucs_status_t ucp_sched_task_schedule(ucp_sched_task_t *task)
{
  ucs_status_t      status;
  ucp_sched_t      *sched;
  ucp_sched_task_t *prev;

  if (task == NULL) {
    return UCS_OK;
  }

  sched = task->sched;

  ucs_trace("SCHED: scheduling task %p type %s region in %p..%p region out "
            "%p..%p",
            task, ucp_sched_type_to_str[task->type], task->in,
            UCS_PTR_BYTE_OFFSET(task->in, task->size), task->out,
            UCS_PTR_BYTE_OFFSET(task->out, task->size));
  ucs_list_for_each (prev, &sched->schedule, elem) {
    if (!ucp_sched_depends_on(task, prev)) {
      continue;
    }

    ucs_trace("SCHED:\tdepends on. task=%p, type=%s, region in %p..%p, region "
              "out %p..%p",
              prev, ucp_sched_type_to_str[prev->type], prev->in,
              UCS_PTR_BYTE_OFFSET(prev->in, prev->size), prev->out,
              UCS_PTR_BYTE_OFFSET(prev->out, prev->size));

    status = ucp_sched_edge_add(sched, prev, task);
    if (status != UCS_OK) {
      ucp_sched_remove_incoming(sched, task);
      ucp_sched_task_unalloc(sched, task);
      return status;
    }
  }

  status = ucp_sched_comp_add(sched, task);
  if (status != UCS_OK) {
    ucp_sched_remove_incoming(sched, task);
    ucp_sched_task_unalloc(sched, task);
    return status;
  }

  ucs_list_add_tail(&sched->schedule, &task->elem);
  ucp_sched_make_ready(sched, task);

  return status;
}

static void ucp_sched_destroy(ucp_sched_t *sched)
{
  ucp_sched_task_t *task, *tmp_task;
  ucp_sched_edge_t *edge, *tmp_edge;
  khiter_t          iter;

  if (sched->progress_id != UCS_CALLBACKQ_ID_NULL) {
    /* Caller must serialize the worker progress queue with destruction. */
    ucs_callbackq_remove(&sched->worker->uct->progress_q, sched->progress_id);
    sched->progress_id = UCS_CALLBACKQ_ID_NULL;
  }

  iter = kh_get(ucp_tag_sched_hash, &sched->worker->tm.sched_hash, sched);
  if (iter != kh_end(&sched->worker->tm.sched_hash)) {
    kh_del(ucp_tag_sched_hash, &sched->worker->tm.sched_hash, iter);
  }

  /* Put all graph edges back before returning any tasks, since both edge
     * endpoints point at pooled task objects. This also makes leak checking
     * during ucs_mpool_cleanup() meaningful. */
  ucs_list_for_each (task, &sched->schedule, elem) {
    if (task->flags & UCP_SCHED_TASK_FLAG_RELEASE_SCHED) {
      uct_iface_sched_comp_rm(sched->worker->tm.offload.iface->iface,
                              task->comp);
    }

    ucs_list_for_each_safe (edge, tmp_edge, &task->successors, from_link) {
      ucp_sched_edge_del(sched, edge);
    }
  }

  ucs_list_for_each_safe (task, tmp_task, &sched->schedule, elem) {
    if (task->flags & UCP_SCHED_TASK_FLAG_READY) {
      ucs_list_del(&task->ready_elem);
    }
    ucs_list_del(&task->elem);
    ucs_assert(ucs_list_is_empty(&task->predecessors));
    ucs_assert(ucs_list_is_empty(&task->successors));
    ucs_mpool_put_inline(task);
  }

  ucs_mpool_cleanup(&sched->edge_mp, 1);
  ucs_mpool_cleanup(&sched->task_mp, 1);
  ucs_mpool_put(sched);
}

static void ucp_sched_show_remaining(ucp_sched_t *sched)
{
  ucp_sched_task_t *task;

  ucs_list_for_each (task, &sched->schedule, elem) {
    if (!(task->flags & UCP_SCHED_TASK_FLAG_COMPLETED)) {
      ucs_trace("SCHED: sched %p task %p type %s not completed.", sched, task,
                ucp_sched_type_to_str[task->type]);
      uct_iface_sched_comp_test(sched->worker->tm.offload.iface->iface,
                                task->comp);
    }
  }
}

unsigned ucp_sched_progress_cb(void *arg)
{
  ucp_sched_t      *sched = (ucp_sched_t *)arg;
  ucp_sched_task_t *task;
  unsigned          progressed = 0;
  ucs_status_t      status;

  ucs_assert(!sched->progressing);
  sched->progressing = 1;

  while (!ucs_list_is_empty(&sched->ready) &&
         (progressed < UCP_SCHED_PROGRESS_BUDGET) && !sched->closing) {
    task = ucs_list_extract_head(&sched->ready, ucp_sched_task_t, ready_elem);
    task->flags &= ~UCP_SCHED_TASK_FLAG_READY;
    task->flags |= UCP_SCHED_TASK_FLAG_STARTED;

    ucs_trace("SCHED: sched %p task %p type %s has started", sched, task,
              ucp_sched_type_to_str[task->type]);
    status = task->ops.progress(task);
    if (status != UCS_OK) {
      return status;
    }

    ++progressed;
  }

  ucp_sched_show_remaining(sched);

  sched->progressing = 0;
  if (sched->closing) {
    ucp_sched_destroy(sched);
  }

  return progressed;
}

ucs_status_t ucp_sched_create(ucp_worker_h worker, ucp_sched_h *sched_p)
{
  ucp_sched_h  sched;
  ucs_status_t status;
  int          ret;

  sched = ucs_mpool_get(&worker->tm.sched_mp);
  if (sched == NULL) {
    return UCS_ERR_NO_MEMORY;
  }

  sched->flags       = 0;
  sched->count       = 0;
  sched->worker      = worker;
  sched->progress_id = UCS_CALLBACKQ_ID_NULL;
  sched->progressing = 0;
  sched->closing     = 0;
  ucs_list_head_init(&sched->schedule);
  ucs_list_head_init(&sched->ready);

  status = ucp_sched_mpool_init(&sched->task_mp, sizeof(ucp_sched_task_t),
                                UCP_SCHED_INITIAL_TASKS, "ucp_sched_tasks");
  if (status != UCS_OK) {
    goto err_sched;
  }

  status = ucp_sched_mpool_init(&sched->edge_mp, sizeof(ucp_sched_edge_t),
                                UCP_SCHED_INITIAL_EDGES, "ucp_sched_edge");
  if (status != UCS_OK) {
    goto err_task_mp;
  }

  status = ucp_sched_mpool_init(&sched->unpack_mp, sizeof(ucp_sched_unpack_t),
                                UCP_SCHED_INITIAL_UNPACK, "ucp_sched_unpack");
  if (status != UCS_OK) {
    goto err_edge_mp;
  }

  if (worker->tm.offload.iface != NULL) {
    sched->flags |= UCP_SCHED_OFFLOAD_ENABLED;
  }

  kh_put(ucp_tag_sched_hash, &worker->tm.sched_hash, sched, &ret);
  if (ret == UCS_KH_PUT_FAILED) {
    status = UCS_ERR_NO_MEMORY;
    goto err_unpack_mp;
  }

  sched->progress_id = ucs_callbackq_add_safe(&worker->uct->progress_q,
                                              ucp_sched_progress_cb, sched);
  if (sched->progress_id == UCS_CALLBACKQ_ID_NULL) {
    khiter_t iter = kh_get(ucp_tag_sched_hash, &worker->tm.sched_hash, sched);
    kh_del(ucp_tag_sched_hash, &worker->tm.sched_hash, iter);
    status = UCS_ERR_NO_MEMORY;
    goto err_edge_mp;
  }

  *sched_p = sched;
  return UCS_OK;

err_unpack_mp:
  ucs_mpool_cleanup(&sched->unpack_mp, 1);
err_edge_mp:
  ucs_mpool_cleanup(&sched->edge_mp, 1);
err_task_mp:
  ucs_mpool_cleanup(&sched->task_mp, 1);
err_sched:
  ucs_mpool_put(sched);
  return status;
}

void ucp_sched_fini(ucp_sched_h sched)
{
  ucp_sched_task_t *task;

  /* Destruction with live requests would leave req->task dangling. */
  ucs_list_for_each (task, &sched->schedule, elem) {
    if (task->req != NULL) {
      ucs_error("SCHED: cannot destroy schedule with live task %p", task);
      return;
    }
  }

  if (sched->progressing) {
    sched->closing = 1;
  } else {
    ucp_sched_destroy(sched);
  }
}
