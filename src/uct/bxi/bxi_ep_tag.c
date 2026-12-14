#include "bxi_ep.h"
#include "bxi_iface.h"
#include "bxi_log.h"
#include "bxi_rxq.h"

#include <sys/types.h>
#include <time.h>
#include <ucs/algorithm/crc.h>
#include <ucs/profile/profile.h>
#include <uct/base/uct_log.h>

//NOTE: No overflow event needs to be handled since the message will either:
//      - generate a PTL_EVENT_PUT in a block in the overflow list, block will
//      then be cancelled/unlinked, or
//      - generate a PTL_EVENT_PUT in the priority list.
#define UCT_BXI_ME_OPT_RECV_ZCOPY                                              \
  PTL_ME_OP_PUT | PTL_ME_USE_ONCE | PTL_ME_EVENT_LINK_DISABLE |                \
          PTL_ME_EVENT_UNLINK_DISABLE | PTL_ME_EVENT_OVER_DISABLE

#define UCT_BXI_CT_INC (ptl_ct_event_t){.success = 1, .failure = 0}

/* Callback of receiver protocol. */
static void uct_bxi_recv_tag_handler(uct_bxi_iface_send_op_t *op,
                                     const void              *resp)
{
  uct_bxi_recv_block_t *block = op->rndv.block;

  switch (block->sproto) {
  case UCT_BXI_TAG_ID_RNDV_SW:
    /* UCP will proceed with a normal software rendez-vous protocol. UCP 
       * requires original address, in case of GPU memory it differs from 
       * ev->start since we use the mapped by gdrcopy. */
    block->ctx->rndv_cb(block->ctx, block->stag, block->orig, block->send_size,
                        UCS_OK, 0);
    break;
  case UCT_BXI_TAG_ID_EAGER:
  case UCT_BXI_TAG_ID_RNDV_HW:
    /* Invoke tag-related callback. */
    block->ctx->completed_cb(block->ctx, block->stag, 0, block->send_size, NULL,
                             block->size < block->send_size ?
                                     UCS_ERR_MESSAGE_TRUNCATED :
                                     UCS_OK);

    break;
  default:
    ucs_error("BXI: unknown tag proto id %d", block->sproto);
    return;
  }

  uct_bxi_recv_block_release(block);

  //NOTE: op was not placed in the ep send queue.
}

static ucs_status_t uct_bxi_iface_block_handle_rndv(uct_bxi_iface_t      *iface,
                                                    uct_bxi_conn_t       *conn,
                                                    uct_bxi_recv_block_t *block,
                                                    uct_bxi_conn_ooo_t   *ooo)
{
  /* Block was posted during rendez-vous. Event means target has successfully
   * read data, initiator's operation can thus be completed. Block is released 
   * in uct_bxi_send_op_rndv_handler. */
  uct_bxi_iface_completion_op(block->op);

  return UCS_OK;
}

static void uct_bxi_send_op_rndv_handler(uct_bxi_iface_send_op_t *op,
                                         const void              *resp)
{
  /* Cancelled operation means target matched request in software only, 
   * thus rendezvous sw protocol is performed instead. Upper layer has 
   * thus cancelled rndv send and its block will never be matched, so 
   * deactivate it. */
  if (op->flags & UCT_BXI_IFACE_SEND_OP_FLAG_CANCELLED) {
    uct_bxi_recv_block_deactivate(op->rndv.block);
    goto release_block;
  }

  if (op->user_comp != NULL) {
    uct_invoke_completion(op->user_comp, UCS_OK);
  }

release_block:
  uct_bxi_recv_block_release(op->rndv.block);
  uct_bxi_ep_remove_from_queue(op);
}

ucs_status_t uct_bxi_ep_tag_eager_short(uct_ep_h tl_ep, uct_tag_t tag,
                                        const void *data, size_t length)
{
  ucs_status_t     status;
  uct_bxi_ep_t    *ep    = ucs_derived_of(tl_ep, uct_bxi_ep_t);
  uct_bxi_iface_t *iface = ucs_derived_of(tl_ep->iface, uct_bxi_iface_t);
  ptl_hdr_data_t   hdr;
  uct_bxi_iface_send_op_t *op;

  UCT_BXI_CHECK_EP(ep);
  UCT_BXI_CHECK_IFACE_RES(iface, ep);

  //NOTE: use length > 0 to pass UCT_SKIP_ZERO_LENGTH test. 0 length messages
  //      are allowed, for example barrier messages.
  UCT_BXI_IFACE_GET_TX_OP_COMP(iface, &iface->tx.send_op_mp, op, ep, NULL,
                               uct_bxi_send_op_handler, 1);

  UCT_BXI_TAG_HDR_SET(hdr, UCT_BXI_TAG_ID_RNDV_HW, length, ep->conn);
  ep->conn->sn++;
  status = uct_bxi_wrap(PtlPut(iface->tx.mdh, (ptl_size_t)data, length,
                               PTL_ACK_REQ, ep->dev_addr.pid,
                               ep->iface_addr.tag, tag, 0, op, hdr));

  if (status != UCS_OK) {
    ucs_fatal("BXI: PtlPut short return %d", status);
  }

  /* Append operation descriptor to completion queue. */
  uct_bxi_ep_add_send_op(ep, op);
  uct_bxi_ep_enable_flush(ep);
  uct_bxi_conn_enable(ep->conn);

  UCT_TL_EP_STAT_OP(&ep->super, TAG, SHORT, length);
  uct_bxi_log_put(iface);

err:
  return status;
}

ssize_t uct_bxi_ep_tag_eager_bcopy(uct_ep_h tl_ep, uct_tag_t tag, uint64_t imm,
                                   uct_pack_callback_t pack_cb, void *arg,
                                   unsigned flags)
{
  ucs_status_t     status;
  uct_bxi_ep_t    *ep    = ucs_derived_of(tl_ep, uct_bxi_ep_t);
  uct_bxi_iface_t *iface = ucs_derived_of(tl_ep->iface, uct_bxi_iface_t);
  ssize_t          size  = 0;
  uct_bxi_iface_send_op_t *op;
  ptl_hdr_data_t           hdr;

  UCT_BXI_CHECK_EP(ep);
  UCT_BXI_CHECK_IFACE_RES(iface, ep);

  /* Right now, imm is used by UCP only for sync protocol by setting imm to 
   * the address of the local endpoint. But we need ptl hdr to add ordering 
   * metadata so we do not support it. */
  ucs_assert(imm == 0);
  ucs_assert(!(flags & UCT_TAG_SCHEDULE));
  UCT_BXI_TAG_HDR_SET(hdr, UCT_BXI_TAG_ID_EAGER, size, ep->conn);
  ep->conn->sn++;

  /* Take a bcopy send descriptor from the memory pool. Descriptor has 
     * an operation first, then a buffer of size seg_size. */
  UCT_BXI_IFACE_GET_TX_BCOPY_DESC(iface, &iface->tx.send_desc_mp, op, ep,
                                  pack_cb, arg, uct_bxi_send_op_handler, &size);
  if (size < 0) {
    goto err;
  }

  status = uct_bxi_wrap(PtlPut(iface->tx.mdh, (ptl_size_t)(op + 1), size,
                               PTL_ACK_REQ, ep->dev_addr.pid,
                               ep->iface_addr.tag, tag, 0, op, hdr));

  if (status == UCS_ERR_NO_RESOURCE) {
    size = UCS_ERR_NO_RESOURCE;
    goto err_release_op;
  } else if (status != UCS_OK) {
    ucs_fatal("BXI: PtlPut bcopy return %d", status);
  }

  /* Append operation descriptor to completion queue. */
  uct_bxi_ep_add_send_op(ep, op);
  uct_bxi_ep_enable_flush(ep);
  uct_bxi_conn_enable(ep->conn);

  UCT_TL_EP_STAT_OP(&ep->super, TAG, BCOPY, size);
  uct_bxi_log_put(iface);

  return size;

err_release_op:
  ucs_mpool_put(op);
err:
  return size;
}

ucs_status_t uct_bxi_ep_tag_eager_zcopy(uct_ep_h tl_ep, uct_tag_t tag,
                                        uint64_t imm, const uct_iov_t *iov,
                                        size_t iovcnt, unsigned flags,
                                        uct_completion_t *comp)
{
  ucs_status_t          status;
  uct_bxi_ep_t         *ep    = ucs_derived_of(tl_ep, uct_bxi_ep_t);
  uct_bxi_iface_t      *iface = ucs_derived_of(tl_ep->iface, uct_bxi_iface_t);
  uct_bxi_sched_comp_t *sc = ucs_derived_of(comp->comp, uct_bxi_sched_comp_t);
  uct_bxi_iface_send_op_t *op;
  ptl_hdr_data_t           hdr;

  UCT_BXI_CHECK_EP(ep);
  UCT_CHECK_IOV_SIZE(iovcnt, (unsigned long)iface->config.max_iovecs,
                     "uct_bxi_ep_get_zcopy");
  UCT_BXI_CHECK_IFACE_RES(iface, ep);

  /* Right now, imm is used by UCP only for sync protocol by setting imm to 
   * the address of the local endpoint. But we need ptl hdr to add ordering 
   * metadata so we do not support it. */
  ucs_assert(imm == 0);
  ucs_assert(iovcnt == 1);

  UCT_BXI_IFACE_GET_TX_OP_COMP_ERR(iface, &iface->tx.send_op_mp, op, ep, comp,
                                   uct_bxi_send_op_handler,
                                   status = UCS_ERR_NO_RESOURCE;
                                   goto err);

  op->length     = uct_iov_get_length(iov);
  op->tag.buffer = uct_bxi_resolve_laddr(iov->buffer, iov->memh);

  UCT_BXI_TAG_HDR_SET(hdr, UCT_BXI_TAG_ID_EAGER, op->length, ep->conn);
  ep->conn->sn++;

  if (ucs_unlikely(comp->flags & UCT_TAG_SCHEDULE)) {
    status = uct_bxi_wrap(
            PtlTriggeredPut(sc->mdh, (ptl_size_t)op->tag.buffer, op->length,
                            PTL_ACK_REQ, ep->dev_addr.pid, ep->iface_addr.tag,
                            tag, 0, op, hdr, sc->cth, sc->ct_value));
    sc->ct_value++;
    sc->super.flags |= UCT_TAG_COMP_ARMED;
  } else {
    status = uct_bxi_wrap(PtlPut(iface->tx.mdh, (ptl_size_t)op->tag.buffer,
                                 op->length, PTL_ACK_REQ, ep->dev_addr.pid,
                                 ep->iface_addr.tag, tag, 0, op, hdr));
  }

  if (status != UCS_OK) {
    ucs_fatal("BXI: PtlPut zcopy return %d", status);
  } else {
    status = UCS_INPROGRESS;
  }

  /* Append operation descriptor to completion queue. */
  uct_bxi_ep_add_send_op(ep, op);
  uct_bxi_ep_enable_flush(ep);
  uct_bxi_conn_enable(ep->conn);

  UCT_TL_EP_STAT_OP(&ep->super, TAG, ZCOPY, uct_iov_total_length(iov, iovcnt));
  uct_bxi_log_put(iface);

err:
  return status;
}

static UCS_F_ALWAYS_INLINE size_t uct_bxi_pack_rndv(
        uct_bxi_iface_t *iface, void *dest, void *src, size_t length,
        uct_bxi_mem_t *memh, const void *header, unsigned header_length)
{
  uct_md_mkey_pack_params_t params = {.flags = 0};
  uct_bxi_hdr_rndv_t       *hdr =
          UCS_PTR_BYTE_OFFSET(dest, iface->tm.rndv_hdr_offset);

  //NOTE: For GPU compatibility and performance, we do not copy part of the
  //      buffer anymore, see uct_bxi_iface_tag_recv_rndv_zcopy. This is a waste
  //      of bandwidth since we still have to send eager_size + 1 of data to
  //      trigger the remote get...
  //      Maybe think for copying the data from GPU to CPU with gdrcopy.

  //TODO: remove? Is it still needed after new rendez-vous refacto?
  hdr->remote_addr   = (uint64_t)src;
  hdr->header_length = header_length;
  uct_bxi_mkey_pack(iface->super.md, memh, NULL, PTL_SIZE_MAX, &params,
                    hdr->rkey);

  memcpy(hdr + 1, header, header_length);

  ucs_assert(iface->tm.rndv_hdr_offset + sizeof(uct_bxi_hdr_rndv_t) +
                     header_length <=
             iface->config.tm.eager_limit + 1);

  return iface->config.tm.eager_limit + 1;
}

ucs_status_ptr_t
uct_bxi_ep_tag_rndv_zcopy(uct_ep_h tl_ep, uct_tag_t tag, const void *header,
                          unsigned header_length, const uct_iov_t *iov,
                          size_t iovcnt, unsigned flags, uct_completion_t *comp)
{
  ucs_status_t          status;
  uct_bxi_ep_t         *ep    = ucs_derived_of(tl_ep, uct_bxi_ep_t);
  uct_bxi_iface_t      *iface = ucs_derived_of(tl_ep->iface, uct_bxi_iface_t);
  uct_bxi_sched_comp_t *sc = ucs_derived_of(comp->comp, uct_bxi_sched_comp_t);
  uct_bxi_iface_send_op_t *op;
  ptl_me_t                 me;
  uct_bxi_recv_block_t    *block;
  ptl_hdr_data_t           hdr = 0;
  ssize_t                  size;

  UCT_BXI_CHECK_EP_PTR(ep);
  UCT_BXI_CHECK_RNDV_DATA(iovcnt, (unsigned long)iface->config.max_iovecs,
                          iov->length, iface->config.max_msg_size);
  UCT_BXI_CHECK_IFACE_RES_PTR(iface, ep);

  /* First, allocate a TAG block from the memory pool. Receive block is 
   * used to match the remote GET operation and is posted to the CTRL RXQ. 
   * Reduce it off of the eager size that will be sent. 
   * NOTE: Block address should be the resolved address because remote 
   *       get will match on this address. */
  UCT_BXI_IFACE_GET_RX_RNDV_DESC(
          iface, &iface->tm.recv_block_mp, block, mem_type,
          uct_bxi_resolve_laddr(iov->buffer, iov->memh),
          uct_iov_get_length(iov), iface->rx.ctrl.q->pti, ep->conn->id.conn_key,
          ep->conn->send, uct_bxi_iface_block_handle_rndv,
          status = UCS_ERR_NO_RESOURCE;
          goto err);

  me.start             = block->start;
  me.length            = block->size;
  me.match_bits        = block->tag;
  me.match_id.phys.nid = ep->dev_addr.pid.phys.nid;
  me.match_id.phys.pid = ep->dev_addr.pid.phys.pid;
  me.uid               = PTL_UID_ANY;
  me.ignore_bits       = 0;
  me.options           = PTL_ME_OP_GET | PTL_ME_EVENT_LINK_DISABLE |
               PTL_ME_EVENT_UNLINK_DISABLE | PTL_ME_MAY_ALIGN |
               PTL_ME_IS_ACCESSIBLE | PTL_ME_USE_ONCE;
  if (flags & UCT_TAG_SCHEDULE) {
    me.ct_handle  = sc->cth;
    me.options   |= PTL_ME_EVENT_CT_COMM;
  } else {
    me.ct_handle = PTL_CT_NONE;
  }

  /* Then, post the memory entry to the CTRL RXQ. Target will execute 
   * a GET operation on this. */
  //TODO: To make sure remote get will for sure match this ME, we should
  //      wait for PTL_EVENT_LINK before sending the control message. In
  //      current workload, this never happened yet.
  status = uct_bxi_recv_block_exp_activate(iface->rx.ctrl.q, block, &me);
  if (status != UCS_OK) {
    goto err_release_block;
  }

  /* Now, allocate a send descriptor and pack rendez-vous metadata. 
   * NOTE: source address should be the original address because target 
   *       will use the remote key to resolve the address. */
  UCT_BXI_IFACE_GET_TX_TAG_BCOPY_DESC_ERR(
          iface, &iface->tx.send_desc_mp, op, ep, comp,
          uct_bxi_send_op_rndv_handler, uct_bxi_pack_rndv, iov->buffer,
          block->size, iov->memh, header, header_length, &size,
          status = UCS_ERR_NO_RESOURCE;
          goto err_deactivate_block);

  /* Rendez-vous operation will creates two events: 
   * - PTL_EVENT_ACK: acknowledge the reception of the first control message
   * - PTL_EVENT_GET/rndv cancel: target has issued the GET operation and 
   *   has retrieved the data or control message was received as unexpected, 
   *   thus initiator rendezvous will be cancelled during ATS or FIN.
   *   */
  op->comp.comp++;

  /* Attach operation to block and vice versa so they can be both released, 
   * either on PTL_EVENT_GET completion or if the operation is canceled. */
  block->op      = op;
  op->rndv.block = block;

  ucs_debug("BXI: send block. start=%lu, length=%lu, send tag=0x%016lx, "
            "tag=0x%016lx, nid=%u, pid=%u, op=%p, pti=%d, conn key=%d",
            (uint64_t)block->start, block->size, tag, block->tag,
            uct_bxi_iface_md(iface)->pid.phys.nid,
            uct_bxi_iface_md(iface)->pid.phys.pid, op, iface->rx.ctrl.q->pti,
            ep->conn->id.conn_key);

  ucs_assert(block->size <= UCT_BXI_TAG_LENGTH_MAX);
  UCT_BXI_TAG_HDR_SET(hdr, UCT_BXI_TAG_ID_RNDV_HW, block->size, ep->conn);
  ep->conn->sn++;

  if (ucs_unlikely(comp->flags & UCT_TAG_SCHEDULE)) {
    ucs_assert(!PtlHandleIsEqual(sc->cth, PTL_INVALID_HANDLE));

    status = uct_bxi_wrap(PtlTriggeredPut(
            sc->mdh, (ptl_size_t)(op + 1), size, PTL_ACK_REQ, ep->dev_addr.pid,
            ep->iface_addr.tag, tag, 0, op, hdr, sc->cth, sc->ct_value));

    sc->ct_value    += 2;
    op->scomp        = sc;
    sc->super.flags |= UCT_TAG_COMP_ARMED;
  } else {
    //TODO: replace by PtlPutNB and handle PTL_TRY_AGAIN
    status = uct_bxi_wrap(PtlPut(iface->tx.mdh, (ptl_size_t)(op + 1), size,
                                 PTL_ACK_REQ, ep->dev_addr.pid,
                                 ep->iface_addr.tag, tag, 0, op, hdr));
  }
  if (status != UCS_OK) {
    ucs_fatal("BXI: PtlPut rndv zcopy return %d", status);
  }

  /* Append operation descriptor to completion queue. */
  uct_bxi_ep_add_send_op(ep, op);
  uct_bxi_ep_enable_flush(ep);
  uct_bxi_conn_enable(ep->conn);
  /* Increment rndv send counter. */
  uct_bxi_rndv_inc_send_cnt(iface, ep->conn);

out:

  return (ucs_status_ptr_t)op;

err_deactivate_block:
  uct_bxi_recv_block_deactivate(block);
err_release_block:
  uct_bxi_recv_block_release(block);
err:
  return UCS_STATUS_PTR(status);
}

ucs_status_t uct_bxi_ep_tag_rndv_cancel(uct_ep_h tl_ep, void *tl_op)
{
  uct_bxi_iface_send_op_t *op = (uct_bxi_iface_send_op_t *)tl_op;

  op->flags |= UCT_BXI_IFACE_SEND_OP_FLAG_CANCELLED;

  /* If operation was scheduled, then posted rndv ME will never be matched 
   * and we should update the tracking sw counter accordingly. */
  if (op->scomp != NULL) {
    op->scomp->ct_value--;
  }

  /*  Uncertain if PTL_EVENT_ACK from the rendezvous message has 
   *  been processed, so we can't return the operation to the pool. 
   *  User completion callback will not be called, see 
   *  uct_bxi_send_op_rndv_handler. */
  uct_bxi_iface_completion_op(op);

  return UCS_OK;
}

typedef struct {
  const void *hdr;
  unsigned    hdr_len;
} rndv_req_hdr_t;

static size_t uct_bxi_pack_rndv_request(void *dest, void *arg)
{
  rndv_req_hdr_t *hdr = (rndv_req_hdr_t *)arg;
  memcpy(dest, hdr->hdr, hdr->hdr_len);
  return hdr->hdr_len;
}

ucs_status_t uct_bxi_ep_tag_rndv_request(uct_ep_h tl_ep, uct_tag_t tag,
                                         const void *header,
                                         unsigned header_length, unsigned flags)
{
  ucs_status_t     status;
  uct_bxi_ep_t    *ep    = ucs_derived_of(tl_ep, uct_bxi_ep_t);
  uct_bxi_iface_t *iface = ucs_derived_of(tl_ep->iface, uct_bxi_iface_t);
  uct_bxi_iface_send_op_t *op;
  ssize_t                  size;
  ptl_hdr_data_t           hdr;
  rndv_req_hdr_t           rndv_hdr = {.hdr_len = header_length, .hdr = header};

  UCT_BXI_CHECK_EP(ep);
  UCT_CHECK_LENGTH(header_length, 0, iface->config.seg_size,
                   "tag_rndv_request");
  UCT_BXI_CHECK_IFACE_RES(iface, ep);

  //NOTE: rndv_request cannot be offloaded since the rest of the protocol has
  //      to be done in software. This is the case with generic datatype, very
  //      large message or multiple iov since current hardwares do not support
  //      it.
  ucs_assert(!(flags & UCT_TAG_SCHEDULE));

  /* Allocate a send descriptor to pack rendez-vous metadata. */
  UCT_BXI_IFACE_GET_TX_BCOPY_DESC(iface, &iface->tx.send_desc_mp, op, ep,
                                  uct_bxi_pack_rndv_request, &rndv_hdr,
                                  uct_bxi_send_op_handler, &size);

  UCT_BXI_TAG_HDR_SET(hdr, UCT_BXI_TAG_ID_RNDV_SW, 0, ep->conn);
  ep->conn->sn++;
  status = uct_bxi_wrap(PtlPut(iface->tx.mdh, (ptl_size_t)(op + 1), size,
                               PTL_ACK_REQ, ep->dev_addr.pid,
                               ep->iface_addr.tag, tag, 0, op, hdr));

  if (status != UCS_OK) {
    ucs_fatal("BXI: PtlPut rndv request return %d", status);
  }

  /* Append operation descriptor to completion queue. */
  uct_bxi_ep_add_send_op(ep, op);
  uct_bxi_ep_enable_flush(ep);
  uct_bxi_conn_enable(ep->conn);

err:
  return status;
}

static UCS_F_ALWAYS_INLINE void
uct_bxi_iface_sched_eager(uct_bxi_iface_t *iface, uct_bxi_recv_block_t *block,
                          ptl_me_t *me, unsigned flags)
{
  ucs_status_t          status = UCS_OK;
  uct_bxi_sched_comp_t *ctx_comp =
          ucs_derived_of(block->ctx->comp, uct_bxi_sched_comp_t);
  uct_bxi_md_t *md = uct_bxi_iface_md(iface);

  me->ct_handle          = ctx_comp->cth;
  me->options           |= PTL_ME_EVENT_CT_COMM;
  ctx_comp->ct_value    += 1;
  ctx_comp->super.flags |= UCT_TAG_COMP_ARMED;

  if (flags & UCT_TAG_RECV_LATE_COPY) {
    status = uct_bxi_wrap(PtlTriggeredGet(
            ctx_comp->mdh, (ptl_size_t)(block + 1), block->op->length, md->pid,
            iface->rx.rma.pti, 0, (ptl_size_t)block->start, block->op,
            ctx_comp->cth, ctx_comp->ct_value));
    if (status != UCS_OK) {
      ucs_fatal("BXI: PtlTriggeredGet request return %d", status);
    }
    ctx_comp->ct_value += 1;
  }
}

/* There are three main cases for the triggered get:
 * - No offloaded rendez-vous, no schedule => no counters.
 * - Offloaded rendez-vous => with counters, counted by events. In case 
 *   of send/receiver disymmetry, get will match remote 0 length ME and 
 *   be ignored.
 *   Rendez-vous is offloaded only if UCT_TAG_RECV_RNDV is set.
 * - Schedule => with counters, counted by event. UCT_TAG_SCHEDULE must 
 *   be set. Rendez-vous is offloaded iff UCT_TAG_RECV_RNDV. 
 *   UCT_TAG_RECV_REPLY_EP and UCT_TAG_SCHEDULE must be set as well.
 **/

static UCS_F_ALWAYS_INLINE void
uct_bxi_iface_sched_rndv(uct_bxi_iface_t *iface, uct_bxi_ep_t *ep,
                         uct_bxi_recv_block_t *block, ptl_me_t *me,
                         unsigned flags)
{
  ucs_status_t          status = UCS_OK;
  uct_bxi_sched_comp_t *comp;
  ptl_match_bits_t      tag;
  ucs_assert(ep != NULL);

  if (flags & UCT_TAG_SCHEDULE) {
    comp               = ucs_derived_of(block->ctx->comp, uct_bxi_sched_comp_t);
    comp->super.flags |= UCT_TAG_COMP_ARMED;
  } else {
    comp = &block->comp;
  }

  me->ct_handle  = comp->cth;
  me->options   |= PTL_ME_EVENT_CT_COMM | PTL_ME_EVENT_CT_OVERFLOW;

  block->flags |= UCT_BXI_RECV_BLOCK_FLAG_RNDV_OFFLOADED |
                  UCT_BXI_RECV_BLOCK_FLAG_INCREMENTED;

  block->op->length = block->size;
  UCT_BXI_RNDV_TAG_SET(tag, ep->iface_addr.ctrl, ep->conn->id.conn_key,
                       ep->conn->recv);

  //TODO: think about adding the operation to the send queue of the endpoint.
  //      Problem rn is that this cannot be supported without reply_ep.
  //      Except if we put the send queue to the conn structure?
  status = uct_bxi_wrap(PtlTriggeredGet(comp->mdh, (ptl_size_t)block->start,
                                        block->op->length, ep->dev_addr.pid,
                                        ep->iface_addr.ctrl, tag, 0, block->op,
                                        comp->cth, comp->ct_value + 1));
  if (status != UCS_OK) {
    ucs_fatal("BXI: PtlTriggeredGet request return %d", status);
  }

  comp->ct_value += 2;

  ucs_debug("BXI: recv trig get. ep=%p, start=%lu, length=%lu, "
            "tag=0x%016lx, "
            "nid=%u, pid=%u, pti=%d, conn_key=%d, op=%p, recv block=%p, ct "
            "value=%lu",
            ep, (ptl_size_t)block->start, block->op->length, tag,
            ep->dev_addr.pid.phys.nid, ep->dev_addr.pid.phys.pid,
            ep->iface_addr.ctrl, ep->conn->id.conn_key, block->op, block,
            block->comp.ct_value);

  /* Increment rndv receive counter. */
  uct_bxi_rndv_inc_recv_cnt(iface, ep->conn);
}

static UCS_F_ALWAYS_INLINE void
uct_bxi_iface_block_init_trigget(uct_bxi_iface_t *iface, uct_bxi_ep_t *ep,
                                 uct_bxi_recv_block_t *block, ptl_me_t *me,
                                 unsigned flags)
{

  if (flags & UCT_TAG_RECV_RNDV) {
    uct_bxi_iface_sched_rndv(iface, ep, block, me, flags);
  } else if (flags & UCT_TAG_SCHEDULE) {
    uct_bxi_iface_sched_eager(iface, block, me, flags);
  } else {
    me->ct_handle = PTL_CT_NONE;
  }
}

ucs_status_t uct_bxi_iface_tag_recv_zcopy(uct_iface_h tl_iface, uct_tag_t tag,
                                          uct_tag_t        tag_mask,
                                          const uct_iov_t *iov, size_t iovcnt,
                                          uct_tag_context_t *ctx)
{
  ucs_status_t     status;
  uct_bxi_iface_t *iface = ucs_derived_of(tl_iface, uct_bxi_iface_t);
  uct_bxi_ep_t    *ep    = ucs_derived_of(ctx->reply_ep, uct_bxi_ep_t);
  void *resolved_laddr   = uct_bxi_resolve_laddr(iov->buffer, iov->memh);
  uct_bxi_recv_block_t *block;
  ptl_me_t              me;

  UCT_CHECK_IOV_SIZE(iovcnt, (unsigned long)iface->config.max_iovecs,
                     "uct_bxi_iface_tag_recv_zcopy");

  /* The same tag cannot be associated to the same buffer. */
  status = uct_bxi_iface_tag_add_to_hash(iface, resolved_laddr, ctx->flags);
  if (status != UCS_OK) {
    goto err;
  }

  /* First, allocate a TAG block from the memory pool. */
  UCT_BXI_IFACE_GET_RX_DESC(iface, &iface->tm.recv_block_mp, block, iov->buffer,
                            resolved_laddr, uct_iov_get_length(iov), tag, ctx,
                            uct_bxi_iface_block_handle_tag_exp,
                            status = UCS_ERR_EXCEEDS_LIMIT;
                            goto err_remove_hash);

  if (uct_bxi_iface_has_tx_resources(iface) <= 0) {
    status = UCS_ERR_NO_RESOURCE;
    goto err_release_block;
  }

  /* An operation is always needed, because the
   * rendezvous threshold is configurable at runtime, we always need to allocate it.
   * Here are the possible paths:
   * - wrong prediction and eager msg was received instead, then the operation 
   *   is not used and just released before block release,
   * - endpoint was not provided, thus the operation is used to complete the 
   *   protocol upon PTL_EVENT_PUT handling, 
   * - otherwise, operation will be triggered. */
  UCT_BXI_IFACE_GET_TX_OP_COMP_ERR(iface, &iface->tx.send_op_mp, block->op, ep,
                                   NULL, uct_bxi_recv_tag_handler,
                                   status = UCS_ERR_NO_RESOURCE;
                                   goto err_release_block);
  /* There are two stages to complete the operation, and the end of each stage 
   * will call the operation completion handler:
   * 1) Matching: either expectedly or unexpectedly, see 
   *    uct_bxi_iface_block_handle_tag_exp and 
   *    uct_bxi_iface_block_handle_tag_overflow.
   * 2) GET: through PTL_EVENT_REPLY, meaning that data was completely read from 
   * the initiator. 
   * If eager or sw rndv is received, then the operation will be released 
   * directly. */
  block->op->comp.comp++;
  block->op->rndv.block = block;

  /* Initialise ME params with default value, they may be changed during 
   * protocol configuration below. For eager message and without scheduling
   * handle, no counter is needed on the ME. */
  me.ct_handle         = PTL_CT_NONE;
  me.options           = UCT_BXI_ME_OPT_RECV_ZCOPY;
  me.match_id.phys.nid = PTL_NID_ANY;
  me.match_id.phys.pid = PTL_PID_ANY;
  me.uid               = PTL_UID_ANY;

  /* Set portals counter according to flags. */
  uct_bxi_iface_block_init_trigget(iface, ep, block, &me, ctx->flags);

  me.start  = ctx->flags & UCT_TAG_RECV_LATE_COPY ? block + 1 : block->start;
  me.length = block->size;
  me.match_bits  = tag;
  me.ignore_bits = ~tag_mask;

  /* Then, post the memory entry. */
  status = uct_bxi_recv_block_exp_activate(iface->rx.tag.q, block, &me);
  if (status != UCS_OK) {
    goto err_release_op;
  }

  /* Update interface available resources. */
  uct_bxi_iface_op_res(iface, block->op);

  *(uct_bxi_recv_block_t **)ctx->priv = block;

  return status;

err_release_op:
  uct_bxi_iface_release_op(block->op);
err_release_block:
  uct_bxi_recv_block_release(block);
err_remove_hash:
  uct_bxi_iface_tag_del_from_hash(iface, iov->buffer);
err:
  return status;
}

ucs_status_t uct_bxi_iface_tag_recv_cancel(uct_iface_h        tl_iface,
                                           uct_tag_context_t *ctx,
                                           unsigned           mode)
{
  ucs_status_t          status = UCS_OK;
  uct_bxi_recv_block_t *block  = *(uct_bxi_recv_block_t **)ctx->priv;
  uct_bxi_iface_t      *iface  = ucs_derived_of(tl_iface, uct_bxi_iface_t);
  uct_bxi_conn_id_t     cid    = {0};
  uct_bxi_conn_t       *conn   = NULL;
  uct_bxi_sched_comp_t *comp =
          ucs_derived_of(block->ctx->comp, uct_bxi_sched_comp_t);
  ptl_match_bits_t tag;

  /* Must be removed for both eager and rndv requests. */
  uct_bxi_iface_tag_del_from_hash(iface, block->start);

  if (mode & UCT_TAG_CANCEL_MATCHED) {
    /* Posted receive was matched in overflow list, unexpected header was then 
     * consumed and ME unlinked already. Event data was cached in the interface 
     * to be retrieved now. */
    ucs_assert(iface->tm.unexp_ooo != NULL);

    if (uct_bxi_iface_is_rndv_hw(iface, iface->tm.unexp_ooo)) {

      if (block->flags & UCT_BXI_RECV_BLOCK_FLAG_INCREMENTED) {
        ucs_assert(block->op->ep != NULL);
        /* Rendezvous has been offloaded and unexpected handler called, thus 
         * rndv recv counter incremented twice. Decrement it. */
        uct_bxi_rndv_dec_recv_cnt(iface, block->op->ep->conn);
      }

      /* Save stag and send size for rndv completion, see 
       * uct_bxi_recv_rndv_tag_handler. */
      block->send_size = UCT_BXI_TAG_LENGTH_GET(iface->tm.unexp_ooo->hdr_data);
      block->stag      = iface->tm.unexp_ooo->match_bits;

      if (!(block->flags & UCT_BXI_RECV_BLOCK_FLAG_RNDV_OFFLOADED)) {

        cid.pid      = iface->tm.unexp_ooo->initiator;
        cid.pti      = UCT_BXI_CONN_PTI_GET(iface->tm.unexp_ooo->hdr_data);
        cid.conn_key = UCT_BXI_CONN_KEY_GET(iface->tm.unexp_ooo->hdr_data);
        /* Rendezvous was not offloaded during receive call, thus rndv recv 
         * counter not incremented, increment it now. */
        conn = uct_bxi_conn_get(iface, &cid);
        ucs_assert(conn != NULL);

        //NOTE: counter was incremented during unexpected handler already, so
        //      decrement by one to create the correct tag.
        UCT_BXI_RNDV_TAG_SET(tag, cid.pti, cid.conn_key, conn->recv - 1);

        /* Rendezvous was not offloaded although sender sent a hw rndv request.
         * Complete the rendezvous. */
        uct_bxi_iface_complete_rndv(iface, block, iface->tm.unexp_ooo->hdr_data,
                                    tag, iface->tm.unexp_ooo->initiator,
                                    block->send_size);
      }

      /* Block and operation will be released in operation handler. */
      uct_bxi_iface_completion_op(block->op);

      /* Resources will be release during PTL_EVENT_REPLY. */
      status = UCS_INPROGRESS;
      /* Reset to NULL to let uct_bxi_iface_block_handle_tag_unexp know the ME 
       * do not need to be consumed. */
      iface->tm.unexp_ooo = NULL;
      goto out;

    } else {
      /* Either unexpected sw rndv or eager. */
      if (block->flags & UCT_BXI_RECV_BLOCK_FLAG_RNDV_OFFLOADED) {
        ucs_assert(block->op->ep != NULL);
        uct_bxi_rndv_dec_recv_cnt(iface, block->op->ep->conn);
      }

      /* Counter is only incremented for expected receive. We must then manually 
       * increment the completion counter for next tasks to be triggered. We made 
       * sure that data is unpacked before by UCP. We also need to cancel the get
       * linked to this since data has already been copied to user data. */
      if (block->ctx->flags & UCT_TAG_SCHEDULE) {
        /* Unarm ct to tell scheduler to manually increment counter during task 
         * completion. */
        comp->super.flags &= ~UCT_TAG_COMP_ARMED;
        comp->ct_value--;
      }

      /* Reset to NULL to let uct_bxi_iface_block_handle_tag_unexp know the ME 
       * do not need to be consumed. */
      iface->tm.unexp_ooo = NULL;
    }
  } else {
    /* Cancellation was issued from ucp_request_cancel control flow, meaning ME 
     * remains and must be unlinked from the hw. */
    uct_bxi_recv_block_deactivate(block);
  }

  if (!(mode & UCT_TAG_CANCEL_FORCE)) {
    block->ctx->completed_cb(block->ctx, block->tag, 0, block->size, NULL,
                             UCS_ERR_CANCELED);
  }

  uct_bxi_iface_release_op(block->op);
  uct_bxi_recv_block_release(block);

out:
  return status;
}

ucs_status_t uct_bxi_ep_tag_rndv_get_zcopy(uct_ep_h tl_ep, const uct_iov_t *iov,
                                           size_t iovcnt, unsigned flags,
                                           uct_tag_context_t *ctx,
                                           uct_completion_t  *tl_comp)
{
  ucs_status_t      status = UCS_OK;
  uct_bxi_ep_t     *ep     = ucs_derived_of(tl_ep, uct_bxi_ep_t);
  uct_bxi_iface_t  *iface  = ucs_derived_of(tl_ep->iface, uct_bxi_iface_t);
  uct_bxi_iface_send_op_t *op;
  ptl_match_bits_t         tag;
  uct_bxi_sched_comp_t *comp = ucs_derived_of(ctx->comp, uct_bxi_sched_comp_t);
  void                 *raddr;

  UCT_BXI_IFACE_GET_TX_OP_COMP_ERR(iface, &iface->tx.send_op_mp, op, ep, NULL,
                                   uct_bxi_send_op_handler,
                                   status = UCS_ERR_NO_RESOURCE;
                                   goto err);

  UCT_BXI_RNDV_TAG_SET(tag, ep->iface_addr.ctrl, ep->conn->id.conn_key,
                       ep->conn->recv);
  op->length = uct_iov_get_length(iov);
  raddr      = uct_bxi_resolve_laddr(iov->buffer, iov->memh);

  if (flags & UCT_TAG_SCHEDULE) {
    comp               = ucs_derived_of(ctx->comp, uct_bxi_sched_comp_t);
    comp->super.flags |= UCT_TAG_COMP_ARMED;
    status             = uct_bxi_wrap(PtlTriggeredGet(
            comp->mdh, (ptl_size_t)raddr, op->length, ep->dev_addr.pid,
            ep->iface_addr.ctrl, tag, 0, op, comp->cth, comp->ct_value + 1));
  } else {
    status = uct_bxi_wrap(PtlGet(
            iface->tx.mdh, (ptl_size_t)raddr, op->length, ep->dev_addr.pid,
            ep->iface_addr.ctrl, tag, 0, op));
  }
  if (status != UCS_OK) {
    ucs_fatal("BXI: PtlTriggeredGet request return %d", status);
  }

  /* Append operation descriptor to completion queue. */
  uct_bxi_ep_add_send_op(ep, op);
  uct_bxi_ep_enable_flush(ep);
  uct_bxi_conn_enable(ep->conn);
  /* Increment rndv send counter. */
  uct_bxi_rndv_inc_recv_cnt(iface, ep->conn);

err:
  return status;
}

ucs_status_t uct_bxi_iface_sched_comp_add(uct_iface_h       tl_iface,
                                          uct_sched_comp_h *tl_prevs,
                                          size_t            prev_cnt,
                                          uct_sched_comp_h *next_p)
{
  ucs_status_t          status = UCS_OK;
  uct_bxi_iface_t      *iface  = ucs_derived_of(tl_iface, uct_bxi_iface_t);
  uct_bxi_sched_comp_t *comp;
  uct_bxi_sched_comp_t *tmp_comp;
  size_t                i;
  ptl_size_t            thresh;

  /* First, allocate a completion handle. */
  comp = ucs_mpool_get(&iface->tm.comp_mp);
  if (comp == NULL) {
    status = UCS_ERR_NO_RESOURCE;
    goto err;
  }
  comp->super.flags = 0;

  for (i = 0; i < prev_cnt; i++) {
    tmp_comp = ucs_derived_of(tl_prevs[i], uct_bxi_sched_comp_t);

    ucs_assert(!PtlHandleIsEqual(tmp_comp->cth, PTL_INVALID_HANDLE));

    if (!(tmp_comp->super.flags & UCT_TAG_COMP_ARMED)) {
      thresh = tmp_comp->ct_value + 1;
    } else {
      thresh = tmp_comp->ct_value;
    }

    status = uct_bxi_wrap(PtlTriggeredCTInc(comp->cth, UCT_BXI_CT_INC,
                                            tmp_comp->cth, thresh));
    if (status != UCS_OK) {
      ucs_fatal("BXI: failed setting trig inc.");
    }
    comp->ct_value++;
  }

  *next_p = (uct_sched_comp_h)comp;

err:
  return status;
}

void uct_bxi_iface_sched_comp_comp(uct_iface_h      tl_iface,
                                   uct_sched_comp_h tl_comp)
{
  uct_bxi_sched_comp_t *comp = ucs_derived_of(tl_comp, uct_bxi_sched_comp_t);

  uct_bxi_wrap(PtlCTInc(comp->cth, UCT_BXI_CT_INC));
  comp->super.flags |= UCT_TAG_COMP_ARMED;
  comp->ct_value++;
}

void uct_bxi_iface_sched_comp_test(uct_iface_h      tl_iface,
                                   uct_sched_comp_h tl_comp)
{
  uct_bxi_sched_comp_t *comp = ucs_derived_of(tl_comp, uct_bxi_sched_comp_t);
  ptl_ct_event_t        ct_value;

  uct_bxi_wrap(PtlCTGet(comp->cth, &ct_value));
  ucs_debug("BXI: cth=%p, ct value=%ld", comp->cth.handle, ct_value.success);
}

void uct_bxi_iface_sched_comp_rm(uct_iface_h tl_iface, uct_sched_comp_h tl_comp)
{
  uct_bxi_sched_comp_t *comp = ucs_derived_of(tl_comp, uct_bxi_sched_comp_t);

  ucs_mpool_put(comp);
}
