#ifndef UCP_SCHED_INL_
#define UCP_SCHED_INL_

#include "ucp_sched.h"

/* Keep request-completion integration explicit. Do not retain UCX eager
 * unexpected-message descriptors, UCP requests or protocol state in a plan.
 * Call ucp_sched_task_complete() only after UCP receive unpack/copy is done.
 */
static UCS_F_ALWAYS_INLINE int
ucp_sched_is_learning(const ucp_sched_t *sched)
{
    return sched->learning;
}

static UCS_F_ALWAYS_INLINE size_t
ucp_sched_num_operations(const ucp_sched_t *sched)
{
    return sched->plan->num_ops;
}

#endif
