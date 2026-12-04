#define _GNU_SOURCE

#include <stdio.h>
#include <string.h>
#include <unistd.h>

#include "util/cred_switch.h"

#define INVALID_UID ((uid_t) -1)
#define INVALID_GID ((gid_t) -1)

static errno_t native_get_ids(struct sss_cred_ids *ids, void *op_ctx)
{
    int ret;

    (void) op_ctx;

    ret = getresuid(&ids->ruid, &ids->euid, &ids->suid);
    if (ret != 0) {
        return errno;
    }

    ret = getresgid(&ids->rgid, &ids->egid, &ids->sgid);
    if (ret != 0) {
        return errno;
    }

    return EOK;
}

static errno_t native_set_resuid(uid_t ruid, uid_t euid, uid_t suid,
                                 void *op_ctx)
{
    int ret;

    (void) op_ctx;

    ret = setresuid(ruid, euid, suid);
    return ret == 0 ? EOK : errno;
}

static errno_t native_set_resgid(gid_t rgid, gid_t egid, gid_t sgid,
                                 void *op_ctx)
{
    int ret;

    (void) op_ctx;

    ret = setresgid(rgid, egid, sgid);
    return ret == 0 ? EOK : errno;
}

static errno_t native_rescue(const struct sss_cred_ids *restore, void *op_ctx)
{
    int ret;
    int saved_errno = EIO;

    (void) op_ctx;

    /*
     * Try the UID-first order, which is the useful order when regaining
     * service privileges.  If it fails, try GID first as well: the saved IDs
     * might still allow the other order even after a partially failed switch.
     */
    ret = setresuid(restore->ruid, restore->euid, restore->suid);
    if (ret == 0) {
        ret = setresgid(restore->rgid, restore->egid, restore->sgid);
        if (ret == 0) {
            return EOK;
        }
        saved_errno = errno;
    } else {
        saved_errno = errno;
    }

    ret = setresgid(restore->rgid, restore->egid, restore->sgid);
    if (ret == 0) {
        ret = setresuid(restore->ruid, restore->euid, restore->suid);
        if (ret == 0) {
            return EOK;
        }
        saved_errno = errno;
    } else if (saved_errno == EIO) {
        saved_errno = errno;
    }

    return saved_errno;
}

static const struct sss_cred_switch_ops native_ops = {
    .get_ids = native_get_ids,
    .set_resuid = native_set_resuid,
    .set_resgid = native_set_resgid,
    .rescue = native_rescue,
    .fatal = NULL
};

const struct sss_cred_switch_ops *sss_cred_switch_default_ops(void)
{
    return &native_ops;
}

static errno_t block_switch_signals(struct sss_cred_switch_ctx *ctx)
{
    sigset_t set;
    int ret;

    sigfillset(&set);
#ifdef SIGKILL
    sigdelset(&set, SIGKILL);
#endif
#ifdef SIGSTOP
    sigdelset(&set, SIGSTOP);
#endif

    ret = sigprocmask(SIG_BLOCK, &set, &ctx->old_signal_mask);
    if (ret != 0) {
        return errno;
    }

    ctx->signal_mask_saved = true;
    return EOK;
}

static errno_t restore_switch_signals(struct sss_cred_switch_ctx *ctx)
{
    int ret;

    if (!ctx->signal_mask_saved) {
        return EOK;
    }

    ret = sigprocmask(SIG_SETMASK, &ctx->old_signal_mask, NULL);
    if (ret != 0) {
        return errno;
    }

    ctx->signal_mask_saved = false;
    return EOK;
}

static unsigned int step_bit(enum sss_cred_switch_step step)
{
    return (unsigned int) step;
}

static enum sss_cred_switch_step
forward_step(const struct sss_cred_switch_ctx *ctx, unsigned int index)
{
    if (ctx->direction == SSS_CRED_SWITCH_TO_USER) {
        return index == 0 ? SSS_CRED_SWITCH_STEP_EGID
                          : SSS_CRED_SWITCH_STEP_EUID;
    }

    return index == 0 ? SSS_CRED_SWITCH_STEP_EUID
                      : SSS_CRED_SWITCH_STEP_EGID;
}

static enum sss_cred_switch_step
rollback_step(const struct sss_cred_switch_ctx *ctx, unsigned int index)
{
    return forward_step(ctx, 1 - index);
}

static bool step_is_needed(const struct sss_cred_switch_ctx *ctx,
                           enum sss_cred_switch_step step)
{
    if (step == SSS_CRED_SWITCH_STEP_EUID) {
        return ctx->origin.euid != ctx->target.euid;
    }

    return ctx->origin.egid != ctx->target.egid;
}

static errno_t apply_step(struct sss_cred_switch_ctx *ctx,
                          enum sss_cred_switch_step step)
{
    if (step == SSS_CRED_SWITCH_STEP_EUID) {
        return ctx->ops->set_resuid(INVALID_UID, ctx->target.euid,
                                    INVALID_UID, ctx->op_ctx);
    }

    return ctx->ops->set_resgid(INVALID_GID, ctx->target.egid,
                                INVALID_GID, ctx->op_ctx);
}

static errno_t undo_step(struct sss_cred_switch_ctx *ctx,
                         enum sss_cred_switch_step step)
{
    if (step == SSS_CRED_SWITCH_STEP_EUID) {
        return ctx->ops->set_resuid(INVALID_UID, ctx->origin.euid,
                                    INVALID_UID, ctx->op_ctx);
    }

    return ctx->ops->set_resgid(INVALID_GID, ctx->origin.egid,
                                INVALID_GID, ctx->op_ctx);
}

static errno_t read_ids(const struct sss_cred_switch_ctx *ctx,
                        struct sss_cred_ids *ids)
{
    errno_t ret;

    memset(ids, 0, sizeof(*ids));
    ret = ctx->ops->get_ids(ids, ctx->op_ctx);
    if (ret != EOK) {
        return ret;
    }

    return EOK;
}

static bool ids_match(const struct sss_cred_ids *actual,
                      const struct sss_cred_ids *expected)
{
    return actual->ruid == expected->ruid
           && actual->euid == expected->euid
           && actual->suid == expected->suid
           && actual->rgid == expected->rgid
           && actual->egid == expected->egid
           && actual->sgid == expected->sgid;
}

static errno_t verify_state(const struct sss_cred_switch_ctx *ctx,
                            const struct sss_cred_ids *expected,
                            bool *consistent)
{
    struct sss_cred_ids actual;
    errno_t ret;

    ret = read_ids(ctx, &actual);
    if (ret != EOK) {
        *consistent = false;
        return ret;
    }

    *consistent = ids_match(&actual, expected);
    return EOK;
}

static struct sss_cred_ids origin_expected(const struct sss_cred_switch_ctx *ctx)
{
    return ctx->origin;
}

static struct sss_cred_ids target_expected(const struct sss_cred_switch_ctx *ctx)
{
    struct sss_cred_ids expected = ctx->origin;

    expected.euid = ctx->target.euid;
    expected.egid = ctx->target.egid;
    return expected;
}

static void notify_fatal(struct sss_cred_switch_ctx *ctx)
{
    ctx->status = SSS_CRED_SWITCH_FATAL;
    if (ctx->ops->fatal != NULL) {
        ctx->ops->fatal(ctx, ctx->op_ctx);
    }
}

static errno_t fallback_to_origin(struct sss_cred_switch_ctx *ctx)
{
    struct sss_cred_ids expected;
    bool consistent = false;
    errno_t ret;

    if (ctx->ops->rescue == NULL) {
        goto fatal;
    }

    ret = ctx->ops->rescue(&ctx->origin, ctx->op_ctx);
    if (ret != EOK) {
        goto fatal;
    }

    expected = origin_expected(ctx);
    ret = verify_state(ctx, &expected, &consistent);
    if (ret == EOK && consistent) {
        ctx->fallback_used = true;
        ctx->status = SSS_CRED_SWITCH_ROLLED_BACK;
        return EOK;
    }

fatal:
    notify_fatal(ctx);
    return ENOTRECOVERABLE;
}

static errno_t rollback_to_origin(struct sss_cred_switch_ctx *ctx)
{
    struct sss_cred_ids expected;
    bool consistent = false;
    errno_t ret;
    unsigned int i;
    enum sss_cred_switch_step step;

    ctx->rolled_back_steps = 0;

    for (i = 0; i < 2; i++) {
        step = rollback_step(ctx, i);
        if ((ctx->attempted_steps & step_bit(step)) == 0) {
            continue;
        }

        ret = undo_step(ctx, step);
        if (ret != EOK) {
            continue;
        }

        ctx->rolled_back_steps |= step_bit(step);
    }

    expected = origin_expected(ctx);
    ret = verify_state(ctx, &expected, &consistent);
    if (ret == EOK && consistent) {
        ctx->status = SSS_CRED_SWITCH_ROLLED_BACK;
        return EOK;
    }

    return fallback_to_origin(ctx);
}

static errno_t run_steps(struct sss_cred_switch_ctx *ctx)
{
    struct sss_cred_ids expected;
    bool consistent = false;
    errno_t ret;
    errno_t run_error = EOK;
    unsigned int i;
    enum sss_cred_switch_step step;

    for (i = 0; i < 2; i++) {
        step = forward_step(ctx, i);
        if (!step_is_needed(ctx, step)) {
            continue;
        }

        ctx->attempted_steps |= step_bit(step);
        ret = apply_step(ctx, step);
        if (ret != EOK) {
            run_error = ret;
            goto failed;
        }

        ctx->completed_steps |= step_bit(step);
    }

    expected = target_expected(ctx);
    ret = verify_state(ctx, &expected, &consistent);
    if (ret == EOK && consistent) {
        return EOK;
    }

    run_error = ret == EOK ? EIO : ret;

failed:
    ret = rollback_to_origin(ctx);
    if (ret != EOK) {
        return ENOTRECOVERABLE;
    }

    return run_error;
}

errno_t sss_cred_switch_begin(struct sss_cred_switch_ctx *ctx,
                              const struct sss_cred_switch_ops *ops,
                              void *op_ctx,
                              enum sss_cred_switch_direction direction)
{
    errno_t ret;

    if (ctx == NULL || ops == NULL || ops->get_ids == NULL
            || ops->set_resuid == NULL || ops->set_resgid == NULL
            || (direction != SSS_CRED_SWITCH_TO_USER
                && direction != SSS_CRED_SWITCH_TO_SERVICE)) {
        return EINVAL;
    }

    memset(ctx, 0, sizeof(*ctx));
    ctx->ops = ops;
    ctx->op_ctx = op_ctx;
    ctx->direction = direction;
    ctx->status = SSS_CRED_SWITCH_NEW;

    ret = read_ids(ctx, &ctx->origin);
    if (ret != EOK) {
        return ret;
    }

    ctx->target = ctx->origin;
    if (direction == SSS_CRED_SWITCH_TO_USER) {
        ctx->target.euid = ctx->origin.ruid;
        ctx->target.egid = ctx->origin.rgid;
    } else {
        ctx->target.euid = ctx->origin.suid;
        ctx->target.egid = ctx->origin.sgid;
    }

    ctx->status = SSS_CRED_SWITCH_ACTIVE;
    return EOK;
}

errno_t sss_cred_switch_run(struct sss_cred_switch_ctx *ctx)
{
    bool consistent = false;
    struct sss_cred_ids expected;
    errno_t ret;

    if (ctx == NULL || ctx->status != SSS_CRED_SWITCH_ACTIVE) {
        return EINVAL;
    }

    ret = block_switch_signals(ctx);
    if (ret != EOK) {
        return ret;
    }

    expected = target_expected(ctx);
    ret = verify_state(ctx, &expected, &consistent);
    if (ret == EOK && consistent) {
        goto done;
    }

    ret = run_steps(ctx);

done:
    {
        errno_t signal_ret = restore_switch_signals(ctx);

        if (signal_ret != EOK) {
            return signal_ret;
        }
    }
    return ret;
}

errno_t sss_cred_switch_commit(struct sss_cred_switch_ctx *ctx)
{
    bool consistent = false;
    struct sss_cred_ids expected;
    errno_t ret;

    if (ctx == NULL) {
        return EINVAL;
    }

    if (ctx->status == SSS_CRED_SWITCH_COMMITTED) {
        return EOK;
    }

    if (ctx->status != SSS_CRED_SWITCH_ACTIVE) {
        return EINVAL;
    }

    ret = block_switch_signals(ctx);
    if (ret != EOK) {
        return ret;
    }

    expected = target_expected(ctx);
    ret = verify_state(ctx, &expected, &consistent);
    if (ret != EOK || !consistent) {
        ret = rollback_to_origin(ctx);
        if (ret != EOK) {
            ret = ENOTRECOVERABLE;
        } else {
            ret = EIO;
        }
        goto done;
    }

    ctx->status = SSS_CRED_SWITCH_COMMITTED;
    ret = EOK;

done:
    {
        errno_t signal_ret = restore_switch_signals(ctx);

        if (signal_ret != EOK) {
            ret = signal_ret;
        }
    }
    return ret;
}

errno_t sss_cred_switch_rollback(struct sss_cred_switch_ctx *ctx)
{
    bool consistent = false;
    struct sss_cred_ids expected;
    errno_t ret;

    if (ctx == NULL) {
        return EINVAL;
    }

    if (ctx->status == SSS_CRED_SWITCH_ROLLED_BACK) {
        return EOK;
    }

    if (ctx->status == SSS_CRED_SWITCH_FATAL) {
        return ENOTRECOVERABLE;
    }

    if (ctx->status != SSS_CRED_SWITCH_ACTIVE) {
        return EINVAL;
    }

    ret = block_switch_signals(ctx);
    if (ret != EOK) {
        return ret;
    }

    expected = origin_expected(ctx);
    ret = verify_state(ctx, &expected, &consistent);
    if (ret == EOK && consistent) {
        ctx->status = SSS_CRED_SWITCH_ROLLED_BACK;
        ret = EOK;
        goto done;
    }

    ret = rollback_to_origin(ctx);

done:
    {
        errno_t signal_ret = restore_switch_signals(ctx);

        if (signal_ret != EOK) {
            ret = signal_ret;
        }
    }
    return ret;
}

bool sss_cred_switch_is_consistent(const struct sss_cred_switch_ctx *ctx)
{
    struct sss_cred_ids expected;
    bool consistent = false;
    errno_t ret;

    if (ctx == NULL || ctx->ops == NULL || ctx->ops->get_ids == NULL) {
        return false;
    }

    if (ctx->status == SSS_CRED_SWITCH_ACTIVE
            || ctx->status == SSS_CRED_SWITCH_COMMITTED) {
        expected = target_expected(ctx);
    } else {
        expected = origin_expected(ctx);
    }

    ret = verify_state(ctx, &expected, &consistent);
    return ret == EOK && consistent;
}

const char *sss_cred_switch_step_name(enum sss_cred_switch_step step)
{
    switch (step) {
    case SSS_CRED_SWITCH_STEP_NONE:
        return "none";
    case SSS_CRED_SWITCH_STEP_EUID:
        return "effective-uid";
    case SSS_CRED_SWITCH_STEP_EGID:
        return "effective-gid";
    }

    return "unknown";
}
