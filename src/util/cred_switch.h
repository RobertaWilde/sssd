#ifndef __SSSD_UTIL_CRED_SWITCH_H__
#define __SSSD_UTIL_CRED_SWITCH_H__

#include <errno.h>
#include <signal.h>
#include <stdbool.h>
#include <sys/types.h>

#ifndef HAVE_ERRNO_T
#define HAVE_ERRNO_T
typedef int errno_t;
#endif

#ifndef EOK
#define EOK 0
#endif

#ifndef ENOTRECOVERABLE
#define ENOTRECOVERABLE EIO
#endif

/**
 * The direction determines the order of the UID/GID changes.  GID is changed
 * before UID when dropping privileges and UID is changed before GID when
 * gaining them.  Rolling a transaction back always uses the reverse order.
 */
enum sss_cred_switch_direction {
    SSS_CRED_SWITCH_TO_USER = 0,
    SSS_CRED_SWITCH_TO_SERVICE
};

/**
 * Each successfully applied step is recorded in completed_steps.  A failing
 * step is recorded in attempted_steps as well, because the syscall might have
 * changed the process state even if it returned an error.
 */
enum sss_cred_switch_step {
    SSS_CRED_SWITCH_STEP_NONE = 0,
    SSS_CRED_SWITCH_STEP_EUID = 1 << 0,
    SSS_CRED_SWITCH_STEP_EGID = 1 << 1
};

enum sss_cred_switch_status {
    SSS_CRED_SWITCH_NEW = 0,
    SSS_CRED_SWITCH_ACTIVE,
    SSS_CRED_SWITCH_COMMITTED,
    SSS_CRED_SWITCH_ROLLED_BACK,
    SSS_CRED_SWITCH_FATAL
};

struct sss_cred_ids {
    uid_t ruid;
    uid_t euid;
    uid_t suid;
    gid_t rgid;
    gid_t egid;
    gid_t sgid;
};

struct sss_cred_switch_ctx;

/**
 * The state machine is independent of the process credential implementation
 * so failure injection and rollback behaviour can be tested without changing
 * the IDs of the test process.
 *
 * The implementation behind set_resuid/set_resgid must preserve the real and
 * saved IDs when called with -1 for those arguments.
 *
 * rescue is the last-resort recovery hook.  It is called only after normal
 * rollback failed or failed the consistency check, and should make a
 * best-effort complete restore of all real/effective/saved IDs.
 */
struct sss_cred_switch_ops {
    errno_t (*get_ids)(struct sss_cred_ids *ids, void *op_ctx);
    errno_t (*set_resuid)(uid_t ruid, uid_t euid, uid_t suid, void *op_ctx);
    errno_t (*set_resgid)(gid_t rgid, gid_t egid, gid_t sgid, void *op_ctx);
    errno_t (*rescue)(const struct sss_cred_ids *restore, void *op_ctx);
    void (*fatal)(const struct sss_cred_switch_ctx *ctx, void *op_ctx);
};

struct sss_cred_switch_ctx {
    const struct sss_cred_switch_ops *ops;
    void *op_ctx;
    enum sss_cred_switch_direction direction;
    enum sss_cred_switch_status status;
    struct sss_cred_ids origin;
    struct sss_cred_ids target;
    unsigned int attempted_steps;
    unsigned int completed_steps;
    unsigned int rolled_back_steps;
    bool fallback_used;
    bool signal_mask_saved;
    sigset_t old_signal_mask;
};

/**
 * Capture the current IDs and construct the target state.  No IDs are changed
 * by this function.  The target is derived from the captured state:
 *
 *  - TO_USER:    euid <- ruid, egid <- rgid
 *  - TO_SERVICE: euid <- suid, egid <- sgid
 *
 * This preserves the real and saved IDs, matching the existing contract of
 * switch_to_user() and switch_to_service().
 */
errno_t sss_cred_switch_begin(struct sss_cred_switch_ctx *ctx,
                              const struct sss_cred_switch_ops *ops,
                              void *op_ctx,
                              enum sss_cred_switch_direction direction);

/**
 * Advance the state machine.  In the happy path all required steps are
 * applied and the target state is verified.  On any failure, every attempted
 * step is rolled back in reverse order and the result is verified.  If normal
 * rollback fails, the rescue callback is used.  A transaction whose state
 * cannot be restored is marked SSS_CRED_SWITCH_FATAL and ENOTRECOVERABLE is
 * returned.
 *
 * Calling run again while ACTIVE is idempotent and only verifies the state.
 */
errno_t sss_cred_switch_run(struct sss_cred_switch_ctx *ctx);

/**
 * Verify the target state and commit the transaction.  If verification fails
 * the state machine attempts to roll back to the captured origin state.
 */
errno_t sss_cred_switch_commit(struct sss_cred_switch_ctx *ctx);

/**
 * Roll back every attempted step to the captured origin state.  This can be
 * used by callers that need to revert a successful switch because a later
 * operation failed (for example while verifying a ccache).
 */
errno_t sss_cred_switch_rollback(struct sss_cred_switch_ctx *ctx);

/**
 * Check the current process IDs against the expected state.  In ACTIVE or
 * COMMITTED state the expected state is the transaction target; after a
 * rollback it is the captured origin state.
 */
bool sss_cred_switch_is_consistent(const struct sss_cred_switch_ctx *ctx);

static inline unsigned int
sss_cred_switch_completed_steps(const struct sss_cred_switch_ctx *ctx)
{
    return ctx == NULL ? 0 : ctx->completed_steps;
}

const char *sss_cred_switch_step_name(enum sss_cred_switch_step step);

const struct sss_cred_switch_ops *sss_cred_switch_default_ops(void);

#endif /* __SSSD_UTIL_CRED_SWITCH_H__ */
