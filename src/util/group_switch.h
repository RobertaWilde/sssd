#ifndef __SSSD_UTIL_GROUP_SWITCH_H__
#define __SSSD_UTIL_GROUP_SWITCH_H__

#include <errno.h>
#include <limits.h>
#include <stdbool.h>
#include <stddef.h>
#include <sys/types.h>
#include <unistd.h>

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

struct sss_group_set {
    size_t count;
    size_t capacity;
    gid_t *gids;
};

struct sss_group_diff {
    struct sss_group_set removed;
    struct sss_group_set added;
    size_t unchanged;
};

enum sss_group_switch_status {
    SSS_GROUP_SWITCH_IDLE = 0,
    SSS_GROUP_SWITCH_READY,
    SSS_GROUP_SWITCH_APPLIED,
    SSS_GROUP_SWITCH_ROLLED_BACK,
    SSS_GROUP_SWITCH_FALLBACK_CLEARED,
    SSS_GROUP_SWITCH_FATAL
};

struct sss_group_switch_ops {
    errno_t (*get_groups)(struct sss_group_set *groups, void *op_ctx);
    errno_t (*set_groups)(const struct sss_group_set *groups, void *op_ctx);
};

struct sss_group_switch_ctx {
    const struct sss_group_switch_ops *ops;
    void *op_ctx;

    pid_t pid;
    struct sss_group_set current;
    struct sss_group_set target;
    struct sss_group_diff diff;

    size_t max_groups;
    size_t duplicate_ids;
    size_t current_duplicate_ids;
    bool capacity_exceeded;

    enum sss_group_switch_status status;
    bool fallback_used;
    errno_t apply_error;
    errno_t fallback_error;
};

void sss_group_set_init(struct sss_group_set *groups);
void sss_group_set_free(struct sss_group_set *groups);
errno_t sss_group_set_reserve(struct sss_group_set *groups, size_t count);
errno_t sss_group_set_add(struct sss_group_set *groups, gid_t gid);
errno_t sss_group_set_from_array(struct sss_group_set *groups,
                                 const gid_t *gids, size_t count);
errno_t sss_group_set_normalize(struct sss_group_set *groups,
                                size_t *duplicates);
bool sss_group_set_equal(const struct sss_group_set *left,
                         const struct sss_group_set *right);
bool sss_group_set_contains(const struct sss_group_set *groups, gid_t gid);

size_t sss_group_limit(void);

errno_t sss_group_set_diff(const struct sss_group_set *current,
                           const struct sss_group_set *target,
                           struct sss_group_diff *diff);
void sss_group_diff_free(struct sss_group_diff *diff);

const struct sss_group_switch_ops *sss_group_switch_default_ops(void);

errno_t sss_group_switch_begin(struct sss_group_switch_ctx *ctx,
                               const struct sss_group_switch_ops *ops,
                               void *op_ctx,
                               const gid_t *target_gids,
                               size_t target_count);

errno_t sss_group_switch_apply(struct sss_group_switch_ctx *ctx);
errno_t sss_group_switch_rollback(struct sss_group_switch_ctx *ctx);
void sss_group_switch_free(struct sss_group_switch_ctx *ctx);

#endif /* __SSSD_UTIL_GROUP_SWITCH_H__ */
