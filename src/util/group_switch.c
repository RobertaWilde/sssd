#define _GNU_SOURCE

#include <grp.h>
#include <stdint.h>
#include <stdlib.h>
#include <string.h>

#include "util/group_switch.h"

static int compare_gid(const void *left, const void *right)
{
    const gid_t *l = left;
    const gid_t *r = right;

    if (*l < *r) {
        return -1;
    }
    if (*l > *r) {
        return 1;
    }
    return 0;
}

void sss_group_set_init(struct sss_group_set *groups)
{
    if (groups == NULL) {
        return;
    }

    memset(groups, 0, sizeof(*groups));
}

void sss_group_set_free(struct sss_group_set *groups)
{
    if (groups == NULL) {
        return;
    }

    free(groups->gids);
    sss_group_set_init(groups);
}

errno_t sss_group_set_reserve(struct sss_group_set *groups, size_t count)
{
    gid_t *gids;
    size_t capacity;

    if (groups == NULL) {
        return EINVAL;
    }

    if (count <= groups->capacity) {
        return EOK;
    }

    capacity = groups->capacity == 0 ? 16 : groups->capacity;
    while (capacity < count) {
        if (capacity > SIZE_MAX / 2) {
            capacity = count;
            break;
        }
        capacity *= 2;
    }

    if (capacity > SIZE_MAX / sizeof(gid_t)) {
        return EOVERFLOW;
    }

    gids = realloc(groups->gids, capacity * sizeof(gid_t));
    if (gids == NULL) {
        return ENOMEM;
    }

    groups->gids = gids;
    groups->capacity = capacity;
    return EOK;
}

errno_t sss_group_set_add(struct sss_group_set *groups, gid_t gid)
{
    errno_t ret;

    if (groups == NULL) {
        return EINVAL;
    }

    ret = sss_group_set_reserve(groups, groups->count + 1);
    if (ret != EOK) {
        return ret;
    }

    groups->gids[groups->count++] = gid;
    return EOK;
}

errno_t sss_group_set_from_array(struct sss_group_set *groups,
                                 const gid_t *gids, size_t count)
{
    errno_t ret;

    if (groups == NULL || (count != 0 && gids == NULL)) {
        return EINVAL;
    }

    sss_group_set_init(groups);
    if (count == 0) {
        return EOK;
    }

    ret = sss_group_set_reserve(groups, count);
    if (ret != EOK) {
        return ret;
    }

    memcpy(groups->gids, gids, count * sizeof(gid_t));
    groups->count = count;

    return sss_group_set_normalize(groups, NULL);
}

errno_t sss_group_set_normalize(struct sss_group_set *groups,
                                size_t *duplicates)
{
    size_t read_index;
    size_t write_index;
    size_t duplicate_count = 0;

    if (groups == NULL) {
        return EINVAL;
    }

    if (groups->count > 1) {
        qsort(groups->gids, groups->count, sizeof(gid_t), compare_gid);
    }

    write_index = 0;
    for (read_index = 0; read_index < groups->count; read_index++) {
        if (write_index != 0
                && groups->gids[write_index - 1] == groups->gids[read_index]) {
            duplicate_count++;
            continue;
        }

        groups->gids[write_index++] = groups->gids[read_index];
    }
    groups->count = write_index;

    if (duplicates != NULL) {
        *duplicates = duplicate_count;
    }

    return EOK;
}

bool sss_group_set_equal(const struct sss_group_set *left,
                         const struct sss_group_set *right)
{
    if (left == NULL || right == NULL) {
        return false;
    }

    if (left->count != right->count) {
        return false;
    }

    if (left->count == 0) {
        return true;
    }

    return memcmp(left->gids, right->gids,
                  left->count * sizeof(gid_t)) == 0;
}

bool sss_group_set_contains(const struct sss_group_set *groups, gid_t gid)
{
    size_t low;
    size_t high;
    size_t middle;

    if (groups == NULL || groups->count == 0) {
        return false;
    }

    low = 0;
    high = groups->count;
    while (low < high) {
        middle = low + (high - low) / 2;
        if (groups->gids[middle] == gid) {
            return true;
        }
        if (groups->gids[middle] < gid) {
            low = middle + 1;
        } else {
            high = middle;
        }
    }

    return false;
}

size_t sss_group_limit(void)
{
    long limit;

    limit = sysconf(_SC_NGROUPS_MAX);
    if (limit > 0) {
        return (size_t) limit;
    }

#ifdef NGROUPS_MAX
    return (size_t) NGROUPS_MAX;
#else
    return 0;
#endif
}

static errno_t diff_sorted(const struct sss_group_set *current,
                           const struct sss_group_set *target,
                           struct sss_group_diff *diff)
{
    size_t current_index = 0;
    size_t target_index = 0;
    gid_t current_gid;
    gid_t target_gid;
    errno_t ret;

    memset(diff, 0, sizeof(*diff));

    ret = sss_group_set_reserve(&diff->removed, current->count);
    if (ret != EOK) {
        goto fail;
    }

    ret = sss_group_set_reserve(&diff->added, target->count);
    if (ret != EOK) {
        goto fail;
    }

    while (current_index < current->count && target_index < target->count) {
        current_gid = current->gids[current_index];
        target_gid = target->gids[target_index];

        if (current_gid == target_gid) {
            diff->unchanged++;
            current_index++;
            target_index++;
        } else if (current_gid < target_gid) {
            diff->removed.gids[diff->removed.count++] = current_gid;
            current_index++;
        } else {
            diff->added.gids[diff->added.count++] = target_gid;
            target_index++;
        }
    }

    while (current_index < current->count) {
        diff->removed.gids[diff->removed.count++] =
            current->gids[current_index++];
    }

    while (target_index < target->count) {
        diff->added.gids[diff->added.count++] =
            target->gids[target_index++];
    }

    return EOK;

fail:
    sss_group_diff_free(diff);
    return ret;
}

errno_t sss_group_set_diff(const struct sss_group_set *current,
                           const struct sss_group_set *target,
                           struct sss_group_diff *diff)
{
    struct sss_group_set current_normalized;
    struct sss_group_set target_normalized;
    errno_t ret;

    if (current == NULL || target == NULL || diff == NULL) {
        return EINVAL;
    }

    memset(diff, 0, sizeof(*diff));
    sss_group_set_init(&current_normalized);
    sss_group_set_init(&target_normalized);

    ret = sss_group_set_from_array(&current_normalized,
                                   current->gids, current->count);
    if (ret != EOK) {
        goto done;
    }

    ret = sss_group_set_from_array(&target_normalized,
                                   target->gids, target->count);
    if (ret != EOK) {
        goto done;
    }

    ret = diff_sorted(&current_normalized, &target_normalized, diff);

done:
    sss_group_set_free(&current_normalized);
    sss_group_set_free(&target_normalized);
    return ret;
}

void sss_group_diff_free(struct sss_group_diff *diff)
{
    if (diff == NULL) {
        return;
    }

    sss_group_set_free(&diff->removed);
    sss_group_set_free(&diff->added);
    diff->unchanged = 0;
}

static errno_t native_get_groups(struct sss_group_set *groups, void *op_ctx)
{
    int count;
    gid_t *gids;
    size_t duplicates = 0;
    errno_t ret;

    (void) op_ctx;

    count = getgroups(0, NULL);
    if (count < 0) {
        return errno;
    }

    if (count == 0) {
        sss_group_set_init(groups);
        return EOK;
    }

    gids = calloc((size_t) count, sizeof(gid_t));
    if (gids == NULL) {
        return ENOMEM;
    }

    count = getgroups(count, gids);
    if (count < 0) {
        ret = errno;
        free(gids);
        return ret;
    }

    sss_group_set_init(groups);
    groups->gids = gids;
    groups->count = (size_t) count;
    groups->capacity = (size_t) count;

    ret = sss_group_set_normalize(groups, &duplicates);
    if (ret != EOK) {
        sss_group_set_free(groups);
    }

    return ret;
}

static errno_t native_set_groups(const struct sss_group_set *groups,
                                 void *op_ctx)
{
    int ret;

    (void) op_ctx;

    if (groups->count > INT_MAX) {
        return EOVERFLOW;
    }

    ret = setgroups((int) groups->count,
                    groups->count == 0 ? NULL : groups->gids);
    return ret == 0 ? EOK : errno;
}

static const struct sss_group_switch_ops native_ops = {
    .get_groups = native_get_groups,
    .set_groups = native_set_groups
};

const struct sss_group_switch_ops *sss_group_switch_default_ops(void)
{
    return &native_ops;
}

static errno_t read_current_groups(const struct sss_group_switch_ctx *ctx,
                                   struct sss_group_set *groups,
                                   size_t *duplicates)
{
    errno_t ret;

    sss_group_set_init(groups);
    ret = ctx->ops->get_groups(groups, ctx->op_ctx);
    if (ret != EOK) {
        sss_group_set_free(groups);
        return ret;
    }

    ret = sss_group_set_normalize(groups, duplicates);
    if (ret != EOK) {
        sss_group_set_free(groups);
    }

    return ret;
}

errno_t sss_group_switch_begin(struct sss_group_switch_ctx *ctx,
                               const struct sss_group_switch_ops *ops,
                               void *op_ctx,
                               const gid_t *target_gids,
                               size_t target_count)
{
    errno_t ret;

    if (ctx == NULL
            || (target_count != 0 && target_gids == NULL)) {
        return EINVAL;
    }

    if (ops == NULL) {
        ops = sss_group_switch_default_ops();
    }
    if (ops->get_groups == NULL || ops->set_groups == NULL) {
        return EINVAL;
    }

    memset(ctx, 0, sizeof(*ctx));
    ctx->ops = ops;
    ctx->op_ctx = op_ctx;
    ctx->pid = getpid();
    ctx->max_groups = sss_group_limit();
    sss_group_set_init(&ctx->current);
    sss_group_set_init(&ctx->target);

    ret = read_current_groups(ctx, &ctx->current,
                              &ctx->current_duplicate_ids);
    if (ret != EOK) {
        goto fail;
    }

    if (target_count != 0) {
        ret = sss_group_set_reserve(&ctx->target, target_count);
        if (ret != EOK) {
            goto fail;
        }

        memcpy(ctx->target.gids, target_gids,
               target_count * sizeof(gid_t));
        ctx->target.count = target_count;
    }

    ret = sss_group_set_normalize(&ctx->target, &ctx->duplicate_ids);
    if (ret != EOK) {
        goto fail;
    }

    ret = diff_sorted(&ctx->current, &ctx->target, &ctx->diff);
    if (ret != EOK) {
        goto fail;
    }

    if (ctx->max_groups != 0 && ctx->target.count > ctx->max_groups) {
        ctx->capacity_exceeded = true;
    }

    ctx->status = SSS_GROUP_SWITCH_READY;
    return EOK;

fail:
    sss_group_switch_free(ctx);
    return ret;
}

static errno_t clear_groups_as_fallback(struct sss_group_switch_ctx *ctx)
{
    struct sss_group_set empty;
    struct sss_group_set actual;
    errno_t ret;

    sss_group_set_init(&empty);
    sss_group_set_init(&actual);

    ctx->fallback_used = true;
    ctx->fallback_error = ctx->ops->set_groups(&empty, ctx->op_ctx);
    if (ctx->fallback_error != EOK) {
        ctx->status = SSS_GROUP_SWITCH_FATAL;
        return ENOTRECOVERABLE;
    }

    ret = read_current_groups(ctx, &actual, NULL);
    if (ret != EOK || actual.count != 0) {
        sss_group_set_free(&actual);
        ctx->status = SSS_GROUP_SWITCH_FATAL;
        return ENOTRECOVERABLE;
    }

    sss_group_set_free(&actual);
    ctx->status = SSS_GROUP_SWITCH_FALLBACK_CLEARED;
    return ctx->apply_error == EOK ? EIO : ctx->apply_error;
}

errno_t sss_group_switch_apply(struct sss_group_switch_ctx *ctx)
{
    struct sss_group_set actual;
    errno_t ret;

    if (ctx == NULL || ctx->ops == NULL) {
        return EINVAL;
    }

    if (ctx->status == SSS_GROUP_SWITCH_APPLIED) {
        return EOK;
    }

    if (ctx->status == SSS_GROUP_SWITCH_FALLBACK_CLEARED) {
        return ctx->apply_error == EOK ? EIO : ctx->apply_error;
    }

    if (ctx->status == SSS_GROUP_SWITCH_FATAL) {
        return ENOTRECOVERABLE;
    }

    if (ctx->status != SSS_GROUP_SWITCH_READY) {
        return EINVAL;
    }

    if (ctx->max_groups != 0 && ctx->target.count > ctx->max_groups) {
        ctx->capacity_exceeded = true;
        ctx->apply_error = E2BIG;
        return clear_groups_as_fallback(ctx);
    }

    if (ctx->current_duplicate_ids == 0
            && ctx->diff.removed.count == 0
            && ctx->diff.added.count == 0) {
        ctx->status = SSS_GROUP_SWITCH_APPLIED;
        return EOK;
    }

    ret = ctx->ops->set_groups(&ctx->target, ctx->op_ctx);
    if (ret != EOK) {
        ctx->apply_error = ret;
        return clear_groups_as_fallback(ctx);
    }

    ret = read_current_groups(ctx, &actual, NULL);
    if (ret != EOK || !sss_group_set_equal(&actual, &ctx->target)) {
        sss_group_set_free(&actual);
        ctx->apply_error = ret == EOK ? EIO : ret;
        return clear_groups_as_fallback(ctx);
    }

    sss_group_set_free(&actual);
    ctx->apply_error = EOK;
    ctx->status = SSS_GROUP_SWITCH_APPLIED;
    return EOK;
}

errno_t sss_group_switch_rollback(struct sss_group_switch_ctx *ctx)
{
    struct sss_group_set actual;
    struct sss_group_set empty;
    errno_t ret;

    if (ctx == NULL || ctx->ops == NULL) {
        return EINVAL;
    }

    if (ctx->status == SSS_GROUP_SWITCH_ROLLED_BACK) {
        return EOK;
    }

    if (ctx->status == SSS_GROUP_SWITCH_READY) {
        ctx->status = SSS_GROUP_SWITCH_ROLLED_BACK;
        return EOK;
    }

    if (ctx->status == SSS_GROUP_SWITCH_FATAL) {
        return ENOTRECOVERABLE;
    }

    if (ctx->status != SSS_GROUP_SWITCH_APPLIED
            && ctx->status != SSS_GROUP_SWITCH_FALLBACK_CLEARED) {
        return EINVAL;
    }

    ret = ctx->ops->set_groups(&ctx->current, ctx->op_ctx);
    if (ret == EOK) {
        ret = read_current_groups(ctx, &actual, NULL);
        if (ret == EOK && sss_group_set_equal(&actual, &ctx->current)) {
            sss_group_set_free(&actual);
            ctx->status = SSS_GROUP_SWITCH_ROLLED_BACK;
            return EOK;
        }
        sss_group_set_free(&actual);
    }

    sss_group_set_init(&empty);
    if (ctx->ops->set_groups(&empty, ctx->op_ctx) != EOK) {
        ctx->status = SSS_GROUP_SWITCH_FATAL;
        return ENOTRECOVERABLE;
    }

    ctx->status = SSS_GROUP_SWITCH_FATAL;
    return ENOTRECOVERABLE;
}

void sss_group_switch_free(struct sss_group_switch_ctx *ctx)
{
    if (ctx == NULL) {
        return;
    }

    sss_group_set_free(&ctx->current);
    sss_group_set_free(&ctx->target);
    sss_group_diff_free(&ctx->diff);
    memset(ctx, 0, sizeof(*ctx));
}
