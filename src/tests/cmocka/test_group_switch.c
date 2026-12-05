#define _GNU_SOURCE

#include <stdarg.h>
#include <stddef.h>
#include <setjmp.h>
#include <string.h>
#include <stdlib.h>
#include <time.h>

#include <cmocka.h>

#include "util/group_switch.h"

#define PERF_GROUPS 10000
#define PERF_LIMIT_MS 200

struct mock_group_state {
    struct sss_group_set current;
    struct sss_group_set last_set;
    int get_calls;
    int set_calls;
    int fail_set_call;
    int fail_set_call2;
};

static void set_group_values(struct sss_group_set *groups,
                             const gid_t *gids, size_t count)
{
    sss_group_set_free(groups);
    assert_int_equal(sss_group_set_from_array(groups, gids, count), EOK);
}

static errno_t mock_get_groups(struct sss_group_set *groups, void *op_ctx)
{
    struct mock_group_state *mock = op_ctx;

    mock->get_calls++;
    sss_group_set_free(groups);
    assert_int_equal(sss_group_set_from_array(groups, mock->current.gids,
                                              mock->current.count), EOK);
    return EOK;
}

static errno_t mock_set_groups(const struct sss_group_set *groups,
                               void *op_ctx)
{
    struct mock_group_state *mock = op_ctx;

    mock->set_calls++;
    if (mock->fail_set_call == mock->set_calls
            || mock->fail_set_call2 == mock->set_calls) {
        return EPERM;
    }

    sss_group_set_free(&mock->last_set);
    assert_int_equal(sss_group_set_from_array(&mock->last_set,
                                              groups->gids, groups->count), EOK);
    set_group_values(&mock->current, groups->gids, groups->count);
    return EOK;
}

static const struct sss_group_switch_ops mock_ops = {
    .get_groups = mock_get_groups,
    .set_groups = mock_set_groups
};

static void mock_init(struct mock_group_state *mock,
                      const gid_t *current, size_t current_count)
{
    memset(mock, 0, sizeof(*mock));
    sss_group_set_init(&mock->current);
    sss_group_set_init(&mock->last_set);
    set_group_values(&mock->current, current, current_count);
}

static void mock_free(struct mock_group_state *mock)
{
    sss_group_set_free(&mock->current);
    sss_group_set_free(&mock->last_set);
}

static void assert_groups(const struct sss_group_set *groups,
                          const gid_t *expected, size_t expected_count)
{
    struct sss_group_set expected_set;

    sss_group_set_init(&expected_set);
    assert_int_equal(sss_group_set_from_array(&expected_set, expected,
                                              expected_count), EOK);
    assert_true(sss_group_set_equal(groups, &expected_set));
    sss_group_set_free(&expected_set);
}

static void test_empty_target_clears_current(void **state)
{
    struct mock_group_state mock;
    struct sss_group_switch_ctx ctx;
    gid_t current[] = { 10, 20 };
    errno_t ret;

    (void) state;
    mock_init(&mock, current, 2);

    ret = sss_group_switch_begin(&ctx, &mock_ops, &mock, NULL, 0);
    assert_int_equal(ret, EOK);
    assert_int_equal(ctx.diff.removed.count, 2);
    assert_int_equal(ctx.diff.added.count, 0);

    ret = sss_group_switch_apply(&ctx);
    assert_int_equal(ret, EOK);
    assert_int_equal(ctx.status, SSS_GROUP_SWITCH_APPLIED);
    assert_int_equal(mock.set_calls, 1);
    assert_int_equal(mock.current.count, 0);

    sss_group_switch_free(&ctx);
    mock_free(&mock);
}

static void test_empty_to_empty_is_noop(void **state)
{
    struct mock_group_state mock;
    struct sss_group_switch_ctx ctx;
    errno_t ret;

    (void) state;
    mock_init(&mock, NULL, 0);

    ret = sss_group_switch_begin(&ctx, &mock_ops, &mock, NULL, 0);
    assert_int_equal(ret, EOK);
    assert_int_equal(ctx.diff.removed.count, 0);
    assert_int_equal(ctx.diff.added.count, 0);

    ret = sss_group_switch_apply(&ctx);
    assert_int_equal(ret, EOK);
    assert_int_equal(ctx.status, SSS_GROUP_SWITCH_APPLIED);
    assert_int_equal(mock.set_calls, 0);

    sss_group_switch_free(&ctx);
    mock_free(&mock);
}

static void test_duplicate_ids_are_normalized(void **state)
{
    struct mock_group_state mock;
    struct sss_group_switch_ctx ctx;
    gid_t current[] = { 10, 20 };
    gid_t target[] = { 20, 30, 30, 20 };
    gid_t expected[] = { 20, 30 };
    errno_t ret;

    (void) state;
    mock_init(&mock, current, 2);

    ret = sss_group_switch_begin(&ctx, &mock_ops, &mock,
                                 target, sizeof(target) / sizeof(target[0]));
    assert_int_equal(ret, EOK);
    assert_int_equal(ctx.duplicate_ids, 2);
    assert_int_equal(ctx.target.count, 2);
    assert_int_equal(ctx.diff.removed.count, 1);
    assert_int_equal(ctx.diff.added.count, 1);
    assert_int_equal(ctx.diff.unchanged, 1);

    ret = sss_group_switch_apply(&ctx);
    assert_int_equal(ret, EOK);
    assert_groups(&mock.last_set, expected, 2);
    assert_groups(&mock.current, expected, 2);

    sss_group_switch_free(&ctx);
    mock_free(&mock);
}

static void test_concurrently_deleted_group(void **state)
{
    struct mock_group_state mock;
    struct sss_group_switch_ctx ctx;
    gid_t current[] = { 100, 101 };
    gid_t target[] = { 100, 102 };
    gid_t removed[] = { 101 };
    gid_t added[] = { 102 };
    errno_t ret;

    (void) state;
    mock_init(&mock, current, 2);

    ret = sss_group_switch_begin(&ctx, &mock_ops, &mock, target, 2);
    assert_int_equal(ret, EOK);
    assert_groups(&ctx.diff.removed, removed, 1);
    assert_groups(&ctx.diff.added, added, 1);
    assert_int_equal(ctx.diff.unchanged, 1);

    ret = sss_group_switch_apply(&ctx);
    assert_int_equal(ret, EOK);
    assert_groups(&mock.current, target, 2);

    sss_group_switch_free(&ctx);
    mock_free(&mock);
}

static void test_group_limit_exceeded(void **state)
{
    struct mock_group_state mock;
    struct sss_group_switch_ctx ctx;
    gid_t current[] = { 10, 20 };
    gid_t target[] = { 30, 40, 50, 60 };
    errno_t ret;

    (void) state;
    mock_init(&mock, current, 2);

    ret = sss_group_switch_begin(&ctx, &mock_ops, &mock, target, 4);
    assert_int_equal(ret, EOK);
    ctx.max_groups = 3;

    ret = sss_group_switch_apply(&ctx);
    assert_int_equal(ret, E2BIG);
    assert_int_equal(ctx.status, SSS_GROUP_SWITCH_FALLBACK_CLEARED);
    assert_true(ctx.capacity_exceeded);
    assert_true(ctx.fallback_used);
    assert_int_equal(mock.set_calls, 1);
    assert_int_equal(mock.current.count, 0);

    sss_group_switch_free(&ctx);
    mock_free(&mock);
}

static void test_apply_failure_falls_back_to_clear(void **state)
{
    struct mock_group_state mock;
    struct sss_group_switch_ctx ctx;
    gid_t current[] = { 10, 20 };
    gid_t target[] = { 10, 30 };
    errno_t ret;

    (void) state;
    mock_init(&mock, current, 2);
    mock.fail_set_call = 1;

    ret = sss_group_switch_begin(&ctx, &mock_ops, &mock, target, 2);
    assert_int_equal(ret, EOK);

    ret = sss_group_switch_apply(&ctx);
    assert_int_equal(ret, EPERM);
    assert_int_equal(ctx.status, SSS_GROUP_SWITCH_FALLBACK_CLEARED);
    assert_true(ctx.fallback_used);
    assert_int_equal(ctx.fallback_error, EOK);
    assert_int_equal(mock.set_calls, 2);
    assert_int_equal(mock.current.count, 0);

    sss_group_switch_free(&ctx);
    mock_free(&mock);
}

static void test_apply_and_fallback_failure_is_fatal(void **state)
{
    struct mock_group_state mock;
    struct sss_group_switch_ctx ctx;
    gid_t current[] = { 10, 20 };
    gid_t target[] = { 10, 30 };
    errno_t ret;

    (void) state;
    mock_init(&mock, current, 2);
    mock.fail_set_call = 1;
    mock.fail_set_call2 = 2;

    ret = sss_group_switch_begin(&ctx, &mock_ops, &mock, target, 2);
    assert_int_equal(ret, EOK);

    ret = sss_group_switch_apply(&ctx);
    assert_int_equal(ret, ENOTRECOVERABLE);
    assert_int_equal(ctx.status, SSS_GROUP_SWITCH_FATAL);
    assert_true(ctx.fallback_used);
    assert_int_equal(ctx.fallback_error, EPERM);
    assert_int_equal(mock.set_calls, 2);

    sss_group_switch_free(&ctx);
    mock_free(&mock);
}

static void test_successful_apply_can_rollback(void **state)
{
    struct mock_group_state mock;
    struct sss_group_switch_ctx ctx;
    gid_t current[] = { 10, 20 };
    gid_t target[] = { 20, 30 };
    errno_t ret;

    (void) state;
    mock_init(&mock, current, 2);

    ret = sss_group_switch_begin(&ctx, &mock_ops, &mock, target, 2);
    assert_int_equal(ret, EOK);
    ret = sss_group_switch_apply(&ctx);
    assert_int_equal(ret, EOK);
    assert_groups(&mock.current, target, 2);

    ret = sss_group_switch_rollback(&ctx);
    assert_int_equal(ret, EOK);
    assert_int_equal(ctx.status, SSS_GROUP_SWITCH_ROLLED_BACK);
    assert_groups(&mock.current, current, 2);

    sss_group_switch_free(&ctx);
    mock_free(&mock);
}

static long elapsed_ms(const struct timespec *start,
                       const struct timespec *end)
{
    return (end->tv_sec - start->tv_sec) * 1000L
           + (end->tv_nsec - start->tv_nsec) / 1000000L;
}

static void test_10000_group_diff_performance(void **state)
{
    struct sss_group_set current;
    struct sss_group_set target;
    struct sss_group_diff diff;
    struct timespec start;
    struct timespec end;
    gid_t *current_gids;
    gid_t *target_gids;
    long duration;
    size_t i;
    errno_t ret;

    (void) state;

    current_gids = malloc(PERF_GROUPS * sizeof(gid_t));
    target_gids = malloc(PERF_GROUPS * sizeof(gid_t));
    assert_non_null(current_gids);
    assert_non_null(target_gids);

    for (i = 0; i < PERF_GROUPS; i++) {
        current_gids[i] = (gid_t) i;
        target_gids[i] = (gid_t) (i + PERF_GROUPS);
    }

    sss_group_set_init(&current);
    sss_group_set_init(&target);
    assert_int_equal(sss_group_set_from_array(&current, current_gids,
                                              PERF_GROUPS), EOK);
    assert_int_equal(sss_group_set_from_array(&target, target_gids,
                                              PERF_GROUPS), EOK);

    clock_gettime(CLOCK_MONOTONIC, &start);
    ret = sss_group_set_diff(&current, &target, &diff);
    clock_gettime(CLOCK_MONOTONIC, &end);
    assert_int_equal(ret, EOK);

    duration = elapsed_ms(&start, &end);
    print_message("%d group diff took %ld ms\n", PERF_GROUPS, duration);

    assert_int_equal(diff.removed.count, PERF_GROUPS);
    assert_int_equal(diff.added.count, PERF_GROUPS);
    assert_true(duration <= PERF_LIMIT_MS);

    sss_group_diff_free(&diff);
    sss_group_set_free(&target);
    sss_group_set_free(&current);
    free(target_gids);
    free(current_gids);
}

int main(void)
{
    const struct CMUnitTest tests[] = {
        cmocka_unit_test(test_empty_target_clears_current),
        cmocka_unit_test(test_empty_to_empty_is_noop),
        cmocka_unit_test(test_duplicate_ids_are_normalized),
        cmocka_unit_test(test_concurrently_deleted_group),
        cmocka_unit_test(test_group_limit_exceeded),
        cmocka_unit_test(test_apply_failure_falls_back_to_clear),
        cmocka_unit_test(test_apply_and_fallback_failure_is_fatal),
        cmocka_unit_test(test_successful_apply_can_rollback),
        cmocka_unit_test(test_10000_group_diff_performance),
    };

    return cmocka_run_group_tests(tests, NULL, NULL);
}
