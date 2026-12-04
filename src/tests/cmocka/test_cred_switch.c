#define _GNU_SOURCE

#include <signal.h>
#include <stdarg.h>
#include <stddef.h>
#include <setjmp.h>
#include <string.h>
#include <time.h>
#include <unistd.h>

#include <cmocka.h>

#include "util/cred_switch.h"

#define INVALID_UID ((uid_t) -1)
#define INVALID_GID ((gid_t) -1)
#define PERF_SWITCHES 10000
#define PERF_LIMIT_MS 300

struct mock_cred_state {
    struct sss_cred_ids ids;
    int get_calls;
    int uid_calls;
    int gid_calls;
    int fail_get_call;
    int fail_uid_call;
    int fail_uid_call2;
    int fail_gid_call;
    int apply_on_failed_uid;
    int drop_uid_change_call;
    int raise_uid_signal_call;
    int rescue_calls;
    int rescue_fail;
    int fatal_calls;
};

static volatile sig_atomic_t signal_seen;

static void signal_handler(int signum)
{
    (void) signum;
    signal_seen++;
}

static errno_t mock_get_ids(struct sss_cred_ids *ids, void *op_ctx)
{
    struct mock_cred_state *state = op_ctx;

    state->get_calls++;
    if (state->fail_get_call == state->get_calls) {
        return EIO;
    }

    *ids = state->ids;
    return EOK;
}

static errno_t mock_set_resuid(uid_t ruid, uid_t euid, uid_t suid, void *op_ctx)
{
    struct mock_cred_state *state = op_ctx;

    state->uid_calls++;

    if (ruid != INVALID_UID || suid != INVALID_UID) {
        return EINVAL;
    }

    if (state->raise_uid_signal_call == state->uid_calls) {
        raise(SIGUSR1);
    }

    if (state->fail_uid_call == state->uid_calls
            || state->fail_uid_call2 == state->uid_calls) {
        if (state->apply_on_failed_uid
                && state->fail_uid_call == state->uid_calls) {
            state->ids.euid = euid;
        }
        return EPERM;
    }

    if (state->drop_uid_change_call == state->uid_calls) {
        return EOK;
    }

    state->ids.euid = euid;
    return EOK;
}

static errno_t mock_set_resgid(gid_t rgid, gid_t egid, gid_t sgid, void *op_ctx)
{
    struct mock_cred_state *state = op_ctx;

    state->gid_calls++;

    if (rgid != INVALID_GID || sgid != INVALID_GID) {
        return EINVAL;
    }

    if (state->fail_gid_call == state->gid_calls) {
        return EPERM;
    }

    state->ids.egid = egid;
    return EOK;
}

static errno_t mock_rescue(const struct sss_cred_ids *restore, void *op_ctx)
{
    struct mock_cred_state *state = op_ctx;

    state->rescue_calls++;
    if (state->rescue_fail) {
        return EPERM;
    }

    state->ids = *restore;
    return EOK;
}

static void mock_fatal(const struct sss_cred_switch_ctx *ctx, void *op_ctx)
{
    struct mock_cred_state *state = op_ctx;

    (void) ctx;
    state->fatal_calls++;
}

static const struct sss_cred_switch_ops mock_ops = {
    .get_ids = mock_get_ids,
    .set_resuid = mock_set_resuid,
    .set_resgid = mock_set_resgid,
    .rescue = mock_rescue,
    .fatal = mock_fatal
};

static void service_to_user_ids(struct mock_cred_state *state)
{
    memset(state, 0, sizeof(*state));
    state->ids.ruid = 1000;
    state->ids.euid = 0;
    state->ids.suid = 0;
    state->ids.rgid = 1000;
    state->ids.egid = 0;
    state->ids.sgid = 0;
}

static void assert_service_state(const struct sss_cred_ids *ids)
{
    assert_int_equal(ids->ruid, 1000);
    assert_int_equal(ids->euid, 0);
    assert_int_equal(ids->suid, 0);
    assert_int_equal(ids->rgid, 1000);
    assert_int_equal(ids->egid, 0);
    assert_int_equal(ids->sgid, 0);
}

static void assert_user_state(const struct sss_cred_ids *ids)
{
    assert_int_equal(ids->ruid, 1000);
    assert_int_equal(ids->euid, 1000);
    assert_int_equal(ids->suid, 0);
    assert_int_equal(ids->rgid, 1000);
    assert_int_equal(ids->egid, 1000);
    assert_int_equal(ids->sgid, 0);
}

static void test_midway_failure_rolls_back(void **state)
{
    struct mock_cred_state mock;
    struct sss_cred_switch_ctx ctx;
    errno_t ret;

    (void) state;
    service_to_user_ids(&mock);

    mock.fail_uid_call = 1;
    mock.apply_on_failed_uid = 1;

    ret = sss_cred_switch_begin(&ctx, &mock_ops, &mock,
                                SSS_CRED_SWITCH_TO_USER);
    assert_int_equal(ret, EOK);

    ret = sss_cred_switch_run(&ctx);
    assert_int_equal(ret, EPERM);
    assert_int_equal(ctx.status, SSS_CRED_SWITCH_ROLLED_BACK);
    assert_int_equal(ctx.attempted_steps,
                     SSS_CRED_SWITCH_STEP_EUID | SSS_CRED_SWITCH_STEP_EGID);
    assert_int_equal(ctx.completed_steps, SSS_CRED_SWITCH_STEP_EGID);
    assert_int_equal(ctx.rolled_back_steps,
                     SSS_CRED_SWITCH_STEP_EUID | SSS_CRED_SWITCH_STEP_EGID);
    assert_int_equal(ctx.fallback_used, false);
    assert_true(sss_cred_switch_is_consistent(&ctx));
    assert_service_state(&mock.ids);
    assert_int_equal(mock.rescue_calls, 0);
}

static void test_gid_failure_rolls_back(void **state)
{
    struct mock_cred_state mock;
    struct sss_cred_switch_ctx ctx;
    errno_t ret;

    (void) state;

    memset(&mock, 0, sizeof(mock));
    mock.ids.ruid = 1000;
    mock.ids.euid = 1000;
    mock.ids.suid = 0;
    mock.ids.rgid = 1000;
    mock.ids.egid = 1000;
    mock.ids.sgid = 0;
    mock.fail_gid_call = 1;

    ret = sss_cred_switch_begin(&ctx, &mock_ops, &mock,
                                SSS_CRED_SWITCH_TO_SERVICE);
    assert_int_equal(ret, EOK);

    ret = sss_cred_switch_run(&ctx);
    assert_int_equal(ret, EPERM);
    assert_int_equal(ctx.status, SSS_CRED_SWITCH_ROLLED_BACK);
    assert_int_equal(ctx.completed_steps, SSS_CRED_SWITCH_STEP_EUID);
    assert_user_state(&mock.ids);
    assert_true(sss_cred_switch_is_consistent(&ctx));
}

static void test_rollback_failure_uses_rescue(void **state)
{
    struct mock_cred_state mock;
    struct sss_cred_switch_ctx ctx;
    errno_t ret;

    (void) state;
    service_to_user_ids(&mock);

    mock.fail_uid_call = 1;
    mock.fail_uid_call2 = 2;
    mock.apply_on_failed_uid = 1;

    ret = sss_cred_switch_begin(&ctx, &mock_ops, &mock,
                                SSS_CRED_SWITCH_TO_USER);
    assert_int_equal(ret, EOK);

    ret = sss_cred_switch_run(&ctx);
    assert_int_equal(ret, EPERM);
    assert_int_equal(ctx.status, SSS_CRED_SWITCH_ROLLED_BACK);
    assert_int_equal(ctx.fallback_used, true);
    assert_int_equal(mock.rescue_calls, 1);
    assert_int_equal(mock.fatal_calls, 0);
    assert_true(sss_cred_switch_is_consistent(&ctx));
    assert_service_state(&mock.ids);
}

static void test_silent_step_failure_is_detected(void **state)
{
    struct mock_cred_state mock;
    struct sss_cred_switch_ctx ctx;
    errno_t ret;

    (void) state;
    service_to_user_ids(&mock);
    mock.drop_uid_change_call = 1;

    ret = sss_cred_switch_begin(&ctx, &mock_ops, &mock,
                                SSS_CRED_SWITCH_TO_USER);
    assert_int_equal(ret, EOK);

    ret = sss_cred_switch_run(&ctx);
    assert_int_equal(ret, EIO);
    assert_int_equal(ctx.status, SSS_CRED_SWITCH_ROLLED_BACK);
    assert_int_equal(ctx.fallback_used, false);
    assert_true(sss_cred_switch_is_consistent(&ctx));
    assert_service_state(&mock.ids);
}

static void test_rescue_failure_is_fatal(void **state)
{
    struct mock_cred_state mock;
    struct sss_cred_switch_ctx ctx;
    errno_t ret;

    (void) state;
    service_to_user_ids(&mock);

    mock.fail_uid_call = 1;
    mock.fail_uid_call2 = 2;
    mock.apply_on_failed_uid = 1;
    mock.rescue_fail = 1;

    ret = sss_cred_switch_begin(&ctx, &mock_ops, &mock,
                                SSS_CRED_SWITCH_TO_USER);
    assert_int_equal(ret, EOK);

    ret = sss_cred_switch_run(&ctx);
    assert_int_equal(ret, ENOTRECOVERABLE);
    assert_int_equal(ctx.status, SSS_CRED_SWITCH_FATAL);
    assert_int_equal(ctx.fallback_used, false);
    assert_int_equal(mock.fatal_calls, 1);
    assert_false(sss_cred_switch_is_consistent(&ctx));
    assert_int_equal(mock.ids.euid, 1000);
}

static void test_repeated_switching(void **state)
{
    struct mock_cred_state mock;
    struct sss_cred_switch_ctx ctx;
    int i;
    errno_t ret;

    (void) state;
    service_to_user_ids(&mock);

    for (i = 0; i < 4; i++) {
        enum sss_cred_switch_direction direction =
            (i % 2 == 0) ? SSS_CRED_SWITCH_TO_USER
                         : SSS_CRED_SWITCH_TO_SERVICE;

        ret = sss_cred_switch_begin(&ctx, &mock_ops, &mock, direction);
        assert_int_equal(ret, EOK);
        ret = sss_cred_switch_run(&ctx);
        assert_int_equal(ret, EOK);
        ret = sss_cred_switch_commit(&ctx);
        assert_int_equal(ret, EOK);

        if (direction == SSS_CRED_SWITCH_TO_USER) {
            assert_user_state(&mock.ids);
        } else {
            assert_service_state(&mock.ids);
        }
    }

    ret = sss_cred_switch_begin(&ctx, &mock_ops, &mock,
                                SSS_CRED_SWITCH_TO_SERVICE);
    assert_int_equal(ret, EOK);
    ret = sss_cred_switch_run(&ctx);
    assert_int_equal(ret, EOK);
    assert_int_equal(ctx.completed_steps, SSS_CRED_SWITCH_STEP_NONE);
    ret = sss_cred_switch_commit(&ctx);
    assert_int_equal(ret, EOK);
    assert_service_state(&mock.ids);
}

static void test_explicit_rollback_after_success(void **state)
{
    struct mock_cred_state mock;
    struct sss_cred_switch_ctx ctx;
    errno_t ret;

    (void) state;
    service_to_user_ids(&mock);

    ret = sss_cred_switch_begin(&ctx, &mock_ops, &mock,
                                SSS_CRED_SWITCH_TO_USER);
    assert_int_equal(ret, EOK);
    ret = sss_cred_switch_run(&ctx);
    assert_int_equal(ret, EOK);
    assert_user_state(&mock.ids);
    assert_int_equal(ctx.completed_steps,
                     SSS_CRED_SWITCH_STEP_EUID | SSS_CRED_SWITCH_STEP_EGID);

    ret = sss_cred_switch_rollback(&ctx);
    assert_int_equal(ret, EOK);
    assert_int_equal(ctx.status, SSS_CRED_SWITCH_ROLLED_BACK);
    assert_int_equal(ctx.rolled_back_steps,
                     SSS_CRED_SWITCH_STEP_EUID | SSS_CRED_SWITCH_STEP_EGID);
    assert_service_state(&mock.ids);
    assert_true(sss_cred_switch_is_consistent(&ctx));

    ret = sss_cred_switch_rollback(&ctx);
    assert_int_equal(ret, EOK);
    assert_service_state(&mock.ids);
}

static void test_signal_during_switch(void **state)
{
    struct mock_cred_state mock;
    struct sss_cred_switch_ctx ctx;
    struct sigaction action;
    struct sigaction old_action;
    errno_t ret;

    (void) state;

    memset(&action, 0, sizeof(action));
    action.sa_handler = signal_handler;
    sigemptyset(&action.sa_mask);
    sigaction(SIGUSR1, &action, &old_action);
    signal_seen = 0;

    service_to_user_ids(&mock);
    mock.raise_uid_signal_call = 1;

    ret = sss_cred_switch_begin(&ctx, &mock_ops, &mock,
                                SSS_CRED_SWITCH_TO_USER);
    assert_int_equal(ret, EOK);
    ret = sss_cred_switch_run(&ctx);
    assert_int_equal(ret, EOK);
    assert_int_equal(signal_seen, 1);
    assert_user_state(&mock.ids);

    ret = sss_cred_switch_commit(&ctx);
    assert_int_equal(ret, EOK);

    service_to_user_ids(&mock);
    mock.raise_uid_signal_call = 1;
    mock.fail_uid_call = 1;
    signal_seen = 0;

    ret = sss_cred_switch_begin(&ctx, &mock_ops, &mock,
                                SSS_CRED_SWITCH_TO_USER);
    assert_int_equal(ret, EOK);
    ret = sss_cred_switch_run(&ctx);
    assert_int_equal(ret, EPERM);
    assert_int_equal(signal_seen, 1);
    assert_service_state(&mock.ids);
    assert_true(sss_cred_switch_is_consistent(&ctx));

    sigaction(SIGUSR1, &old_action, NULL);
}

static long elapsed_ms(const struct timespec *start,
                       const struct timespec *end)
{
    return (end->tv_sec - start->tv_sec) * 1000L
           + (end->tv_nsec - start->tv_nsec) / 1000000L;
}

static void test_state_machine_performance(void **state)
{
    struct mock_cred_state mock;
    struct sss_cred_switch_ctx ctx;
    struct timespec start;
    struct timespec end;
    long duration;
    int i;
    errno_t ret;

    (void) state;
    service_to_user_ids(&mock);

    clock_gettime(CLOCK_MONOTONIC, &start);
    for (i = 0; i < PERF_SWITCHES; i++) {
        enum sss_cred_switch_direction direction =
            (i % 2 == 0) ? SSS_CRED_SWITCH_TO_USER
                         : SSS_CRED_SWITCH_TO_SERVICE;

        ret = sss_cred_switch_begin(&ctx, &mock_ops, &mock, direction);
        assert_int_equal(ret, EOK);
        ret = sss_cred_switch_run(&ctx);
        assert_int_equal(ret, EOK);
        ret = sss_cred_switch_commit(&ctx);
        assert_int_equal(ret, EOK);
    }
    clock_gettime(CLOCK_MONOTONIC, &end);

    duration = elapsed_ms(&start, &end);
    print_message("%d credential switches took %ld ms\n",
                  PERF_SWITCHES, duration);
    assert_true(duration <= PERF_LIMIT_MS);
}

int main(void)
{
    const struct CMUnitTest tests[] = {
        cmocka_unit_test(test_midway_failure_rolls_back),
        cmocka_unit_test(test_gid_failure_rolls_back),
        cmocka_unit_test(test_rollback_failure_uses_rescue),
        cmocka_unit_test(test_silent_step_failure_is_detected),
        cmocka_unit_test(test_rescue_failure_is_fatal),
        cmocka_unit_test(test_repeated_switching),
        cmocka_unit_test(test_explicit_rollback_after_success),
        cmocka_unit_test(test_signal_during_switch),
        cmocka_unit_test(test_state_machine_performance),
    };

    return cmocka_run_group_tests(tests, NULL, NULL);
}
