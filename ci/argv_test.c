// SPDX-License-Identifier: GPL-2.0-only
// Hosted userspace contract test. No driver, syscall hooks or privileged operations.
#include <assert.h>
#include <errno.h>
#include <stdbool.h>
#include <stdint.h>
#include <stdio.h>
#include <string.h>

#define __user
#define MAX_ARG_STRINGS 0x7fffffff
#define READ_ONCE(x) (x)
#define IS_ERR(p) ((p) == bad_pointer)
#define pr_err(...) ((void)0)
#define unlikely(x) (x)
#define preemptible() (!busy)
#define pagefault_disabled() (blocked)
#ifdef TEST_INSTRUMENTED
#define nova_diag_hit(key) (++hits[(key)])
#define untagged_addr(p) ((const char *)((uintptr_t)(p) & UINT64_C(0x00ffffffffffffff)))
#define expect_event(expr) assert(expr)
static unsigned int hits[128];
#else
#define expect_event(expr) ((void)0)
#endif

static struct {
    bool mm;
    unsigned long min_flt;
    unsigned long maj_flt;
} task = { .mm = true }, *current = &task;

struct user_arg_ptr {
    union {
        const char *const *native;
    } ptr;
};

static const char *const bad_pointer = (const char *)(uintptr_t)-1;
static const char *path_address, *arg_address;
static const char *path_text, *arg_text;
static bool busy, blocked, arg_fault, path_fault, cold, major_page, reached, matched;
static unsigned int path_copies, arg_copies;
static int argc_value;

static int count(struct user_arg_ptr argv, int max)
{
    assert(argv.ptr.native && max == MAX_ARG_STRINGS);
    return argc_value;
}

static const char *get_user_arg_ptr(struct user_arg_ptr argv, int index)
{
    assert(index == 1 && argc_value > index);
    return argv.ptr.native[index];
}

// Simulate the helper's documented behavior. A failed access can leave partial data.
static long strncpy_from_user(char *dst, const char *src, size_t limit)
{
    const char *text;
    bool fail;

    assert(!busy && !blocked && task.mm);
    if (src == path_address) {
        ++path_copies;
        assert(limit == 32);
        text = path_text;
        fail = path_fault;
    } else {
        assert(src == arg_address && limit == 16);
        ++arg_copies;
        text = arg_text;
        fail = arg_fault;
        if (cold && !fail) {
            if (major_page)
                ++current->maj_flt;
            else
                ++current->min_flt;
        }
    }
    size_t length = strlen(text);
    memcpy(dst, text, length < limit ? length + 1 : limit);
    return fail ? -EFAULT : (long)(length < limit ? length : limit);
}

static void ksu_handle_execveat_ksud(const char *path, struct user_arg_ptr *argv);
#include "argv_reader.inc"

static void ksu_handle_execveat_ksud(const char *path, struct user_arg_ptr *argv)
{
    char buf[16];
    const char *expected = !strcmp(path, "/system/bin/init") ? "second_stage" : "-Xzygote";

    reached = true;
    assert(!strcmp(path, path_text));
    matched = check_argv(*argv, 1, expected, buf, sizeof(buf));
}

static void attempt(const char *text)
{
    const char *args[] = { path_address, arg_address, NULL };
    arg_text = text;
    matched = reached = false;
    path_copies = arg_copies = 0;
#ifdef TEST_INSTRUMENTED
    memset(hits, 0, sizeof(hits));
#endif
    ksu_execve_hook_ksud_common(path_address, args);
    assert(path_copies <= 1 && arg_copies <= 1);
}

int main(void)
{
#ifdef TEST_INSTRUMENTED
    _Static_assert(NVD_TOTAL <= 128, "diagnostic test capacity");
#endif
    path_text = "/system/bin/app_process64";
    path_address = (const char *)(uintptr_t)UINT64_C(0x0a00000000001000);
    arg_address = (const char *)(uintptr_t)UINT64_C(0x0b00000000002000);
    argc_value = 2;
    attempt("-Xzygote");
    assert(matched && path_copies == 1 && arg_copies == 1);
    expect_event(hits[NVD_PATH_TAG_OK] && hits[NVD_APP_TAGGED]);
    expect_event(!hits[NVD_APP_MATCH_PAGED]);
    path_text = "/system/bin/init";
    attempt("second_stage");
    assert(matched);
    expect_event(hits[NVD_INIT_READ] && !hits[NVD_APP_READ]);
    attempt("second_stageX");
    assert(!matched);
    path_text = "/system/bin/app_process64";
    cold = true;
    attempt("-Xzygote");
    assert(matched && current->min_flt == 1);
    expect_event(hits[NVD_APP_MATCH_PAGED] && hits[NVD_APP_MINOR]);
    major_page = true;
    attempt("-Xzygote");
    assert(matched && current->maj_flt == 1);
    expect_event(hits[NVD_APP_MATCH_PAGED] && hits[NVD_APP_MAJOR]);
    attempt("-XzygoteX");
    assert(!matched);
    expect_event(hits[NVD_APP_MISMATCH] && !hits[NVD_APP_MATCH_PAGED]);
    attempt("-Xzygote01234567");
    assert(!matched && arg_copies == 1);
    expect_event(hits[NVD_APP_TRUNC]);
    attempt("");
    assert(!matched && arg_copies == 1);
    expect_event(hits[NVD_APP_EMPTY]);
    arg_fault = true;
    attempt("-Xzygote");
    assert(!matched && arg_copies == 1);
    expect_event(hits[NVD_APP_EFAULT] && !hits[NVD_APP_READ]);
    arg_fault = false;
    argc_value = -EFAULT;
    attempt("-Xzygote");
    assert(!matched && !arg_copies);
    expect_event(hits[NVD_APP_COUNT]);
    argc_value = 1;
    attempt("-Xzygote");
    assert(!matched && !arg_copies);
    expect_event(hits[NVD_APP_SHORT]);
    argc_value = 2;
    arg_address = bad_pointer;
    attempt("-Xzygote");
    assert(!matched && !arg_copies);
    expect_event(hits[NVD_APP_PTR]);
    arg_address = NULL;
    attempt("-Xzygote");
    assert(!matched && !arg_copies);
    expect_event(hits[NVD_APP_PTR]);
    path_fault = true;
    attempt("-Xzygote");
    assert(!reached && !arg_copies);
    expect_event(hits[NVD_PATH_FAULT]);
    path_fault = false;
    path_text = "/system/bin/app_process64-123456789";
    attempt("-Xzygote");
    assert(!reached && !arg_copies);
    expect_event(hits[NVD_PATH_TRUNC]);
    path_copies = 0;
    ksu_execve_hook_ksud_common(path_address, NULL);
    ksu_execve_hook_ksud_common(NULL, &arg_address);
    assert(!reached && !path_copies);
    busy = true;
    attempt("-Xzygote");
    assert(!reached && !path_copies);
    expect_event(hits[NVD_CONTEXT_SKIP]);
    busy = false;
    blocked = true;
    attempt("-Xzygote");
    assert(!reached && !path_copies);
    expect_event(hits[NVD_CONTEXT_SKIP]);
    blocked = false;
    task.mm = false;
    attempt("-Xzygote");
    assert(!reached && !path_copies);
    expect_event(hits[NVD_CONTEXT_SKIP]);
    puts("Nova startup reader passed bounded copy, pointer and context checks.");
    return 0;
}
