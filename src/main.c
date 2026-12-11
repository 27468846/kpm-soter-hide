/*
 * soter-hide.kpm v1.3.1 —— 低开销版（修正 hook 签名致命错误）
 *
 * 与 1.2.0 的区别全部围绕“热路径开销”：
 *   1. 每条 syscall 可单独开关（ctl0: on=56 / off=56），不用的直接解挂，不付代价。
 *   2. 每 hook 命中计数（ctl0 "-" 回读），用数据决定哪几条该留。
 *   3. 匹配加速：只拷 128 字节，逐字节先看首字符，命中候选才做 memcmp。
 *   4. 默认静默、allow 白名单（默认 {0}）保持不变。
 *
 * 构建：make KP_DIR=/path/to/KernelPatch TARGET_COMPILE=aarch64-linux-gnu-
 */

#include <compiler.h>
#include <kpmodule.h>
#include <hook.h>
#include <syscall.h>
#include <kputils.h>
#include <linux/printk.h>
#include <linux/string.h>
#include <uapi/asm-generic/unistd.h>

KPM_NAME("soter-hide");
KPM_VERSION("1.3.1");
KPM_LICENSE("GPL v2");
KPM_AUTHOR("Doubao");
KPM_DESCRIPTION("hide Tencent Soter paths, per-syscall switchable, low overhead");

#define ENOENT_ 2
#define MAX_ALLOW 8
#define PATH_MAX_ 128

#ifndef __NR_newfstatat
#define __NR_newfstatat 79
#endif

#define likely(x)   __builtin_expect(!!(x), 1)
#define unlikely(x) __builtin_expect(!!(x), 0)

static const char *const hit_pat[] = {
    "SoterService",
    "soterserver",
    "libsoter",
};
static const unsigned char pat_len[] = {12, 11, 8};
static const unsigned char pat_head[] = {'S', 's', 'l'};
#define HIT_N 3

struct slot {
    int nr;
    int narg;
    int on;
    unsigned long hits;
};

static struct slot slots[] = {
    { 56, 4, 1, 0 },   /* openat      */
    { 48, 3, 1, 0 },   /* faccessat   */
    { 439, 4, 1, 0 },  /* faccessat2  */
    { __NR_newfstatat, 4, 1, 0 },
    { 291, 5, 1, 0 },  /* statx       */
    { 78, 4, 1, 0 },   /* readlinkat  */
};
#define SLOT_N ((int)(sizeof(slots) / sizeof(slots[0])))

static int g_enabled = 1;
static int g_verbose;
static uid_t g_allow[MAX_ALLOW];
static int g_nallow;
static int g_hooked;

/* ---------------- 匹配 ---------------- */

static inline int is_allow(uid_t uid)
{
    int i;

    for (i = 0; i < g_nallow; i++) {
        if (g_allow[i] == uid)
            return 1;
    }
    return 0;
}

static int buf_hit(const char *p, int len)
{
    int i, k;

    for (k = 0; k < len; k++) {
        unsigned char c = (unsigned char)p[k];

        if (c != 'S' && c != 's' && c != 'l')
            continue;
        for (i = 0; i < HIT_N; i++) {
            if (c != pat_head[i] || pat_len[i] > len - k)
                continue;
            if (memcmp(p + k, hit_pat[i], pat_len[i]) == 0)
                return 1;
        }
    }
    return 0;
}

static void before_path(hook_fargs4_t *args, void *udata)
{
    const char __user *up;
    char kbuf[PATH_MAX_];
    long n;
    int idx = (int)(long)udata;

    if (unlikely(!g_enabled))
        return;
    if (unlikely(idx < 0 || idx >= SLOT_N))
        return;
    if (is_allow(current_uid()))
        return;

    up = (const char __user *)syscall_argn(args, 1);
    if (!up)
        return;

    n = compat_strncpy_from_user(kbuf, up, sizeof(kbuf) - 1);
    if (n <= 0)
        return;
    kbuf[n] = 0;

    if (buf_hit(kbuf, (int)n)) {
        args->skip_origin = 1;
        args->ret = (uint64_t)-ENOENT_;
        slots[idx].hits++;
    }
}

/* ---------------- 装/卸 ---------------- */

static int hook_one(int i)
{
    hook_err_t err;

    if (slots[i].on)
        return 0;
    /* 签名是 (nr, narg, before, after, udata)：第 4 个参数是 after 回调，
     * 绝不能拿来塞 udata，否则等于把下标当地址调用，一有系统调用就炸。 */
    err = fp_hook_syscalln(slots[i].nr, slots[i].narg, (void *)before_path,
                           0, (void *)(long)i);
    if (err) {
        if (g_verbose)
            pr_err("soter-hide: hook nr=%d failed: %d\n", slots[i].nr, err);
        return -1;
    }
    slots[i].on = 1;
    g_hooked++;
    return 0;
}

static void unhook_one(int i)
{
    if (!slots[i].on)
        return;
    fp_unhook_syscalln(slots[i].nr, (void *)before_path, 0);
    slots[i].on = 0;
    g_hooked--;
}

/* ---------------- 解析 ---------------- */

static int parse_uid(const char *s, uid_t *out)
{
    unsigned long v = 0;
    int digits = 0;

    while (*s == ' ' || *s == ',')
        s++;
    while (*s >= '0' && *s <= '9') {
        v = v * 10 + (unsigned long)(*s - '0');
        if (v > 999999UL)
            return 0;
        s++;
        digits = 1;
    }
    if (!digits)
        return 0;
    *out = (uid_t)v;
    return 1;
}

static void allow_add(uid_t uid)
{
    if (g_nallow >= MAX_ALLOW || is_allow(uid))
        return;
    g_allow[g_nallow++] = uid;
}

static int find_nr(int nr)
{
    int i;

    for (i = 0; i < SLOT_N; i++) {
        if (slots[i].nr == nr)
            return i;
    }
    return -1;
}

/* "off=56,78" / "on=291" */
static void switch_nr(const char *p, int on)
{
    int nr;
    int i;

    while (*p) {
        if (*p < '0' || *p > '9') {
            p++;
            continue;
        }
        nr = 0;
        while (*p >= '0' && *p <= '9') {
            nr = nr * 10 + (*p - '0');
            p++;
        }
        i = find_nr(nr);
        if (i < 0)
            continue;
        if (on)
            hook_one(i);
        else
            unhook_one(i);
    }
}

static void parse_args(const char *args)
{
    const char *p = args;

    while (p && *p) {
        uid_t u;

        if (p[0] == 'o' && p[1] == 'f' && p[2] == 'f' && p[3] == '=') {
            switch_nr(p + 4, 0);
            break;
        }
        if (p[0] == 'o' && p[1] == 'n' && p[2] == '=') {
            switch_nr(p + 3, 1);
            break;
        }
        if (p[0] == 'a' && p[1] == 'l') {
            while (*p && *p != '=')
                p++;
            if (*p == '=')
                p++;
        } else if (p[0] == 'v') {
            while (*p && *p != '=')
                p++;
            if (*p == '=')
                p++;
            g_verbose = (*p == '1');
            while (*p && *p != ' ')
                p++;
            continue;
        }

        if (parse_uid(p, &u))
            allow_add(u);
        while (*p && *p != ',' && *p != ' ')
            p++;
        while (*p == ',' || *p == ' ')
            p++;
    }
}

/* ---------------- 生命周期 ---------------- */

static long soter_hide_init(const char *args, const char *event, void *__user reserved)
{
    int i;

    (void)reserved;

    g_hooked = 0;
    for (i = 0; i < SLOT_N; i++)
        slots[i].on = 0;

    allow_add(0);
    if (args && args[0])
        parse_args(args);

    for (i = 0; i < SLOT_N; i++)
        hook_one(i);

    if (g_verbose)
        pr_info("soter-hide: v1.3.0 hooked %d/%d event=%s\n",
                g_hooked, SLOT_N, event ? event : "?");
    return 0;
}

static long soter_hide_exit(void *__user reserved)
{
    int i;

    (void)reserved;
    for (i = 0; i < SLOT_N; i++)
        unhook_one(i);
    return 0;
}

/* 状态回读：on h=6 hits=[1,0,0,0,0,0] silent */
static int append_str(char *b, int off, const char *s)
{
    while (*s)
        b[off++] = *s++;
    return off;
}

static int append_num(char *b, int off, unsigned long v)
{
    char t[16];
    int k = 0, d = 1;

    if (v == 0) {
        b[off++] = '0';
        return off;
    }
    while (v / (unsigned long)d >= 10)
        d *= 10;
    while (d) {
        t[k++] = (char)('0' + (int)((v / (unsigned long)d) % 10));
        d /= 10;
    }
    for (k = 0; t[k]; k++)
        b[off++] = t[k];
    return off;
}

static long soter_hide_ctl0(const char *args, char *__user out_msg, int outlen)
{
    char buf[128];
    int off = 0;
    int i;

    if (args && args[0] == '1' && (args[1] == 0 || args[1] == ' '))
        g_enabled = 1;
    else if (args && args[0] == '0' && (args[1] == 0 || args[1] == ' '))
        g_enabled = 0;
    else if (args && args[0])
        parse_args(args);

    off = append_str(buf, off, g_enabled ? "on h=" : "off h=");
    off = append_num(buf, off, (unsigned long)g_hooked);
    off = append_str(buf, off, " hits=[");
    for (i = 0; i < SLOT_N; i++) {
        off = append_num(buf, off, slots[i].hits);
        if (i != SLOT_N - 1)
            buf[off++] = ',';
    }
    off = append_str(buf, off, g_verbose ? "] verbose" : "] silent");

    if (out_msg && outlen > 0)
        compat_copy_to_user(out_msg, buf, off + 1);
    if (g_verbose)
        pr_info("soter-hide: %s\n", buf);
    return 0;
}

KPM_INIT(soter_hide_init);
KPM_CTL0(soter_hide_ctl0);
KPM_EXIT(soter_hide_exit);