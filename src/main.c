/*
 * soter-hide.kpm v1.2.0 —— 隐藏 Tencent Soter 路径（静默版）
 *
 * 功能沿用 1.0（6 个路径类 syscall，命中返回 -ENOENT），隐藏面按
 * 27468846/bp-spoof-kpm 的做法加固：
 *   1. 默认静默：运行期一行 dmesg 都不写，命中只累加计数（日志本身就是痕迹）。
 *   2. allow 白名单：默认只放行 uid 0，其余按需 allow= 追加，语义与 bp-spoof 一致。
 *   3. 命中即拦，不做“查不到就放行”的回落，避免真实状态泄露。
 *   4. 参数化加载与运行期改写（allow= / verbose= / 1 / 0）。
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
KPM_VERSION("1.2.0");
KPM_LICENSE("GPL v2");
KPM_AUTHOR("Doubao");
KPM_DESCRIPTION("hide Tencent Soter service paths (silent, allow-list)");

#define ENOENT_ 2
#define MAX_ALLOW 8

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
#define HIT_N ((int)(sizeof(hit_pat) / sizeof(hit_pat[0])))

static int g_enabled = 1;
static int g_verbose;
static uid_t g_allow[MAX_ALLOW];
static int g_nallow;
static unsigned long g_hits;

/* ---------------- 匹配 ---------------- */

static int buf_hit(const char *p, int len)
{
    int i, k, pl;

    if (len <= 0)
        return 0;
    for (i = 0; i < HIT_N; i++) {
        pl = (int)strlen(hit_pat[i]);
        if (pl > len)
            continue;
        for (k = 0; k + pl <= len; k++) {
            if (memcmp(p + k, hit_pat[i], (unsigned long)pl) == 0)
                return 1;
        }
    }
    return 0;
}

static inline int is_allow(uid_t uid)
{
    int i;

    for (i = 0; i < g_nallow; i++) {
        if (g_allow[i] == uid)
            return 1;
    }
    return 0;
}

/* 六个路径类 syscall 的路径都在 arg1，共用一个 before 回调 */
static void before_path(hook_fargs4_t *args, void *udata)
{
    const char __user *up;
    char kbuf[192];
    long n;

    (void)udata;
    if (unlikely(!g_enabled))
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
        g_hits++;
    }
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

/* 支持 "allow=0,1000 verbose=1" 这种 kv 串，也支持纯 "0,1000" */
static void parse_args(const char *args)
{
    const char *p = args;

    while (p && *p) {
        uid_t u;

        if (p[0] == 'a' && p[1] == 'l' && p[2] == 'l') {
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

struct hook_slot {
    int nr;
    int narg;
};

static const struct hook_slot slots[] = {
    { __NR_openat, 4 },
    { __NR_faccessat, 3 },
    { __NR_faccessat2, 4 },
    { __NR_newfstatat, 4 },
    { __NR_statx, 5 },
    { __NR_readlinkat, 4 },
};
#define SLOT_N ((int)(sizeof(slots) / sizeof(slots[0])))

static int g_hooked;

static long soter_hide_init(const char *args, const char *event, void *__user reserved)
{
    int i;

    (void)reserved;

    /* uid 0 永远在 allow 里，保证 root shell 能核对 */
    allow_add(0);
    if (args && args[0])
        parse_args(args);

    g_hooked = 0;
    for (i = 0; i < SLOT_N; i++) {
        hook_err_t err = fp_hook_syscalln(slots[i].nr, slots[i].narg,
                                          (void *)before_path, 0, 0);
        if (err) {
            if (g_verbose)
                pr_err("soter-hide: hook nr=%d failed: %d\n", slots[i].nr, err);
            continue;
        }
        g_hooked++;
    }

    if (g_verbose)
        pr_info("soter-hide: v1.2.0 hooked %d/%d, allow=%d, enabled=%d, event=%s\n",
                g_hooked, SLOT_N, g_nallow, g_enabled, event ? event : "?");
    return 0;
}

static long soter_hide_exit(void *__user reserved)
{
    int i;

    (void)reserved;
    for (i = 0; i < SLOT_N; i++)
        fp_unhook_syscalln(slots[i].nr, (void *)before_path, 0);

    if (g_verbose)
        pr_info("soter-hide: exit\n");
    return 0;
}

/* ctl0：
 *   "1" / "0"        开 / 关
 *   "-"              查看状态（唯一会写 dmesg 的路径，且只回显不落盘）
 *   "allow=0,1000"   追加白名单 uid
 *   "verbose=1/0"    开关日志
 */
static long soter_hide_ctl0(const char *args, char *__user out_msg, int outlen)
{
    char buf[96];
    int off;

    if (args && args[0] == '1' && (args[1] == 0 || args[1] == ' '))
        g_enabled = 1;
    else if (args && args[0] == '0' && (args[1] == 0 || args[1] == ' '))
        g_enabled = 0;
    else if (args && args[0])
        parse_args(args);

    off = 0;
    buf[0] = 0;
    strcpy(buf, g_enabled ? "on hooked=" : "off hooked=");
    off = (int)strlen(buf);
    {
        char t[12];
        int k = 0, v = g_hooked, d = 1;

        if (v == 0) {
            t[k++] = '0';
        } else {
            while (v / d >= 10)
                d *= 10;
            while (d) {
                t[k++] = (char)('0' + (v / d) % 10);
                d /= 10;
            }
        }
        t[k] = 0;
        strcpy(buf + off, t);
        off += k;
    }
    strcpy(buf + off, g_verbose ? " verbose" : " silent");
    off = (int)strlen(buf);

    if (out_msg && outlen > 0)
        compat_copy_to_user(out_msg, buf, off + 1);
    if (g_verbose)
        pr_info("soter-hide: %s\n", buf);
    return 0;
}

KPM_INIT(soter_hide_init);
KPM_CTL0(soter_hide_ctl0);
KPM_EXIT(soter_hide_exit);