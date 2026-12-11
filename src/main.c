/*
 * soter-hide.kpm —— 对检测器隐藏 Tencent Soter 服务路径
 *
 * 目标：让 /system_ext/app/SoterService、soterserver、libsoter* 这类路径
 *       在非 root 调用者眼里返回 ENOENT，把春秋「TEE环境不可信」的
 *       四象限判定推进第 2 格（属性异常 + 程序不存在 = 原生不支持 = 正常）。
 *
 * 实现：fp_hook_syscalln 替换 sys_call_table 里的函数指针（只改指针、不动
 *       指令，GKI 开 LTO 内联也伤不到），覆盖 openat / faccessat /
 *       faccessat2 / newfstatat / statx / readlinkat 六个路径入口。
 *       uid 0 放行，方便自己在 root shell 里核对。
 *
 * 构建：见 Makefile。产出 soter-hide.kpm，用管理器「内核模块 / KPM」加载。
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
KPM_VERSION("1.0.0");
KPM_LICENSE("GPL v2");
KPM_AUTHOR("Doubao");
KPM_DESCRIPTION("hide Tencent Soter service paths from detectors (TEE环境不可信)");

#define ENOENT_ 2

/* asm-generic 里 newfstatat 只在 __ARCH_WANT_NEW_STAT 下定义，arm64 固定 79 */
#ifndef __NR_newfstatat
#define __NR_newfstatat 79
#endif

/* 命中即隐藏的子串。只留精确特征，避免误伤同名路径 */
static const char *const hit_pat[] = {
    "SoterService",
    "soterserver",
    "libsoter",
};
#define HIT_N ((int)(sizeof(hit_pat) / sizeof(hit_pat[0])))

static int g_enabled = 1;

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

/* 六个路径类 syscall 的路径都在 arg1，共用一个 before 回调 */
static void before_path(hook_fargs4_t *args, void *udata)
{
    const char __user *up;
    char kbuf[192];
    long n;

    (void)udata;
    if (!g_enabled)
        return;
    if (current_uid() == 0)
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
    pr_info("soter-hide: init event=%s args=%s kpver=%x\n",
            event ? event : "?", args ? args : "(null)", kpver);

    if (args && args[0] == '0')
        g_enabled = 0;

    g_hooked = 0;
    for (i = 0; i < SLOT_N; i++) {
        hook_err_t err = fp_hook_syscalln(slots[i].nr, slots[i].narg,
                                          (void *)before_path, 0, 0);
        if (err) {
            pr_err("soter-hide: hook nr=%d failed: %d\n", slots[i].nr, err);
            continue;
        }
        g_hooked++;
    }

    pr_info("soter-hide: hooked %d/%d syscalls, enabled=%d\n", g_hooked, SLOT_N, g_enabled);
    return 0;
}

static long soter_hide_exit(void *__user reserved)
{
    int i;

    (void)reserved;
    for (i = 0; i < SLOT_N; i++)
        fp_unhook_syscalln(slots[i].nr, (void *)before_path, 0);

    pr_info("soter-hide: exit\n");
    return 0;
}

/* ctl0：'1' 开、'0' 关、'-' 查状态 */
static long soter_hide_ctl0(const char *args, char *__user out_msg, int outlen)
{
    char buf[48];

    if (args && args[0] == '1')
        g_enabled = 1;
    else if (args && args[0] == '0')
        g_enabled = 0;

    strcpy(buf, g_enabled ? "soter-hide: on" : "soter-hide: off");
    if (out_msg && outlen > 0)
        compat_copy_to_user(out_msg, buf, (int)strlen(buf) + 1);
    pr_info("%s\n", buf);
    return 0;
}

KPM_INIT(soter_hide_init);
KPM_CTL0(soter_hide_ctl0);
KPM_EXIT(soter_hide_exit);
