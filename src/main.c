/*
 * soter-hide.kpm —— 对检测器隐藏 Tencent Soter 服务路径
 *
 * 目标：让 /system_ext/app/SoterService、soterserver、libsoter* 这类路径
 *       在非预期调用者眼里返回 ENOENT，从而把春秋「TEE环境不可信」的
 *       四象限判定推进第 2 种（属性异常 + 程序不存在 = 原生不支持 = 正常）。
 *
 * 实现：fp_hook_syscalln 替换 sys_call_table 里的函数指针（只改一个指针，
 *       不动指令，LTO 内联伤不到我们），覆盖 openat / faccessat /
 *       faccessat2 / newfstatat / statx / readlinkat 六个入口，
 *       外加 getdents64 把目录项 d_ino 清零（大多数 readdir 实现会跳过 d_ino==0）。
 *
 * 构建：见 Makefile。产出 soter-hide.kpm，用管理器「内核模块 / KPM」页加载。
 */

#include <compiler.h>
#include <kpmodule.h>
#include <kputils.h>
#include <common.h>
#include <linux/printk.h>
#include <linux/string.h>

/* KPM 元信息 */
KPM_NAME("soter-hide");
KPM_VERSION("1.0.0");
KPM_LICENSE("GPL v2");
KPM_AUTHOR("Doubao");
KPM_DESCRIPTION("hide Tencent Soter service paths from detectors (TEE环境不可信)");

/* arm64 syscall 号（手写，避免依赖 asm/unistd.h） */
#define NR_faccessat   48
#define NR_openat      56
#define NR_getdents64  61
#define NR_readlinkat  78
#define NR_newfstatat  79
#define NR_statx      291
#define NR_faccessat2 439

#define ENOENT_ 2

/* 命中即隐藏的子串。故意只留精确特征，避免误伤同名路径 */
static const char *hit_pat[] = {
    "SoterService",
    "soterserver",
    "libsoter",
    "soter_",
};
#define HIT_N (int)(sizeof(hit_pat) / sizeof(hit_pat[0]))

/* 运行时开关，可用 KPM_CTL0 传 "0"/"1" 切换 */
static int g_enabled = 1;

/* kfunc 声明：必须不加 extern，否则符号会变成 *UND*，加载时报 unknown symbol */
int kfunc_def(strncpy_from_user)(char *dst, const char __user *src, long count);
int kfunc_def(_copy_from_user)(void *to, const void __user *from, unsigned long n);
int kfunc_def(_copy_to_user)(void __user *to, const void *from, unsigned long n);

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

/* 六个路径类 syscall 的路径参数都在 arg1，可以共用同一个 before 回调 */
static void before_path(hook_fargs4_t *args, void *udata)
{
    const char __user *up;
    char kbuf[192];
    long n;

    (void)udata;
    if (!g_enabled)
        return;
    if (!kfunc(strncpy_from_user))
        return;

    up = (const char __user *)syscall_argn(args, 1);
    if (!up)
        return;

    n = kfunc(strncpy_from_user)(kbuf, up, sizeof(kbuf) - 1);
    if (n <= 0)
        return;
    kbuf[n] = 0;

    if (buf_hit(kbuf, (int)n)) {
        args->skip_origin = 1;
        args->ret = -ENOENT_;
    }
}

/* ---------------- getdents64 目录项过滤 ---------------- */

struct kdirent64 {
    unsigned long long d_ino;
    long long d_off;
    unsigned short d_reclen;
    unsigned char d_type;
    char d_name[1];
};
#define DIRENT_HDR 19

static void after_getdents64(hook_fargs4_t *args, void *udata)
{
    long ret;
    char __user *base;
    unsigned long long pos = 0;

    (void)udata;
    if (!g_enabled)
        return;
    if (!kfunc(_copy_from_user) || !kfunc(_copy_to_user))
        return;

    ret = (long)args->ret;
    if (ret <= 0 || ret > 65536)
        return;

    base = (char __user *)syscall_argn(args, 1);
    if (!base)
        return;

    while (pos + DIRENT_HDR <= (unsigned long long)ret) {
        struct kdirent64 de;
        int namelen;
        char nb[64];

        if (kfunc(_copy_from_user)(&de, base + pos, DIRENT_HDR) != 0)
            return;
        if (de.d_reclen < DIRENT_HDR)
            return;
        if (pos + de.d_reclen > (unsigned long long)ret)
            return;

        namelen = (int)de.d_reclen - DIRENT_HDR;
        if (namelen > (int)sizeof(nb) - 1)
            namelen = (int)sizeof(nb) - 1;

        if (namelen > 0) {
            if (kfunc(_copy_from_user)(nb, base + pos + DIRENT_HDR, (unsigned long)namelen) != 0)
                return;
            nb[namelen] = 0;
            if (buf_hit(nb, namelen)) {
                /* 不改记录长度，只把 inode 清零：readdir 侧会当成无效项跳过 */
                unsigned long long zero = 0;
                kfunc(_copy_to_user)(base + pos, &zero, 8);
            }
        }
        pos += de.d_reclen;
    }
}

/* ---------------- 生命周期 ---------------- */

static long soter_hide_init(const char *args, const char *event, void *__user reserved)
{
    (void)reserved;

    pr_info("soter-hide: init, event=%s args=%s kpver=%x\n",
            event ? event : "?", args ? args : "(null)", kpver);

    if (!kfunc(strncpy_from_user)) {
        pr_info("soter-hide: strncpy_from_user 不可用，放弃\n");
        return -1;
    }
    if (args && args[0] == '0')
        g_enabled = 0;

    /* 前六个 syscall 只有 before；getdents64 只在 after 里改缓冲区 */
    fp_hook_syscalln(NR_openat,     (void *)before_path, 0, 0);
    fp_hook_syscalln(NR_faccessat,  (void *)before_path, 0, 0);
    fp_hook_syscalln(NR_faccessat2, (void *)before_path, 0, 0);
    fp_hook_syscalln(NR_newfstatat, (void *)before_path, 0, 0);
    fp_hook_syscalln(NR_statx,      (void *)before_path, 0, 0);
    fp_hook_syscalln(NR_readlinkat, (void *)before_path, 0, 0);
    fp_hook_syscalln(NR_getdents64, 0, (void *)after_getdents64, 0);

    pr_info("soter-hide: hooked 7 syscalls, enabled=%d\n", g_enabled);
    return 0;
}

static long soter_hide_exit(void *__user reserved)
{
    (void)reserved;

    fp_unhook_syscalln(NR_openat,     (void *)before_path, 0);
    fp_unhook_syscalln(NR_faccessat,  (void *)before_path, 0);
    fp_unhook_syscalln(NR_faccessat2, (void *)before_path, 0);
    fp_unhook_syscalln(NR_newfstatat, (void *)before_path, 0);
    fp_unhook_syscalln(NR_statx,      (void *)before_path, 0);
    fp_unhook_syscalln(NR_readlinkat, (void *)before_path, 0);
    fp_unhook_syscalln(NR_getdents64, 0, (void *)after_getdents64);

    pr_info("soter-hide: exit\n");
    return 0;
}

/* ctl0：传 "1"/"0" 开关隐藏；传 "-" 返回当前状态 */
static long soter_hide_ctl0(const char *args, char *__user out_msg, int outlen)
{
    char buf[32];

    if (args && args[0] == '1')
        g_enabled = 1;
    else if (args && args[0] == '0')
        g_enabled = 0;

    strcpy(buf, g_enabled ? "soter-hide: on" : "soter-hide: off");
    if (out_msg && outlen > 0)
        compat_copy_to_user(out_msg, buf, strlen(buf) + 1);
    pr_info("%s\n", buf);
    return 0;
}

KPM_INIT(soter_hide_init);
KPM_CTL0(soter_hide_ctl0);
KPM_EXIT(soter_hide_exit);
