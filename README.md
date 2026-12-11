# soter-hide

一个 KernelPatch / KPatch-Next 内核模块（`.kpm`），在 syscall 层对检测器隐藏 **Tencent Soter** 的服务路径，把「TEE环境不可信」的判定推进「原生不支持 Soter」这一格。

它**不修 TEE**。TEE 真损坏（比如把 tee 分区换成 ELF2 的 KVM 补丁 ATF）是不可逆的，那一项只能靠密钥模块走证书链生成模式，内核侧帮不上。

## 为什么挂在 syscall 层

KernelPatch 有两套 hook：`hook_wrap` 改指令序言，`fp_hook_syscalln` 换 `sys_call_table` 里的函数指针。

GKI 内核普遍开 LTO，`vfs_statx`、`filldir64` 这类函数可能被内联进唯一调用者，inline hook 虽然装在导出符号地址上，内部调用却根本不经过那里 —— 回调一次都不会触发。改指针不受内联影响，而且只动一个地址。

所以这里挂的入口是：

| syscall | 号 | 覆盖场景 |
|---|---|---|
| `openat` | 56 | `open()` / `fopen()` |
| `faccessat` | 48 | `access()`，Java `File.exists()` 走这条 |
| `faccessat2` | 439 | 新 bionic 的同一入口 |
| `newfstatat` | 79 | `stat()` / `lstat()` |
| `statx` | 291 | 新的 stat 接口 |
| `readlinkat` | 78 | 软链探测 |
| `getdents64` | 61 | 目录列举 |

前六个的路径参数都在 `arg1`，共用一个 `before` 回调；命中就 `skip_origin=1; ret=-ENOENT`。
`getdents64` 在 `after` 里把命中项的 `d_ino` 写成 0，不改 `d_reclen` —— `readdir` 侧通常把 `d_ino==0` 当无效项跳过，比压缩缓冲区安全。

默认匹配四个子串：`SoterService`、`soterserver`、`libsoter`、`soter_`。

## 下载

到 [Releases](../../releases) 拿 `soter-hide.kpm`。没有 release 的话，Actions 里的 artifact 也是同一个东西。

## 编译

```sh
git clone --depth=1 https://github.com/bmax121/KernelPatch
export TARGET_COMPILE=/path/to/arm-gnu-toolchain/bin/aarch64-none-elf-
make KP_DIR=/path/to/KernelPatch
# 产物 soter-hide.kpm
```

也可以直接让 Actions 编：推一个 tag 或手动 Run workflow，会自动出 release。

## 安装

```sh
adb push soter-hide.kpm /data/local/tmp/
```

管理器「内核模块 / KPM」页 → 加载 / 安装 / 嵌入。带参数启动时传 `0`，模块加载后处于关闭状态。

日志：

```sh
dmesg | grep soter-hide
```

正常应看到 `hooked 7 syscalls, enabled=1`。

运行时开关（管理器支持 ctl0 时）：`1` 开、`0` 关、`-` 查状态。

## 验证

普通应用里：

```sh
ls /system_ext/app/SoterService   # 应该 No such file or directory
```

注意 **root shell 里也看不到** —— 本模块没做调用者区分，一刀切对所有进程生效。要临时排查就把 ctl0 传 `0` 或卸载模块。

## 代价与边界

- 每次 open/stat 多一次 `strncpy_from_user`（最多 192 字节），全局 open 频率高，会有可感知但不至于卡死的开销。卡的话把 `openat`、`readlinkat` 两条注释掉，只留 `faccessat` + `newfstatat` + `statx`。
- 子串匹配，`soter_` 可能误伤厂商自定义路径，保守起见可以删掉这一条。
- 检测器若改走 `/proc/pid/maps` 看 `libsoter`，或探 binder 服务是否注册，本模块管不到。隐藏文件本质是把判定推进第 2 格，属于自我安慰型绕过。
- 隐藏 Soter = 微信指纹支付不可用。系统锁屏指纹是另一条链（Fingerprint HAL + TEE TA），不受影响。
- API 版本差异：`fp_hook_syscalln` 在部分版本只有 3 个参数，`fp_unhook_syscalln` 可能叫 `unhook_syscalln`，编译报错时对着 `kpm/include/hook.h` 改一行即可。

## License

GPL-2.0