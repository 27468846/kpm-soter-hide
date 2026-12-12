# soter-hide

KernelPatch 内核模块（`.kpm`），在 syscall 层对检测器隐藏 **Tencent Soter** 的服务路径。

它**不修 TEE**。TEE 真损坏不可逆，那一项只能靠密钥模块走证书链生成模式（TEESimulator-RS / OhMyKeymint），内核侧帮不上。

## 版本

| 版本 | 变化 |
|---|---|
| 1.3.1 | 修复 1.3.0 的加载即 panic；逐条 syscall 开关、每 hook 命中计数、拷贝上限降到 128 字节 |
| 1.3.0 | 低开销重构，**有致命 bug**：`fp_hook_syscalln` 第 4 参是 `after` 回调，误塞 udata 导致加载后首次系统调用跳空指针 panic |
| 1.2.0 | 隐藏面加固：默认零日志、allow 白名单、命中计数、参数化加载（参考 [bp-spoof-kpm](https://github.com/27468846/bp-spoof-kpm)） |
| 1.1.0 | uid 门控、hook 降到 5 条、首字符分流匹配 |
| 1.0.0 | 初版：6 条 syscall、uid 0 放行 |

## 隐藏了哪些调用

挂 `sys_call_table` 里的函数指针（`fp_hook_syscalln`），不改指令序言 —— GKI 开 LTO 后 `vfs_statx`、`filldir64` 常被内联，inline hook 会静默失效。

| syscall | 号 | 覆盖场景 |
|---|---|---|
| `openat` | 56 | `open()` / `fopen()` |
| `faccessat` | 48 | `access()`，Java `File.exists()` |
| `faccessat2` | 439 | 新 bionic 的同一入口 |
| `newfstatat` | 79 | `stat()` / `lstat()` |
| `statx` | 291 | 新的 stat 接口 |
| `readlinkat` | 78 | 软链探测 |

六条路径参数都在 `arg1`，共用一个 `before` 回调：`strncpy_from_user` 取 128 字节，逐字节先看首字符（`S` / `s` / `l`），命中候选才做 `memcmp`，确认后 `skip_origin=1; ret=-ENOENT`，不落原 syscall。

匹配三个子串：`SoterService`、`soterserver`、`libsoter`。

## 隐藏面（1.2.0 起）

日志本身就是痕迹 —— root 检测工具读得到 dmesg，`grep soter-hide` 能直接看到模块在干什么。所以：

1. **默认静默**：init / exit / 命中全程不写 printk，只有 `verbose=1` 才输出。
2. **allow 白名单**：默认 `{0}`，其余 uid 需显式 `allow=` 追加。语义与 bp-spoof 一致 —— root 调用方放行，避免 `system_server`(1000) 读 `/system/priv-app/SoterService` 被拦成 ENOENT 导致 PMS 摘包（1.0 踩过这个坑）。
3. **不回落**：命中直接短路，不做「查不到就走原路」的兜底，真实状态不外泄。
4. **命中只计数**：计数器留在内核内存，不输出。

## 开销控制（1.3.1 起）

挂 syscall 指针的代价是每次调用都多一次用户态拷贝 —— 这正是 Hunter `Check Root For SideChannel` 测到的东西（`APatch/KP Installed (Mid Latency)`，ratio 1.45~1.55）。所以 1.3.x 把「砍哪条」做成可测：

- **逐条开关**：`off=56,78` 直接把对应 syscall 解挂，不是函数里跳过，关掉之后**不付任何代价**；`on=291` 重新挂上。
- **每 hook 命中计数**：`ctl0 "-"` 回 `on h=6 hits=[12,0,0,8,0,0] silent`。跑一天，把计数恒为 0 的关掉。
- **拷贝上限 128 字节**（原 191），首字符预筛后才 `memcmp`。

经验：如果半天下来 hits 全 0，说明这个模块在你机器上一次都没拦到东西（春秋的「TEE环境不可信」走 binder，不走文件路径），此时卸载模块，ratio 会回 1.0，功能一点不丢。

## 编译

```sh
git clone --depth=1 https://github.com/bmax121/KernelPatch
export KP_DIR=$PWD/KernelPatch
export TARGET_COMPILE=aarch64-linux-gnu-
make
# 产物 soter-hide.kpm（ELF64 ET_REL / AArch64）
```

`.kpm` 必须保持 ET_REL，不能 `objcopy -O binary` 成裸二进制，否则加载器无法重定位。

## 安装

```sh
cp /sdcard/soter-hide.kpm /data/local/tmp/
chmod 644 /data/local/tmp/soter-hide.kpm
ksud kpm load /data/local/tmp/soter-hide.kpm "allow=0"
```

管理器「KPM」页直接加载也行，参数框留空即全部默认。

## 运行期

ctl0 入口：管理器「执行」按钮，或 `ksud kpm control soter-hide "<参数>"`。

| 参数 | 作用 |
|---|---|
| `1` | 开启（保留已有 hook） |
| `0` | 关闭 |
| `-` | 回读状态，形如 `on h=6 hits=[12,0,0,8,0,0] silent` |
| `allow=0,1000` | 追加白名单 uid |
| `off=56,78` | 解挂指定 syscall（真解挂，不付代价） |
| `on=291` | 重新挂上指定 syscall |
| `verbose=1` / `verbose=0` | 开关日志 |

因为默认静默，`dmesg | grep soter-hide` 是空的，属正常。确认加载看 `h=6`。

`hits` 数组顺序固定为 `openat(56) / faccessat(48) / faccessat2(439) / newfstatat(79) / statx(291) / readlinkat(78)`。

## 代价与边界

- **热路径开销**：六个 syscall 上有一次 `strncpy_from_user` + 子串扫描，open 频率高的进程会有可感知开销。Hunter 的 `Check Root For SideChannel` 测的就是这个，ratio 1.45~1.55 落在 Mid Latency 档。压下去只能靠 `off=` 减 hook。
- **不解决时序特征**：bp-spoof 那套（假寄存器表、TracerPid 改写）针对的是 ptrace / perf 查询，与路径可见性无关，搬不过来。
- **LKM 那套 `/proc/modules` 摘链也用不上**：KPM 没有 `struct module`，本来就不在 `/proc/modules`、`/sys/module`、`/proc/devices` 里，伪装成系统 ko 无从谈起。
- **子串匹配有误伤可能**：`libsoter` 出现在无关路径上也会被拦。
- **检测器换通道就失效**：走 binder 探 Soter 服务是否注册、走 `/proc/pid/maps` 看已加载 so，都管不到。实测春秋的「TEE环境不可信」走的是 binder，`pm disable-user com.tencent.soter.soterserver` 才有效，本模块对它零作用。
- **隐藏 Soter = 微信指纹支付不可用**。系统锁屏指纹是另一条链（Fingerprint HAL + TEE TA），不受影响。
- **root shell 默认看得到**（allow 含 0），要全局隐藏就把 0 也从白名单去掉，代价是 root 侧排查困难。

## 踩过的坑

- **1.3.0 加载即重启**：`fp_hook_syscalln(nr, narg, before, after, udata)` 的第 4 个参数是 `after` 回调。把槽位下标塞进去，等于让内核在 `0x0`、`0x1` 这类用户态地址上取指，`Synchronous External Abort`，立刻 panic。卸载用的 `fp_unhook_syscalln(nr, before, after)` 同理，两个回调都必须传 `0`。
- **1.0 白名单只有 uid 0**：`system_server`(1000) 读 `/system/priv-app/SoterService/SoterService.apk` 被拦成 ENOENT，PMS 把包从状态里摘掉，`pm enable` 报 `Unknown package`，重启才恢复。1.2.0 起默认 `{0}` 并支持追加。

## License

GPL-2.0
