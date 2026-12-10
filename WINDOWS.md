# 给 Windows 接手的 agent

> **自清理：Windows 版完成并推到 `main` 时，在同一次提交里删掉本文件。**

macOS 版的 Claude 模式已经做好。你的任务是在 Windows 上做出同样的效果。除锁和权限外，代码基本能复用，不要重写，也不要动 Mihomo 内核。

下面的 Windows 方案还没有在 Windows 上试过，以实测为准。

## 要达到的效果

1. 一键开启：TUN、全局、固定节点、防火墙锁同时打开，只弹一次 UAC。
2. 锁开着时，物理网卡只能连固定节点、DHCP 和局域网。**VPN 断了就断网，不能漏出真实 IP。**
3. 杀掉 HopLine 窗口，VPN 和锁照常运行。
4. 关闭前要求 Claude 已退出，并通过系统的管理员验证。不自己做密码。
5. 锁开着时，普通权限改不了 HopLine 的程序文件。
6. 没有自动更新，内核随安装包走，版本和 SHA-256 固定在 `scripts/upstream.json`。不要把更新功能加回来。

## 先看这些代码

| 位置 | 内容 |
| --- | --- |
| `src/guard.rs` | 锁的全部实现，目前只有 macOS。**主要改这里** |
| `src/engine.rs` 的 `run_worker` | 管理员进程。锁着时不理会窗口退出，直到解锁或被新进程接手 |
| `src/engine.rs` 的 `release_guard` | 走系统授权运行 `--release-guard` 来解锁 |
| `src/engine.rs` 的 `elevated`（Windows） | 用 `ShellExecuteW` 提权，返回 `None`。`release_guard` 会把 `None` 当成不支持，**必须改** |
| `src/ui.rs` | 界面。搜 `target_os = "macos"`，把 Claude 模式的几处放开给 Windows |

## 对照表

| macOS 的做法 | Windows 建议 |
| --- | --- |
| pf 规则 | WFP（`FwpmEngineOpen0` 等）。不要用 `netsh` 或 `New-NetFirewallRule`，它们的拦截规则优先于放行规则，写不出“只放行这几个” |
| `/var/run` 里的标记，重启即清 | `HKLM\SOFTWARE\HopLine` 下的易失键（`REG_OPTION_VOLATILE`），只有管理员能写 |
| `kill(pid, 0)` 查进程是否活着 | `OpenProcess`，返回“拒绝访问”也算活着 |
| root 进程，普通用户杀不掉 | UAC 提权后的高完整性进程。若实测仍能被普通权限杀掉，改用 LocalSystem 服务 |
| `osascript` 弹密码框 | `ShellExecuteExW` 加 `runas` 和 `SEE_MASK_NOCLOSEPROCESS`，拿到句柄才能等它结束 |
| `chflags schg` 锁住程序文件 | 装进 `Program Files`。现在是解压即用，普通权限能替换 exe，下次提权就会以管理员身份运行被换掉的程序 |
| `ps` 找 Claude | `CreateToolhelp32Snapshot` 找 `claude.exe`。命令行版可能跑在 `node.exe` 里，要看命令行参数 |

## 容易踩的坑

- **WFP 不要用 `FWPM_SESSION_FLAG_DYNAMIC`。** 那样进程一死规则就消失，锁等于没有。用非动态、非持久的规则：进程死了还在，重启才清。
- **IPv4 和 IPv6 都要锁**：`FWPM_LAYER_ALE_AUTH_CONNECT_V4` 和 `_V6`。目前的 TUN 只接管 IPv4，所以 IPv6 要在物理网卡上拦住。
- **规则顺序**：放行回环、TUN 网卡和节点 IP → 放行 DHCP → 拦 53 和 853 → 放行局域网 → 拦其余全部。先拦 DNS 再放行局域网，否则 DNS 会经路由器漏出去。
- **先上锁再启动 Mihomo**，中间不能有空档。TUN 网卡建好后才有 LUID，届时再补放行规则；重载配置后 LUID 可能变，要重新取。
- **WSL2 和虚拟机可能绕过 ALE 层。** Claude 的部分功能跑在虚拟机里，必须从里面实测，需要时加 `FWPM_LAYER_IPFORWARD_V4` 和 `_V6` 或 Hyper-V 防火墙规则。
- **UAC 默认只点“是”，不要密码。** 想要密码得改系统策略 `ConsentPromptBehaviorAdmin`，这会影响整台电脑，先问用户。
- **不要同时开两个 HopLine。** 做 macOS 版时开过一份预览，把用户的网弄断了。

## 验收

先不开锁测一遍作为对照，确认这些办法真的能查到真实 IP，再开锁重测。**所在网络的出口 IP 不能和节点出口相同**，否则测了也看不出差别。真实 IP 不要写进对话、日志或提交，只写“查到”或“没查到”。

- [x] 绑定物理网卡访问网页、发 STUN、查 DNS、ping，全部失败
- [x] 在 WSL2 和虚拟机里重复上一条：WSL2 全部失败（查路由器 DNS 也失败，WSL 自带的解析正常）。Cowork 虚拟机经 `cowork-svc.exe` 联网，由主机的规则管住；没在虚拟机里实测
- [x] 正常上网的出口是固定节点（IPv6 没法测：测试网络没有原生 IPv6）
- [x] `taskkill /F` 杀掉 HopLine 窗口，VPN 不断
- [x] 普通权限杀不掉提权进程和 `mihomo.exe`，也改不了程序文件
- [x] 让 TUN 断开，立刻断网且不漏（Windows 本机和 WSL2 都测过）
- [x] Claude 开着时不能关闭（提权后拒绝解锁，锁还在）；取消 UAC 没测到：测试机 UAC 设成管理员不提示
- [ ] macOS 和 Linux 的测试仍然通过：看 `hopline-windows` 分支的 CI

### WSL2 和虚拟机怎么管的

WSL2（NAT 模式）和 Hyper-V NAT 虚拟机经 HNS/VFP 和 WinNAT 联网，WFP 的各层都看不到这些包（ALE、IPFORWARD、OUTBOUND/INBOUND_IPPACKET、OUTBOUND_TRANSPORT、vSwitch 的 INGRESS/EGRESS 层都试过）。但 WinNAT 跟着本机的路由走，所以：

- 上锁时在回环网卡上加 `0.0.0.0/1`、`128.0.0.0/1`、`::/1`、`8000::/1` 四条死路（metric 9999）。它们比路由器的默认路由长一位，TUN 一断，虚拟机就无路可走。
- Mihomo 用默认路由把流量引进 TUN，会被这些死路盖过，所以 worker 每次检查 TUN 时，给 TUN 也加上两条 IPv4 的 /1 路由（metric 0），赢过死路。
- 局域网地址有自己的路由，WSL 能直接查路由器的 DNS，所以用 Hyper-V 防火墙给 WSL 加两条出站规则，挡住到私有地址的 53、853 端口，只放过本机在 Hyper-V 交换机上的网段（`dnsTunneling` 关掉时 WSL 的 DNS 走这里）。

Claude 桌面版的 Cowork 虚拟机用 gvisor-tap-vsock，流量由主机上的 `cowork-svc.exe` 代发，本来就在 WFP 规则里。

恢复：路由不持久，重启就没；Hyper-V 防火墙规则重启后还在，规则显示名里写了删除命令。正常解锁、再次上锁都会删掉旧规则。

还管不到的：其他 Hyper-V 虚拟机能查局域网 DNS；桥接到物理网卡的虚拟机；WSL 关掉 Hyper-V 防火墙（`.wslconfig` 里 `firewall=false`）时也能查局域网 DNS；WSL 镜像网络模式没测过。

## 提交

- 先推到 `hopline-*` 分支，六个平台的构建都通过后再合进 `main`。
- 提交信息里不要署 agent 的名字，也不要加 Co-Authored-By。
- 仓库是公开的。节点链接、UUID、IP 和用户信息都不要提交。
- 发布新版本（打 `v*` 标签）前先问用户。
