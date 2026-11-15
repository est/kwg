# wg-obfs — WireGuard 的 eBPF 握手混淆 + IPv6 多链路提速

用一段**最简单的 tc-bpf**，在不改一行 WireGuard 代码的前提下，把 WireGuard 在
线上那套固定可识别的报文头（`01 00 00 00` / `02 00 00 00` / `04 00 00 00`）抹掉，
让 DPI 无法按指纹识别；再配合 N 条 IPv6 隧道做多链路聚合，绕过"单个 UDP 流
限速 1 Mbit"的 QoS。

目标内核：**服务端 Ubuntu 24.04 / Linux 6.8**，**客户端 OpenWrt / Linux 6.6**
（eBPF 只用到 6.6 就有的特性，不用 CO-RE，不依赖内核 BTF）。

---

## 1. 原理

### 1.1 为什么不改 WireGuard

WireGuard 的握手报文 MAC1/MAC2 覆盖了报文头，所以**只要在报文离开网卡前改写头、
在到达对端进入 socket 前改回来**，握手校验依旧成立，内核模块完全不用动。
最适合挂这个"改写"的位置就是 `tc` 的 `clsact`（egress/ingress），即 tc-bpf。

```
   发送端                                       接收端
  ┌─────────┐   egress bpf   公网上一串随机字节  ingress bpf   ┌─────────┐
  │ wg 内核 │ ─────────────> (DPI 看不出是 WG) ─────────────> │ wg 内核 │
  └─────────┘  01 00 00 00                           还原     └─────────┘
```

### 1.2 线缆格式

WireGuard 每条报文的前 4 字节是消息类型（小端 `1=init 2=resp 3=cookie 4=data`，
后 3 字节为 0）。我们把这 4 字节替换成：

| 偏移 | 含义 |
|------|------|
| byte0 | `(type ^ KEY0) ^ ks[0]` |
| byte1 | `(pad & 0xff) ^ ks[1]` |
| byte2 | `(pad >> 8) ^ ks[2]` |
| byte3 | `MARK ^ ks[3]` |

其中 `ks` 是从**报文第 5~12 字节**（握手是 sender index + 临时公钥；数据包是
receiver index + 计数器）派生的每包密钥流。这些字节本来就是随机的、且接收端
不需要改动就能读到，所以两端**无需交换任何东西**就能得到相同的 `ks`。

效果：
* 4 个字节看起来完全随机（哪怕同一会话的数据包，计数器变化让密钥流每包不同）；
* 可逆、零额外开销（数据包只改 4 字节，校验和用 RFC1624 增量更新）；
* 接收端用 `(type∈1..4) && (byte3^ks[3]==MARK)` 两个校验识别自己的包，误伤概率
  约 1/16384。

### 1.3 握手的长度指纹

WG 握手长度固定（init 148 / resp 92 / cookie 64）。我们在**握手包尾部**追加
随机长度的垃圾字节（`pad`，偶数，≤ `PADMAX`），长度编在 byte1/2 里，对端 ingress
再按长度削掉。尾部追加的好处是不需要移动任何报文内容（egress 只需 grow tail，
ingress shrink tail）。数据包不加 pad（保持低开销）。

> 说明：WireGuard 收到的 UDP 载荷长度必须精确匹配，所以**两端都必须跑**
> 这个 eBPF。只有在 `type∧MARK` 校验通过时才对载荷动手，普通 UDP 流量原样放行。

### 1.4 多链路聚合为什么能提速

QoS 按**每个 UDP 五元组**限速 1 Mbit。单条 WireGuard = 1 个 UDP 流 = 1 Mbit 上限。
开 N 条隧道（端口 `WGPORT..WGPORT+N-1`）就有 N 个独立配额，然后聚合：

| 方式 | 单条 TCP 流能加速吗 | 说明 |
|------|------------------|------|
| `ecmp` 等价多路径 | ❌（按流哈希） | N 条并发连接 ≈ N× 1 Mbit，实现最简单、最稳 |
| `bond`（balance-rr） | ✅ 逐包轮询 | 需要把 wg 接口包一层 `vxlan`/`gretap`（wg 接口没有 `ndo_set_mac_address`，**不能直接做 bond slave**），OpenWrt 需 `kmod-bonding` |
| MPTCP | ✅ | 主线上最干净的单流聚合；OpenWrt 24.10 与 Ubuntu 24.04 默认开启，需 `mptcpize` 让应用走 MPTCP |

---

## 2. 目录

```
ebpf/wg_obfs.bpf.c          核心 eBPF（唯一的 C，~330 行）
ebpf/Makefile               编译（可传端口/密钥等参数）
scripts/wgobfs              加载/卸载脚本（Ubuntu 与 OpenWrt 通用）
scripts/multilink.sh        N 条隧道 + 混淆 + 聚合（ecmp/bond）
scripts/multilink.conf.example
lab/lab.sh                  单隧道 netns 实验台（含每流 1 Mbit QoS）
lab/multilink.sh            多隧道 netns 实验台（ecmp/bond 对比）
lab/pcap-udp-head.py        抓包看 UDP 载荷前几字节，验证混淆
docs/openwrt.md             OpenWrt 端依赖与交叉编译
docs/design.md              设计细节 / 取舍 / 验证方法
docs/dpi-findings.md        DPI/QoS 研究：拥堵 vs 过滤、运营商策略、伪装方案、实验清单
docs/real-deployment-notes.md 真机部署踩坑清单（依赖/传输/挂载点/MTU/防火墙/校验和/状态准入）
docs/handoff.md             **交接文档**：现状、已证实事实、未解问题、TODO、坑
```

---

## 3. 编译

Ubuntu（有 clang 的一端）：

```sh
sudo apt install clang llvm libbpf-dev     # 只需一次
cd ebpf && make                            # -> build/wg_obfs.o
# 自定义端口范围与密钥：
make WGPORT=51820 OBJ_PORT_HI=51823 KEY0=0x37 MARK=0x5a OUT=build/wg_obfs.o
```

OpenWrt 端一般设备上没 clang：**在 x86 的构建机/Ubuntu 上编好 `.o` 再拷进去**
（见 `docs/openwrt.md`，可用 OpenWrt SDK 或任意 clang≥12）。

---

## 4. 使用

### 4.1 单隧道（先验证混淆本身）

两端都执行（把 `eth0` 换成承载 WireGuard 外层的网卡）：

```sh
sudo scripts/wgobfs build                 # 编出 /etc/wgobfs/wg_obfs.o
sudo WG_OBFS_PORT=51820 scripts/wgobfs up eth0
sudo scripts/wgobfs show eth0             # 确认 egress/ingress 都挂上了
```

然后正常起 WireGuard（`wg-quick up` 或手工 `wg set`）。抓包即可看到差异：

```
# 混淆前：一眼看出是 WireGuard
IPv6 58800 -> 51820 len=148    01 00 00 00 7f 44 3e a9 ...
# 混淆后：头 4 字节全随机，握手长度也被拉长
IPv6 58800 -> 51820 len=174    36 1a 00 5a db f4 40 d0 ...
```

> 关键：**两端 KEY0/MARK/端口范围必须一致**，否则握手起不来（这是预期行为，
> 也说明混淆确实生效了）。

### 4.2 多隧道 + 聚合

在两端各自准备 `/etc/multilink.conf`（复制 `multilink.conf.example` 填好）：

```sh
# 两端都做：建 N 条隧道 + 挂混淆
sudo scripts/multilink.sh -c /etc/multilink.conf wg-up
sudo scripts/multilink.sh -c /etc/multilink.conf obfs up

# 选择一个聚合方式（两端 mode 要对应；bond 需要两端都建 bond）
sudo scripts/multilink.sh -c /etc/multilink.conf agg ecmp   # 多连接提速
sudo scripts/multilink.sh -c /etc/multilink.conf agg bond   # 单连接逐包提速
```

---

## 5. 实验验证结果

实验在 netns 里重建了整条链路（服务器 / 家用路由器 / CLI 客户端），中间加了一个
**按 UDP 五元组限速 1 Mbit/s** 的 nftables `meter`，再用真实 WireGuard + 本 eBPF。
`N=4`，TCP iperf3，8 秒，接收端带宽：

| 场景 | 单条流 | 4 条并发流 |
|------|-------:|----------:|
| 单隧道（基线） | 1047 Kbit/s | 698 Kbit/s |
| 4 隧道 + `ecmp` | 1047 Kbit/s | **2791 Kbit/s** |
| 4 隧道 + `bond`(balance-rr) | **4017 Kbit/s** | — |
| 混淆关闭，无 QoS | ~1970 Mbit/s | — |

* 混淆后吞吐与不混淆时一致（QoS 关时 ~2 Gbit，开时正好卡在 1 Mbit），说明
  eBPF 只是改写字节、没有额外语义开销；
* 只有一端开混淆时握手失败（0% 通），说明改写确实发生；
* `pcap-udp-head.py` 抓到的握手已是 `36 1a 00 5a …`（`0x36=1^0x37`，pad=26，
  `0x5a=MARK`），长度 174=148+26。

---

## 6. 注意事项 / 已知取舍

* **两端必须同时启用**，且 `KEY0/MARK/端口范围` 完全一致。
* 头部 4 字节虽然每包不同，但**同一条隧道长期看仍是固定端口**；更激进的对抗
  （伪装成其它协议、随机垃圾包、每包变长）可参考 AmneziaWG 的 `Jc/Jmin/Jmax`
  与 `S1..S4`，本项目的 pad 只做了握手变长。
* `bond` 模式是把 wg 再套一层 vxlan/gretap，**MTU 要压小**（脚本默认
  `OVERLAY_MTU=1160`；实测 wg-in-vxlan 的名义 MTU 会虚高 100 多字节，不压小会
  出现大包黑洞、小包能通）。跨运营商链路质量差时 `balance-rr` 可能乱序，此时
  优先用 `ecmp` 或 MPTCP。
* IPv4 外层同样支持（脚本/实验用 IPv6；要换 IPv4 只需改 Endpoint 与 `WAN_IF`）。
* 本项目用 `tc clsact`，OpenWrt 需要 `kmod-sched-core` + `kmod-sched-bpf`
  + `tc-bpf`，详见 `docs/openwrt.md`。

## 7. 真实环境实测（OpenWrt 24.10.8 / MIPS / 6.6.144 ↔ Ubuntu 6.8.0-149）

在真实的 OpenWrt 路由器 + 海外 VPS 上做了端到端实测，结论和实验台不同，值得记录：

1. **6.6 的 verifier 更严格**：`bpf_skb_store_bytes` 的长度参数必须能被证明非 0。原实现
   用 `if (pad)` 分支，6.6 上仍报 `R4 invalid zero-sized read: u64=[0,30]` →
   `failed to load: -13`。现已改为**算术保证 ≥2**（`(rand & (max/2-1))*2 + 2`）并加
   clamp，6.6 可正常加载（用 `bpftool prog loadall` 只加载不挂载验证过）。
2. **客户端是网桥**：路由器自身流量走 `br-lan`（网桥主设备），网桥**端口**才是收包点。
   `tc clsact ingress` 挂在 `br-lan` 上对"经端口收到的包"不一定生效，需要挂到实际
   上联端口（本例 `wan`）。eBPF 加载/挂载**务必先在非关键口或只加载不挂载验证**。
3. **关键坑：这条线路会丢弃"随机载荷"的入向 UDP**。混淆后的握手响应在 VPS 侧确认已
   发出（tcpdump 可见），但**在公网途中被丢弃**，从未到达路由器：
   * 路由器各接口抓包没有任何入向包；
   * `/proc/net/snmp` 的 Udp `InDatagrams` 不增长、`InCsumErrors` 为 0（不是校验和问题）；
   * 关掉 VPS 的 egress 混淆（对端变成明文）后，握手立刻成功。
   即：**明文 WireGuard 能过，全随机载荷过不去**（出向随机包能过，入向被丢）。
   这说明"把头 4 字节变随机"这种朴素混淆在该网络上反而更容易触发丢包。
   要真正可用，需要**伪装成合法协议**（QUIC/DTLS/TLS 指纹，参考 AmneziaWG 的 CPS
   `I1..I5`），或直接走 TCP/443 的 TLS 通道。
4. **没有观察到"单 UDP 限速 1M"**：IPv6 路径上，单条隧道单流 ~20 Mbit/s，单条隧道
   4 并发流 ~75 Mbit/s，4 条隧道 ECMP 4 并发流 ~78 Mbit/s —— 瓶颈是链路本身
   （~75-80 Mbit），不是每流 QoS。换言之，多隧道聚合在该路径上没有收益。
   ⚠️ 若要复测：**`iperf3 -u` 默认只发 1 Mbit/s**（`-b` 默认 1M），别把 iperf3 的默认值
   当成运营商限速；务必显式 `-b 0`。拥堵 vs 阻断的判别方法与资料结论见
   `docs/dpi-findings.md`（含"白名单 QoS 只放行 443 的 TLS/53 的 DNS"等公开记录的运营商策略）。
5. 该路径 **IPv4 到 VPS 的 TCP 被阻**（connect 直接 `EPERM`/超时），**IPv6 正常**；
   OpenWrt 的全局 IPv6 需要 `net.ipv6.conf.<lan>.accept_ra=2`（默认关，重启会丢）。
6. IPv6 路径 MTU 偏小，wg MTU 用 **1280** 才不出现"小包通、大包黑洞"。
7. 🐞 **已修复的关键 bug：改包后 UDP 校验和是错的，而虚拟环境完全看不出来**。
   WireGuard 用 `udp_set_csum()` 发送 → **`CHECKSUM_PARTIAL`**：tc egress 钩子看到的校验和
   字段只是"伪头部部分和"，内核在**钩子之后**（`validate_xmit_skb`）才把它补完。我们却按
   "已完成的校验和"做增量运算 → **线上的校验和是错的**。
   * 实验台（veth）和 VPS（virtio）都带 checksum offload，接收端被标
     `CHECKSUM_UNNECESSARY` 直接跳过校验 → **一切正常**，bug 被完全掩盖；
   * 真实链路上任何会校验 UDP 校验和的设备 → 静默丢包 → 症状正是"**握手出得去、回应收不到**"。
   * 正确做法（**实测标定，不是推导**）：egress 只把字段按 **`-pad`** 调整，且**不要**把
     交换后的头字节/垃圾字节折进去（完成器自己会加）；ingress 收到的是"完成的"校验和，
     仍用完整增量代数（含 UDP 长度在 UDP 头 + 伪头部里各出现一次）。
   * 标定数据（obfs + veth offload 关，比较线上字段与真值）：调整量 → 误差
     `0 → +1·pad`、`+1·pad → +2·pad`、**`-1·pad → 0`**、`+2·pad → +3·pad`
     （误差 = `(mul+1)·pad`）。修复后握手 4s 内成功、线上校验和逐包 `err=0000`。
   * 附带教训：`/proc/net/snmp` 的 `Udp:` 行**只统计 IPv4**，IPv6 要看
     `/proc/net/snmp6`（早期"`InDatagrams` 不增长"的观察用错了计数器）。
8. **别急着怪 DPI**：这台路由器到公网的一条真实规则是——入向 UDP **只放行已有出向状态的
   同一五元组**（运营商边缘设备，约 30s 状态寿命；建立状态的流 100% 通，60~1400B、
   任意载荷都通）。所以 `persistent-keepalive` 必须小于状态寿命（15s 安全）。详见
   `docs/real-deployment-notes.md`。
   并且实测：**该边缘设备会校验 UDP 校验和**（正确→50/50；错 1 bit→0/50 静默丢；
   `0x0000`→过边缘但被路由器内核按 `Udp6InCsumErrors` 丢弃），也会丢弃
   IPv6 `payload_len` 与实际长度不符的包。所以"线上校验和必须对"是硬约束。
9. ✅ **修复后真机复验（两端都开混淆）**：4 条隧道全部握手成功（含强制 rekey）、
   ping **0% 丢包**；单流 **15.9~18.7 Mbit/s**（明文基线 ~20），4 并发 **52.2 Mbit/s**
   （明文 ~75-78）。线上包长度确实是混淆后的（init 154B=148+6、resp 108B=92+16），
   `Udp6InCsumErrors` 无新增。
10. ⚡ **混淆"数据包载荷"在这条线路上会掉 5~8 倍，但代码本身是免费的**（重要，别再踩）：
    实验台（veth，offload 关）里 `OBF_DATA=0/1` 都是 **3.47 vs 3.49 Gbit/s**，
    且数据包逐包 `err=0000`、首字节随机 —— 说明**改动本身零成本、结果正确**。
    但真机同分钟 A/B：`OBF_DATA=1` 下载只有 **1.6~8.4 Mbit**（重传率 ~44%），
    `OBF_DATA=0` 是 **12~40 Mbit**；**上传方向不受影响**（`OBF_DATA=1` 时仍有 82 Mbit）。
    已排除：CPU（95% idle）、校验和（`Udp6InCsumErrors` 不动、lab err=0）、代码成本（lab 零成本）。
    结论：**是这条链路在惩罚"持续的随机载荷入向 UDP"**（或 MT7621 收包路径的重排序），
    不是我们的算法。
    因此加了 **`OBF_DATA`** 开关，当前部署 **`-DOBF_DATA=0`：只混淆握手，数据包放行**：

    | | 全量混淆(1) | **只混淆握手(0)** | 完全不混淆 |
    |---|---|---|---|
    | 下载 -P4 / -P16 | 1.6~2.4 / 8.4 Mbit | **12.4 / 40 Mbit** | 33 / 52 Mbit |
    | 上传 -P4 | 82 Mbit | **71~100 Mbit** | 78 Mbit |
    | 重传率 | **~44%** | ~3% | ~3.4% |

    → 想连数据包也藏，先解决上面这个（换线路/换 ISP 可能就没有这问题）。
13. 🎯 **现在能骗过什么、骗不过什么**（按"长度即指纹"的现实）：
    - 握手（init 148 / resp 92 / cookie 64）：**已经骗过**——头 4 字节每包随机，
      长度被 padding 拉到 150~180 / 94~124 / 66~96，不再等于 148/92/64。
    - 数据包：**仍然像 WireGuard**——长度恒为 16 的倍数（32/48/64…），头是 `04 00 00 00`。
      要破坏它必须做"长度扰动"（每包尾部 pad 1~15 字节），也就是上面那个会掉 5~8 倍的改动。
    - 注意 `64` 本身有歧义（cookie 与 64B 数据包同长），所以别用"不是 148/92/64 就是数据"
      这种规则去设计对抗；真实的分类器看的是 **`len % 16 == 0 且 ≥ 32`** 这条。
11. 📈 **下载是"每流丢包"限制，不是限速也不是窗口**：RTT 240ms、链路丢包下，
   单流只有 1~3 Mbit，但并发越多越快（P4 12、P8 5~12、P16 40 Mbit）。
   VPS 已经是 **BBR+fq**（下载方向的发送端，正确）；路由器 `tcp_rmem` 上限 905KB
   → 240ms 下约 30 Mbit，够用。路由器只有 `reno/cubic`（没有 BBR 模块，上传方向
   可 `opkg install kmod-tcp-bbr`）。
12. 🚀 **缓冲区调大是实打实的收益**（路由器，重启会丢，需持久化到 `/etc/sysctl.conf`）：

    ```sh
    sysctl -w net.core.rmem_max=4194304
    sysctl -w net.core.wmem_max=4194304
    sysctl -w net.ipv4.tcp_rmem='4096 131072 4194304'
    sysctl -w net.ipv4.tcp_wmem='4096 16384 4194304'
    sysctl -w net.core.netdev_max_backlog=3000
    ```
    实测：**单流下载 1.4~3.3 → 7.69 Mbit/s**（`iperf3 -R -w 2M`；默认自动调优吃不满，
    接收窗口确实是单流瓶颈），**上传 4 并发 71 → 100 Mbit/s**。
    注：本机 opkg 源里**没有 `kmod-tcp-bbr`**，路由器保持 cubic（VPS 侧 BBR 才是下载关键）。
    **MTU 仍保持 1280**（有人建议 1412，但本线路实测 >~1230 就大包黑洞，不能改）。

## 8. License

eBPF 程序为 GPL-2.0（用到 GPL-only 的 BPF 辅助函数）。脚本与文档同 GPL-2.0。
