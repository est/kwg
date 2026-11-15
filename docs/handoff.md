# 交接文档（HANDOFF）

> 读者：接手继续改的人。先看 `README.md` §7（真机发现）、`docs/dpi-findings.md`（DPI/QoS 研究）、
> `docs/real-deployment-notes.md`（部署踩坑）。本文 = **"现在是什么状态 + 哪些已被证实 + 待办 + 别再踩的坑"**。
> 所有 IP/主机名/密钥都用占位符；真实值请放配置里，不要写进源码。

---

## 0. 一分钟现状

- 拓扑：**OpenWrt（家庭路由器，将来是主力网关）** ↔ **海外 Ubuntu VPS**。外层走 **IPv6**。
- 4 条 WireGuard 隧道：`wg0..wg3`，外层 UDP **51820-51823**，**MTU 1280**，内层 10.99.0-3.x/30，
  服务地址 `10.99.255.1`(VPS) / `10.99.255.2`(路由器)，客户端侧 **ECMP** 到 4 条隧道（带 `src`）。
- 混淆（tc-bpf）：**当前部署 `-DOBF_DATA=0`，只混淆握手（type 1~3），数据包放行。**
  挂载点：路由器 `br-lan egress` + **上联口 `wan` ingress**；VPS `eth0` egress+ingress。
- 实测（混淆=只握手）：下载 `-P4` 12~15 Mbit / `-P16` 40 Mbit；上传 `-P4` 71~100 Mbit。
- **一句话结论**：握手已经藏住（长度+头都变了）；**数据包仍然一眼是 WireGuard**
  （`len%16==0` + `04 00 00 00`）；**想藏数据包就会掉 5~8 倍**——这是当前唯一的核心未解问题（见 §2）。

> ⚠️ 现状是**运行时手工搭建**的：重启路由器/VPS 后隧道、ECMP 路由、eBPF、sysctl 全部消失
> （`accept_ra` 是唯一已持久化到 `/etc/sysctl.conf` 的）。持久化见 §3 P1。

---

## 1. 已被证实的事实（别人不用再试）


| # | 结论 | 证据 / 怎么复现 |
|---|---|---|
| 1 | **egress 的 UDP 校验和字段是 `CHECKSUM_PARTIAL`**（只有伪头部部分和，内核在 tc 钩子**之后**才补完）；ingress 收到的是**完整**校验和。两者算法不同。 | 关掉 veth offload 后实验台立刻复现"握手不上"；`lab/test_transform.py` 对 12~1500 全长验证 ingress 代数；README §7 点 7 |
| 2 | 出向（握手 padding 时）**只需把字段按 `-pad` 调整**，且**不能**把改动的头/载荷折进去。 | `OBF_CSUM_PAD_MUL` 扫 0/±1/±2，误差 = `(mul+1)·pad`，`mul=-1` 时逐包 `err=0000` |
| 3 | **运营商边缘设备会校验 UDP 校验和**：正确 → 50/50 到达；错 1 bit → **0/50 静默丢**；`0x0000` → 过边缘但被本机内核按 `Udp6InCsumErrors` 丢。 | 原始 socket 造包 + 路由器 `/proc/net/snmp6` 计数 |
| 4 | **入向 UDP 有严格五元组状态准入**（约 15~30 s 状态寿命，出向发起才建状态）：有状态 100% 通（60~1400 B、任意载荷 4800/4800）；无状态 **0/50**，哪怕字节完美的 92 B WG 响应。 | `persistent-keepalive` 必须 **< 30s**（15 安全） |
| 5 | 边缘还会丢 **IPv6 `payload_len` 与实际长度不符** 的包。 | 同上实验 |
| 6 | **长度是强指纹**：握手 148/92/64；数据包恒为 **16 的倍数（≥32）**。`64` 有歧义（cookie vs 64B 数据）。 | 抓包 + 协议定义 |
| 7 | **握手混淆已生效**：init 162B(=148+14 pad)、resp 120B(=92+28 pad)、头 4 字节每包随机。 | `tcpdump -r` 看长度 + 头 |
| 8 | **数据包混淆：实验台免费且正确，真机掉 5~8 倍**。lab（veth、offload 关）：`OBF_DATA=0/1` 均 3.47 vs 3.49 Gbit/s，数据包 `err=0000`。真机同分钟：`OBF_DATA=1` 下载 1.6~8.4 Mbit（**重传率 ~44%**），`=0` 时 12~40 Mbit；**上传方向不受影响**（`=1` 仍有 82 Mbit）。 | 已排除 CPU（95% idle）、校验和（`Udp6InCsumErrors` 不动）、代码成本（lab 免费）→ 见 §2 |
| 9 | **下载是"每流丢包"限制，不是限速**：单流 1~3 Mbit，并发越多越快（P4 12、P8 5~12、P16 40）。**没有端口限制**：443 ≈ 53 ≈ 5201（5201 甚至偏快）。 | 多次 iperf3 对照 |
| 10 | **不是拥堵**：同刻 ICMP 300 包 0% 丢、UDP 0~0.08% 丢。 | iperf3 -u / ping |
| 11 | **缓冲区调大是真收益**：`tcp_rmem/wmem` 4MB + `rmem_max/wmem_max` 4MB → 单流下载 1.4~3.3 → **7.69 Mbit**；上传 P4 71 → **100 Mbit**。 | 见 README §7 点 12 |
| 12 | **VPS 已经是 BBR+fq**（下载方向的发送端，正确）；**这台 OpenWrt 的 opkg 源没有 `kmod-tcp-bbr`**，只能 cubic。 | `sysctl net.ipv4.tcp_congestion_control` / `opkg install kmod-tcp-bbr` 失败 |
| 13 | **MTU 必须 1280**：>~1230 就"小包通、大包黑洞"（通用建议里的 1412 在这条线上是错的）。 | 之前 1400 实测 TCP 全 stall |
| 14 | **CPU 不是瓶颈**：慢速下载时路由器 95% idle、2% usr / 2% sys。RPS/RFS 不需要。 | `top -b -n 1` |
| 15 | 内核 6.6 的 verifier 更严：`bpf_skb_store_bytes` 的长度**必须可证明 ≥ 2**，否则 `R4 invalid zero-sized read` → 加载 `-13`。 | `bpftool prog loadall`（只加载不挂载）验证 |

---

## 2. 核心未解问题（P0）：为什么"随机载荷的入向 UDP"会掉 5~8 倍

现象（同一条流、同一速率区间，只改载荷）：

| 入向载荷 | 下载吞吐 | 重传率 |
|---|---|---|
| `04 00 00 00`（明文数据） | 12~40 Mbit | ~3% |
| 随机（混淆后） | 1.6~8.4 Mbit | **~44%** |

已排除：CPU、本机校验和、算法成本（lab 里完全免费）。**只剩两个假设：**

- **假设 A：运营商侧对"持续的、不可识别的入向 UDP"做限速/丢弃**（注意：出向不受影响）。
  已知背景见 `docs/dpi-findings.md`（白名单 QoS、UDP-only 单向阻断等）。
- **假设 B：MT7621 收包路径问题**（RX 是 page-frag 非线性 skb；我们的写操作可能触发
  unclone/linearize 或**重排序**，导致 TCP 把乱序当丢包重传）。

### 决定性实验（建议先做这个，1 小时内可出结论）

1. 在路由器先建状态：`printf x | socat -u - "UDP6:[<VPS>]:<P>,sourceport=<P>"`。
2. 从 VPS 用**持续 30~40 Mbit/s、30 秒**的 UDP 灌流打回路由器（同一五元组），两种载荷：
   (a) `04 00 00 00` + 随机；(b) 纯随机。
3. 在路由器统计**到达率**（`/proc/net/snmp6` 的 `Udp6NoPorts`，或用 tcpdump 计数），
   并记录**到达时间戳的乱序/抖动**。
- 若 (b) 的到达率显著低于 (a) → **假设 A 成立** ⇒ 在这条线路上"藏数据包"是死路；
  要么放弃数据包混淆，要么换线路，要么改走 TCP/443+TLS（见 `docs/dpi-findings.md` §4）。
- 若两者到达率相同、但 TCP 仍慢 → **假设 B 成立** ⇒ 去查收包路径：
  试 `ethtool -K wan gro off`（本机没装 ethtool，需要静态二进制或自己编）、
  或把 ingress 的写操作改成**直接包访问**（`skb->data`/`data_end`）看是否消除重排序。

---

## 3. TODO（按优先级，含验收标准）

### P0
- [ ] **定性 §2 的"随机载荷入向掉速"**。验收：能一句话说清是 A 还是 B，并有数据（到达率/重传率对比）。
- [ ] 定性之后再决定数据包混淆 (`OBF_DATA=1`) 是否上线。

### P1（"OpenWrt 当主力"必须做）
- [ ] **持久化整套配置**（现在重启全丢）：
  - 4 条 wg → `/etc/config/network`（`proto wireguard`：listen-port / endpoint / allowed_ips / mtu 1280 / keepalive 15）；
  - sysctl（`accept_ra` 已持久化；加上 §1-11 的缓冲区 5 条）→ `/etc/sysctl.conf`；
  - ECMP 路由 + **`src`**（UDP 回程会因源地址选错被对端 allowed-ips 丢，见 `real-deployment-notes.md` §4）→ 开机脚本；
  - eBPF 加载（`/root/wg_obfs.o` 已在路由器，重启保留）→ `/etc/init.d/` 服务。
  - **验收**：重启后 `wg show` 4 条都有 handshake、`tc filter show` 有过滤器、`ip -6 route` 有默认路由、
    `sysctl` 生效；并且**有备份 + failsafe**（改网络/防火墙前先备份 `/etc/config/*`，并设一个
    120~300s 自动回滚的后台定时器）。
- [ ] 单流下载提速（如果在意）：这台机器没有 BBR 模块 → 考虑自己编 `kmod-tcp-bbr`、或用 x86 软路由；
      或者接受"多流才快"（下载器多连接）。

### P2（加固 / 可选）
- [ ] 握手长度再加固（**便宜**）：pad 范围放宽（如 4~200）并**避开 16 的倍数**，让 init/resp 长度落进普通 UDP 分布。
- [ ] 数据包"只改内容"的低成本方案：把数据头 **8~16 字节** XOR（注意 4..11 是密钥流 nonce 源，
      若要改需换 nonce 方案；另外计数器 8..15 仍是递增序列）。
- [ ] 数据包长度扰动（AmneziaWG `S4` 思路）——**被 P0 阻塞**。
- [ ] 若遇到真正的 DPI：转 **协议伪装**（QUIC Initial + 未被墙 SNI）或 **TCP/443+TLS**，见 `dpi-findings.md` §4。
- [ ] 代码 review：把 ingress 的 checksum 更新换成 `bpf_l4_csum_replace`（语义由内核处理，少踩坑）。

---

## 4. 代码地图 & 编译开关

```
ebpf/wg_obfs.bpf.c     唯一的 C。核心：4 字节头密钥流随机化 + 握手尾部 padding + 增量校验和
scripts/wgobfs         build / up / down / show（Ubuntu 与 OpenWrt 通用）
scripts/multilink.sh   N 条隧道 + ecmp/bond 聚合（生产用；conf 见 multilink.conf.example）
lab/lab.sh             单隧道 netns 实验台（可关 offload 复现真机行为）
lab/multilink.sh       多隧道实验台（off/ecmp/bond 对比）
lab/test_transform.py  变换的 property test（ingress 代数 + 往返）
lab/csum_err.py        抓包算"线上校验和 vs 真值"（标定/诊断用）
lab/pcap-udp-head.py   打印 UDP 载荷前几字节（看是否混淆）
docs/                  设计、DPI 研究、部署踩坑、本文
```

编译开关（都在 `wg_obfs.bpf.c` 顶部，`-D` 传入）：

| 开关 | 默认 | 说明 |
|---|---|---|
| `WG_PORT` / `OBF_PORT_HI` | 51820 / 51820 | 只处理这个端口区间的 UDP |
| `OBF_KEY0` / `OBF_MARK` | `0x37` / `0x5a` | 两字节 magic，**两端必须一致** |
| `OBF_PAD` / `OBF_PADMAX` | 1 / 32 | 握手尾部 padding（只作用于 type 1~3） |
| `OBF_CSUM_PAD_MUL` | **-1** | egress 校验和的长度增量次数（实测标定，别乱改） |
| `OBF_DATA` | 1 | **当前部署 0**：1=连数据包一起改（本线路会掉 5~8 倍） |

编译（服务端）：

```sh
clang -O2 -g -target bpf -I/usr/include/$(cc -dumpmachine) \
  -DWG_PORT=51820 -DOBF_PORT_HI=51823 -DOBF_KEY0=0x37 -DOBF_MARK=0x5a \
  -DOBF_PAD=1 -DOBF_PADMAX=32 -DOBF_CSUM_PAD_MUL=-1 -DOBF_DATA=0 \
  -c wg_obfs.bpf.c -o wg_obfs.o
```

---

## 5. 部署 / 回滚 / 验证（真机）

**把 `.o` 送到路由器**（路由器没有 base64，最好的办法是 VPS 起 HTTP，路由器用 IPv6 拉）：
```sh
# VPS：注意 443 可能被 iperf3 占用，先 pkill -x iperf3
cd <dir> && nohup python3 -m http.server 443 --bind :: >/tmp/h.log 2>&1 &
# 路由器
uclient-fetch -O /root/wg_obfs.o 'http://[<VPS_IPV6>]:443/wg_obfs.o'; md5sum /root/wg_obfs.o
```

**挂载（先只加载不挂载验证）**：
```sh
mount -t bpf bpf /sys/fs/bpf
bpftool prog loadall /root/wg_obfs.o /sys/fs/bpf/wgobfs    # 无报错 → 内核接受
```
```sh
# 路由器（先设 failsafe！见下）
tc qdisc add dev br-lan clsact; tc filter add dev br-lan egress  bpf da obj /root/wg_obfs.o sec tc/egress
tc qdisc add dev wan    clsact; tc filter add dev wan    ingress bpf da obj /root/wg_obfs.o sec tc/ingress
# VPS
tc qdisc add dev eth0 clsact
tc filter add dev eth0 egress  bpf da obj /root/wg_obfs.o sec tc/egress
tc filter add dev eth0 ingress bpf da obj /root/wg_obfs.o sec tc/ingress
```

**回滚**：
```sh
tc filter del dev br-lan egress; tc filter del dev wan ingress      # 路由器
tc filter del dev eth0 egress;   tc filter del dev eth0 ingress     # VPS
```

**验证（3 条命令）**：
```sh
wg show | grep -c "latest handshake"                 # 期望 4
ping -c3 10.99.0.1                                    # 期望 0% 丢
tcpdump -r <cap> -nn | head                           # 握手长度应是 150~180 / 94~124，不是 148/92
```

---

## 6. 血泪坑清单（每条都真实踩过）

1. **别在 `br-lan` 挂"全丢"的测试程序**——会把路由器自己的出向流量全丢，直接把自己锁在外面（只能断电重启）。
   测试程序返回 `TC_ACT_OK`，且**先 `bpftool prog loadall` 只加载不挂载**。
2. **挂载前先设 failsafe**（后台定时自动 `tc filter del`），确认没问题再 kill 它。
3. **网桥设备的 ingress 要挂在"上联端口"**（本机是 `wan`），挂 `br-lan` 对"从端口进来的包"不一定生效。
4. **`/proc/net/snmp` 的 `Udp:` 行只统计 IPv4**；IPv6 看 `/proc/net/snmp6`（`Udp6InDatagrams/NoPorts/InCsumErrors`）。
5. **mosh 会丢字符、长命令行会被截断**：tmux 里每行控制在 ~200 字符内；长脚本用 `printf`/分块追加，
   传文件用 **base64 分块 + md5 校验**，或走 VPS 的 HTTP。
6. **`pkill -f <pattern>` 会匹配到你自己的命令行并杀死会话**；用 `pkill -x` / `killall`。
7. 路由器 BusyBox **没有** `timeout`/`base64`/`ethtool`/`python3`；`tcpdump-mini` **不支持 `-i any`**。
8. **校验和**：egress 是 `CHECKSUM_PARTIAL`（见 §1-1/1-2），别用"完整校验和"的代数去处理。
9. **五元组状态 30s**：`persistent-keepalive` 必须小于它；回程**不能换源端口**（否则没状态 → 被丢）。
10. **allowed-ips 的 `/32` 路由不会自动进路由表**（那是 wg-quick 干的），要手工 `ip route replace`；
    ECMP 路由**必须写 `src`**，否则 UDP 回程源地址选错被对端丢（TCP 恰好能通，容易误判）。
11. 目标网络**IPv4 到 VPS 的 TCP 被阻**，**IPv6 正常**；外层就用 IPv6。
12. **MTU 1280**，别信通用的 1412 建议。
13. OpenWrt 的 opkg 源可能缺包（`ethtool`、`kmod-tcp-bbr` 都装不上）；需要的话自己编静态二进制。
14. 探针/实验脚本用完要清理（`/tmp` 里的 pcap、`/root/*.py`、后台 tcpdump/iperf3）。

---

## 7. 相关文档

- `README.md` §7 —— 真机发现总表（含所有性能数字）
- `docs/dpi-findings.md` —— DPI/QoS 研究：拥堵 vs 过滤的判别、运营商白名单 QoS、CPS/QUIC 伪装、实验清单
- `docs/real-deployment-notes.md` —— 部署踩坑：依赖、传输、挂载点、MTU、防火墙、校验和"两个世界"、状态准入
- `docs/design.md` —— 设计取舍（为什么用 tc-bpf、密钥流来源、为什么尾部 pad、聚合方式）
- `docs/openwrt.md` —— OpenWrt 依赖与交叉编译
