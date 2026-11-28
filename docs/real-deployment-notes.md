# 真机部署踩坑清单（OpenWrt 客户端 ↔ Linux 服务端）

以下都是实测踩到并解决的，按顺序核对可省几小时。所有 IP / 主机名 / 公钥一律用占位符，
实际值放本地配置，不要写进仓库。

## 0. 前提

- 服务端：Ubuntu 24.04（内核 6.8.x），有公网地址。
- 客户端：OpenWrt 24.10（内核 6.6.x，常见为 MIPS 或 ARM），位于 NAT 后，出站可用。
- 两端都要能装包；客户端一般没有 clang，BPF 字节码与架构无关，**服务端编译好 `.o` 拷过去**即可。

## 1. 客户端依赖（OpenWrt）

```sh
opkg update
opkg install tc-bpf kmod-sched-core kmod-sched-bpf libbpf1 libelf1   # 混淆必需
opkg install kmod-wireguard wireguard-tools iperf3                   # 隧道/测试
```

> 注意：`tc-tiny` 不能加载 eBPF，必须 `tc-bpf`；`kmod-sched-bpf` 与 `kmod-sched-core` 都要装。
> OpenWrt 无 `base64`、无 `ethtool`、BusyBox 无 `timeout`；`bpftool-minimal` 有。

## 2. 先把对象文件弄过去（没有 base64 时的可靠办法）

客户端能上 IPv6 时，最省事：在服务端用 HTTP 提供 `.o`，客户端 `uclient-fetch` 拉：

```sh
# 服务端（端口选防火墙已放行的 443）
cd /path/to/ebpf && nohup python3 -m http.server 443 --bind :: >/tmp/h.log 2>&1 &
# 客户端
uclient-fetch -O /root/wg_obfs.o 'http://[<server-ipv6>]:443/wg_obfs.o'
md5sum /root/wg_obfs.o    # 与服务端 md5 比对
```

- **mosh 会丢字符**：长命令/大段粘贴不可靠。分块传输（每块 ~20 行、间隔 0.1~0.3s）并
  用 `md5sum` 校验；最稳的是 base64 分块（对端有 `base64 -d` 时）。
- **长命令行会被截断**：把多步操作写成脚本再 `sh script.sh` 执行，别硬塞一行。

## 3. 关键：eBPF 挂载点与加载验证

1. **先只加载、不挂载**验证内核能接受：
   ```sh
   mount -t bpf bpf /sys/fs/bpf
   bpftool prog loadall /root/wg_obfs.o /sys/fs/bpf/wgobfs   # 无报错即可
   ```
   内核 6.6 的 verifier 比 6.8/7.0 严：把定长/可变长度的 helper（如
   `bpf_skb_store_bytes` 的 len）做成"可证明 ≥ 2"，否则报
   `R4 invalid zero-sized read`，加载返回 `-13`。
2. **挂载前先设 failsafe**（后台定时自动摘除），万一断了能自愈：
   ```sh
   ( sleep 900; for d in br-lan wan; do tc filter del dev $d egress 2>/dev/null; \
       tc filter del dev $d ingress 2>/dev/null; done ) >/dev/null 2>&1 &
   echo $! >/tmp/fs.pid      # 确认无误后 kill $(cat /tmp/fs.pid)
   ```
3. **客户端是网桥**：路由器自身流量走 `br-lan`（桥主设备），而**入向包是在网桥端口上收到的**。
   - egress 挂 `br-lan` 有效（发包路径经桥主设备）→ 已实测；
   - **ingress 挂在 `br-lan` 对"从端口进来的包"不一定生效**，要挂到实际上联端口（如 `wan`）。
   - 先用 `ip -br link` / `ip route get` 确认上联设备；拿不准就在多个候选口都挂 ingress
     （本程序中多次 ingress 是幂等的，不会二次解码）。
4. 挂载后进行 3 秒验证：`tc filter show dev <if> egress|ingress`、`ping` 管理地址、
   确认没把自己锁在外面，再继续。

## 4. 隧道与地址

- **外层用 IPv6**（本环境到服务端的 IPv4 TCP 不通，IPv6 正常）。
- **wg MTU 必须压小**：IPv6 路径实测有 MTU 黑洞，`1420/1400` 会"小包通、大包全丢"，
  用 **1280** 稳。
- `allowed-ips` 的 `/32` 路由**不会自动进路由表**（那是 wg-quick 干的），手工加：
  `ip route replace <peer-inner>/32 dev wgX`。
- 多隧道聚合要保证**源地址在每条隧道的 allowed-ips 里**，否则对端按 allowed-ips 丢弃 →
  表现为连接卡死。用 `-B <服务源IP>` 或给路由加 `src`。
  **特别地：ECMP 路由必须显式写 `src`**，否则本机发起的 UDP 回复（通配绑定的 socket）
  会按 ECMP 选到的出口填源地址（如 `10.99.3.1`），对端 allowed-ips 里没有它 → UDP 服务
  表现为"客户端收到错源地址而丢弃、握手失败"，而 TCP 恰好能通，很容易误判。命令形如：
  `ip route replace <peer-svc>/32 src <my-svc> nexthop dev wg0 weight 1 …`
- 两端 `net.ipv4.conf.*.rp_filter=0`（回程可能走另一条隧道）。

## 5. 服务端防火墙（很多坑都在这）

- 先 `nft list ruleset` 看清放行了哪些端口。只放行 `tcp 53/443` + 全部 UDP + icmp 时：
  - **iperf3 必须换到 443/53**（默认 5201 被 DROP → 表现为"连不上/卡死"）；
  - 临时放行端口要 `nft insert rule`（插到末尾的 `drop` 之后无效），用完按 handle 删除。
- 放行顺序：`insert` 到链首，别 `add` 到链尾（链尾是 `counter drop`）。

## 6. IPv6 持久化（OpenWrt 默认拿不到全局 IPv6）

`accept_ra` 默认关闭，路由器只能拿到 ULA。**实测有效**的持久化方式
（`/etc/init.d/sysctl` per START=11 会在开机时 `sysctl -p /etc/sysctl.conf`）：

```
net.ipv6.conf.br-lan.accept_ra=2
net.ipv6.conf.br-lan.accept_ra_defrtr=1
net.ipv6.conf.default.accept_ra=2
```

- `br-lan` 两行给已存在的接口；`default.accept_ra=2` 是**防开机时序**：sysctl 可能早于
  br-lan 创建，届时接口名不存在会报错，`default` 让之后创建的接口继承该值。
- 实测 `sysctl -p` 后三行都生效，默认路由 `default via fe80::1 dev br-lan proto ra` 出现。
- 完整验证需要重启，但重启会**断开当前 ssh/tmux 会话**（本机在不允许自己 ssh 的前提下会
  失去访问权），所以只在你能重新登录时再重启验证；不重启也能用 `sysctl -p` 证明文件有效。
- 备选：上游下发 DHCPv6-PD 时用 `wan6`（proto dhcpv6）；但本环境 `wan` 被桥进 `br-lan`，
  `wan6` 走不通，需要先拆桥。
- 改前 `cp -a /etc/sysctl.conf /etc/sysctl.conf.bak`，回滚即还原该文件。

## 7. 观测工具（BusyBox 限制下）

- 抓包：`nohup tcpdump -i <if> -nn -c N "<filter>" -w /tmp/x.pcap >/dev/null 2>&1 &`
  然后 `killall tcpdump`、`tcpdump -r /tmp/x.pcap -nn`。**`-i any` 在 tcpdump-mini 上不可用**。
- 统计：`cat /proc/net/snmp | grep -A1 '^Udp:'` 看 `InDatagrams/InErrors/InCsumErrors`。
  `InDatagrams` 不涨 = 包根本没到 L3（不是校验和问题）。
- 别用 `pkill -f <pattern>`：pattern 会匹配到你自己的命令行，直接把当前会话杀掉。用
  `pkill -x` 或 `killall`。

## 8. 实测教训（结论写在 README §7）

- 只用"随机载荷"做混淆，在某些线路上**会导致入向包被丢**（明文能过、改写后过不去）。
  遇到这类链路，先按 `dpi-findings.md` §4 判定原因，再决定是否继续。
- 目标网络未必有"单 UDP 限 1M"；先用 iperf3 在**内外层 + 多端口**量清楚瓶颈在哪，
  再决定要不要做多隧道聚合，避免做无效优化。

## 9. 入向 UDP 的"状态准入"规则（实测）

在一台"上游网关就是默认网关"的路由上实测到的规则，值得先排除再怀疑载荷分类：

- **入向 UDP 到路由器的全局 IPv6，只放行"已存在出向状态"的同一五元组**（源地址、源端口、
  目的地址、目的端口全都要对上）。建立状态的流：60~1400 B、zero/random/任意载荷形状
  **100% 通**（4800/4800 数据报）。没有状态的流：**0/50 通**，哪怕是一个字节完美的 92 B
  WireGuard 握手响应也会被静默丢弃（无 ICMP，主机侧无计数）。
- **状态寿命约 15~30 s**（Linux conntrack UDP 默认 30 s）。所以 WireGuard 的
  `persistent-keepalive` 必须**小于**这个值（15 s 安全），否则流会被"冷死"。
- 方向性：本端→服务端不受限；**只有入向到本端这条方向**有该准入。
- 抓包定位：`mtr -6 -u -P <port> -c 20 -r -n <dst>`（单探测/跳会被 ICMP 限速骗，
  必须多轮）；本环境丢包点在**本端前一跳**（上游网关）。
- ⚠️ **计数器陷阱**：`/proc/net/snmp` 里的 `Udp:` 行**只统计 IPv4**；IPv6 UDP 必须看
  `/proc/net/snmp6` 的 `Udp6InDatagrams` / `Udp6NoPorts` / `Udp6InErrors`。
  用错计数器会得出完全错误的结论。
- 推论：如果回程用**新的源端口/socket** 发包（某些代理/封装实现会这样），会因为没有状态
  被丢，表现为单向不通。隧道回程必须沿用同一五元组（WireGuard 天然如此）。

## 10. 校验和："两个世界"（最容易误判的坑）

tc 钩子上看到的 UDP 校验和字段，**出向和入向语义完全不同**：

| 方向 | skb 状态 | 字段含义 | 正确做法 |
|---|---|---|---|
| egress（本机发出） | `CHECKSUM_PARTIAL` | 只有"伪头部部分和"，内核在**钩子之后**才补完 | 只按长度变化调整（实测 `-pad`），**不要**把改动的头/载荷字节折进去 |
| ingress（收到） | `CHECKSUM_NONE`/`UNNECESSARY`/`COMPLETE` | 完整校验和 | 完整增量代数（UDP 长度在 UDP 头与伪头部各一次） |

- 虚拟环境（veth/virtio）带 checksum offload，接收端 `CHECKSUM_UNNECESSARY` 跳过校验 →
  **出向算错也照常工作**，把 bug 藏得很深；真实链路会校验的设备则静默丢包。
- egress 的调整量**不要靠推导，要标定**：改 `OBF_CSUM_PAD_MUL`（0/±1/±2）后抓包比较
  "线上字段 vs 真值"。本环境实测 误差 = `(mul+1)·pad`，即 **mul=-1** 正确。
- 复现方法：把 veth 的 offload 关掉（`ethtool -K <if> tx off rx off ...`），实验台立刻
  从"正常"变成"握手不上"，与真机症状一致。
