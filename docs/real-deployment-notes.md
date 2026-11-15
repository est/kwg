# 真机部署踩坑清单（OpenWrt 客户端 ↔ Ubuntu 服务端）

以下都是实测踩到并解决的，按顺序核对可省几小时。所有 IP / 公钥用占位符，实际值放配置里。

## 0. 前提

- 服务端：Ubuntu 24.04（内核 6.8.x），公网 IPv4 + IPv6。
- 客户端：OpenWrt 24.10（内核 6.6.x，可能是 MIPS），位于 NAT 后，出站可用。
- 两端都要能装包；客户端一般是 MIPS，BPF 字节码与架构无关，**服务端编译好 `.o` 拷过去**即可。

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
uclient-fetch -O /root/wg_obfs.o 'http://[<vps-ipv6>]:443/wg_obfs.o'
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

- **外层用 IPv6**（本环境 IPv4 到 VPS 的 TCP 被阻，IPv6 正常）。
- **wg MTU 必须压小**：IPv6 路径实测有 MTU 黑洞，`1420/1400` 会"小包通、大包全丢"，
  用 **1280** 稳。
- `allowed-ips` 的 `/32` 路由**不会自动进路由表**（那是 wg-quick 干的），手工加：
  `ip route replace <peer-inner>/32 dev wgX`。
- 多隧道聚合要保证**源地址在每条隧道的 allowed-ips 里**，否则对端按 allowed-ips 丢弃 →
  表现为连接卡死。用 `-B <服务源IP>` 或给路由加 `src`。
- 两端 `net.ipv4.conf.*.rp_filter=0`（回程可能走另一条隧道）。

## 5. 服务端防火墙（很多坑都在这）

- 先 `nft list ruleset` 看清放行了哪些端口。只放行 `tcp 53/443` + 全部 UDP + icmp 时：
  - **iperf3 必须换到 443/53**（默认 5201 被 DROP → 表现为"连不上/卡死"）；
  - 临时放行端口要 `nft insert rule`（插到末尾的 `drop` 之后无效），用完按 handle 删除。
- 放行顺序：`insert` 到链首，别 `add` 到链尾（链尾是 `counter drop`）。

## 6. IPv6 持久化（OpenWrt 默认拿不到全局 IPv6）

`accept_ra` 默认关闭，路由器只能拿到 ULA。要么在 `/etc/sysctl.conf` 里持久化：

```
net.ipv6.conf.br-lan.accept_ra=2
net.ipv6.conf.br-lan.accept_ra_defrtr=1
```

要么在 `/etc/config/network` 里给 lan 设备加 `option ip6assign`/用 `wan6`（DHCPv6-PD，
但注意本环境 `wan` 被桥进 `br-lan`，`wan6` 无法工作，需要先拆桥）。改配置前先备份，
并用 `uci` 改，别手改文件。

## 7. 观测工具（BusyBox 限制下）

- 抓包：`nohup tcpdump -i <if> -nn -c N "<filter>" -w /tmp/x.pcap >/dev/null 2>&1 &`
  然后 `killall tcpdump`、`tcpdump -r /tmp/x.pcap -nn`。**`-i any` 在 tcpdump-mini 上不可用**。
- 统计：`cat /proc/net/snmp | grep -A1 '^Udp:'` 看 `InDatagrams/InErrors/InCsumErrors`。
  `InDatagrams` 不涨 = 包根本没到 L3（不是校验和问题）。
- 别用 `pkill -f <pattern>`：pattern 会匹配到你自己的命令行，直接把当前会话杀掉。用
  `pkill -x` 或 `killall`。

## 8. 实测教训（结论写在 README §7）

- 朴素"随机载荷"混淆在这条线路上**会导致入向包被丢**（明文能过、混淆过不去），别一上来
  就全随机；要做协议伪装。
- 目标网络未必有"单 UDP 限 1M"；先用 iperf3 在**内外层 + 多端口**量清楚瓶颈在哪，再决定
  要不要做多隧道聚合，避免白干。
