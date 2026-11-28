# 设计说明

## 1. 为什么用 tc-bpf 而不是改 WireGuard / 用 AF_XDP

* WireGuard 的握手报文里 MAC1/MAC2 的计算**覆盖了报文头**，所以只要在离开本机
  网卡后、进入对端 socket 前把字节还原，握手校验不受影响 → 内核模块一行不用改，
  升级内核/WireGuard 也不用重新适配。
* `tc clsact` 的 `egress` 在报文发出前、`ingress` 在协议栈处理前执行，正好是
  "出网卡前 / 进 socket 前"这两个点，而且 **IPv4/IPv6 都覆盖**、对本地进程透明。
* 不用 AF_XDP/DPDK：那会绕过协议栈、要自己收发，复杂度高很多。

## 2. 报文头改写

WireGuard 报文首 4 字节 = 消息类型（小端）：

```
init=1  resp=2  cookie=3  data=4      后 3 字节固定为 0
```

改写（egress）：

```
ks  = mix( payload[4..11] )           # 每包密钥流
out[0] = (type ^ KEY0) ^ ks[0]
out[1] = (pad & 0xff)  ^ ks[1]
out[2] = (pad >> 8)    ^ ks[2]
out[3] = MARK          ^ ks[3]
```

还原（ingress）：先由 `payload[4..11]` 算出同一个 `ks`，再

```
type  = (in[0] ^ ks[0]) ^ KEY0      # 必须 ∈ {1,2,3,4}
MARK' =  in[3] ^ ks[3]              # 必须 == MARK
pad   = (in[1]^ks[1]) | ((in[2]^ks[2]) << 8)
```

### 2.1 密钥流的来源（关键）

`payload[4..11]` 在两种报文里都天然是随机且接收端**不需要改动**就能读到的字段：

* 握手：`[4..7]` = sender index（随机 32 位），`[8..11]` = 临时公钥前 4 字节；
* 数据包：`[4..7]` = receiver index，`[8..11]` = 计数器低 4 字节。

因此两端各自算出相同 `ks`，**不用额外协商/握手**；数据包因为计数器每包递增，
`ks` 也每包不同，4 个线上字节看起来完全随机。`ks` 用 FNV-1a + 乘性混合
（`derive_ks()`）得到，代价约十几条指令。

### 2.2 为什么 pad 只追加在尾部

WG 对 UDP 载荷长度是精确校验的，所以 padding 必须在对端还原。
在**尾部**追加/削除只需 `bpf_skb_change_tail()` grow/shrink，不需要 `memmove`
搬动 IP/UDP 头和载荷；在头部插入则要 `bpf_skb_adjust_room()` 再搬头，麻烦且易错。
长度编在 byte1/2（偶数、≤ `PADMAX`），对端按长度削掉。

WG 所有报文的 UDP 载荷长度都是偶数（init 148/resp 92/cookie 64/数据 16+16 的倍数），
所以 pad 取偶数后，校验和按 16 位字对齐，直接用 `csum16_add/sub` 增量更新即可。

## 3. 校验和

* **UDP**：IPv4/IPv6 都需要。改 4 字节头 → 用 RFC1624 增量法（`csum16_add/sub`
  成对 old/new 16 位字）；追加/削掉 pad → 把 pad 的 16 位字加/减进去。
  IPv4 里 UDP 校验和为 0（未启用）时，直接不动。
* **IPv4 头**：pad 改变 `tot_len`，同样用增量法更新 IP 头校验和；IPv6 只需改
  `payload_len` 字段（IPv6 头无校验和）。
* **伪头部**：改的是载荷，源/目的地址没变，所以伪头部不用调整——这也是不用
  `bpf_l4_csum_replace(BPF_F_PSEUDO_HDR)` 的原因，全部手写增量更直观、少踩坑。

## 4. 识别与非 WG 流量

只在 `sport` 或 `dport` 落在 `[WG_PORT, OBF_PORT_HI]` 时才考虑改写；egress 还要求
原头是"规范形"（`[1..3]==0 且 type∈1..4`）；ingress 要求 `type∈1..4 且
byte3^ks[3]==MARK`。两条命中概率叠加约 1/16384（MARK 是 8 位、type 是 4/256），
普通 UDP 基本不会被误改。改写是**双射**，即使万一误改也能被对端还原。

## 5. 多链路聚合

按 UDP 五元组限速时，N 条隧道 = N 个独立配额。三种聚合：

* **ecmp**：`ip route replace <svc>/32 nexthop dev wg0 weight 1 ...`。默认的
  `fib_multipath_hash_policy=1`（L4 哈希）下，**每条流**选一条隧道 → N 条并发连接
  ≈ N×限速。实现最简单、不引入乱序，推荐默认。
* **bond**：wg 接口 `ARPHRD_NONE` 且没有 `ndo_set_mac_address`，**不能直接当
  bond slave**（`ip link set wgX master bond0` 会 `Operation not supported`）。
  必须先给每条 wg 套一层类以太设备（`vxlan` 或 `gretap`），再把这些套层设备
  用 `bond mode=balance-rr` 绑起来，实现**逐包**轮询 → 单条 TCP 流也能聚合。
  代价：双重封装 + 可能乱序；实测 vxlan-over-wg 的名义 MTU 虚高，要手动压到
  `OVERLAY_MTU=1160` 左右，否则大包黑洞。
* **MPTCP**：主线单流聚合最干净的方式，OpenWrt 24.10（非 small-flash）与
  Ubuntu 24.04 默认 `CONFIG_MPTCP=y`。用 `ip mptcp endpoint add ... subflow` 在
  每条隧道上建子流，`mptcpize run` 让应用走 MPTCP。缺点是要求两端应用支持 MPTCP
  （或做 MPTCP 代理），对路由器后面"任意流量"不如 bond/ecmp 直接。

## 6. 实验方法（lab/）

`lab/lab.sh`（单隧道）与 `lab/multilink.sh`（多隧道）用纯 netns 重建：

```
 wsrv ──┐                        ┌── wcli
        ├── wrtr（模拟中间设备） ──┤
        │   nftables meter 按 UDP 五元组限 1 Mbit/s
```

* QoS：`nft ... meter '{ ip6 saddr . ip6 daddr . udp sport . udp dport
  limit rate over 125 kbytes/second }' drop`（125 kB/s = 1 Mbit/s）。
* 混淆挂载：`tc ... clsact` + `bpf da obj ... sec tc/{egress,ingress}`。
* 验证线缆：`tcpdump -w` + `lab/pcap-udp-head.py` 打印每个 UDP 载荷前几字节，
  直接对比 `01 00 00 00` 与随机字节。

## 7. 已验证 / 未验证

已验证（OrbStack Linux 内核 7.0.14，clang 18，真实 wireguard 内核模块）：

* 混淆后握手成功、双向数据正常，吞吐与不混淆一致；
* 抓包确认头 4 字节随机化、握手长度被 padding 拉长、校验和正确（否则内核直接
  丢包）；
* 只开一端 → 100% 不通（证明改写真实发生）；
* 实验台（带按流限速）中 `ecmp` 的 4 并发流与 `bond` 的单流都能突破单流上限；
  在无逐流限速的链路上则没有收益（见 `docs/dpi-findings.md` §6）。

未在本机验证（需在真实 6.8/6.6 上确认）：OpenWrt 的 `tc-bpf` 加载路径
（依赖与命令已按 OpenWrt 24.10 源码核对，见 `docs/openwrt.md`）；Ubuntu 6.8 与
OpenWrt 6.6 的实际跑测。eBPF 只用到 6.6 已具备的 `bpf_skb_load/store_bytes`、
`bpf_skb_change_tail`、`bpf_get_prandom_u32` 与有界循环，**不依赖 CO-RE / BTF**，
预期可直接运行。
