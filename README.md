# wg-obfs

一个 tc-bpf 小程序：在 `clsact` 钩子上改写 WireGuard 报文的前 4 个字节，并可选地对
握手包做定长填充，对端作对称还原。不修改 WireGuard 内核模块。

适用内核：Linux 6.6+（不使用 CO-RE，不依赖内核 BTF）。

> 本项目是报文处理与 tc-bpf 的学习实验，仅用于自有网络环境的调试。请遵守当地法律法规
> 与网络服务条款。

---

## 1. 原理

### 1.1 为什么能在 tc 上改

WireGuard 的 MAC1/MAC2 覆盖报文头，所以只要在 egress 改写头、在对端 ingress 改回，
握手校验依旧成立，内核模块无需改动。合适的挂载点是 `tc` 的 `clsact`
（egress / ingress）。

### 1.2 线缆格式

每条报文前 4 字节是消息类型（小端 `1=init 2=resp 3=cookie 4=data`，后 3 字节为 0），
替换为：

| 偏移 | 含义 |
|------|------|
| byte0 | `(type ^ KEY0) ^ ks[0]` |
| byte1 | `(pad & 0xff) ^ ks[1]` |
| byte2 | `(pad >> 8) ^ ks[2]` |
| byte3 | `MARK ^ ks[3]` |

`ks` 由报文第 5~12 字节派生：握手是 sender index + 临时公钥，数据包是 receiver index +
计数器。这些字节两端都能直接读到，因此不需要额外协商就能得到相同的 `ks`，且随包变化。
数据包只改 4 字节，UDP 校验和按 RFC 1624 增量更新。

接收端以 `(type∈1..4) && (byte3 ^ ks[3] == MARK)` 判断报文归属，其余 UDP 原样放行。

### 1.3 握手长度

握手长度固定（init 148 / resp 92 / cookie 64）。可选地在握手包尾部追加随机长度、偶数、
不超过 `PADMAX` 的填充，长度编在 byte1/2，对端按长度裁掉。尾部追加不需要移动报文内容。
数据包默认不加填充。

> 两端必须都运行本程序，且 `KEY0 / MARK / 端口范围` 一致，否则握手无法完成（预期行为）。

---

## 2. 目录

```
ebpf/wg_obfs.bpf.c              核心 eBPF（唯一 C 源文件，约 330 行）
ebpf/Makefile                   编译（端口、密钥等参数可在命令行覆盖）
scripts/wgobfs                  加载/卸载脚本（Ubuntu 与 OpenWrt 通用）
scripts/multilink.sh            多隧道配置与聚合（ecmp/bond），实验用
scripts/multilink.conf.example
lab/lab.sh                      单隧道 netns 实验台
lab/multilink.sh                多隧道 netns 实验台
lab/pcap-udp-head.py            抓包查看 UDP 载荷前几字节
docs/openwrt.md                 OpenWrt 依赖与交叉编译
docs/design.md                  设计细节与取舍
docs/dpi-findings.md            丢包排查：拥堵 vs 过滤的判别与实验方法
docs/real-deployment-notes.md   部署踩坑：依赖、挂载点、MTU、校验和、状态准入
docs/handoff.md                 交接文档：现状、已证实结论、未解问题、TODO
```

---

## 3. 编译

Ubuntu（有 clang 的一端）：

```sh
sudo apt install clang llvm libbpf-dev
cd ebpf && make                          # -> build/wg_obfs.o
# 自定义参数
make WGPORT=51820 OBJ_PORT_HI=51823 KEY0=0x37 MARK=0x5a
```

OpenWrt 设备上一般没有 clang：在 x86 构建机或 Ubuntu 上编好 `.o` 再拷进去，
可用 OpenWrt SDK 或任意 clang ≥ 12，详见 `docs/openwrt.md`。

---

## 4. 使用

### 4.1 单隧道

两端都执行（`eth0` 换成承载 WireGuard 外层的网卡）：

```sh
sudo scripts/wgobfs build                        # 编出 /etc/wgobfs/wg_obfs.o
sudo WG_OBFS_PORT=51820 scripts/wgobfs up eth0
sudo scripts/wgobfs show eth0                    # 确认 egress/ingress 均已挂载
```

然后正常启动 WireGuard（`wg-quick up` 或手工 `wg set`）。抓包对比：

```
改写前  IPv6 :51820  len=148  01 00 00 00 ...
改写后  IPv6 :51820  len=174  36 1a 00 5a ...
```

### 4.2 多隧道（可选）

两端各准备 `/etc/multilink.conf`（参考 `multilink.conf.example`）：

```sh
sudo scripts/multilink.sh -c /etc/multilink.conf wg-up
sudo scripts/multilink.sh -c /etc/multilink.conf obfs up
sudo scripts/multilink.sh -c /etc/multilink.conf agg ecmp    # 或 agg bond
```

`ecmp` 按流分发，配置简单；`bond`（balance-rr）逐包轮询，需要把 wg 接口包一层
vxlan/gretap（wg 接口没有 `ndo_set_mac_address`，不能直接作为 bond slave），
OpenWrt 需 `kmod-bonding`。两种方式在测试链路上都没有带来明显收益，仅作为实验保留。

---

## 5. 实验记录

`lab/` 下的 netns 实验台可复现整条链路（服务端 / 路由器 / 客户端，含按 UDP 五元组限速的
nftables `meter`），配合真实 WireGuard 验证以下性质：

* 改写前后吞吐一致，eBPF 只是改字节，没有额外语义开销；
* 只在单端启用时握手失败；
* 抓包可见头 4 字节已随机化、握手长度已变化；
* 关闭 offload 后数据包校验和逐包正确。

IPv4 外层同样支持，改 Endpoint 与 `WAN_IF` 即可。

---

## 6. 注意事项

* **两端必须同时启用**，`KEY0 / MARK / 端口范围` 完全一致。
* 前 4 字节每包不同，但同一隧道长期仍是固定端口；若要更强的形态变化，可参考
  AmneziaWG 的 `Jc/Jmin/Jmax` 与 `S1..S4`。本项目的填充只作用于握手。
* `bond` 模式把 wg 再套一层 vxlan/gretap，MTU 需要压小（脚本默认 `OVERLAY_MTU=1160`）。
  名义 MTU 会虚高上百字节，不压小会出现大包黑洞。链路质量差时 `balance-rr` 可能乱序。
* 本项目用 `tc clsact`，OpenWrt 需要 `kmod-sched-core` + `kmod-sched-bpf` + `tc-bpf`，
  详见 `docs/openwrt.md`。

## 7. 移植与部署中的几个坑

真机环境中踩到的问题，都与协议细节有关，记录在此以免重复排查（细节见
`docs/real-deployment-notes.md`）：

1. **6.6 verifier 更严格**：`bpf_skb_store_bytes` 的长度必须能被证明非 0。原写法的 `if (pad)`
   分支在 6.6 上报 `R4 invalid zero-sized read`（`failed to load: -13`）。改为算术上保证
   ≥2 并加 clamp 后可正常加载。
2. **网桥设备**：路由器自身流量走 `br-lan`，但实际收包点在桥端口上，ingress 需要挂到
   上联口。eBPF 加载/挂载建议先在非关键口或只加载不挂载验证。
3. **egress 的 UDP 校验和是 `CHECKSUM_PARTIAL`**：`udp_set_csum()` 发送时，tc 钩子看到的
   只是伪头部部分和，内核在钩子之后才补完。按"已完成校验和"做增量运算会导致线上校验和错误。
   egress 只需把字段按 `-pad` 调整，不要再把改过的头字节折进去；ingress 收到的是完整校验和，
   用完整增量代数。虚拟环境（veth / virtio）有 offload，会掩盖这个问题。
4. **入向 UDP 的状态准入**：部分网络环境要求先有出向报文建立五元组状态，之后才放行入向，
   状态寿命约 15~30 s。`persistent-keepalive` 应小于该值（15 s 较安全）。这类环境通常也会
   校验 UDP 校验和，并丢弃 IPv6 `payload_len` 与实际长度不符的包。
5. **长度指纹**：握手长度 148/92/64 可通过填充改变；数据包长度恒为 16 的倍数（≥32），
   默认不处理。`64` 在 cookie 与 64B 数据包之间存在歧义，不宜作为单一判据。
6. **路径 MTU**：IPv6 路径 MTU 偏小，wg MTU 用 1280 较稳妥，否则会出现"小包通、大包黑洞"。
7. **缓冲区**：路由器上 `tcp_rmem/tcp_wmem` 与 `rmem_max/wmem_max` 调大后单流吞吐有明显改善，
   但这些设置重启会丢，需要写入 `/etc/sysctl.conf`。`accept_ra=2` 同理。

## 8. License

eBPF 程序为 GPL-2.0（使用 GPL-only 的 BPF 辅助函数）。脚本与文档同 GPL-2.0。
