# OpenWrt 端部署说明（客户端，Linux 6.6）

目标：在 OpenWrt 24.10（kernel 6.6）路由器上加载本项目的 tc-bpf 混淆程序，
并与 WireGuard 一起用。

## 1. 需要安装的包

| 包 | 作用 |
|----|------|
| `tc-bpf`（或 `tc-full`） | 带 libbpf 的 `tc`，才能 `tc filter ... bpf da obj ...`（默认的 `tc-tiny` **不能**加载 eBPF） |
| `kmod-sched-core` | 提供 `sch_ingress`（含 `clsact`）、`NET_CLS_ACT` |
| `kmod-sched-bpf` | 提供 `cls_bpf.ko` / `act_bpf.ko` |
| `libbpf1` `libelf1` | `tc-bpf` 依赖 |
| `kmod-bonding` | 仅 `MODE=bond` 需要 |
| `kmod-vxlan`（或 `kmod-gre`） | 仅 `MODE=bond` 需要（bond 的 slave 必须是类以太设备） |
| `kmod-wireguard` | 若内核未内置 wireguard |
| `bpftool-minimal` | 可选，`bpftool prog list` 排查用 |

一次性安装：

```sh
opkg update
opkg install tc-bpf kmod-sched-core kmod-sched-bpf libbpf1 libelf1
# 需要聚合时：
opkg install kmod-bonding kmod-vxlan
```

> 注意：`kmod-sched-bpf` 自身不依赖 `kmod-sched-core`，所以两个都要装，否则
> `act_bpf.ko` 不会被拉进来（见 openwrt/openwrt#16071）。
> 另外 OpenWrt 默认**没有** `CONFIG_DEBUG_INFO_BTF`，也没有挂 bpffs；本程序
> 不使用 CO-RE，也不使用 map pinning，所以不受影响。若你想用 `bpftool` 看 map，
> 先 `mount -t bpf bpf /sys/fs/bpf`。

## 2. 拷贝对象文件

OpenWrt 上通常没有 clang，**在别处编译好 `.o` 再拷进去**即可（`.o` 与架构无关，
BPF 是同一份字节码）：

* 在 Ubuntu/x86 构建机上：`cd ebpf && make WGPORT=51820 OBJ_PORT_HI=51823`
* 拷贝：`scp ebpf/build/wg_obfs.o root@router:/etc/wgobfs/wg_obfs.o`

也可以做 OpenWrt 包，用自带工具链（`include/bpf.mk`，clang≥12，
`tools/llvm-bpf` 里就有只编译 BPF 的 clang 18）：

```
clang -O2 -g -target bpf -c wg_obfs.bpf.c -o wg_obfs.o   # 已足够，无需 pahole
```

## 3. 挂载

把 `scripts/wgobfs` 拷到路由器（`/usr/local/sbin/wgobfs`），然后：

```sh
WG_OBFS_OBJ=/etc/wgobfs/wg_obfs.o \
WG_OBFS_PORT=51820 WG_OBFS_PORT_HI=51823 \
  /usr/local/sbin/wgobfs up pppoe-wan      # 换成实际 WAN 接口
```

接口名用 `ip route get <对端公网地址>` 或看 `/etc/config/network` 里的 WAN 设备。
`tc filter show dev <wan> ingress|egress` 能看到过滤器即成功。

## 4. 与 wireguard 启动顺序

`wgobfs up` 只依赖 `tc`，与 WireGuard 谁先谁后都行；但**必须早于第一次握手**
才有意义（进程持续运行即可）。开机自启可放到 `/etc/rc.local` 或做成 procd 服务：

```sh
#!/bin/sh /etc/rc.common
START=99
start() {
  WG_OBFS_OBJ=/etc/wgobfs/wg_obfs.o WG_OBFS_PORT=51820 WG_OBFS_PORT_HI=51823 \
    /usr/local/sbin/wgobfs up pppoe-wan
}
stop() { /usr/local/sbin/wgobfs down pppoe-wan; }
```

## 5. 常见问题

* `tc filter add ... bpf ...` 报 `What is "bpf"?` → 装的是 `tc-tiny`，换 `tc-bpf`。
* `RTNETLINK answers: Operation not supported` → 缺 `kmod-sched-bpf`（`cls_bpf`）。
* `clsact` 增不上 → 缺 `kmod-sched-core`。
* 能挂上但握手不通 → 检查两端 `KEY0/MARK/端口范围` 是否完全一致；只有一端开会
  100% 不通，这是设计的预期。
* `MODE=bond` 起不来 → 看内核是否支持 `balance-rr` 且是否装了 `kmod-vxlan`/
  `kmod-gre`（`gretap`）；并确认 `OVERLAY_MTU` 已压小。
