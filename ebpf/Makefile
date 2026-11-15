# Build the tc-bpf WireGuard obfuscator.
#
#   make                       # defaults: port 51820, key 0x37, pad on
#   make WGPORT=51820 OBJ_PORT_HI=51823
#   make OBJ=build/wg_obfs4.o
#
# Requires: clang/llvm with the BPF target and libbpf headers
#   Debian/Ubuntu : apt install clang llvm libbpf-dev
#   OpenWrt       : use the OpenWrt SDK / llvm-bpf (clang >= 12), see docs/openwrt.md
CLANG    ?= clang
OBJDUMP  ?= llvm-objdump
STRIP    ?= llvm-strip

# Multiarch include dir (asm/types.h) - aarch64-linux-gnu, x86_64-linux-gnu, ...
INCLDIR  ?= $(shell cc -dumpmachine 2>/dev/null || $(CLANG) -dumpmachine 2>/dev/null)

# ------------------------------- tunables ----------------------------------
WGPORT      ?= 51820
OBJ_PORT_HI ?= $(WGPORT)
KEY0        ?= 0x37
MARK        ?= 0x5a
PAD         ?= 1
PADMAX      ?= 32
OUT         ?= build/wg_obfs.o

CFLAGS := -O2 -g -target bpf -Wall -Wno-unused-value \
          -I/usr/include/$(INCLDIR) \
          -DWG_PORT=$(WGPORT) -DOBF_PORT_HI=$(OBJ_PORT_HI) \
          -DOBF_KEY0=$(KEY0) -DOBF_MARK=$(MARK) \
          -DOBF_PAD=$(PAD) -DOBF_PADMAX=$(PADMAX)

all: $(OUT)

$(OUT): wg_obfs.bpf.c
	@mkdir -p $(dir $(OUT))
	$(CLANG) $(CFLAGS) -c $< -o $@
	@echo "built $@  (port=$(WGPORT)..$(OBJ_PORT_HI) key0=$(KEY0) mark=$(MARK) pad=$(PAD) padmax=$(PADMAX))"

# small, debug-free object to ship to routers
strip: $(OUT)
	$(STRIP) -g $(OUT) -o $(basename $(OUT)).stripped.o
	@echo "built $(basename $(OUT)).stripped.o"
	@ls -l $(OUT) $(basename $(OUT)).stripped.o

dump: $(OUT)
	$(OBJDUMP) -h $(OUT) | grep -E 'tc/|Name'

clean:
	rm -rf build

.PHONY: all strip dump clean
