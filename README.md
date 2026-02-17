# XDP UDP Source-Port Entropy Injection (Rust + Aya)

This project attaches an XDP program that rewrites UDP source ports to add
entropy before kube-proxy/conntrack load-balancing decisions.

Current behavior in this repo:

- Match UDP packets with destination port `20514`
- Rewrite source port to `10000..10063`
- Use per-packet randomization (`bpf_get_prandom_u32`)
- Update UDP checksum incrementally
- Pass packet onward with `XDP_PASS`

## Project Layout

- `xdp-entropy-ebpf/`: eBPF program (`xdp_entropy_injection`)
- `xdp-entropy/`: userspace loader for attach/detach
- `build.sh`: builds both binaries

## Prerequisites (Amazon Linux 2023)

```bash
sudo dnf install -y clang llvm bpftool kernel-devel kernel-headers
curl https://sh.rustup.rs -sSf | sh
source "$HOME/.cargo/env"
rustup toolchain install stable nightly
```

## Build

```bash
cd ~/xdp-sourceport-entropy
./build.sh
```

Expected artifacts:

- `target/bpfel-unknown-none/release/xdp-entropy-ebpf`
- `target/release/xdp-entropy`

## Run (Foreground)

Use your real interface name (`ens5` on your EC2 host):

```bash
sudo ./target/release/xdp-entropy \
  --iface ens5 \
  --mode generic \
  --ebpf-obj ./target/bpfel-unknown-none/release/xdp-entropy-ebpf
```

Press `Ctrl-C` to detach.

Try native XDP after validation:

```bash
sudo ./target/release/xdp-entropy \
  --iface ens5 \
  --mode native \
  --ebpf-obj ./target/bpfel-unknown-none/release/xdp-entropy-ebpf
```

If native fails (`Operation not supported`), use generic mode.

## Verify It Works

1) Confirm XDP attachment:

```bash
sudo bpftool net show
```

2) Confirm source-port rewriting on ingress:

```bash
sudo tcpdump -i ens5 -nn 'udp and dst port 20514' -c 30
```

Expected: source ports vary in `10000..10063`.

3) Optional conntrack summary:

```bash
sudo conntrack -L -p udp -o extended 2>/dev/null | \
awk '/dport=20514/ {for(i=1;i<=NF;i++) if($i~/sport=100[0-5][0-9]|sport=1006[0-3]/) print $i}' | \
sort | uniq -c
```

## Change Target Port

Edit `xdp-entropy-ebpf/src/main.rs`:

```rust
const TARGET_PORT: u16 = 20514;
```

Then rebuild and re-run.

## Safe Reload / Rollback

Detach program immediately:

```bash
sudo ip link set dev ens5 xdpgeneric off || true
sudo ip link set dev ens5 xdp off || true
```

Reload after a rebuild:

```bash
./build.sh
sudo ./target/release/xdp-entropy --iface ens5 --mode generic --ebpf-obj ./target/bpfel-unknown-none/release/xdp-entropy-ebpf
```
