#![no_std]
#![no_main]

use aya_ebpf::bindings::xdp_action;
use aya_ebpf::helpers::bpf_get_prandom_u32;
use aya_ebpf::programs::XdpContext;
use aya_ebpf_macros::xdp;
use core::mem::size_of;

const ETH_P_IP: u16 = 0x0800;
const IPPROTO_UDP: u8 = 17;

// Current test target: rewrite UDP packets for this destination port.
const TARGET_PORT: u16 = 20514;
const ENTROPY_PORT_BASE: u16 = 10000;
const ENTROPY_BUCKETS: u16 = 64;

#[repr(C, packed)]
#[derive(Clone, Copy)]
struct EthHdr {
    dst: [u8; 6],
    src: [u8; 6],
    eth_proto: u16,
}

#[repr(C, packed)]
#[derive(Clone, Copy)]
struct Ipv4Hdr {
    version_ihl: u8,
    dscp_ecn: u8,
    total_len: u16,
    id: u16,
    frag_off: u16,
    ttl: u8,
    protocol: u8,
    checksum: u16,
    saddr: u32,
    daddr: u32,
}

#[repr(C, packed)]
#[derive(Clone, Copy)]
struct UdpHdr {
    source: u16,
    dest: u16,
    len: u16,
    check: u16,
}

#[xdp]
pub fn xdp_entropy_injection(ctx: XdpContext) -> u32 {
    match try_xdp_entropy_injection(&ctx) {
        Ok(action) => action,
        Err(_) => xdp_action::XDP_PASS,
    }
}

fn try_xdp_entropy_injection(ctx: &XdpContext) -> Result<u32, ()> {
    let eth = unsafe { core::ptr::read_unaligned(ptr_at::<EthHdr>(ctx, 0)?) };
    if u16::from_be(eth.eth_proto) != ETH_P_IP {
        return Ok(xdp_action::XDP_PASS);
    }

    let ip_offset = size_of::<EthHdr>();
    let ip = unsafe { core::ptr::read_unaligned(ptr_at::<Ipv4Hdr>(ctx, ip_offset)?) };
    if ip.protocol != IPPROTO_UDP {
        return Ok(xdp_action::XDP_PASS);
    }

    let ihl = ((ip.version_ihl & 0x0f) as usize) * 4;
    if ihl < 20 {
        return Ok(xdp_action::XDP_PASS);
    }

    let udp_offset = ip_offset + ihl;
    let udp_ptr = ptr_at_mut::<UdpHdr>(ctx, udp_offset)?;
    let mut udp = unsafe { core::ptr::read_unaligned(udp_ptr) };

    if u16::from_be(udp.dest) != TARGET_PORT {
        return Ok(xdp_action::XDP_PASS);
    }

    let old_src_port = u16::from_be(udp.source);
    let rand = unsafe { bpf_get_prandom_u32() };
    let new_src_port = ENTROPY_PORT_BASE + ((rand % ENTROPY_BUCKETS as u32) as u16);
    if new_src_port == old_src_port {
        return Ok(xdp_action::XDP_PASS);
    }

    // Incremental RFC1624-style checksum update for a single 16-bit field change.
    if udp.check != 0 {
        let old = old_src_port as u32;
        let new = new_src_port as u32;

        let mut sum = (!u16::from_be(udp.check)) as u32;
        sum = sum.wrapping_add((!old) & 0xffff);
        sum = sum.wrapping_add(new);
        sum = fold_ones_complement(sum);

        let mut checksum = !(sum as u16);
        if checksum == 0 {
            checksum = 0xffff;
        }
        udp.check = checksum.to_be();
    }

    udp.source = new_src_port.to_be();
    unsafe { core::ptr::write_unaligned(udp_ptr, udp) };

    Ok(xdp_action::XDP_PASS)
}

#[inline(always)]
fn fold_ones_complement(mut sum: u32) -> u32 {
    sum = (sum & 0xffff) + (sum >> 16);
    (sum & 0xffff) + (sum >> 16)
}

#[inline(always)]
fn ptr_at<T>(ctx: &XdpContext, offset: usize) -> Result<*const T, ()> {
    let start = ctx.data();
    let end = ctx.data_end();
    let len = size_of::<T>();
    let ptr = start.checked_add(offset).ok_or(())?;
    let tail = ptr.checked_add(len).ok_or(())?;

    if tail > end {
        return Err(());
    }

    Ok(ptr as *const T)
}

#[inline(always)]
fn ptr_at_mut<T>(ctx: &XdpContext, offset: usize) -> Result<*mut T, ()> {
    let start = ctx.data();
    let end = ctx.data_end();
    let len = size_of::<T>();
    let ptr = start.checked_add(offset).ok_or(())?;
    let tail = ptr.checked_add(len).ok_or(())?;

    if tail > end {
        return Err(());
    }

    Ok(ptr as *mut T)
}

#[panic_handler]
fn panic(_info: &core::panic::PanicInfo) -> ! {
    loop {}
}

#[no_mangle]
#[link_section = "license"]
pub static LICENSE: [u8; 4] = *b"GPL\0";
