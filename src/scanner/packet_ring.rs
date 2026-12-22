//! Receives packets through a ring buffer in memory shared with the kernel.
//!
//! The answers to a SYN scan come in bursts of thousands. An ordinary socket
//! only queues a few hundred packets (`net.core.rmem_max`) and drops the
//! rest, which makes open ports look closed. A packet socket with a ring has
//! room for all of them and needs no other permission than a raw socket. See
//! <https://docs.kernel.org/networking/packet_mmap.html>.

use socket2::{Domain, Protocol, SockFilter, Socket, Type};
use std::io;
use std::mem::size_of_val;
use std::os::fd::{AsRawFd, RawFd};
use std::ptr::{addr_of, addr_of_mut, null_mut, NonNull};
use std::slice;
use std::sync::atomic::{AtomicU32, Ordering};

/// Each packet gets one frame. It holds the kernel's header (80 bytes), then
/// the packet, cut off at the end of the frame. That leaves enough for the
/// longest IPv4 (60 bytes) and TCP (60 bytes) headers.
const FRAME_SIZE: usize = 256;
const FRAMES: usize = 16 * 1024;
const RING_SIZE: usize = FRAME_SIZE * FRAMES;
/// The kernel allocates the ring in blocks, which must be whole memory pages.
/// Pages have up to 64 KiB.
const BLOCK_SIZE: usize = 64 * 1024;

/// A packet socket that receives the IP packets which pass a filter.
pub(super) struct PacketRing {
    socket: Socket,
    memory: NonNull<u8>,
    /// The frame that the kernel fills next.
    next: usize,
}

// SAFETY: `memory` belongs to this ring alone and may be used by any thread.
unsafe impl Send for PacketRing {}

impl PacketRing {
    /// Starts to receive packets of the address family `domain` on all
    /// network interfaces.
    ///
    /// `filter` runs on whole IP packets, including the IP header.
    pub(super) fn open(domain: Domain, filter: &[SockFilter]) -> io::Result<Self> {
        let protocol = if domain == Domain::IPV4 {
            libc::ETH_P_IP
        } else {
            libc::ETH_P_IPV6
        };
        // The protocol is expected in network byte order. With DGRAM, packets
        // start at the IP header on every kind of network interface.
        let protocol = Protocol::from(i32::from((protocol as u16).to_be()));
        let socket = Socket::new(Domain::PACKET, Type::DGRAM.nonblocking(), Some(protocol))?;
        socket.attach_filter(filter)?;

        let version = libc::tpacket_versions::TPACKET_V2 as libc::c_int;
        set_packet_option(&socket, libc::PACKET_VERSION, &version)?;
        let request = libc::tpacket_req {
            tp_block_size: BLOCK_SIZE as u32,
            tp_block_nr: (RING_SIZE / BLOCK_SIZE) as u32,
            tp_frame_size: FRAME_SIZE as u32,
            tp_frame_nr: FRAMES as u32,
        };
        set_packet_option(&socket, libc::PACKET_RX_RING, &request)?;

        // SAFETY: this maps new memory and does not touch any that is in use.
        let memory = unsafe {
            libc::mmap(
                null_mut(),
                RING_SIZE,
                libc::PROT_READ | libc::PROT_WRITE,
                libc::MAP_SHARED,
                socket.as_raw_fd(),
                0,
            )
        };
        if memory == libc::MAP_FAILED {
            return Err(io::Error::last_os_error());
        }
        let memory = NonNull::new(memory.cast()).ok_or(io::ErrorKind::OutOfMemory)?;

        Ok(Self {
            socket,
            memory,
            next: 0,
        })
    }

    /// Calls `read` with the next packet, if there is one, and returns the
    /// result.
    pub(super) fn next_packet<T>(&mut self, read: impl FnOnce(&[u8]) -> T) -> Option<T> {
        // SAFETY: `next` is less than FRAMES, so the frame is inside the ring.
        let frame = unsafe { self.memory.as_ptr().add(self.next * FRAME_SIZE) };
        let header = frame.cast::<libc::tpacket2_hdr>();

        // SAFETY: frames are aligned to 256 bytes and start with a header.
        // The status says whose turn it is to use the frame. Both sides only
        // access it atomically.
        let status = unsafe { AtomicU32::from_ptr(addr_of_mut!((*header).tp_status)) };
        if status.load(Ordering::Acquire) & libc::TP_STATUS_USER == 0 {
            return None;
        }

        // SAFETY: the kernel has filled the frame, and does not touch it until
        // the status is reset below. The slice ends within the frame.
        let packet = unsafe {
            let start = usize::from(addr_of!((*header).tp_net).read()).min(FRAME_SIZE);
            let length = addr_of!((*header).tp_snaplen).read() as usize;
            slice::from_raw_parts(frame.add(start), length.min(FRAME_SIZE - start))
        };
        let result = read(packet);

        status.store(libc::TP_STATUS_KERNEL, Ordering::Release);
        self.next = (self.next + 1) % FRAMES;
        Some(result)
    }
}

/// Becomes readable when a packet arrives.
impl AsRawFd for PacketRing {
    fn as_raw_fd(&self) -> RawFd {
        self.socket.as_raw_fd()
    }
}

impl Drop for PacketRing {
    fn drop(&mut self) {
        // SAFETY: `open` mapped this memory, and no packet can be borrowed
        // from it any more.
        unsafe { libc::munmap(self.memory.as_ptr().cast(), RING_SIZE) };
    }
}

fn set_packet_option<T>(socket: &Socket, option: libc::c_int, value: &T) -> io::Result<()> {
    // SAFETY: the kernel only reads the given number of bytes from `value`.
    let result = unsafe {
        libc::setsockopt(
            socket.as_raw_fd(),
            libc::SOL_PACKET,
            option,
            (value as *const T).cast(),
            size_of_val(value) as libc::socklen_t,
        )
    };
    if result == 0 {
        Ok(())
    } else {
        Err(io::Error::last_os_error())
    }
}
