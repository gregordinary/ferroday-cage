//! The smoltcp device over the tap descriptor.
//!
//! The pump owns the reading: it pulls frames off the tap in batches,
//! inspects each one, and queues them here, so a frame can be examined —
//! and a listening socket created for it — before the interface processes
//! it. [`TapDevice`] merely pops that queue for the interface's receive
//! path and writes transmitted frames straight to the tap.

use std::collections::VecDeque;

use rustix::io::Errno;
use smoltcp::phy::{self, DeviceCapabilities, Medium};
use smoltcp::time::Instant;

use super::tap::Tap;

/// The Ethernet header in front of every frame on a tap device.
const ETHERNET_HEADER: usize = 14;

/// A queue-backed smoltcp device over a nonblocking tap descriptor.
pub(super) struct TapDevice {
    /// The tap, created inside the sandbox's namespace. Holding it open pins
    /// the device and, transitively, the namespace.
    tap: Tap,
    /// The interface MTU: the largest IP packet either side may carry.
    mtu: usize,
    /// Frames read from the tap and not yet consumed by the interface.
    ///
    /// Bounded by the pump's discipline rather than by a cap here: the frames
    /// an answer of the caller's releases, at most `asking::MAX_HELD`, and then
    /// a batch off the tap, at most `READ_BATCH`, are queued before the
    /// interface polls, which drains the queue in full. A refactor that stopped
    /// polling between batches would make this unbounded. The guide's memory
    /// table states what that many frames take.
    queue: VecDeque<Vec<u8>>,
    /// Frame buffers the interface has finished with, kept for reuse.
    ///
    /// Every received frame is a heap buffer, and the pump is on the data path
    /// for every packet the sandbox sends or receives, so the buffers circulate
    /// instead of being allocated and freed per frame. The population is
    /// self-limiting for the same reason the queue is: a buffer enters
    /// circulation only when [`take_buffer`](Self::take_buffer) finds this list
    /// empty, and each batch returns what it took. Each holds a whole frame.
    free: Vec<Vec<u8>>,
    /// The frame each transmission is assembled in before it goes to the tap.
    ///
    /// One buffer rather than a list: the borrow rules hand out at most one
    /// transmit token at a time, and it is consumed before the next is asked
    /// for. Transmission is as hot a path as reception, so it recycles for the
    /// same reason.
    tx_buf: Vec<u8>,
}

impl TapDevice {
    pub(super) fn new(tap: Tap, mtu: u16) -> TapDevice {
        TapDevice {
            tap,
            mtu: usize::from(mtu),
            queue: VecDeque::new(),
            free: Vec::new(),
            tx_buf: Vec::new(),
        }
    }

    /// The tap, for the pump's poll set.
    pub(super) fn tap(&self) -> &Tap {
        &self.tap
    }

    /// Reads one frame from the tap into `frame`, an empty buffer of
    /// [`take_buffer`](Self::take_buffer)'s, and answers its length. The tap is
    /// a packet descriptor: each successful read is exactly one frame.
    pub(super) fn read_frame(&self, frame: &mut Vec<u8>) -> Result<usize, Errno> {
        debug_assert!(
            frame.is_empty() && frame.capacity() >= self.frame_capacity(),
            "the buffer takes a whole frame",
        );
        rustix::io::read(&self.tap, rustix::buffer::spare_capacity(frame))
    }

    /// An empty frame buffer to fill and [`enqueue`](Self::enqueue), or to
    /// [`recycle`](Self::recycle): a recycled one where there is one, a fresh
    /// one otherwise.
    pub(super) fn take_buffer(&mut self) -> Vec<u8> {
        self.free
            .pop()
            .unwrap_or_else(|| Vec::with_capacity(self.frame_capacity()))
    }

    /// A buffer of [`take_buffer`](Self::take_buffer)'s that holds a copy of
    /// `frame`, for one that waited in memory of its own.
    pub(super) fn copy_of(&mut self, frame: &[u8]) -> Vec<u8> {
        let mut buffer = self.take_buffer();
        buffer.extend_from_slice(frame);
        buffer
    }

    /// Takes back a buffer of [`take_buffer`](Self::take_buffer)'s whose frame
    /// the interface is not to have.
    pub(super) fn recycle(&mut self, frame: Vec<u8>) {
        recycle(&mut self.free, frame);
    }

    /// Queues a frame for the interface's receive path.
    pub(super) fn enqueue(&mut self, frame: Vec<u8>) {
        self.queue.push_back(frame);
    }

    /// Whether frames wait for the interface's receive path.
    pub(super) fn has_queued(&self) -> bool {
        !self.queue.is_empty()
    }

    /// The size of the largest frame: the MTU plus the Ethernet header.
    fn frame_capacity(&self) -> usize {
        self.mtu + ETHERNET_HEADER
    }
}

impl phy::Device for TapDevice {
    type RxToken<'a> = QueueRxToken<'a>;
    type TxToken<'a> = TapTxToken<'a>;

    fn receive(&mut self, _timestamp: Instant) -> Option<(Self::RxToken<'_>, Self::TxToken<'_>)> {
        // The receive token borrows the free list, the transmit token the
        // descriptor and the transmit frame: disjoint fields, so both can be
        // handed out at once.
        let TapDevice {
            tap,
            queue,
            free,
            tx_buf,
            ..
        } = self;
        let frame = queue.pop_front()?;
        Some((
            QueueRxToken { frame, free },
            TapTxToken { tap, frame: tx_buf },
        ))
    }

    fn transmit(&mut self, _timestamp: Instant) -> Option<Self::TxToken<'_>> {
        let TapDevice { tap, tx_buf, .. } = self;
        Some(TapTxToken { tap, frame: tx_buf })
    }

    fn capabilities(&self) -> DeviceCapabilities {
        let mut caps = DeviceCapabilities::default();
        caps.medium = Medium::Ethernet;
        caps.max_transmission_unit = self.frame_capacity();
        caps
    }
}

/// A received frame, handed to the interface by value, with the device's free
/// list to return its buffer to.
pub(super) struct QueueRxToken<'a> {
    frame: Vec<u8>,
    free: &'a mut Vec<Vec<u8>>,
}

impl phy::RxToken for QueueRxToken<'_> {
    fn consume<R, F>(self, f: F) -> R
    where
        F: FnOnce(&[u8]) -> R,
    {
        let result = f(&self.frame);
        // The interface is done with the frame.
        recycle(self.free, self.frame);
        result
    }
}

/// Empties `frame`, keeping its capacity, and puts it in `free` for the next
/// read.
fn recycle(free: &mut Vec<Vec<u8>>, mut frame: Vec<u8>) {
    frame.clear();
    free.push(frame);
}

/// A transmit slot: the closure builds the frame in the device's reusable
/// buffer and the token writes it to the tap.
pub(super) struct TapTxToken<'a> {
    tap: &'a Tap,
    frame: &'a mut Vec<u8>,
}

impl phy::TxToken for TapTxToken<'_> {
    fn consume<R, F>(self, len: usize, f: F) -> R
    where
        F: FnOnce(&mut [u8]) -> R,
    {
        // The buffer is the device's, kept across transmissions. Clearing it
        // before the resize has the resize zero it, so that no byte of a
        // previous frame goes out in this one: smoltcp writes the header of an
        // ICMP error but for its unused field, which it leaves as it is.
        let frame = self.frame;
        frame.clear();
        frame.resize(len, 0);
        let result = f(&mut frame[..]);
        // A tap write takes the whole frame or nothing. Failure — the
        // injection queue is momentarily full, or the device is going away
        // — drops the frame, which is what a network does; the protocols
        // above recover, and a vanished device surfaces through the pump's
        // read path.
        let _ = rustix::io::write(self.tap, frame);
        result
    }
}
