//! The protection of QUIC's Initial packets (RFC 9001, section 5): the keys a
//! version's salt and a connection ID derive, the header protection that hides
//! a packet's number, and the AEAD that seals its payload.
//!
//! A connection's Initial keys derive from the Destination Connection ID of its
//! client's first Initial, which travels in the clear, so anyone on the path
//! derives them alike. They keep nothing secret: they hold an Initial to the
//! connection it names, as a checksum would, and the stack opens a client's to
//! read its ClientHello, and seals its own answer to a client with the server's.

use aes::Aes128;
use aes::cipher::{BlockCipherEncrypt, KeyInit};
use aes_gcm::Aes128Gcm;
use aes_gcm::aead::{AeadInOut, Nonce, Tag};
use hkdf::Hkdf;
use sha2::Sha256;

use super::Version;

/// The length of an Initial packet's AEAD tag, AES-128-GCM's.
pub(super) const TAG: usize = 16;

/// The bytes of the protected payload sampled for the header protection's mask,
/// which begins four bytes past where the packet number begins whatever its
/// length (RFC 9001, section 5.4.2).
pub(super) const SAMPLE: usize = 16;
pub(super) const SAMPLE_OFFSET: usize = 4;

/// The length of the AEAD's nonce, which the IV gives and the packet number is
/// folded into.
const IV: usize = 12;

/// Which end of a connection a set of keys protects the packets of.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(super) enum Side {
    Client,
    Server,
}

/// One side's Initial keys for one connection.
pub(super) struct Keys {
    /// The AEAD's key, AES-128-GCM's.
    packet: Aes128Gcm,
    /// The IV, which a packet's number is folded into for its nonce.
    iv: [u8; IV],
    /// The header protection key, AES-128's.
    header: Aes128,
}

/// The keys are no secret (see the module), and hold nothing worth showing.
impl std::fmt::Debug for Keys {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("Keys")
    }
}

/// An Initial packet opened: its number, and its payload's frames in the clear.
#[derive(Debug)]
pub(super) struct Opened {
    pub(super) number: u64,
    pub(super) payload: Vec<u8>,
}

impl Keys {
    /// The keys that protect `side`'s Initial packets of a connection of
    /// `version` whose client's first Initial named `connection_id` its
    /// destination (RFC 9001, section 5.2).
    pub(super) fn initial(version: Version, connection_id: &[u8], side: Side) -> Keys {
        let initial = Hkdf::<Sha256>::new(Some(version.salt()), connection_id);
        let label = match side {
            Side::Client => "client in",
            Side::Server => "server in",
        };
        let mut secret = [0u8; 32];
        expand_label(&initial, label, &mut secret);
        let secret = Hkdf::<Sha256>::from_prk(&secret)
            .expect("a SHA-256 output is as long as a pseudorandom key is");
        let labels = version.labels();
        let mut key = [0u8; 16];
        let mut iv = [0u8; IV];
        let mut header = [0u8; 16];
        expand_label(&secret, labels.key, &mut key);
        expand_label(&secret, labels.iv, &mut iv);
        expand_label(&secret, labels.header, &mut header);
        Keys {
            packet: Aes128Gcm::new(&key.into()),
            iv,
            header: Aes128::new(&header.into()),
        }
    }

    /// Opens `packet`, an Initial whose packet number begins `number_at` bytes
    /// in, the packet's whole length and no more: lifts its header protection,
    /// reads its number as the next after `largest`, the largest this
    /// connection's packets have carried, and opens its payload. `None` where
    /// these keys do not open it.
    pub(super) fn open(
        &self,
        packet: &[u8],
        number_at: usize,
        largest: Option<u64>,
    ) -> Option<Opened> {
        let sample = packet.get(number_at + SAMPLE_OFFSET..number_at + SAMPLE_OFFSET + SAMPLE)?;
        let mask = self.mask(sample);
        let mut header = packet.get(..number_at)?.to_vec();
        header[0] ^= mask[0] & 0x0f;
        let length = usize::from(header[0] & 0x03) + 1;
        let truncated = packet.get(number_at..number_at + length)?;
        let mut number = 0;
        for (byte, mask) in truncated.iter().zip(&mask[1..]) {
            header.push(byte ^ mask);
            number = number << 8 | u64::from(byte ^ mask);
        }
        let number = full_number(largest, number, length);
        let tag_at = packet.len().checked_sub(TAG)?;
        let mut payload = packet.get(number_at + length..tag_at)?.to_vec();
        let tag = Tag::<Aes128Gcm>::try_from(&packet[tag_at..]).ok()?;
        self.packet
            .decrypt_inout_detached(
                &self.nonce(number),
                &header,
                payload.as_mut_slice().into(),
                &tag,
            )
            .ok()?;
        Some(Opened { number, payload })
    }

    /// Seals `payload` behind `header`, a long header in the clear whose
    /// packet number, `number`, ends it in as many bytes as its first byte
    /// says: encrypts the payload, appends its tag, and protects the header.
    /// The payload must be long enough to sample, as a packet's always is
    /// (RFC 9001, section 5.4.2).
    pub(super) fn seal(&self, header: &[u8], number: u64, payload: &[u8]) -> Vec<u8> {
        let length = usize::from(header[0] & 0x03) + 1;
        let number_at = header.len() - length;
        let mut sealed = payload.to_vec();
        let tag = self
            .packet
            .encrypt_inout_detached(&self.nonce(number), header, sealed.as_mut_slice().into())
            .expect("an Initial's payload is far shorter than AES-GCM can seal");
        let mut packet = header.to_vec();
        packet.extend_from_slice(&sealed);
        packet.extend_from_slice(&tag);
        let sample = number_at + SAMPLE_OFFSET..number_at + SAMPLE_OFFSET + SAMPLE;
        let mask = self.mask(&packet[sample]);
        packet[0] ^= mask[0] & 0x0f;
        for (byte, mask) in packet[number_at..number_at + length]
            .iter_mut()
            .zip(&mask[1..])
        {
            *byte ^= mask;
        }
        packet
    }

    /// The header protection's mask for `sample`: AES-128 of it, of which the
    /// first five bytes are used.
    fn mask(&self, sample: &[u8]) -> [u8; 5] {
        let mut block = aes::Block::try_from(sample).expect("a sample is one AES block");
        self.header.encrypt_block(&mut block);
        let mut mask = [0; 5];
        mask.copy_from_slice(&block[..5]);
        mask
    }

    /// The nonce of the packet numbered `number`: the IV with the number,
    /// left-padded, folded in by exclusive or (RFC 9001, section 5.3).
    fn nonce(&self, number: u64) -> Nonce<Aes128Gcm> {
        let mut nonce = self.iv;
        for (byte, number) in nonce[IV - 8..].iter_mut().zip(number.to_be_bytes()) {
            *byte ^= number;
        }
        nonce.into()
    }
}

/// Fills `out` with HKDF-Expand-Label of `secret` for `label` and an empty
/// context (RFC 8446, section 7.1), as QUIC derives its Initial secrets and
/// keys (RFC 9001, section 5.1).
fn expand_label(secret: &Hkdf<Sha256>, label: &str, out: &mut [u8]) {
    const PREFIX: &[u8] = b"tls13 ";
    let length = u16::try_from(out.len()).expect("a key is shorter than 64 KiB");
    let named = u8::try_from(PREFIX.len() + label.len()).expect("a label is short");
    let mut info = Vec::with_capacity(4 + usize::from(named));
    info.extend_from_slice(&length.to_be_bytes());
    info.push(named);
    info.extend_from_slice(PREFIX);
    info.extend_from_slice(label.as_bytes());
    info.push(0);
    secret
        .expand(&info, out)
        .expect("a key is far shorter than HKDF can expand to");
}

/// The packet number a packet whose number is `truncated`, `length` bytes of
/// it, carries, read as the nearest to the one after `largest` (RFC 9000,
/// appendix A.3). A connection's first packet is read as the nearest to 0.
fn full_number(largest: Option<u64>, truncated: u64, length: usize) -> u64 {
    let expected = largest.map_or(0, |largest| largest + 1);
    let window = 1u64 << (8 * length);
    let half = window / 2;
    let candidate = (expected & !(window - 1)) | truncated;
    if candidate + half <= expected && candidate < (1 << 62) - window {
        candidate + window
    } else if candidate > expected + half && candidate >= window {
        candidate - window
    } else {
        candidate
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_packet_number_is_read_as_the_nearest_to_the_next() {
        // RFC 9000, appendix A.3's example: the largest 0xa82f30ea, a 16-bit
        // number 0x9b32 is 0xa82f9b32.
        assert_eq!(full_number(Some(0xa82f_30ea), 0x9b32, 2), 0xa82f_9b32);
        assert_eq!(full_number(None, 0, 1), 0);
        assert_eq!(full_number(None, 2, 4), 2);
        // Past the window's half below the next, the number wraps forward.
        assert_eq!(full_number(Some(0xfe), 0x01, 1), 0x101);
    }
}
