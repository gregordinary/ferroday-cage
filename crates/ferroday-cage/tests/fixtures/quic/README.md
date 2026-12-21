# QUIC Initial fixtures

The client Initial packets the QUIC specifications give as samples, committed
so the network stack's reader of a QUIC connection's Initials is tested against
the bytes the specifications publish rather than against bytes this crate
sealed.

| File | Source | Bytes |
| --- | --- | --- |
| `rfc9001-client-initial.bin` | RFC 9001, appendix A.2: QUIC version 1 | 1,200 |
| `rfc9369-client-initial.bin` | RFC 9369, appendix A.2: QUIC version 2 | 1,200 |

Each is one datagram: an Initial packet numbered 2, addressed to the connection
ID `8394c8f03e515708`, whose CRYPTO frame carries a ClientHello naming the
server `example.com`, padded to 1,200 bytes.
