package com.bd.relay.codec

import org.junit.Assert.assertArrayEquals
import org.junit.Assert.assertEquals
import org.junit.Assert.assertNull
import org.junit.Test

class PacketCodecTest {

    private fun samplePacket(
        payload: ByteArray = """{"text":"Road blocked at Shahbagh","lang":"bn"}"""
            .toByteArray(Charsets.UTF_8)
    ): MeshPacket = MeshPacket(
        header = MeshHeader(
            type = PacketType.PUBLIC_TEXT,
            msgId = ByteArray(16) { it.toByte() },
            senderId = ByteArray(32) { (it + 1).toByte() },
            hlcMs = 1_796_000_000_000L,
            hlcCounter = 7,
            ttl = PacketFormat.TTL_NORMAL,
            priority = PacketFormat.PRIORITY_NORMAL
        ),
        payload = payload,
        signature = ByteArray(64) { (it + 2).toByte() }
    )

    @Test
    fun roundTrip_preservesPacket() {
        val packet = samplePacket()
        val decoded = PacketCodec.decode(PacketCodec.encode(packet))
        assertEquals(packet, decoded)
    }

    @Test
    fun roundTrip_emptyPayload() {
        val packet = samplePacket(payload = ByteArray(0))
        val wire = PacketCodec.encode(packet)
        assertEquals(PacketFormat.HEADER_BYTES + PacketFormat.SIGNATURE_BYTES, wire.size)
        assertEquals(packet, PacketCodec.decode(wire))
    }

    @Test
    fun roundTrip_maxPayload_is658Bytes() {
        val packet = samplePacket(payload = ByteArray(PacketFormat.MAX_PAYLOAD_BYTES) { 0x2A })
        val wire = PacketCodec.encode(packet)
        assertEquals(PacketFormat.MAX_PACKET_BYTES, wire.size)
        assertEquals(packet, PacketCodec.decode(wire))
    }

    @Test
    fun signingBytes_zeroesTtlByte() {
        val packet = samplePacket()
        val wire = PacketCodec.encode(packet)
        val signing = PacketCodec.signingBytes(packet.header, packet.payload)

        // ttl sits at offset 60 in the header.
        assertEquals(PacketFormat.TTL_NORMAL.toByte(), wire[60])
        assertEquals(0.toByte(), signing[60])
        assertEquals(PacketFormat.HEADER_BYTES + packet.payload.size, signing.size)
        assertArrayEquals(
            packet.payload,
            signing.copyOfRange(PacketFormat.HEADER_BYTES, signing.size)
        )
    }

    @Test
    fun decode_rejectsTruncated() {
        val wire = PacketCodec.encode(samplePacket())
        assertNull(PacketCodec.decode(wire.copyOf(wire.size - 1)))
        assertNull(PacketCodec.decode(ByteArray(10)))
        assertNull(PacketCodec.decode(ByteArray(0)))
    }

    @Test
    fun decode_rejectsOversized() {
        assertNull(PacketCodec.decode(ByteArray(PacketFormat.MAX_PACKET_BYTES + 1)))
    }

    @Test
    fun decode_rejectsBadVersion() {
        val wire = PacketCodec.encode(samplePacket())
        wire[0] = 99
        assertNull(PacketCodec.decode(wire))
    }

    @Test
    fun decode_rejectsUnknownType() {
        val wire = PacketCodec.encode(samplePacket())
        wire[1] = 0x7F
        assertNull(PacketCodec.decode(wire))
    }

    @Test
    fun decode_rejectsTtlTooHigh() {
        val wire = PacketCodec.encode(samplePacket())
        wire[60] = 6 // ttl max is 5
        assertNull(PacketCodec.decode(wire))
    }

    @Test
    fun decode_rejectsBadPriority() {
        val wire = PacketCodec.encode(samplePacket())
        wire[61] = 3 // priority max is 2
        assertNull(PacketCodec.decode(wire))
    }

    @Test
    fun decode_rejectsLyingPayloadLength() {
        val wire = PacketCodec.encode(samplePacket())
        // payloadLen is a big-endian short at offset 62.
        wire[62] = 0
        wire[63] = 10 // claims 10, actual payload is longer
        assertNull(PacketCodec.decode(wire))
    }
}