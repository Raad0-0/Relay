package com.bd.relay.codec

import java.nio.ByteBuffer
import java.nio.ByteOrder

/**
 * Turns MeshPacket objects into wire bytes and back.
 * All multi-byte numbers are big-endian (network byte order),
 * so every phone reads them the same way.
 */
object PacketCodec {


    /** Full wire packet: header + payload + signature. */
    fun encode(packet: MeshPacket): ByteArray {
        val out = ByteArray(
            PacketFormat.HEADER_BYTES + packet.payload.size + PacketFormat.SIGNATURE_BYTES
        )
        encodeHeader(packet.header, packet.payload.size)
            .copyInto(out, 0)
        packet.payload.copyInto(out, PacketFormat.HEADER_BYTES)
        packet.signature.copyInto(
            out, PacketFormat.HEADER_BYTES + packet.payload.size
        )
        return out
    }

    /**
     * The exact bytes that get signed (Step 3) and verified.
     * Same as the wire header + payload, except the ttl byte is
     * zeroed — relays decrement ttl when forwarding, and that
     * must not break the signature.
     */
    fun signingBytes(header: MeshHeader, payload: ByteArray): ByteArray {
        require(payload.size <= PacketFormat.MAX_PAYLOAD_BYTES) {
            "payload over ${PacketFormat.MAX_PAYLOAD_BYTES} bytes"
        }
        return encodeHeader(header, payload.size, ttlOverride = 0) + payload
    }

    /**
     * Wire bytes back into a MeshPacket, or null if anything is
     * wrong. Never throws: input comes from other phones and
     * must be treated as hostile until proven valid.
     */
    fun decode(bytes: ByteArray): MeshPacket? {
        // Smallest legal packet: header + empty payload + signature.
        if (bytes.size < PacketFormat.HEADER_BYTES + PacketFormat.SIGNATURE_BYTES) return null
        if (bytes.size > PacketFormat.MAX_PACKET_BYTES) return null

        val buf = ByteBuffer.wrap(bytes).order(ByteOrder.BIG_ENDIAN)

        val version = buf.get().toInt() and 0xFF
        if (version != PacketFormat.VERSION) return null

        val type = PacketType.fromCode(buf.get().toInt() and 0xFF) ?: return null

        val msgId = ByteArray(PacketFormat.MSG_ID_BYTES).also { buf.get(it) }
        val senderId = ByteArray(PacketFormat.SENDER_ID_BYTES).also { buf.get(it) }

        val hlcMs = buf.long
        if (hlcMs < 0) return null
        val hlcCounter = buf.short.toInt() and 0xFFFF

        val ttl = buf.get().toInt() and 0xFF
        if (ttl > PacketFormat.TTL_MAX) return null

        val priority = buf.get().toInt() and 0xFF
        if (priority > PacketFormat.PRIORITY_SOS) return null

        val payloadLen = buf.short.toInt() and 0xFFFF
        if (payloadLen > PacketFormat.MAX_PAYLOAD_BYTES) return null

        // The claimed payload length must match the actual packet
        // size exactly — no trailing junk, no truncation.
        if (bytes.size != PacketFormat.HEADER_BYTES + payloadLen + PacketFormat.SIGNATURE_BYTES) {
            return null
        }

        val recipientFp = ByteArray(PacketFormat.RECIPIENT_FP_BYTES).also { buf.get(it) }
        buf.short // reserved, ignored for forward compatibility

        val payload = bytes.copyOfRange(
            PacketFormat.HEADER_BYTES,
            PacketFormat.HEADER_BYTES + payloadLen
        )
        val signature = bytes.copyOfRange(
            PacketFormat.HEADER_BYTES + payloadLen,
            bytes.size
        )

        return try {
            MeshPacket(
                header = MeshHeader(
                    type = type,
                    msgId = msgId,
                    senderId = senderId,
                    hlcMs = hlcMs,
                    hlcCounter = hlcCounter,
                    ttl = ttl,
                    priority = priority,
                    recipientFp = recipientFp
                ),
                payload = payload,
                signature = signature
            )
        } catch (e: IllegalArgumentException) {
            null
        }
    }

    private fun encodeHeader(
        header: MeshHeader,
        payloadLen: Int,
        ttlOverride: Int? = null
    ): ByteArray {
        val buf = ByteBuffer.allocate(PacketFormat.HEADER_BYTES)
            .order(ByteOrder.BIG_ENDIAN)

        buf.put(PacketFormat.VERSION.toByte())   // 1
        buf.put(header.type.code.toByte())       // 1
        buf.put(header.msgId)                    // 16
        buf.put(header.senderId)                 // 32
        buf.putLong(header.hlcMs)                // 8
        buf.putShort(header.hlcCounter.toShort())// 2
        buf.put((ttlOverride ?: header.ttl).toByte()) // 1
        buf.put(header.priority.toByte())        // 1
        buf.putShort(payloadLen.toShort())       // 2
        buf.put(header.recipientFp)              // 16
        buf.putShort(0)                          // 2 reserved, always zero

        check(buf.position() == PacketFormat.HEADER_BYTES) {
            "header wrote ${buf.position()} bytes, expected ${PacketFormat.HEADER_BYTES}"
        }
        return buf.array()
    }
}