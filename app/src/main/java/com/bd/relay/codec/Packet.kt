package com.bd.relay.codec

/**
 * Relay wire format, v1.
 *
 * Packet = [82-byte header][payload <= 512 bytes][64-byte signature]
 * Max total 658 bytes. Signature covers header+payload with the
 * ttl byte zeroed, so relays can decrement ttl without breaking it.
 */
object PacketFormat {
    const val VERSION = 1
    const val HEADER_BYTES = 82
    const val MAX_PAYLOAD_BYTES = 512
    const val SIGNATURE_BYTES = 64
    const val MAX_PACKET_BYTES = HEADER_BYTES + MAX_PAYLOAD_BYTES + SIGNATURE_BYTES

    const val MSG_ID_BYTES = 16
    const val SENDER_ID_BYTES = 32
    const val RECIPIENT_FP_BYTES = 16

    const val TTL_NORMAL = 4
    const val TTL_SOS = 5
    const val TTL_MAX = 5

    const val PRIORITY_NORMAL = 0
    const val PRIORITY_PIN = 1
    const val PRIORITY_SOS = 2
}

enum class PacketType(val code: Int) {
    PUBLIC_TEXT(0x01),
    PUBLIC_PIN(0x02),
    PUBLIC_SHELTER(0x03),
    SOS(0x04),
    PRIVATE_TEXT(0x05),
    PRIVATE_SOS(0x06),
    ACK(0x07),
    REVOCATION(0x08),
    PUBLIC_TEXT_ANON(0x09),
    PUBLIC_PIN_ANON(0x0A);

    val defaultPriority: Int
        get() = when (this) {
            SOS, PRIVATE_SOS -> PacketFormat.PRIORITY_SOS
            PUBLIC_PIN, PUBLIC_SHELTER, PUBLIC_PIN_ANON -> PacketFormat.PRIORITY_PIN
            else -> PacketFormat.PRIORITY_NORMAL
        }

    companion object {
        fun fromCode(code: Int): PacketType? =
            entries.firstOrNull { it.code == code }
    }
}

data class MeshHeader(
    val type: PacketType,
    val msgId: ByteArray,        // 16 bytes, random, dedup key
    val senderId: ByteArray,     // 32 bytes, sender Ed25519 public key
    val hlcMs: Long,             // hybrid clock, wall-clock millis
    val hlcCounter: Int,         // 0..65535
    val ttl: Int,                // hops remaining, 0..5
    val priority: Int,           // 0 normal, 1 pin, 2 SOS
    val recipientFp: ByteArray = ByteArray(PacketFormat.RECIPIENT_FP_BYTES)
    // 16 bytes; all zero = public, else recipient fingerprint
) {
    init {
        require(msgId.size == PacketFormat.MSG_ID_BYTES) { "msgId must be 16 bytes" }
        require(senderId.size == PacketFormat.SENDER_ID_BYTES) { "senderId must be 32 bytes" }
        require(recipientFp.size == PacketFormat.RECIPIENT_FP_BYTES) { "recipientFp must be 16 bytes" }
        require(hlcMs >= 0) { "hlcMs must not be negative" }
        require(hlcCounter in 0..65535) { "hlcCounter out of range" }
        require(ttl in 0..PacketFormat.TTL_MAX) { "ttl out of range" }
        require(priority in 0..2) { "priority out of range" }
    }

    // ByteArray in a data class compares by reference, not content,
    // so equals/hashCode are written by hand.
    override fun equals(other: Any?): Boolean {
        if (this === other) return true
        if (other !is MeshHeader) return false
        return type == other.type &&
                msgId.contentEquals(other.msgId) &&
                senderId.contentEquals(other.senderId) &&
                hlcMs == other.hlcMs &&
                hlcCounter == other.hlcCounter &&
                ttl == other.ttl &&
                priority == other.priority &&
                recipientFp.contentEquals(other.recipientFp)
    }

    override fun hashCode(): Int {
        var r = type.hashCode()
        r = 31 * r + msgId.contentHashCode()
        r = 31 * r + senderId.contentHashCode()
        r = 31 * r + hlcMs.hashCode()
        r = 31 * r + hlcCounter
        r = 31 * r + ttl
        r = 31 * r + priority
        r = 31 * r + recipientFp.contentHashCode()
        return r
    }
}

data class MeshPacket(
    val header: MeshHeader,
    val payload: ByteArray,      // JSON, or sealed box for private
    val signature: ByteArray     // 64 bytes, Ed25519 (Step 3 signs)
) {
    init {
        require(payload.size <= PacketFormat.MAX_PAYLOAD_BYTES) {
            "payload over ${PacketFormat.MAX_PAYLOAD_BYTES} bytes"
        }
        require(signature.size == PacketFormat.SIGNATURE_BYTES) {
            "signature must be 64 bytes"
        }
    }

    override fun equals(other: Any?): Boolean {
        if (this === other) return true
        if (other !is MeshPacket) return false
        return header == other.header &&
                payload.contentEquals(other.payload) &&
                signature.contentEquals(other.signature)
    }

    override fun hashCode(): Int {
        var r = header.hashCode()
        r = 31 * r + payload.contentHashCode()
        r = 31 * r + signature.contentHashCode()
        return r
    }
}