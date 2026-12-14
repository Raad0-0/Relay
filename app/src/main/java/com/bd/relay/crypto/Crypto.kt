package com.bd.relay.crypto

import com.bd.relay.codec.MeshHeader
import com.bd.relay.codec.MeshPacket
import com.bd.relay.codec.PacketCodec
import com.goterl.lazysodium.LazySodiumAndroid
import com.goterl.lazysodium.SodiumAndroid
import com.goterl.lazysodium.interfaces.Sign
import java.security.MessageDigest
import com.goterl.lazysodium.interfaces.Box

/**
 * Relay crypto, Step 3b: identity keys + packet signing.
 * All primitives are libsodium via Lazysodium. No hand-rolled crypto.
 *
 * Signing: Ed25519. Public key (32 bytes) is the packet senderId.
 * Encryption keys (X25519) are generated here, used in Step 3c.
 */
class SigningKeyPair(val publicKey: ByteArray, val secretKey: ByteArray) {
    init {
        require(publicKey.size == 32) { "Ed25519 public key must be 32 bytes" }
        require(secretKey.size == 64) { "Ed25519 secret key must be 64 bytes" }
    }
}

class EncryptionKeyPair(val publicKey: ByteArray, val secretKey: ByteArray) {
    init {
        require(publicKey.size == 32) { "X25519 public key must be 32 bytes" }
        require(secretKey.size == 32) { "X25519 secret key must be 32 bytes" }
    }
}

class Identity(
    val displayName: String,
    val signing: SigningKeyPair,
    val encryption: EncryptionKeyPair
) {
    init {
        require(displayName.isNotBlank()) { "displayName must not be blank" }
    }

    /** 16 bytes; goes in recipientFp when someone sends you a private packet. */
    val recipientFingerprint: ByteArray
        get() = Crypto.fingerprint(encryption.publicKey)
}

class Crypto(
    private val lazySodium: LazySodiumAndroid = LazySodiumAndroid(SodiumAndroid())
) {
    // Native interface = ByteArray API. The Lazy interface is String/hex,
    // wrong for binary packets.
    private val signNative: Sign.Native = lazySodium
    private val boxNative: Box.Native = lazySodium

    companion object {
        const val SIGNATURE_BYTES = 64
        const val SEAL_OVERHEAD_BYTES = 48
        const val MAX_PRIVATE_INNER_BYTES = 400 // 512 payload - 48 seal - 64 inner signature

        /** First 16 bytes of SHA-256(publicKey). */
        fun fingerprint(publicKey: ByteArray): ByteArray =
            MessageDigest.getInstance("SHA-256").digest(publicKey).copyOf(16)
    }

    fun generateSigningKeyPair(): SigningKeyPair {
        val kp = lazySodium.cryptoSignKeypair()
        return SigningKeyPair(kp.publicKey.asBytes, kp.secretKey.asBytes)
    }

    /** One-time key for anonymous public messages. Discard after one use. */
    fun generateEphemeralSigningKeyPair(): SigningKeyPair =
        generateSigningKeyPair()

    fun generateEncryptionKeyPair(): EncryptionKeyPair {
        val kp = lazySodium.cryptoBoxKeypair()
        return EncryptionKeyPair(kp.publicKey.asBytes, kp.secretKey.asBytes)
    }

    fun generateIdentity(displayName: String): Identity = Identity(
        displayName = displayName,
        signing = generateSigningKeyPair(),
        encryption = generateEncryptionKeyPair()
    )

    /** Sign header+payload (ttl zeroed by signingBytes). Returns 64 bytes. */
    fun signPacket(
        header: MeshHeader,
        payload: ByteArray,
        secretKey: ByteArray
    ): ByteArray {
        require(secretKey.size == 64) { "Ed25519 secret key must be 64 bytes" }
        val message = PacketCodec.signingBytes(header, payload)
        val signature = ByteArray(SIGNATURE_BYTES)
        val ok = signNative.cryptoSignDetached(
            signature, message, message.size.toLong(), secretKey
        )
        check(ok) { "cryptoSignDetached failed" }
        return signature
    }

    /** True only if the signature matches header.senderId. Never throws. */
    fun verifyPacket(packet: MeshPacket): Boolean {
        val message = PacketCodec.signingBytes(packet.header, packet.payload)
        return try {
            signNative.cryptoSignVerifyDetached(
                packet.signature, message, message.size, packet.header.senderId
            )
        } catch (e: Exception) {
            false
        }
    }

    // -- Private message: sign inner, then seal ------------------------------

    private fun signBytes(message: ByteArray, secretKey: ByteArray): ByteArray {
        val signature = ByteArray(SIGNATURE_BYTES)
        val ok = signNative.cryptoSignDetached(
            signature, message, message.size.toLong(), secretKey
        )
        check(ok) { "cryptoSignDetached failed" }
        return signature
    }

    private fun verifyBytes(
        signature: ByteArray,
        message: ByteArray,
        publicKey: ByteArray
    ): Boolean {
        if (signature.size != SIGNATURE_BYTES) return false
        if (publicKey.size != 32) return false
        return try {
            signNative.cryptoSignVerifyDetached(
                signature, message, message.size, publicKey
            )
        } catch (e: Exception) {
            false
        }
    }

    /**
     * Returns sealed(inner + innerSignature), ready to use as a
     * PRIVATE_TEXT payload. Inner is capped at 400 bytes so the
     * sealed result never exceeds the 512-byte payload limit.
     */
    fun sealPrivateMessage(
        inner: ByteArray,
        senderSigningSecret: ByteArray,
        recipientEncryptionPublic: ByteArray
    ): ByteArray {
        require(inner.size <= MAX_PRIVATE_INNER_BYTES) {
            "private inner message over $MAX_PRIVATE_INNER_BYTES bytes"
        }
        require(senderSigningSecret.size == 64) { "Ed25519 secret key must be 64 bytes" }
        require(recipientEncryptionPublic.size == 32) { "X25519 public key must be 32 bytes" }

        val signedInner = inner + signBytes(inner, senderSigningSecret)
        val sealed = ByteArray(signedInner.size + SEAL_OVERHEAD_BYTES)
        val ok = boxNative.cryptoBoxSeal(
            sealed, signedInner, signedInner.size.toLong(), recipientEncryptionPublic
        )
        check(ok) { "cryptoBoxSeal failed" }
        return sealed
    }

    /**
     * Opens a private payload and verifies the inner signature against
     * the claimed sender. Returns the inner bytes only if BOTH pass;
     * null on wrong recipient, tampering, or forged sender. Never throws.
     */
    fun openPrivateMessage(
        sealed: ByteArray,
        recipientEncryptionPublic: ByteArray,
        recipientEncryptionSecret: ByteArray,
        senderSigningPublic: ByteArray
    ): ByteArray? {
        if (sealed.size < SEAL_OVERHEAD_BYTES + SIGNATURE_BYTES) return null
        if (sealed.size > 512) return null
        if (recipientEncryptionPublic.size != 32) return null
        if (recipientEncryptionSecret.size != 32) return null

        val signedInner = ByteArray(sealed.size - SEAL_OVERHEAD_BYTES)
        val ok = try {
            boxNative.cryptoBoxSealOpen(
                signedInner, sealed, sealed.size.toLong(),
                recipientEncryptionPublic, recipientEncryptionSecret
            )
        } catch (e: Exception) {
            return null
        }
        if (!ok) return null

        val inner = signedInner.copyOfRange(0, signedInner.size - SIGNATURE_BYTES)
        val innerSignature =
            signedInner.copyOfRange(signedInner.size - SIGNATURE_BYTES, signedInner.size)
        if (!verifyBytes(innerSignature, inner, senderSigningPublic)) return null
        return inner
    }

}