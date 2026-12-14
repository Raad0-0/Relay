package com.bd.relay.crypto

import androidx.test.ext.junit.runners.AndroidJUnit4
import com.bd.relay.codec.MeshHeader
import com.bd.relay.codec.MeshPacket
import com.bd.relay.codec.PacketType
import org.junit.Assert.assertArrayEquals
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertNull
import org.junit.Assert.assertTrue
import org.junit.Assert.fail
import org.junit.Test
import org.junit.runner.RunWith

@RunWith(AndroidJUnit4::class)
class CryptoTest {

    private val crypto = Crypto()

    private fun header(sender: Identity, ttl: Int = 4) = MeshHeader(
        type = PacketType.PUBLIC_TEXT,
        msgId = ByteArray(16) { it.toByte() },
        senderId = sender.signing.publicKey,
        hlcMs = 1_700_000_000_000L,
        hlcCounter = 0,
        ttl = ttl,
        priority = 0
    )

    @Test
    fun identity_hasCorrectKeySizes() {
        val id = crypto.generateIdentity("Raad")
        assertEquals(32, id.signing.publicKey.size)
        assertEquals(64, id.signing.secretKey.size)
        assertEquals(32, id.encryption.publicKey.size)
        assertEquals(32, id.encryption.secretKey.size)
        assertEquals(16, id.recipientFingerprint.size)
    }

    @Test
    fun signedPacket_verifies_andSurvivesTtlDecrement() {
        val sender = crypto.generateIdentity("Sender")
        val payload = """{"text":"road blocked","lang":"en"}""".toByteArray()
        val h = header(sender, ttl = 4)
        val signature = crypto.signPacket(h, payload, sender.signing.secretKey)

        assertTrue(crypto.verifyPacket(MeshPacket(h, payload, signature)))
        // Relay forwards with ttl-1: signature must still verify.
        val forwarded = header(sender, ttl = 3)
        assertTrue(crypto.verifyPacket(MeshPacket(forwarded, payload, signature)))
    }

    @Test
    fun tamperedPayload_failsVerification() {
        val sender = crypto.generateIdentity("Sender")
        val payload = "safe route open".toByteArray()
        val h = header(sender)
        val signature = crypto.signPacket(h, payload, sender.signing.secretKey)

        val tampered = payload.copyOf()
        tampered[0] = (tampered[0] + 1).toByte()
        assertFalse(crypto.verifyPacket(MeshPacket(h, tampered, signature)))
    }

    @Test
    fun copiedSenderId_cannotImpersonate() {
        val victim = crypto.generateIdentity("Victim")
        val attacker = crypto.generateIdentity("Attacker")
        val payload = "fake alert".toByteArray()
        // Attacker copies victim's senderId but can only sign with own secret.
        val h = header(victim)
        val forged = crypto.signPacket(h, payload, attacker.signing.secretKey)
        assertFalse(crypto.verifyPacket(MeshPacket(h, payload, forged)))
    }

    @Test
    fun privateMessage_roundTrips_withMaxBangla() {
        val mom = crypto.generateIdentity("Mom")
        val me = crypto.generateIdentity("Me")
        // 115 Bangla chars = 345 bytes + JSON overhead, near the 400 cap.
        val inner = """{"text":"${"আ".repeat(115)}","lang":"bn"}"""
            .toByteArray(Charsets.UTF_8)
        assertTrue(inner.size <= Crypto.MAX_PRIVATE_INNER_BYTES)

        val sealed = crypto.sealPrivateMessage(
            inner, mom.signing.secretKey, me.encryption.publicKey
        )
        assertTrue(sealed.size <= 512)

        val opened = crypto.openPrivateMessage(
            sealed, me.encryption.publicKey, me.encryption.secretKey,
            mom.signing.publicKey
        )
        assertArrayEquals(inner, opened)
    }

    @Test
    fun privateMessage_wrongRecipient_getsNull() {
        val mom = crypto.generateIdentity("Mom")
        val me = crypto.generateIdentity("Me")
        val stranger = crypto.generateIdentity("Stranger")
        val sealed = crypto.sealPrivateMessage(
            "come home".toByteArray(), mom.signing.secretKey, me.encryption.publicKey
        )
        val opened = crypto.openPrivateMessage(
            sealed, stranger.encryption.publicKey, stranger.encryption.secretKey,
            mom.signing.publicKey
        )
        assertNull(opened)
    }

    @Test
    fun privateMessage_forgedSender_getsNull() {
        val mom = crypto.generateIdentity("Mom")
        val me = crypto.generateIdentity("Me")
        val attacker = crypto.generateIdentity("Attacker")
        // Attacker seals to me, but signs with attacker's key.
        val sealed = crypto.sealPrivateMessage(
            "send money".toByteArray(), attacker.signing.secretKey,
            me.encryption.publicKey
        )
        // I open it expecting mom: inner signature must reject it.
        val opened = crypto.openPrivateMessage(
            sealed, me.encryption.publicKey, me.encryption.secretKey,
            mom.signing.publicKey
        )
        assertNull(opened)
    }

    @Test
    fun privateMessage_tamperedSeal_getsNull() {
        val mom = crypto.generateIdentity("Mom")
        val me = crypto.generateIdentity("Me")
        val sealed = crypto.sealPrivateMessage(
            "hello".toByteArray(), mom.signing.secretKey, me.encryption.publicKey
        )
        val tampered = sealed.copyOf()
        tampered[tampered.size - 1] = (tampered[tampered.size - 1] + 1).toByte()
        val opened = crypto.openPrivateMessage(
            tampered, me.encryption.publicKey, me.encryption.secretKey,
            mom.signing.publicKey
        )
        assertNull(opened)
    }

    @Test
    fun privateMessage_over400Bytes_isRejected() {
        val mom = crypto.generateIdentity("Mom")
        val me = crypto.generateIdentity("Me")
        try {
            crypto.sealPrivateMessage(
                ByteArray(401), mom.signing.secretKey, me.encryption.publicKey
            )
            fail("401-byte inner message should have been rejected")
        } catch (expected: IllegalArgumentException) {
            // expected
        }
    }

    @Test
    fun ephemeralKeys_areUnlinkable() {
        val a = crypto.generateEphemeralSigningKeyPair()
        val b = crypto.generateEphemeralSigningKeyPair()
        assertFalse(a.publicKey.contentEquals(b.publicKey))
    }
}