package com.example.security

import android.util.Base64
import java.security.MessageDigest
import java.security.SecureRandom
import javax.crypto.Cipher
import javax.crypto.SecretKeyFactory
import javax.crypto.spec.GCMParameterSpec
import javax.crypto.spec.PBEKeySpec
import javax.crypto.spec.SecretKeySpec

/**
 * Bundled Android cryptography engine (PBKDF2WithHmacSHA256 + AES/GCM/NoPadding).
 * Zero external runtime installs required on the device.
 */
object CryptoEngine {
    private const val PBKDF2_ALGO = "PBKDF2WithHmacSHA256"
    private const val ITERATIONS = 100_000
    private const val KEY_BITS = 256
    private const val GCM_TAG_BITS = 128
    private val random = SecureRandom()

    fun hashPassword(password: String): String {
        val salt = ByteArray(16).also(random::nextBytes)
        val dk = deriveKey(password, salt, ITERATIONS, KEY_BITS)
        val saltB64 = Base64.encodeToString(salt, Base64.NO_WRAP)
        val dkB64 = Base64.encodeToString(dk, Base64.NO_WRAP)
        return "\$pbkdf2-sha256\$$ITERATIONS\$$saltB64\$$dkB64"
    }

    fun verifyPassword(password: String, encoded: String): Boolean {
        val parts = encoded.split("$")
        if (parts.size != 5 || parts[1] != "pbkdf2-sha256") return false
        return try {
            val iter = parts[2].toInt()
            val salt = Base64.decode(parts[3], Base64.NO_WRAP)
            val expected = Base64.decode(parts[4], Base64.NO_WRAP)
            val actual = deriveKey(password, salt, iter, expected.size * 8)
            MessageDigest.isEqual(actual, expected)
        } catch (_: Exception) {
            false
        }
    }

    fun encrypt(plaintext: String, passphrase: String): String {
        val salt = ByteArray(16).also(random::nextBytes)
        val iv = ByteArray(12).also(random::nextBytes)
        val keyBytes = deriveKey(passphrase, salt, ITERATIONS, KEY_BITS)
        val cipher = Cipher.getInstance("AES/GCM/NoPadding")
        cipher.init(Cipher.ENCRYPT_MODE, SecretKeySpec(keyBytes, "AES"), GCMParameterSpec(GCM_TAG_BITS, iv))
        val ct = cipher.doFinal(plaintext.toByteArray(Charsets.UTF_8))
        return listOf(
            "cs1",
            "aesgcm",
            Base64.encodeToString(salt, Base64.NO_WRAP),
            Base64.encodeToString(iv, Base64.NO_WRAP),
            Base64.encodeToString(ct, Base64.NO_WRAP),
        ).joinToString("$")
    }

    fun decrypt(envelope: String, passphrase: String): String? {
        val parts = envelope.split("$")
        if (parts.size != 5 || parts[0] != "cs1" || parts[1] != "aesgcm") return null
        return try {
            val salt = Base64.decode(parts[2], Base64.NO_WRAP)
            val iv = Base64.decode(parts[3], Base64.NO_WRAP)
            val ct = Base64.decode(parts[4], Base64.NO_WRAP)
            val keyBytes = deriveKey(passphrase, salt, ITERATIONS, KEY_BITS)
            val cipher = Cipher.getInstance("AES/GCM/NoPadding")
            cipher.init(Cipher.DECRYPT_MODE, SecretKeySpec(keyBytes, "AES"), GCMParameterSpec(GCM_TAG_BITS, iv))
            String(cipher.doFinal(ct), Charsets.UTF_8)
        } catch (_: Exception) {
            null
        }
    }

    private fun deriveKey(secret: String, salt: ByteArray, iterations: Int, bits: Int): ByteArray {
        val spec = PBEKeySpec(secret.toCharArray(), salt, iterations, bits)
        return SecretKeyFactory.getInstance(PBKDF2_ALGO).generateSecret(spec).encoded
    }
}
