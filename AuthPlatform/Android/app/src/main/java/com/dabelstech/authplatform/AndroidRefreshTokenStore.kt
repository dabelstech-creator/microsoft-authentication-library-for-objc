package com.dabelstech.authplatform

import android.content.Context
import android.security.keystore.KeyGenParameterSpec
import android.security.keystore.KeyProperties
import android.util.Base64
import java.security.KeyStore
import javax.crypto.Cipher
import javax.crypto.KeyGenerator
import javax.crypto.SecretKey
import javax.crypto.spec.GCMParameterSpec

/**
 * Stores only the rotating refresh token, encrypted with an AES-GCM key held
 * by Android Keystore. Access tokens remain in memory.
 */
internal object AndroidRefreshTokenStore {
    private const val preferencesName = "authplatform.secure-session"
    private const val tokenKey = "refresh-token"
    private const val keyAlias = "com.dabelstech.authplatform.refresh-token.v1"
    private const val transformation = "AES/GCM/NoPadding"
    private const val ivLengthBytes = 12

    fun save(context: Context, value: String) {
        require(value.isNotBlank()) { "A refresh token is required." }
        val cipher = Cipher.getInstance(transformation)
        cipher.init(Cipher.ENCRYPT_MODE, secretKey())
        val encrypted = cipher.doFinal(value.toByteArray(Charsets.UTF_8))
        val encoded = Base64.encodeToString(cipher.iv + encrypted, Base64.NO_WRAP)
        preferences(context).edit().putString(tokenKey, encoded).apply()
    }

    fun read(context: Context): String? {
        val encoded = preferences(context).getString(tokenKey, null) ?: return null
        return try {
            val combined = Base64.decode(encoded, Base64.NO_WRAP)
            require(combined.size > ivLengthBytes) { "Stored session data is invalid." }
            val iv = combined.copyOfRange(0, ivLengthBytes)
            val ciphertext = combined.copyOfRange(ivLengthBytes, combined.size)
            val cipher = Cipher.getInstance(transformation)
            cipher.init(
                Cipher.DECRYPT_MODE,
                secretKey(),
                GCMParameterSpec(128, iv)
            )
            String(cipher.doFinal(ciphertext), Charsets.UTF_8)
        } catch (error: Exception) {
            clear(context)
            throw error
        }
    }

    fun clear(context: Context) {
        preferences(context).edit().remove(tokenKey).apply()
    }

    private fun preferences(context: Context) =
        context.applicationContext.getSharedPreferences(
            preferencesName,
            Context.MODE_PRIVATE
        )

    private fun secretKey(): SecretKey {
        val keyStore = KeyStore.getInstance("AndroidKeyStore").apply { load(null) }
        (keyStore.getKey(keyAlias, null) as? SecretKey)?.let { return it }

        val generator = KeyGenerator.getInstance(
            KeyProperties.KEY_ALGORITHM_AES,
            "AndroidKeyStore"
        )
        generator.init(
            KeyGenParameterSpec.Builder(
                keyAlias,
                KeyProperties.PURPOSE_ENCRYPT or KeyProperties.PURPOSE_DECRYPT
            )
                .setKeySize(256)
                .setBlockModes(KeyProperties.BLOCK_MODE_GCM)
                .setEncryptionPaddings(KeyProperties.ENCRYPTION_PADDING_NONE)
                .setRandomizedEncryptionRequired(true)
                .build()
        )
        return generator.generateKey()
    }
}
