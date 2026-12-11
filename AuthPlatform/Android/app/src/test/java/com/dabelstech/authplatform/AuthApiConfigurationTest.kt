package com.dabelstech.authplatform

import org.junit.Assert.assertEquals
import org.junit.Assert.assertTrue
import org.junit.Test

class AuthApiConfigurationTest {
    @Test
    fun apiOriginUsesHttps() {
        assertTrue(BuildConfig.AUTH_API_BASE_URL.startsWith("https://"))
    }

    @Test
    fun applicationUsesAuthPlatformIdentifier() {
        assertEquals("com.dabelstech.authplatform", BuildConfig.APPLICATION_ID)
    }
}
