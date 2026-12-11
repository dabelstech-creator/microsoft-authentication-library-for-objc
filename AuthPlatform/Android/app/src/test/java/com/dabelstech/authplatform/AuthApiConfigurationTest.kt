package com.dabelstech.authplatform

import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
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

    @Test
    fun authRoutesMatchVaporContract() {
        assertEquals("/v1/auth/login", AuthApiContract.LOGIN)
        assertEquals("/v1/auth/register", AuthApiContract.REGISTER)
        assertEquals("/v1/auth/password/forgot", AuthApiContract.PASSWORD_FORGOT)
        assertEquals("/v1/auth/refresh", AuthApiContract.REFRESH)
        assertEquals("/v1/auth/logout", AuthApiContract.LOGOUT)
        assertEquals("/v1/users/me", AuthApiContract.PROFILE)
    }

    @Test
    fun emailValidationRejectsMalformedInput() {
        assertTrue(AuthApiContract.isValidEmail("person@example.com"))
        assertTrue(AuthApiContract.isValidEmail(" Person@Example.com "))
        assertFalse(AuthApiContract.isValidEmail("person"))
        assertFalse(AuthApiContract.isValidEmail("person@example"))
        assertFalse(AuthApiContract.isValidEmail("person @example.com"))
        assertFalse(AuthApiContract.isValidEmail("@example.com"))
    }

    @Test
    fun passwordValidationMatchesServerPolicy() {
        assertTrue(AuthApiContract.isStrongPassword("StrongPassword123"))
        assertFalse(AuthApiContract.isStrongPassword("Short1A"))
        assertFalse(AuthApiContract.isStrongPassword("alllowercase123"))
        assertFalse(AuthApiContract.isStrongPassword("ALLUPPERCASE123"))
        assertFalse(AuthApiContract.isStrongPassword("NoDigitsPassword"))
    }
}
