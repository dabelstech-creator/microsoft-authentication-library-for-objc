package com.dabelstech.authplatform

/**
 * Paths and client-side validation mirrored from AuthPlatform/Server routes.
 * The server remains authoritative for all authentication decisions.
 */
internal object AuthApiContract {
    const val LOGIN = "/v1/auth/login"
    const val REGISTER = "/v1/auth/register"
    const val PASSWORD_FORGOT = "/v1/auth/password/forgot"
    const val REFRESH = "/v1/auth/refresh"
    const val LOGOUT = "/v1/auth/logout"
    const val PROFILE = "/v1/users/me"

    fun isValidEmail(value: String): Boolean {
        val email = value.trim().lowercase()
        val at = email.indexOf('@')
        return email.length <= 254 &&
            at > 0 &&
            email.substring(at).contains('.') &&
            !email.contains(' ') &&
            email.lastOrNull() != '.'
    }

    fun isStrongPassword(value: String): Boolean =
        value.length in 12..128 &&
            value.any { it.isLowerCase() } &&
            value.any { it.isUpperCase() } &&
            value.any { it.isDigit() }
}
