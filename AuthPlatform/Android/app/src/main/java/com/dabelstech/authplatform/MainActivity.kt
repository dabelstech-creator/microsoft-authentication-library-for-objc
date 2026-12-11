package com.dabelstech.authplatform

import android.app.Application
import android.os.Bundle
import androidx.activity.ComponentActivity
import androidx.activity.compose.setContent
import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.Spacer
import androidx.compose.foundation.layout.fillMaxSize
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.height
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.text.KeyboardOptions
import androidx.compose.material3.Button
import androidx.compose.material3.CircularProgressIndicator
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.OutlinedTextField
import androidx.compose.material3.Surface
import androidx.compose.material3.Text
import androidx.compose.material3.TextButton
import androidx.compose.runtime.Composable
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.setValue
import androidx.compose.ui.Modifier
import androidx.compose.ui.text.input.KeyboardType
import androidx.compose.ui.text.input.PasswordVisualTransformation
import androidx.compose.ui.unit.dp
import androidx.lifecycle.AndroidViewModel
import androidx.lifecycle.viewModelScope
import androidx.lifecycle.viewmodel.compose.viewModel
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.launch
import kotlinx.coroutines.withContext
import org.json.JSONObject
import java.net.HttpURLConnection
import java.net.URL

internal enum class AuthScreen {
    SIGN_IN,
    REGISTER,
    FORGOT_PASSWORD
}

class MainActivity : ComponentActivity() {
    override fun onCreate(savedInstanceState: Bundle?) {
        super.onCreate(savedInstanceState)
        setContent {
            MaterialTheme {
                Surface(
                    modifier = Modifier.fillMaxSize(),
                    color = MaterialTheme.colorScheme.background
                ) {
                    AuthPlatformScreen()
                }
            }
        }
    }
}

internal class AuthViewModel(application: Application) : AndroidViewModel(application) {
    var email by mutableStateOf("")
        private set
    var password by mutableStateOf("")
        private set
    var newPassword by mutableStateOf("")
        private set
    var forgotEmail by mutableStateOf("")
        private set
    var screen by mutableStateOf(AuthScreen.SIGN_IN)
        private set
    var status by mutableStateOf("Sign in to your AuthPlatform account.")
        private set
    var busy by mutableStateOf(false)
        private set
    var signedInAs by mutableStateOf<String?>(null)
        private set
    var hasSavedSession by mutableStateOf(false)
        private set
    var emailVerified by mutableStateOf<Boolean?>(null)
        private set

    private var accessToken: String? = null
    private var refreshToken: String? = null

    init {
        restoreSession()
    }

    private fun restoreSession() {
        viewModelScope.launch {
            busy = true
            val savedToken = try {
                withContext(Dispatchers.IO) {
                    AndroidRefreshTokenStore.read(getApplication<Application>())
                }
            } catch (_: Exception) {
                status = "Your saved session could not be read. Please sign in again."
                busy = false
                return@launch
            }

            if (savedToken == null) {
                hasSavedSession = false
                busy = false
                return@launch
            }
            hasSavedSession = true

            status = "Restoring your secure session…"
            try {
                val response = withContext(Dispatchers.IO) { postRefresh(savedToken) }
                val rotatedToken = response.getString("refreshToken")
                accessToken = response.getString("accessToken")
                refreshToken = rotatedToken
                signedInAs = "Your account"
                emailVerified = response.optBoolean("emailVerified")
                try {
                    withContext(Dispatchers.IO) {
                        AndroidRefreshTokenStore.save(getApplication<Application>(), rotatedToken)
                    }
                    status = "Your session was restored securely."
                    try {
                        val profile = withContext(Dispatchers.IO) { getProfile(accessToken!!) }
                        signedInAs = profile.optString("email").ifBlank { "Your account" }
                        emailVerified = profile.optBoolean("emailVerified")
                    } catch (_: Exception) {
                        status = "Session restored. Your profile is temporarily unavailable."
                    }
                } catch (_: Exception) {
                    withContext(Dispatchers.IO) {
                        AndroidRefreshTokenStore.clear(getApplication<Application>())
                    }
                    hasSavedSession = false
                    status = "Session restored for this app session, but secure storage is unavailable. Keep the app open."
                }
            } catch (error: AuthApiException) {
                if (error.statusCode == 401 || error.statusCode == 403) {
                    withContext(Dispatchers.IO) {
                        AndroidRefreshTokenStore.clear(getApplication<Application>())
                    }
                    refreshToken = null
                    hasSavedSession = false
                    status = "Your saved session expired. Please sign in again."
                } else {
                    status = "AuthPlatform is temporarily unavailable. Your saved session was kept; try again when online."
                }
            } catch (_: Exception) {
                status = "Could not reach AuthPlatform. Your saved session was kept; try again when online."
            } finally {
                busy = false
            }
        }
    }

    fun updateEmail(value: String) { email = value }
    fun updatePassword(value: String) { password = value }
    fun updateNewPassword(value: String) { newPassword = value }
    fun updateForgotEmail(value: String) { forgotEmail = value }
    fun retrySessionRestore() {
        if (!busy) restoreSession()
    }

    fun showSignIn() { screen = AuthScreen.SIGN_IN }
    fun showRegistration() {
        screen = AuthScreen.REGISTER
        newPassword = ""
    }
    fun showForgotPassword() {
        forgotEmail = email
        screen = AuthScreen.FORGOT_PASSWORD
    }

    fun signIn() {
        if (!AuthApiContract.isValidEmail(email) || password.isEmpty()) {
            status = "Enter a valid email address and password."
            return
        }

        viewModelScope.launch {
            busy = true
            status = "Signing in securely…"
            try {
                val response = withContext(Dispatchers.IO) {
                    postJson(
                        AuthApiContract.LOGIN,
                        JSONObject().put("email", email.trim()).put("password", password)
                    )
                }
                val rotatedToken = response.getString("refreshToken")
                accessToken = response.getString("accessToken")
                refreshToken = rotatedToken
                signedInAs = email.trim()
                emailVerified = response.optBoolean("emailVerified")
                password = ""
                try {
                    withContext(Dispatchers.IO) {
                        AndroidRefreshTokenStore.save(getApplication<Application>(), rotatedToken)
                    }
                    hasSavedSession = true
                    status = "Your account is authenticated."
                } catch (_: Exception) {
                    withContext(Dispatchers.IO) {
                        AndroidRefreshTokenStore.clear(getApplication<Application>())
                    }
                    hasSavedSession = false
                    status = "Signed in for this app session, but secure session storage is unavailable. Keep the app open."
                }
            } catch (error: Exception) {
                status = error.message ?: "Sign-in failed. Please try again."
            } finally {
                busy = false
            }
        }
    }

    fun register() {
        if (!AuthApiContract.isValidEmail(email)) {
            status = "Enter a valid email address."
            return
        }
        if (!AuthApiContract.isStrongPassword(newPassword)) {
            status = "Use 12–128 characters with uppercase, lowercase, and a number."
            return
        }

        viewModelScope.launch {
            busy = true
            status = "Creating your account…"
            try {
                withContext(Dispatchers.IO) {
                    postJson(
                        AuthApiContract.REGISTER,
                        JSONObject().put("email", email.trim()).put("password", newPassword)
                    )
                }
                newPassword = ""
                screen = AuthScreen.SIGN_IN
                status = "Account created. Check your email to verify it before signing in."
            } catch (error: Exception) {
                status = error.message ?: "Account registration failed. Please try again."
            } finally {
                busy = false
            }
        }
    }

    fun requestPasswordReset() {
        if (!AuthApiContract.isValidEmail(forgotEmail)) {
            status = "Enter a valid email address."
            return
        }

        viewModelScope.launch {
            busy = true
            status = "Requesting password-reset instructions…"
            try {
                val response = withContext(Dispatchers.IO) {
                    postJson(
                        AuthApiContract.PASSWORD_FORGOT,
                        JSONObject().put("email", forgotEmail.trim())
                    )
                }
                screen = AuthScreen.SIGN_IN
                status = response.optString(
                    "message",
                    "If the account exists, password-reset instructions will be sent."
                )
            } catch (error: Exception) {
                status = error.message ?: "The password-reset request failed."
            } finally {
                busy = false
            }
        }
    }

    fun refreshProfile() {
        val token = accessToken ?: return
        viewModelScope.launch {
            busy = true
            try {
                val profile = withContext(Dispatchers.IO) { getProfile(token) }
                signedInAs = profile.optString("email").ifBlank { signedInAs ?: "Your account" }
                emailVerified = profile.optBoolean("emailVerified")
                status = "Profile updated."
            } catch (error: Exception) {
                status = error.message ?: "Profile could not be refreshed."
            } finally {
                busy = false
            }
        }
    }

    fun signOut() {
        val token = refreshToken
        if (token == null) {
            signedInAs = null
            status = "You have signed out."
            return
        }

        viewModelScope.launch {
            busy = true
            try {
                withContext(Dispatchers.IO) { postLogout(token) }
                withContext(Dispatchers.IO) {
                    AndroidRefreshTokenStore.clear(getApplication<Application>())
                }
                accessToken = null
                refreshToken = null
                hasSavedSession = false
                emailVerified = null
                signedInAs = null
                status = "You have signed out."
            } catch (error: Exception) {
                status = error.message
                    ?: "Sign-out could not be confirmed. Your session remains available."
            } finally {
                busy = false
            }
        }
    }

    private fun getProfile(token: String): JSONObject {
        val connection = openConnection(AuthApiContract.PROFILE, "GET")
        return try {
            connection.setRequestProperty("Authorization", "Bearer $token")
            readResponse(connection)
        } finally {
            connection.disconnect()
        }
    }

    private fun postRefresh(token: String): JSONObject =
        postJson(AuthApiContract.REFRESH, JSONObject().put("refreshToken", token))

    private fun postLogout(token: String) {
        val connection = openConnection(AuthApiContract.LOGOUT, "POST")
        try {
            connection.setRequestProperty("Content-Type", "application/json")
            connection.doOutput = true
            val payload = JSONObject().put("refreshToken", token)
            connection.outputStream.use {
                it.write(payload.toString().toByteArray(Charsets.UTF_8))
            }
            readResponse(connection)
        } finally {
            connection.disconnect()
        }
    }

    private fun postJson(path: String, payload: JSONObject): JSONObject {
        val connection = openConnection(path, "POST")
        return try {
            connection.setRequestProperty("Content-Type", "application/json")
            connection.doOutput = true
            connection.outputStream.use {
                it.write(payload.toString().toByteArray(Charsets.UTF_8))
            }
            readResponse(connection)
        } finally {
            connection.disconnect()
        }
    }

    private fun openConnection(path: String, method: String): HttpURLConnection {
        val base = BuildConfig.AUTH_API_BASE_URL.trimEnd('/')
        require(base.startsWith("https://")) {
            "The AuthPlatform API must use HTTPS."
        }
        return (URL(base + path).openConnection() as HttpURLConnection).apply {
            requestMethod = method
            connectTimeout = 15_000
            readTimeout = 15_000
            useCaches = false
            instanceFollowRedirects = false
            setRequestProperty("Accept", "application/json")
        }
    }

    private fun readResponse(connection: HttpURLConnection): JSONObject {
        val code = connection.responseCode
        val stream = if (code in 200..299) connection.inputStream else connection.errorStream
        val body = stream?.bufferedReader(Charsets.UTF_8)?.use { it.readText() }.orEmpty()
        val json = runCatching { JSONObject(body) }.getOrElse { JSONObject() }
        if (code !in 200..299) {
            throw AuthApiException(
                code,
                json.optString("reason").ifBlank {
                    json.optString("message").ifBlank {
                        "Authentication failed (HTTP $code)."
                    }
                }
            )
        }
        return json
    }
}

@Composable
private fun AuthPlatformScreen(model: AuthViewModel = viewModel()) {
    Column(
        modifier = Modifier
            .fillMaxSize()
            .padding(horizontal = 24.dp, vertical = 32.dp),
        verticalArrangement = Arrangement.Center
    ) {
        Text("AuthPlatform", style = MaterialTheme.typography.headlineLarge)
        Spacer(Modifier.height(8.dp))
        Text("Secure access to your identity.", style = MaterialTheme.typography.bodyLarge)
        Spacer(Modifier.height(28.dp))

        if (model.signedInAs != null) {
            Text("Signed in as", style = MaterialTheme.typography.labelLarge)
            Text(model.signedInAs!!, style = MaterialTheme.typography.titleMedium)
            Spacer(Modifier.height(8.dp))
            Text(
                if (model.emailVerified == true) "Email verified" else "Email verification status unavailable",
                style = MaterialTheme.typography.bodySmall
            )
            Spacer(Modifier.height(16.dp))
            TextButton(onClick = model::refreshProfile, enabled = !model.busy) {
                Text("Refresh profile")
            }
            TextButton(onClick = model::signOut, enabled = !model.busy) {
                Text("Sign out")
            }
        } else {
            OutlinedTextField(
                value = model.email,
                onValueChange = model::updateEmail,
                label = { Text("Email address") },
                singleLine = true,
                keyboardOptions = KeyboardOptions(keyboardType = KeyboardType.Email),
                modifier = Modifier.fillMaxWidth(),
                enabled = !model.busy
            )

            when (model.screen) {
                AuthScreen.SIGN_IN -> {
                    Spacer(Modifier.height(12.dp))
                    OutlinedTextField(
                        value = model.password,
                        onValueChange = model::updatePassword,
                        label = { Text("Password") },
                        singleLine = true,
                        visualTransformation = PasswordVisualTransformation(),
                        modifier = Modifier.fillMaxWidth(),
                        enabled = !model.busy
                    )
                    Spacer(Modifier.height(20.dp))
                    Button(
                        onClick = model::signIn,
                        modifier = Modifier.fillMaxWidth(),
                        enabled = !model.busy
                    ) {
                        if (model.busy) CircularProgressIndicator() else Text("Sign in")
                    }
                    TextButton(onClick = model::showForgotPassword, enabled = !model.busy) {
                        Text("Forgot password?")
                    }
                    TextButton(onClick = model::showRegistration, enabled = !model.busy) {
                        Text("Create account")
                    }
                    if (model.hasSavedSession) {
                        TextButton(
                            onClick = model::retrySessionRestore,
                            enabled = !model.busy
                        ) {
                            Text("Retry saved session")
                        }
                    }
                }

                AuthScreen.REGISTER -> {
                    Spacer(Modifier.height(12.dp))
                    OutlinedTextField(
                        value = model.newPassword,
                        onValueChange = model::updateNewPassword,
                        label = { Text("Create password") },
                        singleLine = true,
                        visualTransformation = PasswordVisualTransformation(),
                        modifier = Modifier.fillMaxWidth(),
                        enabled = !model.busy
                    )
                    Spacer(Modifier.height(8.dp))
                    Text(
                        "12–128 characters, including uppercase, lowercase, and a number.",
                        style = MaterialTheme.typography.bodySmall
                    )
                    Spacer(Modifier.height(16.dp))
                    Button(
                        onClick = model::register,
                        modifier = Modifier.fillMaxWidth(),
                        enabled = !model.busy
                    ) {
                        if (model.busy) CircularProgressIndicator() else Text("Create account")
                    }
                    TextButton(onClick = model::showSignIn, enabled = !model.busy) {
                        Text("Back to sign in")
                    }
                }

                AuthScreen.FORGOT_PASSWORD -> {
                    Spacer(Modifier.height(12.dp))
                    OutlinedTextField(
                        value = model.forgotEmail,
                        onValueChange = model::updateForgotEmail,
                        label = { Text("Account email address") },
                        singleLine = true,
                        keyboardOptions = KeyboardOptions(keyboardType = KeyboardType.Email),
                        modifier = Modifier.fillMaxWidth(),
                        enabled = !model.busy
                    )
                    Spacer(Modifier.height(16.dp))
                    Button(
                        onClick = model::requestPasswordReset,
                        modifier = Modifier.fillMaxWidth(),
                        enabled = !model.busy
                    ) {
                        if (model.busy) CircularProgressIndicator() else Text("Send reset instructions")
                    }
                    TextButton(onClick = model::showSignIn, enabled = !model.busy) {
                        Text("Back to sign in")
                    }
                }
            }
        }

        Spacer(Modifier.height(20.dp))
        Text(model.status, style = MaterialTheme.typography.bodyMedium)
    }
}
