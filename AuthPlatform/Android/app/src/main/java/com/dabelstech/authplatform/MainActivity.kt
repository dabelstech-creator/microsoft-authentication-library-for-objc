package com.dabelstech.authplatform

import android.app.Application
import android.os.Build
import android.os.Bundle
import androidx.activity.ComponentActivity
import androidx.activity.compose.setContent
import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.Row
import androidx.compose.foundation.layout.Spacer
import androidx.compose.foundation.layout.fillMaxSize
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.height
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.layout.systemBarsPadding
import androidx.compose.foundation.text.KeyboardOptions
import androidx.compose.material3.Button
import androidx.compose.material3.darkColorScheme
import androidx.compose.material3.dynamicDarkColorScheme
import androidx.compose.material3.dynamicLightColorScheme
import androidx.compose.material3.lightColorScheme
import androidx.compose.material3.CircularProgressIndicator
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.OutlinedTextField
import androidx.compose.material3.Surface
import androidx.compose.material3.Text
import androidx.compose.material3.TextButton
import androidx.compose.runtime.Composable
import androidx.compose.foundation.isSystemInDarkTheme
import androidx.compose.ui.platform.LocalContext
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

class MainActivity : ComponentActivity() {
    override fun onCreate(savedInstanceState: Bundle?) {
        super.onCreate(savedInstanceState)
        setContent {
            AuthPlatformTheme {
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

class AuthViewModel(application: Application) : AndroidViewModel(application) {
    var email by mutableStateOf("")
        private set
    var password by mutableStateOf("")
        private set
    var status by mutableStateOf("Sign in to your AuthPlatform account.")
        private set
    var busy by mutableStateOf(false)
        private set
    var signedInAs by mutableStateOf<String?>(null)
        private set

    private var refreshToken: String? = null

    init {
        restoreSession()
    }

    private fun restoreSession() {
        viewModelScope.launch {
            busy = true
            val savedToken = try {
                withContext(Dispatchers.IO) {
                    AndroidRefreshTokenStore.read(getApplication())
                }
            } catch (_: Exception) {
                status = "Your saved session could not be read. Please sign in again."
                busy = false
                return@launch
            }

            if (savedToken == null) {
                busy = false
                return@launch
            }

            status = "Restoring your secure session…"
            try {
                val response = withContext(Dispatchers.IO) { postRefresh(savedToken) }
                val rotatedToken = response.getString("refreshToken")
                withContext(Dispatchers.IO) {
                    AndroidRefreshTokenStore.save(getApplication(), rotatedToken)
                }
                refreshToken = rotatedToken
                signedInAs = "Your account"
                status = "Your session was restored securely."
            } catch (_: Exception) {
                withContext(Dispatchers.IO) {
                    AndroidRefreshTokenStore.clear(getApplication())
                }
                refreshToken = null
                status = "Your saved session expired. Please sign in again."
            } finally {
                busy = false
            }
        }
    }

    fun updateEmail(value: String) {
        email = value
    }

    fun updatePassword(value: String) {
        password = value
    }

    fun signIn() {
        if (email.isBlank() || !email.contains("@") || password.isEmpty()) {
            status = "Enter a valid email address and password."
            return
        }

        viewModelScope.launch {
            busy = true
            status = "Signing in securely…"
            try {
                val response = withContext(Dispatchers.IO) {
                    postLogin(email.trim(), password)
                }
                val rotatedToken = response.getString("refreshToken")
                withContext(Dispatchers.IO) {
                    AndroidRefreshTokenStore.save(getApplication(), rotatedToken)
                }
                refreshToken = rotatedToken
                signedInAs = email.trim()
                password = ""
                status = "Your account is authenticated."
            } catch (error: Exception) {
                status = error.message ?: "Sign-in failed. Please try again."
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
                    AndroidRefreshTokenStore.clear(getApplication())
                }
                refreshToken = null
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

    private fun postLogin(userEmail: String, userPassword: String): JSONObject {
        val connection = openConnection("/v1/auth/login", "POST")
        return try {
            connection.setRequestProperty("Content-Type", "application/json")
            connection.doOutput = true
            val payload = JSONObject()
                .put("email", userEmail)
                .put("password", userPassword)
            connection.outputStream.use {
                it.write(payload.toString().toByteArray(Charsets.UTF_8))
            }
            readResponse(connection)
        } finally {
            connection.disconnect()
        }
    }

    private fun postRefresh(token: String): JSONObject {
        val connection = openConnection("/v1/auth/refresh", "POST")
        return try {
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

    private fun postLogout(token: String) {
        val connection = openConnection("/v1/auth/logout", "POST")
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
        val stream = if (code in 200..299) {
            connection.inputStream
        } else {
            connection.errorStream
        }
        val body = stream?.bufferedReader(Charsets.UTF_8)?.use { it.readText() }.orEmpty()
        val json = runCatching { JSONObject(body) }.getOrElse { JSONObject() }

        if (code !in 200..299) {
            throw IllegalStateException(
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
private fun AuthPlatformTheme(content: @Composable () -> Unit) {
    val context = LocalContext.current
    val dark = isSystemInDarkTheme()
    val colors = if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.S) {
        if (dark) dynamicDarkColorScheme(context) else dynamicLightColorScheme(context)
    } else {
        if (dark) darkColorScheme() else lightColorScheme()
    }
    MaterialTheme(colorScheme = colors, content = content)
}

@Composable
private fun AuthPlatformScreen(model: AuthViewModel = viewModel()) {
    Column(
        modifier = Modifier
            .fillMaxSize()
            .systemBarsPadding()
            .padding(horizontal = 24.dp, vertical = 32.dp),
        verticalArrangement = Arrangement.Center
    ) {
        Text("AuthPlatform", style = MaterialTheme.typography.headlineLarge)
        Spacer(Modifier.height(8.dp))
        Text(
            "Secure access to your identity.",
            style = MaterialTheme.typography.bodyLarge
        )
        Spacer(Modifier.height(28.dp))

        if (model.signedInAs == null) {
            OutlinedTextField(
                value = model.email,
                onValueChange = model::updateEmail,
                label = { Text("Email address") },
                singleLine = true,
                keyboardOptions = KeyboardOptions(keyboardType = KeyboardType.Email),
                modifier = Modifier.fillMaxWidth(),
                enabled = !model.busy
            )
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
                if (model.busy) {
                    CircularProgressIndicator()
                } else {
                    Text("Sign in")
                }
            }
        } else {
            Text("Signed in as", style = MaterialTheme.typography.labelLarge)
            Text(model.signedInAs!!, style = MaterialTheme.typography.titleMedium)
            Spacer(Modifier.height(16.dp))
            Row {
                TextButton(
                    onClick = model::signOut,
                    enabled = !model.busy
                ) {
                    Text("Sign out")
                }
            }
        }

        Spacer(Modifier.height(20.dp))
        Text(model.status, style = MaterialTheme.typography.bodyMedium)
    }
}
