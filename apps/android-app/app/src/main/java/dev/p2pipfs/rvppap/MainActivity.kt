package dev.p2pipfs.rvppap

import android.annotation.SuppressLint
import android.content.Context
import android.content.SharedPreferences
import android.graphics.Color
import android.os.Bundle
import android.webkit.JavascriptInterface
import android.webkit.WebChromeClient
import android.webkit.WebResourceRequest
import android.webkit.WebSettings
import android.webkit.WebView
import android.webkit.WebViewClient
import android.widget.Toast
import androidx.activity.OnBackPressedCallback
import androidx.appcompat.app.AppCompatActivity
import androidx.security.crypto.EncryptedSharedPreferences
import androidx.security.crypto.MasterKey

/**
 * Native Android shell for the P2P-IPFS RVP/PAP v0.6 Operator Console.
 * Loads the responsive local dashboard from assets/index.html, which connects
 * directly to a local/LAN run_node.py REST server or falls back seamlessly
 * to the built-in offline demo view.
 */
class MainActivity : AppCompatActivity() {

    private lateinit var webView: WebView
    private val prefsName = "rvp_pap_operator_prefs"
    private val keyNodeUrl = "node_base_url"
    private val keyApiToken = "api_token"

    @SuppressLint("SetJavaScriptEnabled")
    override fun onCreate(savedInstanceState: Bundle?) {
        super.onCreate(savedInstanceState)

        webView = WebView(this).apply {
            setBackgroundColor(Color.parseColor("#0B1220"))
            settings.apply {
                javaScriptEnabled = true
                domStorageEnabled = true
                databaseEnabled = false
                allowFileAccess = false
                allowContentAccess = false
                cacheMode = WebSettings.LOAD_DEFAULT
                mixedContentMode = WebSettings.MIXED_CONTENT_COMPATIBILITY_MODE
                builtInZoomControls = false
                displayZoomControls = false
                useWideViewPort = true
                loadWithOverviewMode = true
            }
            addJavascriptInterface(OperatorBridge(this@MainActivity), "AndroidOperator")
            webChromeClient = WebChromeClient()
            webViewClient = object : WebViewClient() {
                override fun shouldOverrideUrlLoading(
                    view: WebView?,
                    request: WebResourceRequest?
                ): Boolean {
                    val url = request?.url?.toString().orEmpty()
                    return !url.startsWith("file:///android_asset/")
                }
            }
        }

        setContentView(webView)
        webView.loadUrl("file:///android_asset/index.html")

        onBackPressedDispatcher.addCallback(this, object : OnBackPressedCallback(true) {
            override fun handleOnBackPressed() {
                if (webView.canGoBack()) {
                    webView.goBack()
                } else {
                    isEnabled = false
                    onBackPressedDispatcher.onBackPressed()
                }
            }
        })
    }

    override fun onDestroy() {
        webView.removeJavascriptInterface("AndroidOperator")
        webView.destroy()
        super.onDestroy()
    }

    inner class OperatorBridge(private val context: Context) {
        private val prefs = context.getSharedPreferences(prefsName, Context.MODE_PRIVATE)

        // Tokens AND identity pins live only in Keystore-backed
        // EncryptedSharedPreferences (v0.5). Fail closed: if Keystore init
        // fails, secrets are never persisted to plain prefs; the UI shows a
        // blocking "secure storage unavailable" error.
        private val securePrefs: SharedPreferences? by lazy {
            try {
                val masterKey = MasterKey.Builder(context)
                    .setKeyScheme(MasterKey.KeyScheme.AES256_GCM)
                    .build()
                EncryptedSharedPreferences.create(
                    context,
                    "rvp_pap_secure_prefs",
                    masterKey,
                    EncryptedSharedPreferences.PrefKeyEncryptionScheme.AES256_SIV,
                    EncryptedSharedPreferences.PrefValueEncryptionScheme.AES256_GCM
                )
            } catch (e: Exception) {
                null
            }
        }

        @JavascriptInterface
        fun secureStorageAvailable(): Boolean = securePrefs != null

        @JavascriptInterface
        fun getSavedNodeUrl(): String {
            return prefs.getString(keyNodeUrl, "http://127.0.0.1:8080") ?: "http://127.0.0.1:8080"
        }

        @JavascriptInterface
        fun saveNodeUrl(url: String) {
            val cleaned = url.trim().trimEnd('/')
            prefs.edit().putString(keyNodeUrl, cleaned).apply()
        }

        @JavascriptInterface
        fun getSavedApiToken(): String {
            return securePrefs?.getString(keyApiToken, "") ?: ""
        }

        @JavascriptInterface
        fun getProfileToken(profile: String): String {
            return securePrefs?.getString("api_token_" + profile, "") ?: ""
        }

        @JavascriptInterface
        fun saveProfileToken(profile: String, token: String): Boolean {
            val store = securePrefs ?: return false
            store.edit().putString("api_token_" + profile, token.trim()).apply()
            return true
        }

        @JavascriptInterface
        fun getPinnedFingerprint(profile: String): String {
            return securePrefs?.getString("pinned_fp_" + profile, "") ?: ""
        }

        @JavascriptInterface
        fun savePinnedFingerprint(profile: String, fingerprint: String): Boolean {
            val store = securePrefs ?: return false
            store.edit().putString("pinned_fp_" + profile, fingerprint.trim()).apply()
            return true
        }

        @JavascriptInterface
        fun saveApiToken(token: String) {
            securePrefs?.edit()?.putString(keyApiToken, token.trim())?.apply()
        }

        @JavascriptInterface
        fun showToast(message: String) {
            runOnUiThread {
                Toast.makeText(context, message, Toast.LENGTH_SHORT).show()
            }
        }

        @JavascriptInterface
        fun getAppVersion(): String = "0.6.0"
    }
}
