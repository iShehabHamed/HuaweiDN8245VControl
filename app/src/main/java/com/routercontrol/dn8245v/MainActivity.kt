package com.routercontrol.dn8245v

import android.annotation.SuppressLint
import android.os.Bundle
import android.webkit.JavascriptInterface
import android.webkit.WebView
import android.webkit.WebViewClient
import androidx.appcompat.app.AppCompatActivity
import kotlinx.coroutines.CoroutineScope
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.SupervisorJob
import kotlinx.coroutines.launch
import kotlinx.coroutines.withContext
import org.json.JSONObject

class MainActivity : AppCompatActivity() {

    private lateinit var webView: WebView
    private val routerClient = HuaweiDN8245VClient()
    private val scope = CoroutineScope(SupervisorJob() + Dispatchers.Main)

    @SuppressLint("SetJavaScriptEnabled")
    override fun onCreate(savedInstanceState: Bundle?) {
        super.onCreate(savedInstanceState)
        webView = WebView(this)
        setContentView(webView)

        webView.settings.apply {
            javaScriptEnabled = true
            domStorageEnabled = true
            allowFileAccess = true
        }
        webView.webViewClient = WebViewClient()
        webView.addJavascriptInterface(RouterJsBridge(), "AndroidRouterBridge")
        webView.loadUrl("file:///android_asset/index.html")
    }

    inner class RouterJsBridge {
        @JavascriptInterface
        fun login(ip: String, user: String, pass: String) {
            scope.launch {
                val (ok, msg) = withContext(Dispatchers.IO) {
                    routerClient.login(ip, user, pass)
                }
                val safeMsg = JSONObject.quote(msg)
                webView.evaluateJavascript("window.onLoginResult($ok, $safeMsg);", null)
            }
        }

        @JavascriptInterface
        fun fetchOverview() {
            scope.launch {
                val json = withContext(Dispatchers.IO) {
                    routerClient.fetchOverviewJson()
                }
                val quoted = JSONObject.quote(json)
                webView.evaluateJavascript("window.onOverviewResult($quoted);", null)
            }
        }

        @JavascriptInterface
        fun setMacBlocked(mac: String, block: Boolean) {
            scope.launch {
                withContext(Dispatchers.IO) {
                    routerClient.setMacBlocked(mac, block)
                }
                fetchOverview()
            }
        }

        @JavascriptInterface
        fun reboot() {
            scope.launch {
                withContext(Dispatchers.IO) {
                    routerClient.reboot()
                }
            }
        }
    }
}
