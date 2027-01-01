package app.phishdesk

import android.annotation.SuppressLint
import android.content.Context
import android.os.Handler
import android.os.Looper
import android.webkit.WebView
import androidx.webkit.WebViewAssetLoader
import org.json.JSONObject

/**
 * Runs the shared analysis engine on the device.
 *
 * The engine is the same JavaScript the web app and the tests use: the build
 * bundles core/index.js into assets/core.js, and this class loads it into a
 * headless WebView served from the local asset loader. Nothing here touches the
 * network - the app has no INTERNET permission at all.
 */
object CoreEngine {

    private const val PAGE = "https://appassets.androidplatform.net/assets/core.html"

    private val main = Handler(Looper.getMainLooper())
    private var webView: WebView? = null
    private var ready = false
    private val waiting = ArrayDeque<Pair<String, (JSONObject?) -> Unit>>()

    data class Verdict(
        val label: String,        // clean | suspicious | phishing
        val confidence: Int,
        val scamCategory: String?,
        val reason: String,
        val summary: List<String>,
        val raw: String,
    )

    fun analyze(context: Context, text: String, callback: (Verdict?) -> Unit) {
        val raw = wrap(text)
        main.post {
            val wv = ensure(context)
            if (wv == null) { callback(null); return@post }
            if (!ready) { waiting.addLast(raw to callback); return@post }
            run(raw, callback)
        }
    }

    private fun run(raw: String, callback: (Verdict?) -> Unit) {
        val wv = webView ?: run { callback(null); return }
        val arg = JSONObject.quote(raw)
        wv.evaluateJavascript("window.analyzeText($arg)") { value ->
            callback(parse(value))
        }
    }

    private fun parse(value: String?): Verdict? {
        if (value.isNullOrBlank() || value == "null") return null
        return try {
            // evaluateJavascript hands back a JSON-encoded string of our JSON string.
            val inner = JSONObject("{\"v\":$value}").getString("v")
            val res = JSONObject(inner)
            if (res.has("error")) return null
            val summary = res.optJSONObject("summary")
            val lines = mutableListOf<String>()
            summary?.optJSONArray("lines")?.let { arr ->
                for (i in 0 until arr.length()) lines.add(arr.optString(i))
            }
            val scam = res.optJSONObject("scam")?.optJSONObject("primary")?.optString("name")
            Verdict(
                label = res.optString("verdict", "clean"),
                confidence = res.optInt("confidence", 0),
                scamCategory = scam?.takeIf { it.isNotBlank() && it != "null" },
                reason = lines.firstOrNull() ?: res.optString("explanation", ""),
                summary = lines,
                raw = inner,
            )
        } catch (e: Exception) {
            null
        }
    }

    @SuppressLint("SetJavaScriptEnabled")
    private fun ensure(context: Context): WebView? {
        webView?.let { return it }
        return try {
            val loader = WebViewAssetLoader.Builder()
                .addPathHandler("/assets/", WebViewAssetLoader.AssetsPathHandler(context.applicationContext))
                .build()
            val wv = WebView(context.applicationContext)
            wv.settings.javaScriptEnabled = true
            wv.settings.allowFileAccess = false
            wv.settings.allowContentAccess = false
            wv.settings.blockNetworkLoads = true   // belt and braces: no network, ever
            wv.webViewClient = object : android.webkit.WebViewClient() {
                override fun shouldInterceptRequest(
                    view: WebView,
                    request: android.webkit.WebResourceRequest,
                ) = loader.shouldInterceptRequest(request.url)

                override fun onPageFinished(view: WebView, url: String) {
                    ready = true
                    while (waiting.isNotEmpty()) {
                        val (raw, cb) = waiting.removeFirst()
                        run(raw, cb)
                    }
                }
            }
            wv.loadUrl(PAGE)
            webView = wv
            wv
        } catch (e: Exception) {
            null
        }
    }

    /**
     * Notification and SMS text arrives without headers. Give the parser a
     * minimal message so header checks simply find nothing to judge, and the
     * body checks (scam wording, links) carry the verdict.
     */
    private fun wrap(text: String): String {
        val trimmed = text.trim().take(20000)
        return "From: (unknown sender)\nSubject: (message)\n\n$trimmed"
    }
}
