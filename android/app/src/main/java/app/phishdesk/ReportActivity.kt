package app.phishdesk

import android.os.Bundle
import android.widget.TextView
import androidx.appcompat.app.AppCompatActivity
import org.json.JSONObject

/** The full report behind an alert: verdict, category, reasons, next step. */
class ReportActivity : AppCompatActivity() {

    companion object {
        const val EXTRA_REPORT = "report"
        const val EXTRA_SOURCE = "source"
    }

    override fun onCreate(savedInstanceState: Bundle?) {
        super.onCreate(savedInstanceState)
        setContentView(R.layout.activity_report)
        val raw = intent.getStringExtra(EXTRA_REPORT)
        val source = intent.getStringExtra(EXTRA_SOURCE) ?: "message"
        val out = findViewById<TextView>(R.id.report)

        if (raw.isNullOrBlank()) { out.text = getString(R.string.no_report); return }

        out.text = try {
            val res = JSONObject(raw)
            val lines = mutableListOf<String>()
            val verdict = res.optString("verdict", "clean")
            val conf = res.optInt("confidence", 0)
            val scam = res.optJSONObject("scam")?.optJSONObject("primary")
            lines.add(getString(R.string.report_source, source))
            lines.add("")
            lines.add(getString(R.string.report_verdict, verdict, conf))
            if (scam != null && scam.optString("name").isNotBlank()) {
                lines.add(getString(R.string.report_category, scam.optString("name")))
            }
            lines.add("")
            res.optJSONObject("summary")?.optJSONArray("lines")?.let { arr ->
                for (i in 0 until arr.length()) lines.add("• " + arr.optString(i))
            }
            lines.add("")
            val findings = res.optJSONArray("findings")
            if (findings != null) {
                lines.add(getString(R.string.report_signals))
                for (i in 0 until minOf(findings.length(), 8)) {
                    val f = findings.optJSONObject(i) ?: continue
                    if (f.optInt("weight", 0) <= 0) continue
                    lines.add("• " + f.optString("title").ifBlank { f.optString("id") } +
                        "  (+" + f.optInt("weight", 0) + ")")
                }
            }
            lines.add("")
            lines.add(getString(R.string.report_local))
            lines.joinToString("\n")
        } catch (e: Exception) {
            getString(R.string.no_report)
        }
    }
}
