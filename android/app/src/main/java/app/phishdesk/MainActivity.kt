package app.phishdesk

import android.Manifest
import android.content.Intent
import android.content.pm.PackageManager
import android.os.Build
import android.os.Bundle
import android.provider.Settings
import android.widget.Button
import android.widget.EditText
import android.widget.TextView
import android.widget.Toast
import androidx.appcompat.app.AppCompatActivity
import androidx.core.content.ContextCompat

/**
 * Onboarding, the paste box, and the share target. Every permission is
 * optional: with none granted the app still checks whatever you paste or share.
 */
class MainActivity : AppCompatActivity() {

    private lateinit var status: TextView
    private lateinit var input: EditText

    override fun onCreate(savedInstanceState: Bundle?) {
        super.onCreate(savedInstanceState)
        setContentView(R.layout.activity_main)
        status = findViewById(R.id.status)
        input = findViewById(R.id.input)

        findViewById<Button>(R.id.btnListener).setOnClickListener {
            startActivity(Intent(Settings.ACTION_NOTIFICATION_LISTENER_SETTINGS))
        }
        findViewById<Button>(R.id.btnSms).setOnClickListener { requestSms() }
        findViewById<Button>(R.id.btnNotifications).setOnClickListener { requestNotifications() }
        findViewById<Button>(R.id.btnCheck).setOnClickListener { checkInput() }

        handleShare(intent)
    }

    override fun onNewIntent(intent: Intent) {
        super.onNewIntent(intent)
        handleShare(intent)
    }

    override fun onResume() {
        super.onResume()
        status.text = buildString {
            append(getString(R.string.status_listener, if (hasNotificationAccess()) "granted" else "not granted"))
            append("\n")
            append(getString(R.string.status_sms, if (hasSms()) "granted" else "not granted"))
            append("\n")
            append(getString(R.string.status_network))
        }
    }

    private fun handleShare(intent: Intent?) {
        if (intent?.action != Intent.ACTION_SEND) return
        val text = intent.getStringExtra(Intent.EXTRA_TEXT) ?: return
        input.setText(text)
        analyze(text, "shared")
    }

    private fun checkInput() {
        val text = input.text.toString().trim()
        if (text.isEmpty()) { Toast.makeText(this, R.string.paste_first, Toast.LENGTH_SHORT).show(); return }
        analyze(text, "typed")
    }

    private fun analyze(text: String, source: String) {
        Toast.makeText(this, R.string.checking, Toast.LENGTH_SHORT).show()
        CoreEngine.analyze(this, text) { verdict ->
            runOnUiThread {
                if (verdict == null) {
                    Toast.makeText(this, R.string.check_failed, Toast.LENGTH_LONG).show()
                } else {
                    startActivity(Intent(this, ReportActivity::class.java).apply {
                        putExtra(ReportActivity.EXTRA_REPORT, verdict.raw)
                        putExtra(ReportActivity.EXTRA_SOURCE, source)
                    })
                }
            }
        }
    }

    private fun hasNotificationAccess(): Boolean {
        val enabled = Settings.Secure.getString(contentResolver, "enabled_notification_listeners") ?: return false
        return enabled.contains(packageName)
    }

    private fun hasSms(): Boolean =
        ContextCompat.checkSelfPermission(this, Manifest.permission.RECEIVE_SMS) == PackageManager.PERMISSION_GRANTED

    private fun requestSms() {
        if (hasSms()) { Toast.makeText(this, R.string.already_granted, Toast.LENGTH_SHORT).show(); return }
        requestPermissions(arrayOf(Manifest.permission.RECEIVE_SMS), 1)
    }

    private fun requestNotifications() {
        if (Build.VERSION.SDK_INT < Build.VERSION_CODES.TIRAMISU) return
        if (ContextCompat.checkSelfPermission(this, Manifest.permission.POST_NOTIFICATIONS) ==
            PackageManager.PERMISSION_GRANTED
        ) {
            Toast.makeText(this, R.string.already_granted, Toast.LENGTH_SHORT).show()
            return
        }
        requestPermissions(arrayOf(Manifest.permission.POST_NOTIFICATIONS), 2)
    }
}
