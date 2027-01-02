package app.phishdesk

import android.app.Notification
import android.content.Context
import android.service.notification.NotificationListenerService
import android.service.notification.StatusBarNotification

/**
 * Reads notifications from the apps the user enables and checks them on the
 * device. Nothing is stored and nothing leaves the phone: the app has no
 * INTERNET permission, so it cannot send anything anywhere.
 */
class PhishDeskNotificationListener : NotificationListenerService() {

    companion object {
        // Messaging apps whose notifications are worth checking. Anything not in
        // this list is ignored.
        private val WATCHED = setOf(
            "com.whatsapp",
            "com.whatsapp.w4b",
            "com.google.android.apps.messaging",
            "com.android.mms",
            "com.samsung.android.messaging",
            "com.google.android.gm",
            "com.microsoft.office.outlook",
            "org.telegram.messenger",
            "com.instagram.android",
            "com.linkedin.android",
        )
    }

    override fun onNotificationPosted(sbn: StatusBarNotification?) {
        val n = sbn ?: return
        if (sbn.packageName !in WATCHED) return
        val text = extractText(n.notification) ?: return
        if (text.length < 20) return

        CoreEngine.analyze(applicationContext, text) { verdict ->
            if (verdict != null && verdict.label != "clean" && verdict.confidence >= 40) {
                AlertNotifier.alert(applicationContext, verdict, labelFor(sbn.packageName))
            }
        }
    }

    private fun extractText(n: Notification): String? {
        val extras = n.extras ?: return null
        val title = extras.getCharSequence(Notification.EXTRA_TITLE)?.toString().orEmpty()
        val big = extras.getCharSequence(Notification.EXTRA_BIG_TEXT)?.toString().orEmpty()
        val body = extras.getCharSequence(Notification.EXTRA_TEXT)?.toString().orEmpty()
        val lines = extras.getCharSequenceArray(Notification.EXTRA_TEXT_LINES)
            ?.joinToString(" ") { it.toString() }
            .orEmpty()
        val combined = listOf(title, big.ifBlank { body }, lines)
            .filter { it.isNotBlank() }
            .joinToString("\n")
        return combined.ifBlank { null }
    }

    private fun labelFor(pkg: String): String = when (pkg) {
        "com.whatsapp", "com.whatsapp.w4b" -> "WhatsApp"
        "com.google.android.apps.messaging", "com.android.mms", "com.samsung.android.messaging" -> "SMS"
        "com.google.android.gm" -> "Gmail"
        "com.microsoft.office.outlook" -> "Outlook"
        "org.telegram.messenger" -> "Telegram"
        else -> pkg
    }
}
