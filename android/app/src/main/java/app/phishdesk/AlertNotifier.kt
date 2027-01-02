package app.phishdesk

import android.app.Notification
import android.app.NotificationChannel
import android.app.NotificationManager
import android.app.PendingIntent
import android.content.Context
import android.content.Intent
import android.os.Build

/** Raises PhishDesk's own alert when something suspicious is seen. */
object AlertNotifier {

    const val CHANNEL = "phishdesk_alerts"

    fun ensureChannel(context: Context) {
        if (Build.VERSION.SDK_INT < Build.VERSION_CODES.O) return
        val mgr = context.getSystemService(NotificationManager::class.java)
        if (mgr.getNotificationChannel(CHANNEL) != null) return
        val ch = NotificationChannel(
            CHANNEL,
            context.getString(app.phishdesk.R.string.channel_name),
            NotificationManager.IMPORTANCE_HIGH,
        )
        ch.description = context.getString(app.phishdesk.R.string.channel_desc)
        mgr.createNotificationChannel(ch)
    }

    fun alert(context: Context, verdict: CoreEngine.Verdict, source: String) {
        ensureChannel(context)
        val title = when {
            verdict.scamCategory != null -> "Looks like a scam: ${verdict.scamCategory}"
            verdict.label == "phishing" -> "Looks like phishing (${verdict.confidence}%)"
            else -> "This looks suspicious (${verdict.confidence}%)"
        }
        val body = verdict.reason.ifBlank { "Open PhishDesk for the full report." }

        val intent = Intent(context, ReportActivity::class.java).apply {
            putExtra(ReportActivity.EXTRA_REPORT, verdict.raw)
            putExtra(ReportActivity.EXTRA_SOURCE, source)
            addFlags(Intent.FLAG_ACTIVITY_NEW_TASK)
        }
        // One id per message, so a second scam does not replace the first alert or
        // open the first one's report.
        val id = verdict.raw.hashCode()
        val flags = PendingIntent.FLAG_UPDATE_CURRENT or PendingIntent.FLAG_IMMUTABLE
        val pending = PendingIntent.getActivity(context, id, intent, flags)

        val builder = if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.O) {
            Notification.Builder(context, CHANNEL)
        } else {
            @Suppress("DEPRECATION")
            Notification.Builder(context)
        }
        val notif = builder
            .setContentTitle(title)
            .setContentText(body)
            .setStyle(Notification.BigTextStyle().bigText(body))
            .setSmallIcon(R.drawable.ic_notify)
            .setColor(context.getColor(R.color.brand_violet))
            .setAutoCancel(true)
            .setContentIntent(pending)
            .build()

        context.getSystemService(NotificationManager::class.java)
            .notify(id, notif)
    }
}
