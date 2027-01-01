package app.phishdesk

import android.content.BroadcastReceiver
import android.content.Context
import android.content.Intent
import android.provider.Telephony

/** Checks incoming SMS on the device, in the same engine as everything else. */
class SmsReceiver : BroadcastReceiver() {

    override fun onReceive(context: Context, intent: Intent) {
        if (intent.action != Telephony.Sms.Intents.SMS_RECEIVED_ACTION) return
        val messages = try {
            Telephony.Sms.Intents.getMessagesFromIntent(intent)
        } catch (e: Exception) {
            return
        }
        val body = messages?.joinToString("\n") { it.messageBody.orEmpty() }.orEmpty()
        if (body.length < 10) return

        CoreEngine.analyze(context, body) { verdict ->
            if (verdict != null && verdict.label != "clean" && verdict.confidence >= 40) {
                AlertNotifier.alert(context, verdict, "SMS")
            }
        }
    }
}
