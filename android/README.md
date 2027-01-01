# PhishDesk for Android

A sideloaded Android app that checks messages **on the phone**. It reads the
notifications you allow it to read, and incoming SMS if you grant that, runs the
same analysis engine the web app uses, and raises its own notification when a
message matches a scam pattern. Tapping the alert opens the full report.

## What it can and cannot do

- It **cannot** send anything anywhere. The manifest declares no `INTERNET`
  permission, and the WebView that runs the engine has network loads blocked. A
  scan is a local function call.
- It reads only the apps you enable in Android's notification-access screen, and
  only the notification text. Nothing is stored.
- It does not read other apps' message databases, does not use accessibility
  services, and does not run in the background to collect anything.
- Without any permission it still works: paste a message, or share one to
  PhishDesk from WhatsApp or any other app.

## One engine, two hosts

The rules live in `core/` at the repo root. The web app imports those modules
directly; the Android build bundles the same files into `assets/core.js` with
esbuild and runs them in a headless WebView. There is no Kotlin copy of the
rules, so the phone and the browser cannot drift apart. The CI job scores the
bundled engine against the same corpus before it builds the APK.

## Build it

You need Java 17 and the Android SDK (Android Studio installs both).

```bash
npm run build:core                  # bundles core/ into the app's assets
cd android && ./gradlew assembleRelease
```

The APK lands in `android/app/build/outputs/apk/release/`. Without a keystore
the release build is signed with the debug key, which is fine for sideloading
your own phone; anyone distributing it should sign with their own keystore.

### Signing with your own key

```bash
keytool -genkeypair -v -keystore phishdesk.jks -alias phishdesk \
  -keyalg RSA -keysize 2048 -validity 10000
```

Then either export `PHISHDESK_KEYSTORE`, `PHISHDESK_KEYSTORE_PASSWORD`,
`PHISHDESK_KEY_ALIAS` and `PHISHDESK_KEY_PASSWORD` before building, or add the
same values as repository secrets (`PHISHDESK_KEYSTORE_BASE64` plus the three
passwords) so the GitHub workflow signs the APK it publishes.

### Building without a local SDK

`.github/workflows/android.yml` builds the APK on GitHub Actions and attaches it
to a release when you push a tag like `v1.0.0`. It needs Actions to be able to
run on the account.

## Install it

1. Download `phishdesk-<sha>.apk` from the release or the workflow artifact.
2. Open it on the phone. Android will warn that the app is from an unknown
   source, because it is not from the Play Store. Allow your browser or file
   manager to install unknown apps for this one install, then confirm.
3. Open PhishDesk and grant what you want it to have. Notification access is the
   one that makes it check messages by itself; SMS is separate and optional.
4. To test it: send yourself a message containing something like "Your KYC is
   expiring, scan this QR to receive your refund" and watch for the alert.

## Why not the Play Store

Notification access and SMS permissions are heavily restricted on Play for
anything that is not the default SMS app, so this ships as a sideloaded APK. The
trade is a manual install step and an "unknown sources" warning.
