# P2P-IPFS RVP/PAP Operator Android App (v0.6)

Native Kotlin Android companion app wrapping the redacted v0.6 Operator Console (`assets/index.html`) with:
- **Offline Demo Mode** on first launch (Tier 1 / 2 / 3 discovery queue, provisional `RVP-P` / `RVP-Q` confidence badges, Task DAG / checkpoints, and HDEC 5-tier override simulator).
- **Live Node Mode** wired to the v0.6 `run_node.py` REST endpoints (`/health`, `/discovery`, `/tasks`, `/nodes`, `/audit`, `/ipfs/id`, `/ipfs/peers`, `/quarantine`, `POST /tasks/{task_id}/override`) with an **API token field** (`RVP_API_TOKEN`, required for LAN nodes) and an **IPFS / Peers tab** showing peer ID, connected libp2p peers, and quarantined unverified content.
- **Persistent Node URL** stored locally via Android `SharedPreferences`.
- **Hard Wall B compliance**: zero payment, donation, compute, or Root Kit telemetry influence; redacted public views only.

## Build the `.apk` (Zero Local Setup via GitHub Actions)

1. Push this directory to a GitHub repository (the included `.github/workflows/build-android-apk.yml` runs automatically on push or via **Actions → Run workflow**).
2. Download the compiled, debug-signed **`p2p-ipfs-rvp-pap-v0.6-debug.apk`** from the workflow run's **Artifacts** section.

## Build Locally with Android Studio / Gradle

1. Open this folder (`apps/android-app`) in **Android Studio** (JDK 17, Android SDK 34).
2. Wait for Gradle sync, then run **Build → Build Bundle(s) / APK(s) → Build APK(s)** (or run `gradle assembleDebug` if Gradle 8.7+ is installed).
3. The debug APK will be written to `app/build/outputs/apk/debug/app-debug.apk`.


## Security storage (v0.6)

- Every token (default + all profiles) and every pinned identity
  fingerprint is stored **only** in Keystore-backed
  EncryptedSharedPreferences (AES256-GCM). If Keystore init fails, the app
  refuses to persist secrets and shows "secure storage unavailable" —
  there is no plain-prefs fallback.
- `androidx.security:security-crypto:1.1.0-alpha06` is pinned: it is the
  latest published artifact satisfying the EncryptedSharedPreferences API
  used here; alpha status is a documented residual risk. Re-check for a
  stable release before wide distribution.
- Release builds minify with `proguard-rules.pro` (JS bridge kept).

## Instrumented test checklist (device verification pending)

Run on a real device/emulator before claiming Android verification:

1. Save token per profile; kill app; reopen — token restored per profile.
2. Switch profile — previous token cleared from memory/UI.
3. Connect to node; fingerprint pinned; restart node with new key —
   connection refused with MITM warning.
4. `run-as` / device file explorer: no token or pin in plain prefs,
   WebView localStorage, or logs.
5. Airplane-mode connect failure shows plain-language error, no crash.
