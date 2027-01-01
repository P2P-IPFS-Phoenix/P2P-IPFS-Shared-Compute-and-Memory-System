# RVP/PAP operator release rules (v0.5)
# WebView JS bridge methods are called by name from assets/index.html.
-keepclassmembers class dev.p2pipfs.rvppap.MainActivity$OperatorBridge {
    @android.webkit.JavascriptInterface <methods>;
}
-keep class androidx.security.crypto.** { *; }
