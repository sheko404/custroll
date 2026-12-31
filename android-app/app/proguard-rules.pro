# Keep all Custroll Android manifest components and entry points
-keep public class com.aibridge.android.CustrollApplication { *; }
-keep public class com.aibridge.android.MainActivity { *; }
-keep public class com.aibridge.android.IncomingCallActivity { *; }
-keep public class com.aibridge.android.TwoFactorApprovalActivity { *; }
-keep public class com.aibridge.android.SettingsActivity { *; }
-keep public class com.aibridge.android.BridgeAccessibilityService { *; }
-keep public class com.aibridge.android.BridgeForegroundService { *; }
-keep public class com.aibridge.android.BridgeNotificationListenerService { *; }
-keep public class com.aibridge.android.BridgeRestartReceiver { *; }

# Keep reflection target used by XiaomiKeepAliveHelper
-dontwarn android.os.SystemProperties

# OkHttp / Okio optional platform dependencies
-dontwarn okhttp3.**
-dontwarn okio.**
-dontwarn javax.annotation.**
-dontwarn org.conscrypt.**
-dontwarn org.bouncycastle.**
-dontwarn org.openjsse.**
-dontwarn org.codehaus.mojo.animal_sniffer.**

# Strip verbose debug logs & keep line numbers minimal while preserving crash readability
-renamesourcefileattribute SourceFile
-keepattributes SourceFile,LineNumberTable
