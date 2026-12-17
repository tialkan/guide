# UniFFI bağlayıcıları JNA ile yansıma kullanır (minify açılırsa gerekli).
-keep class com.sun.jna.** { *; }
-keep class * implements com.sun.jna.** { *; }
-keep class uniffi.** { *; }
-dontwarn java.awt.**
