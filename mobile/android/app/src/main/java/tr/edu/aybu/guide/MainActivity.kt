package tr.edu.aybu.guide

import android.os.Build
import android.os.Bundle
import androidx.activity.ComponentActivity
import androidx.activity.compose.setContent
import androidx.activity.enableEdgeToEdge
import tr.edu.aybu.guide.ui.GuideRoot
import tr.edu.aybu.guide.ui.GuideTheme

class MainActivity : ComponentActivity() {
    override fun onCreate(savedInstanceState: Bundle?) {
        super.onCreate(savedInstanceState)
        enableEdgeToEdge()
        // Son uygulamalar listesinde mesajların küçük resmi görünmez.
        if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.TIRAMISU) setRecentsScreenshotEnabled(false)
        val state = (application as GuideApplication).state
        setContent {
            GuideTheme {
                // Kurulum (koyu doku) ve koyu temada açık renkli durum çubuğu simgeleri.
                val dark = androidx.compose.foundation.isSystemInDarkTheme() || !state.inside
                val view = androidx.compose.ui.platform.LocalView.current
                androidx.compose.runtime.SideEffect {
                    androidx.core.view.WindowCompat.getInsetsController(window, view).apply {
                        isAppearanceLightStatusBars = !dark
                        isAppearanceLightNavigationBars = !dark
                    }
                }
                GuideRoot(state)
            }
        }
    }

    override fun onResume() {
        super.onResume()
        // Açılışta ve ön plana dönüşte oturumu sürdür (gerçek zamanlı bağlantı kopmuşsa yeniden başlatır).
        val s = (application as GuideApplication).state
        s.foreground = true
        s.start()
        s.markRead()
    }

    override fun onPause() {
        super.onPause()
        (application as GuideApplication).state.foreground = false
    }
}
