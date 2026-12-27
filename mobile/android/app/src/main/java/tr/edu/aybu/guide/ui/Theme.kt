package tr.edu.aybu.guide.ui

import androidx.compose.foundation.isSystemInDarkTheme
import androidx.compose.foundation.shape.RoundedCornerShape
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.Shapes
import androidx.compose.material3.Typography
import androidx.compose.material3.darkColorScheme
import androidx.compose.material3.lightColorScheme
import androidx.compose.runtime.Composable
import androidx.compose.runtime.Immutable
import androidx.compose.runtime.staticCompositionLocalOf
import androidx.compose.ui.graphics.Color
import androidx.compose.ui.text.TextStyle
import androidx.compose.ui.text.font.Font
import androidx.compose.ui.text.font.FontFamily
import androidx.compose.ui.text.font.FontVariation
import androidx.compose.ui.text.font.FontWeight
import androidx.compose.ui.unit.dp
import androidx.compose.ui.unit.sp
import tr.edu.aybu.guide.R

// Belirteçler: public/assets/guide.css ve crates/guide-desktop/src/theme.rs ile aynı.
object Brand {
    val Night = Color(0xFF0A0D12)
    val Ink = Color(0xFF0B1F37)
    val Ink2 = Color(0xFF15263B)
    val Steel = Color(0xFF355E93)
    val Text = Color(0xFF333333)
    val Muted = Color(0xFF666666)
    val Line = Color(0xFFE5E5E5)
    val LineStrong = Color(0xFFADADAD)
    val Surface = Color(0xFFFFFFFF)
    val Canvas = Color(0xFFF5F5F5)
    val Ok = Color(0xFF1E5E3A); val OkBg = Color(0xFFE8F2EC)
    val Warn = Color(0xFF7A4B00); val WarnBg = Color(0xFFFBF2DF)
    val Err = Color(0xFF8B1D1D); val ErrBg = Color(0xFFF8E9E9)
    val Info = Color(0xFF15263B); val InfoBg = Color(0xFFE8EEF6)
    /** Giden balon iki temada da koyudur (iOS gibi); metin beyaz, tikler açık renktir. */
    val Bubble = Ink
    val BubbleDark = Color(0xFF2C5588)
    /** Okundu (çift mavi tik), giden balonun üstünde. */
    val ReadTick = Color(0xFF8AD4FF)
}

@Immutable
data class Tones(
    val ok: Pair<Color, Color>, val warn: Pair<Color, Color>, val err: Pair<Color, Color>, val info: Pair<Color, Color>,
    val line: Color, val muted: Color, val bubble: Color,
)

private val LightTones = Tones(
    Brand.Ok to Brand.OkBg, Brand.Warn to Brand.WarnBg, Brand.Err to Brand.ErrBg, Brand.Info to Brand.InfoBg,
    Brand.Line, Brand.Muted, Brand.Bubble,
)
// Koyu kip: aynı tonların koyu zemin üzerinde okunur karşılıkları (masaüstünde koyu tema yok; buradan türetildi).
private val DarkTones = Tones(
    Color(0xFF8CC7A3) to Color(0xFF16291E), Color(0xFFE3B866) to Color(0xFF2E2310),
    Color(0xFFE59A9A) to Color(0xFF331616), Color(0xFFAFC4E0) to Color(0xFF17212E),
    Color(0xFF2A323C), Color(0xFF9AA3AD), Brand.BubbleDark,
)
val LocalTones = staticCompositionLocalOf { LightTones }

private val LightScheme = lightColorScheme(
    primary = Brand.Ink, onPrimary = Color.White,
    primaryContainer = Brand.InfoBg, onPrimaryContainer = Brand.Ink,
    secondary = Brand.Steel, onSecondary = Color.White,
    secondaryContainer = Brand.InfoBg, onSecondaryContainer = Brand.Ink2,
    tertiary = Brand.Steel,
    background = Brand.Canvas, onBackground = Brand.Text,
    surface = Brand.Surface, onSurface = Brand.Text,
    surfaceVariant = Brand.Canvas, onSurfaceVariant = Brand.Muted,
    surfaceContainer = Brand.Surface, surfaceContainerLow = Brand.Surface, surfaceContainerHigh = Brand.Surface,
    surfaceContainerHighest = Brand.Canvas,
    outline = Brand.LineStrong, outlineVariant = Brand.Line,
    error = Brand.Err, onError = Color.White, errorContainer = Brand.ErrBg, onErrorContainer = Brand.Err,
)
private val DarkScheme = darkColorScheme(
    primary = Color(0xFFAFC4E0), onPrimary = Brand.Ink,
    primaryContainer = Brand.Ink2, onPrimaryContainer = Color(0xFFDCE6F2),
    secondary = Color(0xFF8FB0D9), onSecondary = Brand.Ink,
    secondaryContainer = Brand.Ink2, onSecondaryContainer = Color(0xFFDCE6F2),
    tertiary = Color(0xFF8FB0D9),
    background = Color(0xFF0E1319), onBackground = Color(0xFFE3E6EA),
    surface = Color(0xFF141A21), onSurface = Color(0xFFE3E6EA),
    surfaceVariant = Color(0xFF1B222B), onSurfaceVariant = Color(0xFF9AA3AD),
    surfaceContainer = Color(0xFF141A21), surfaceContainerLow = Color(0xFF141A21), surfaceContainerHigh = Color(0xFF1B222B),
    surfaceContainerHighest = Color(0xFF1B222B),
    outline = Color(0xFF4A5561), outlineVariant = Color(0xFF2A323C),
    error = Color(0xFFE59A9A), onError = Color(0xFF331616), errorContainer = Color(0xFF331616), onErrorContainer = Color(0xFFE59A9A),
)

@OptIn(androidx.compose.ui.text.ExperimentalTextApi::class)
val Oswald = FontFamily(
    Font(R.font.oswald, FontWeight.Normal, variationSettings = FontVariation.Settings(FontVariation.weight(400))),
    Font(R.font.oswald, FontWeight.Medium, variationSettings = FontVariation.Settings(FontVariation.weight(500))),
    Font(R.font.oswald, FontWeight.SemiBold, variationSettings = FontVariation.Settings(FontVariation.weight(600))),
)
val Lato = FontFamily(Font(R.font.lato_regular, FontWeight.Normal), Font(R.font.lato_bold, FontWeight.Bold))
@OptIn(androidx.compose.ui.text.ExperimentalTextApi::class)
val Crimson = FontFamily(
    Font(R.font.crimson_pro, FontWeight.Medium, variationSettings = FontVariation.Settings(FontVariation.weight(500))),
)
val Mono = FontFamily.Monospace

private val base = Typography()
private val GuideType = Typography(
    displaySmall = base.displaySmall.copy(fontFamily = Oswald, fontWeight = FontWeight.Normal),
    headlineMedium = base.headlineMedium.copy(fontFamily = Oswald, fontWeight = FontWeight.Normal, letterSpacing = 0.5.sp),
    headlineSmall = base.headlineSmall.copy(fontFamily = Oswald, fontWeight = FontWeight.Normal, fontSize = 22.sp, letterSpacing = 0.5.sp),
    titleLarge = base.titleLarge.copy(fontFamily = Oswald, fontWeight = FontWeight.Medium, fontSize = 20.sp, letterSpacing = 0.6.sp),
    titleMedium = base.titleMedium.copy(fontFamily = Oswald, fontWeight = FontWeight.Medium, fontSize = 16.sp, letterSpacing = 0.8.sp),
    titleSmall = base.titleSmall.copy(fontFamily = Lato, fontWeight = FontWeight.Bold),
    bodyLarge = base.bodyLarge.copy(fontFamily = Lato),
    bodyMedium = base.bodyMedium.copy(fontFamily = Lato),
    bodySmall = base.bodySmall.copy(fontFamily = Lato),
    labelLarge = base.labelLarge.copy(fontFamily = Lato, fontWeight = FontWeight.Bold, letterSpacing = 0.3.sp),
    labelMedium = base.labelMedium.copy(fontFamily = Oswald, fontWeight = FontWeight.Medium, letterSpacing = 1.2.sp),
    labelSmall = base.labelSmall.copy(fontFamily = Lato),
)
val SectionLabel = TextStyle(fontFamily = Oswald, fontWeight = FontWeight.SemiBold, fontSize = 12.sp, letterSpacing = 1.8.sp)

private val GuideShapes = Shapes(
    extraSmall = RoundedCornerShape(2.dp), small = RoundedCornerShape(2.dp), medium = RoundedCornerShape(2.dp),
    large = RoundedCornerShape(4.dp), extraLarge = RoundedCornerShape(4.dp),
)

@Composable
fun GuideTheme(dark: Boolean = isSystemInDarkTheme(), content: @Composable () -> Unit) {
    androidx.compose.runtime.CompositionLocalProvider(LocalTones provides if (dark) DarkTones else LightTones) {
        MaterialTheme(colorScheme = if (dark) DarkScheme else LightScheme, typography = GuideType, shapes = GuideShapes, content = content)
    }
}
