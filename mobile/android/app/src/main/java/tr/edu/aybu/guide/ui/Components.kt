package tr.edu.aybu.guide.ui

import androidx.compose.foundation.background
import androidx.compose.foundation.border
import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Box
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.ColumnScope
import androidx.compose.foundation.layout.Row
import androidx.compose.foundation.layout.Spacer
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.height
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.layout.width
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.Text
import androidx.compose.material3.TextButton
import androidx.compose.runtime.Composable
import androidx.compose.ui.Modifier
import androidx.compose.ui.graphics.Color
import androidx.compose.ui.semantics.contentDescription
import androidx.compose.ui.semantics.heading
import androidx.compose.ui.semantics.semantics
import androidx.compose.ui.text.font.FontWeight
import androidx.compose.ui.unit.dp
import androidx.compose.ui.unit.sp
import tr.edu.aybu.guide.Tone
import tr.edu.aybu.guide.TR
import tr.edu.aybu.guide.groupFingerprint
import uniffi.guide_mobile_core.Trust

/** Kurulum arka planı (koyu doku) üzerindeki ikincil metin: perde ile birlikte AA kontrastın üstünde. */
val OnDarkMuted = Color(0xFFD5DDE7)

@Composable
fun Section(title: String) {
    Text(
        title.uppercase(TR),
        style = SectionLabel,
        color = MaterialTheme.colorScheme.onSurfaceVariant,
        modifier = Modifier.padding(start = 16.dp, end = 16.dp, top = 16.dp, bottom = 6.dp).semantics { heading() },
    )
}

/** Panel: beyaz yüzey, 1 px çizgi, 2 px köşe. */
@Composable
fun Panel(modifier: Modifier = Modifier, content: @Composable ColumnScope.() -> Unit) {
    Column(
        modifier.fillMaxWidth().padding(horizontal = 16.dp, vertical = 6.dp)
            .background(MaterialTheme.colorScheme.surface, MaterialTheme.shapes.small)
            .border(1.dp, MaterialTheme.colorScheme.outlineVariant, MaterialTheme.shapes.small)
            .padding(16.dp),
        verticalArrangement = Arrangement.spacedBy(10.dp),
        content = content,
    )
}

@Composable
fun Badge(text: String, tone: Tone) {
    val t = LocalTones.current
    val (fg, bg) = when (tone) { Tone.Ok -> t.ok; Tone.Warn -> t.warn; Tone.Err -> t.err; Tone.Info -> t.info }
    Text(
        text.uppercase(TR), color = fg, fontSize = 11.sp, letterSpacing = 0.8.sp,
        fontFamily = Oswald, fontWeight = FontWeight.Medium,
        modifier = Modifier.background(bg, MaterialTheme.shapes.small).border(1.dp, fg.copy(alpha = 0.25f), MaterialTheme.shapes.small)
            .padding(horizontal = 6.dp, vertical = 2.dp),
    )
}

@Composable
fun Callout(text: String, tone: Tone = Tone.Info, modifier: Modifier = Modifier, action: String? = null, onAction: () -> Unit = {}) {
    val t = LocalTones.current
    val (fg, bg) = when (tone) { Tone.Ok -> t.ok; Tone.Warn -> t.warn; Tone.Err -> t.err; Tone.Info -> t.info }
    Row(modifier.fillMaxWidth().background(bg, MaterialTheme.shapes.small).padding(12.dp)) {
        Box(Modifier.width(3.dp).height(18.dp).background(fg))
        Spacer(Modifier.width(10.dp))
        Column {
            Text(text, color = fg, style = MaterialTheme.typography.bodyMedium)
            if (action != null) TextButton(onAction) { Text(action, color = fg) }
        }
    }
}

@Composable
fun TrustBadge(trust: Trust) = when (trust) {
    Trust.KNOWN -> Badge("Onaylı", Tone.Ok)
    Trust.NEW -> Badge("Yeni cihaz", Tone.Warn)
    Trust.CHANGED -> Badge("Cihaz değişti", Tone.Err)
}

/** Parmak izi: eş aralıklı yazı, 4'erli öbek; TalkBack öbekleri tek tek okur. */
@Composable
fun Fingerprint(fp: String?, label: String = "Parmak izi") {
    val g = groupFingerprint(fp)
    Text(
        g, fontFamily = Mono, fontSize = 15.sp, letterSpacing = 0.5.sp, lineHeight = 22.sp,
        color = MaterialTheme.colorScheme.onSurface,
        modifier = Modifier.fillMaxWidth().background(MaterialTheme.colorScheme.surfaceVariant, MaterialTheme.shapes.small)
            .padding(12.dp).semantics { contentDescription = "$label: ${g.replace(" ", ", ")}" },
    )
}

/** Masaüstü ve iOS ile aynı: ondalık birim, Türkçe virgül. */
fun humanSize(b: Long): String {
    fun dec(unit: Double) = "%.1f".format(TR, b / unit)
    return when {
        b < 1_000 -> "$b bayt"
        b < 1_000_000 -> "${dec(1e3)} kB"
        b < 1_000_000_000 -> "${dec(1e6)} MB"
        else -> "${dec(1e9)} GB"
    }
}
