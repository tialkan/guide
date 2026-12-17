package tr.edu.aybu.guide.ui

import androidx.annotation.DrawableRes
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
import androidx.compose.foundation.layout.size
import androidx.compose.foundation.layout.statusBarsPadding
import androidx.compose.foundation.layout.width
import androidx.compose.foundation.text.KeyboardOptions
import androidx.compose.material3.AlertDialog
import androidx.compose.material3.Button
import androidx.compose.material3.HorizontalDivider
import androidx.compose.material3.Icon
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.OutlinedButton
import androidx.compose.material3.OutlinedTextField
import androidx.compose.material3.Text
import androidx.compose.material3.TextButton
import androidx.compose.runtime.Composable
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.graphics.Color
import androidx.compose.ui.res.painterResource
import androidx.compose.ui.semantics.contentDescription
import androidx.compose.ui.semantics.heading
import androidx.compose.ui.semantics.semantics
import androidx.compose.ui.text.font.FontWeight
import androidx.compose.ui.text.input.KeyboardType
import androidx.compose.ui.text.input.PasswordVisualTransformation
import androidx.compose.ui.text.style.TextOverflow
import androidx.compose.ui.unit.dp
import androidx.compose.ui.unit.sp
import tr.edu.aybu.guide.R
import tr.edu.aybu.guide.TrustPrompt
import tr.edu.aybu.guide.groupFingerprint
import uniffi.guide_mobile_core.Approval
import uniffi.guide_mobile_core.Trust

/** Kurulum arka planı (koyu doku) üzerindeki ikincil metin: perde ile birlikte AA kontrastın üstünde. */
val OnDarkMuted = Color(0xFFD5DDE7)

/** Üst şerit: gece zemini, çelik mavisi alt çizgi, Crimson Pro kurum adı (panel `.masthead`). */
@Composable
fun Masthead(subtitle: String, actions: @Composable () -> Unit = {}) {
    Column(Modifier.background(Brand.Night).statusBarsPadding()) {
        Row(
            Modifier.fillMaxWidth().height(56.dp).padding(horizontal = 16.dp),
            verticalAlignment = Alignment.CenterVertically,
        ) {
            Icon(painterResource(R.drawable.ic_logo), contentDescription = null, tint = Color.White, modifier = Modifier.size(28.dp))
            Spacer(Modifier.width(10.dp))
            Text("GUIDE", fontFamily = Crimson, fontSize = 21.sp, color = Color.White, fontWeight = FontWeight.Medium)
            Spacer(Modifier.width(10.dp))
            Box(Modifier.width(1.dp).height(18.dp).background(Color(0xFF333333)))
            Spacer(Modifier.width(10.dp))
            Text(subtitle, color = Brand.LineStrong, fontSize = 13.sp, maxLines = 1, overflow = TextOverflow.Ellipsis, modifier = Modifier.weight(1f))
            actions()
        }
        Box(Modifier.fillMaxWidth().height(3.dp).background(Brand.Steel))
    }
}

/** Sayfa başlığı: Oswald, büyük harf, altı ince çizgi. */
@Composable
fun PageHead(title: String, lead: String? = null, onDark: Boolean = false) {
    Column(Modifier.fillMaxWidth().padding(start = 16.dp, end = 16.dp, top = 18.dp, bottom = 8.dp)) {
        Text(
            title.uppercase(java.util.Locale.forLanguageTag("tr")),
            style = MaterialTheme.typography.headlineSmall,
            color = if (onDark) Color.White else MaterialTheme.colorScheme.primary,
            modifier = Modifier.semantics { heading() },
        )
        if (lead != null) Text(lead, style = MaterialTheme.typography.bodySmall, color = if (onDark) OnDarkMuted else MaterialTheme.colorScheme.onSurfaceVariant)
        Spacer(Modifier.height(8.dp))
        HorizontalDivider(color = if (onDark) Color.White.copy(alpha = 0.25f) else MaterialTheme.colorScheme.outlineVariant)
    }
}

@Composable
fun Section(title: String) {
    Text(
        title.uppercase(java.util.Locale.forLanguageTag("tr")),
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

enum class Tone { Ok, Warn, Err, Info }

@Composable
fun Badge(text: String, tone: Tone) {
    val t = LocalTones.current
    val (fg, bg) = when (tone) { Tone.Ok -> t.ok; Tone.Warn -> t.warn; Tone.Err -> t.err; Tone.Info -> t.info }
    Text(
        text.uppercase(java.util.Locale.forLanguageTag("tr")), color = fg, fontSize = 11.sp, letterSpacing = 0.8.sp,
        fontFamily = Oswald, fontWeight = FontWeight.Medium,
        modifier = Modifier.background(bg, MaterialTheme.shapes.small).border(1.dp, fg.copy(alpha = 0.25f), MaterialTheme.shapes.small)
            .padding(horizontal = 6.dp, vertical = 2.dp),
    )
}

@Composable
fun Callout(text: String, tone: Tone = Tone.Info) {
    val t = LocalTones.current
    val (fg, bg) = when (tone) { Tone.Ok -> t.ok; Tone.Warn -> t.warn; Tone.Err -> t.err; Tone.Info -> t.info }
    Row(Modifier.fillMaxWidth().background(bg, MaterialTheme.shapes.small).padding(12.dp)) {
        Box(Modifier.width(3.dp).height(18.dp).background(fg))
        Spacer(Modifier.width(10.dp))
        Text(text, color = fg, style = MaterialTheme.typography.bodyMedium)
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

@Composable
fun Field(
    value: String, onChange: (String) -> Unit, label: String, password: Boolean = false, singleLine: Boolean = true,
    keyboard: KeyboardType = KeyboardType.Text, modifier: Modifier = Modifier, minLines: Int = 1,
) = OutlinedTextField(
    value, onChange, label = { Text(label) }, singleLine = singleLine, minLines = minLines,
    visualTransformation = if (password) PasswordVisualTransformation() else androidx.compose.ui.text.input.VisualTransformation.None,
    keyboardOptions = KeyboardOptions(keyboardType = if (password) KeyboardType.Password else keyboard),
    modifier = modifier.fillMaxWidth(),
)

@Composable
fun Primary(text: String, enabled: Boolean = true, @DrawableRes icon: Int? = null, modifier: Modifier = Modifier, onClick: () -> Unit) =
    Button(onClick, enabled = enabled, shape = MaterialTheme.shapes.small, modifier = modifier) {
        if (icon != null) { Icon(painterResource(icon), null, Modifier.size(18.dp)); Spacer(Modifier.width(8.dp)) }
        Text(text)
    }

@Composable
fun Secondary(text: String, enabled: Boolean = true, @DrawableRes icon: Int? = null, modifier: Modifier = Modifier, onClick: () -> Unit) =
    OutlinedButton(onClick, enabled = enabled, shape = MaterialTheme.shapes.small, modifier = modifier) {
        if (icon != null) { Icon(painterResource(icon), null, Modifier.size(18.dp)); Spacer(Modifier.width(8.dp)) }
        Text(text)
    }

/** Parmak izi onayı: her cihaz için izi göster; "Onayla" yalnız gösterilen izleri onaylar. */
@Composable
fun TrustDialog(p: TrustPrompt, onDismiss: () -> Unit) {
    AlertDialog(
        onDismissRequest = onDismiss,
        icon = { Icon(painterResource(R.drawable.ic_fingerprint), null) },
        title = { Text("Parmak izini doğrulayın") },
        text = {
            Column(verticalArrangement = Arrangement.spacedBy(10.dp)) {
                Text("Aşağıdaki izi karşı tarafla başka bir kanaldan (yüz yüze, telefon) karşılaştırın. Eşleşmiyorsa onaylamayın.")
                p.pending.forEach { d ->
                    Row(verticalAlignment = Alignment.CenterVertically) {
                        Text("${d.contact.displayName} · ${d.contact.deviceName}", style = MaterialTheme.typography.titleSmall, modifier = Modifier.weight(1f))
                        TrustBadge(d.contact.trust)
                    }
                    if (d.contact.trust == Trust.CHANGED) Callout("Bu cihazın parmak izi daha önce onaylanandan farklı.", Tone.Err)
                    Fingerprint(d.contact.fingerprint)
                }
            }
        },
        confirmButton = {
            Button(onClick = {
                p.onApprove(p.pending.map { Approval(it.contact.deviceId, it.contact.fingerprint) })
                onDismiss()
            }) { Text("Eşleşiyor, onayla") }
        },
        dismissButton = { TextButton(onDismiss) { Text("Vazgeç") } },
    )
}

fun humanSize(b: Long): String = when {
    b >= 1L shl 30 -> "%.1f GB".format(b / (1L shl 30).toDouble())
    b >= 1L shl 20 -> "%.1f MB".format(b / (1L shl 20).toDouble())
    b >= 1L shl 10 -> "%.1f KB".format(b / 1024.0)
    else -> "$b B"
}
