package tr.edu.aybu.guide.ui

import android.os.Build
import androidx.activity.compose.BackHandler
import androidx.activity.compose.rememberLauncherForActivityResult
import androidx.activity.result.contract.ActivityResultContracts
import androidx.compose.animation.AnimatedContent
import androidx.compose.animation.core.RepeatMode
import androidx.compose.animation.core.animateFloat
import androidx.compose.animation.core.infiniteRepeatable
import androidx.compose.animation.core.rememberInfiniteTransition
import androidx.compose.animation.core.tween
import androidx.compose.animation.fadeIn
import androidx.compose.animation.fadeOut
import androidx.compose.animation.slideInHorizontally
import androidx.compose.animation.togetherWith
import androidx.compose.foundation.Image
import androidx.compose.foundation.background
import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Box
import androidx.compose.foundation.layout.BoxScope
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.ColumnScope
import androidx.compose.foundation.layout.Row
import androidx.compose.foundation.layout.Spacer
import androidx.compose.foundation.layout.fillMaxSize
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.height
import androidx.compose.foundation.layout.imePadding
import androidx.compose.foundation.layout.navigationBarsPadding
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.layout.size
import androidx.compose.foundation.layout.statusBarsPadding
import androidx.compose.foundation.layout.width
import androidx.compose.foundation.rememberScrollState
import androidx.compose.foundation.shape.CircleShape
import androidx.compose.foundation.shape.RoundedCornerShape
import androidx.compose.foundation.text.KeyboardActions
import androidx.compose.foundation.text.KeyboardOptions
import androidx.compose.foundation.verticalScroll
import androidx.compose.material3.Button
import androidx.compose.material3.ButtonDefaults
import androidx.compose.material3.CircularProgressIndicator
import androidx.compose.material3.Icon
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.OutlinedTextField
import androidx.compose.material3.OutlinedTextFieldDefaults
import androidx.compose.material3.Text
import androidx.compose.material3.TextButton
import androidx.compose.runtime.Composable
import androidx.compose.runtime.LaunchedEffect
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableIntStateOf
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.remember
import androidx.compose.runtime.rememberCoroutineScope
import androidx.compose.runtime.saveable.rememberSaveable
import androidx.compose.runtime.setValue
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.draw.alpha
import androidx.compose.ui.draw.scale
import androidx.compose.ui.graphics.Color
import androidx.compose.ui.layout.ContentScale
import androidx.compose.ui.platform.LocalContext
import androidx.compose.ui.platform.testTag
import androidx.compose.ui.res.painterResource
import androidx.compose.ui.semantics.LiveRegionMode
import androidx.compose.ui.semantics.contentDescription
import androidx.compose.ui.semantics.heading
import androidx.compose.ui.semantics.liveRegion
import androidx.compose.ui.semantics.semantics
import androidx.compose.ui.text.font.FontWeight
import androidx.compose.ui.text.input.ImeAction
import androidx.compose.ui.text.input.KeyboardType
import androidx.compose.ui.text.input.PasswordVisualTransformation
import androidx.compose.ui.text.input.VisualTransformation
import androidx.compose.ui.unit.dp
import androidx.compose.ui.unit.sp
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.launch
import kotlinx.coroutines.withContext
import tr.edu.aybu.guide.AppState
import tr.edu.aybu.guide.R
import uniffi.guide_mobile_core.EnrollmentPoll
import uniffi.guide_mobile_core.SetupStep

private const val DOTS = 7

/** Koyu doku yalnız ilk açılış ve kurulumda (mobile/assets/KAYNAK.md); üstünde gece rengi perde → beyaz metin AA. */
@Composable
fun SetupBackdrop(content: @Composable BoxScope.() -> Unit) {
    Box(Modifier.fillMaxSize().background(Brand.Night)) {
        Image(painterResource(R.drawable.setup_background), null, contentScale = ContentScale.Crop, modifier = Modifier.fillMaxSize())
        Box(Modifier.fillMaxSize().background(Brand.Night.copy(alpha = 0.45f)))
        content()
    }
}

/** Tek ekranda tek soru; altta ilerleme noktaları ve büyük birincil buton. */
@Composable
fun SetupWizard(s: AppState) {
    val step = s.status?.step ?: SetupStep.INSTITUTION
    var page by rememberSaveable(step) { mutableIntStateOf(0) }
    if (page > 0) BackHandler { page-- }
    val dot = when (step) {
        SetupStep.INSTITUTION -> page
        SetupStep.ENROLL -> 2 + page
        SetupStep.AWAITING -> 5
        SetupStep.LOGIN -> 6
    }
    SetupBackdrop {
        Column(Modifier.fillMaxSize().statusBarsPadding().navigationBarsPadding().imePadding().testTag("setup")) {
            Row(Modifier.fillMaxWidth().padding(horizontal = 24.dp, vertical = 16.dp), verticalAlignment = Alignment.CenterVertically) {
                Icon(painterResource(R.drawable.ic_logo), null, tint = Color.White, modifier = Modifier.size(28.dp))
                Spacer(Modifier.width(10.dp))
                Text("GUIDE", fontFamily = Crimson, fontSize = 22.sp, color = Color.White, fontWeight = FontWeight.Medium)
                Spacer(Modifier.weight(1f))
                if (s.busy) CircularProgressIndicator(Modifier.size(20.dp), color = Color.White, strokeWidth = 2.dp)
            }
            AnimatedContent(
                step to page, modifier = Modifier.weight(1f),
                transitionSpec = { (slideInHorizontally { it / 6 } + fadeIn()) togetherWith fadeOut() }, label = "setup",
            ) { (st, pg) ->
                Column(Modifier.fillMaxSize().verticalScroll(rememberScrollState()).padding(horizontal = 24.dp)) {
                    when (st) {
                        SetupStep.INSTITUTION -> Institution(s, pg) { page = 1 }
                        SetupStep.ENROLL -> Enroll(s, pg, next = { page++ }, back = { if (page > 0) page-- else s.backToInstitution() })
                        SetupStep.AWAITING -> Awaiting(s)
                        SetupStep.LOGIN -> Login(s)
                    }
                }
            }
            Dots(dot)
        }
    }
}

@Composable
private fun Dots(current: Int) {
    Row(
        Modifier.fillMaxWidth().padding(vertical = 18.dp).semantics(mergeDescendants = true) { contentDescription = "Adım ${current + 1} / $DOTS" },
        horizontalArrangement = Arrangement.Center,
    ) {
        repeat(DOTS) { i ->
            Box(
                Modifier.padding(horizontal = 4.dp).size(width = if (i == current) 22.dp else 8.dp, height = 8.dp)
                    .background(if (i <= current) Color.White else Color.White.copy(alpha = 0.3f), CircleShape),
            )
        }
    }
}

@Composable
private fun Question(title: String, body: String) {
    Spacer(Modifier.height(32.dp))
    Text(title, color = Color.White, fontFamily = Oswald, fontSize = 30.sp, lineHeight = 36.sp, modifier = Modifier.semantics { heading() })
    Spacer(Modifier.height(10.dp))
    Text(body, color = OnDarkMuted, style = MaterialTheme.typography.bodyLarge)
    Spacer(Modifier.height(28.dp))
}

@Composable
private fun DarkField(
    value: String, onChange: (String) -> Unit, label: String, tag: String,
    password: Boolean = false, keyboard: KeyboardType = KeyboardType.Text, onDone: () -> Unit = {},
) = OutlinedTextField(
    value, onChange, label = { Text(label) }, singleLine = true,
    visualTransformation = if (password) PasswordVisualTransformation() else VisualTransformation.None,
    keyboardOptions = KeyboardOptions(keyboardType = if (password) KeyboardType.Password else keyboard, imeAction = ImeAction.Done),
    keyboardActions = KeyboardActions(onDone = { onDone() }),
    textStyle = MaterialTheme.typography.titleMedium.copy(fontFamily = Lato, color = Color.White, fontSize = 20.sp, letterSpacing = 0.sp),
    colors = OutlinedTextFieldDefaults.colors(
        focusedBorderColor = Color.White, unfocusedBorderColor = Color.White.copy(alpha = 0.6f),
        focusedLabelColor = Color.White, unfocusedLabelColor = OnDarkMuted, cursorColor = Color.White,
        focusedContainerColor = Color.White.copy(alpha = 0.06f), unfocusedContainerColor = Color.White.copy(alpha = 0.06f),
    ),
    shape = RoundedCornerShape(12.dp),
    modifier = Modifier.fillMaxWidth().testTag(tag),
)

@Composable
private fun BigButton(text: String, enabled: Boolean, tag: String = "", onClick: () -> Unit) {
    Spacer(Modifier.height(24.dp))
    Button(
        onClick, enabled = enabled, shape = RoundedCornerShape(14.dp),
        colors = ButtonDefaults.buttonColors(
            containerColor = Color.White, contentColor = Brand.Ink,
            disabledContainerColor = Color.White.copy(alpha = 0.25f), disabledContentColor = Color.White.copy(alpha = 0.7f),
        ),
        modifier = Modifier.fillMaxWidth().height(56.dp).testTag(tag),
    ) { Text(text, fontSize = 17.sp, fontWeight = FontWeight.Bold) }
}

@Composable
private fun Ghost(text: String, onClick: () -> Unit) =
    TextButton(onClick, Modifier.fillMaxWidth().height(48.dp)) { Text(text, color = Color.White) }

@Composable
private fun ColumnScope.Institution(s: AppState, page: Int, next: () -> Unit) {
    val ctx = LocalContext.current
    val scope = rememberCoroutineScope()
    var url by rememberSaveable { mutableStateOf(s.status?.edgeUrl ?: "https://") }
    var pem by rememberSaveable { mutableStateOf("") }
    val pick = rememberLauncherForActivityResult(ActivityResultContracts.OpenDocument()) { uri ->
        if (uri != null) scope.launch {
            pem = try {
                withContext(Dispatchers.IO) { ctx.contentResolver.openInputStream(uri)!!.use { it.readBytes() }.toString(Charsets.UTF_8) }
            } catch (_: Exception) { s.notice = "Dosya okunamadı."; "" }
        }
    }
    val okUrl = url.startsWith("https://") && url.length > 10
    if (page == 0) {
        Question("Kurumunuzun adresi", "Bilgi işlem biriminizin verdiği GUIDE sunucu adresini yazın.")
        DarkField(url, { url = it.trim() }, "Sunucu adresi", "edgeUrl", keyboard = KeyboardType.Uri, onDone = { if (okUrl) next() })
        BigButton("Devam", okUrl, "next", next)
    } else {
        val okPem = pem.contains("BEGIN CERTIFICATE")
        Question("Kurum sertifikası", "Kurumunuzun kök sertifikasını (.pem) seçin. Bağlantı yalnız bu sertifikayla doğrulanır.")
        Button(
            { pick.launch(arrayOf("*/*")) }, shape = RoundedCornerShape(14.dp),
            colors = ButtonDefaults.buttonColors(containerColor = Color.White.copy(alpha = 0.12f), contentColor = Color.White),
            modifier = Modifier.fillMaxWidth().height(72.dp).testTag("pickCa"),
        ) {
            Icon(painterResource(if (okPem) R.drawable.ic_accept else R.drawable.ic_certificate), null, Modifier.size(26.dp))
            Spacer(Modifier.width(12.dp))
            Text(if (okPem) "Sertifika seçildi" else "Sertifika dosyası seç", fontSize = 17.sp)
        }
        if (pem.isNotBlank() && !okPem) Text("Seçilen dosya bir PEM sertifikası değil.", color = Color(0xFFFFC9C9), modifier = Modifier.padding(top = 10.dp))
        BigButton("Bağlan", okPem && !s.busy, "connect") { s.configure(url, pem) }
    }
}

@Composable
private fun ColumnScope.Enroll(s: AppState, page: Int, next: () -> Unit, back: () -> Unit) {
    var code by rememberSaveable { mutableStateOf("") }
    var user by rememberSaveable { mutableStateOf(s.status?.username ?: "") }
    var pass by remember { mutableStateOf("") }
    val device = remember { "${Build.MANUFACTURER.replaceFirstChar { it.uppercase() }} ${Build.MODEL}".trim() }
    when (page) {
        0 -> {
            Question("Kayıt kodu", "Yöneticinizin size verdiği tek kullanımlık kodu girin.")
            if (s.pollResult == EnrollmentPoll.REJECTED) {
                Text(
                    "Kayıt isteğiniz reddedildi. Yöneticinizden yeni bir kayıt kodu isteyin.", color = Color(0xFFFFC9C9),
                    modifier = Modifier.padding(bottom = 16.dp).semantics { liveRegion = LiveRegionMode.Polite },
                )
            }
            DarkField(code, { code = it.trim() }, "Kayıt kodu", "code", onDone = { if (code.isNotBlank()) next() })
            BigButton("Devam", code.isNotBlank(), "next", next)
            Ghost("Kurum bilgilerini değiştir", back)
        }
        1 -> {
            Question("Kullanıcı adınız", "Kurum hesabınızın kullanıcı adı.")
            DarkField(user, { user = it.trim() }, "Kullanıcı adı", "user", onDone = { if (user.isNotBlank()) next() })
            BigButton("Devam", user.isNotBlank(), "next", next)
            Ghost("Geri", back)
        }
        else -> {
            Question("Parolanız", "Bu cihaz “$device” adıyla kaydedilecek. Anahtarlar telefonda üretilir ve Android Keystore ile korunur.")
            DarkField(pass, { pass = it }, "Parola", "password", password = true, onDone = {
                if (pass.isNotEmpty()) { s.enroll(code, user, pass, device); pass = "" }
            })
            BigButton("Cihazı kaydet", pass.isNotEmpty() && !s.busy, "enroll") { s.enroll(code, user, pass, device); pass = "" }
            Ghost("Geri", back)
        }
    }
}

@Composable
private fun ColumnScope.Awaiting(s: AppState) {
    LaunchedEffect(Unit) { s.startPolling() }
    val pulse = rememberInfiniteTransition(label = "pulse")
    val sc by pulse.animateFloat(0.92f, 1.08f, infiniteRepeatable(tween(1600), RepeatMode.Reverse), label = "s")
    val al by pulse.animateFloat(0.35f, 0.8f, infiniteRepeatable(tween(1600), RepeatMode.Reverse), label = "a")
    Spacer(Modifier.height(32.dp))
    Box(Modifier.fillMaxWidth(), contentAlignment = Alignment.Center) {
        Box(Modifier.size(132.dp).scale(sc).alpha(al).background(Color.White.copy(alpha = 0.15f), CircleShape))
        Box(Modifier.size(92.dp).background(Color.White.copy(alpha = 0.12f), CircleShape), contentAlignment = Alignment.Center) {
            Icon(painterResource(R.drawable.ic_logo), null, tint = Color.White, modifier = Modifier.size(48.dp))
        }
    }
    Question("Onay bekleniyor", "Kayıt isteğiniz yöneticinize ulaştı. Onaylandığında otomatik olarak devam edeceğiz; bu ekranı açık bırakabilirsiniz.")
    Text("Yönetici bu parmak izini sizinle karşılaştıracak:", color = OnDarkMuted, style = MaterialTheme.typography.bodyMedium)
    Spacer(Modifier.height(8.dp))
    DarkFingerprint(s.enrollFingerprint ?: s.status?.deviceFingerprint)
    Spacer(Modifier.height(16.dp))
    Text(
        if (s.pollResult == EnrollmentPoll.APPROVED) "Onaylandı." else "Durum birkaç saniyede bir denetleniyor…",
        color = Color.White, modifier = Modifier.semantics { liveRegion = LiveRegionMode.Polite },
    )
    Ghost("Şimdi denetle") { s.poll() }
}

@Composable
private fun DarkFingerprint(fp: String?) {
    val g = tr.edu.aybu.guide.groupFingerprint(fp)
    Text(
        g, color = Color.White, fontFamily = Mono, fontSize = 17.sp, lineHeight = 26.sp,
        modifier = Modifier.fillMaxWidth().background(Color.White.copy(alpha = 0.10f), RoundedCornerShape(12.dp)).padding(16.dp)
            .semantics { contentDescription = "Cihaz parmak izi: ${g.replace(" ", ", ")}" },
    )
}

@Composable
private fun ColumnScope.Login(s: AppState) {
    var user by rememberSaveable { mutableStateOf(s.status?.username ?: "") }
    var pass by remember { mutableStateOf("") }
    var editUser by remember { mutableStateOf(user.isBlank()) }
    Question("Hoş geldiniz", if (user.isNotBlank() && !editUser) "$user olarak giriş yapın." else "Kurum hesabınızla giriş yapın.")
    if (editUser) {
        DarkField(user, { user = it.trim() }, "Kullanıcı adı", "loginUser")
        Spacer(Modifier.height(12.dp))
    }
    DarkField(pass, { pass = it }, "Parola", "loginPassword", password = true, onDone = {
        if (pass.isNotEmpty() && user.isNotBlank()) { s.login(user, pass); pass = "" }
    })
    BigButton("Giriş yap", user.isNotBlank() && pass.isNotEmpty() && !s.busy, "loginButton") { s.login(user, pass); pass = "" }
    if (!editUser) Ghost("Başka bir hesap") { editUser = true }
}
