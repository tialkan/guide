@file:OptIn(ExperimentalMaterial3Api::class, ExperimentalFoundationApi::class)

package tr.edu.aybu.guide.ui

import android.content.ClipData
import android.content.Context
import android.content.Intent
import android.net.Uri
import androidx.activity.compose.BackHandler
import androidx.activity.compose.rememberLauncherForActivityResult
import androidx.activity.result.contract.ActivityResultContracts
import androidx.compose.animation.AnimatedVisibility
import androidx.compose.animation.core.animateFloatAsState
import androidx.compose.animation.slideInVertically
import androidx.compose.animation.slideOutVertically
import androidx.compose.foundation.ExperimentalFoundationApi
import androidx.compose.foundation.background
import androidx.compose.foundation.combinedClickable
import androidx.compose.foundation.gestures.detectHorizontalDragGestures
import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Box
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.PaddingValues
import androidx.compose.foundation.layout.Row
import androidx.compose.foundation.layout.Spacer
import androidx.compose.foundation.layout.fillMaxSize
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.height
import androidx.compose.foundation.layout.heightIn
import androidx.compose.foundation.layout.imePadding
import androidx.compose.foundation.layout.navigationBarsPadding
import androidx.compose.foundation.layout.offset
import androidx.compose.foundation.layout.statusBarsPadding
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.layout.size
import androidx.compose.foundation.layout.width
import androidx.compose.foundation.layout.widthIn
import androidx.compose.foundation.lazy.LazyColumn
import androidx.compose.foundation.lazy.items
import androidx.compose.foundation.lazy.rememberLazyListState
import androidx.compose.foundation.rememberScrollState
import androidx.compose.foundation.shape.CircleShape
import androidx.compose.foundation.shape.RoundedCornerShape
import androidx.compose.foundation.verticalScroll
import androidx.compose.material3.AlertDialog
import androidx.compose.material3.Button
import androidx.compose.material3.ButtonDefaults
import androidx.compose.material3.Checkbox
import androidx.compose.material3.DropdownMenu
import androidx.compose.material3.DropdownMenuItem
import androidx.compose.material3.ExperimentalMaterial3Api
import androidx.compose.material3.ExtendedFloatingActionButton
import androidx.compose.material3.HorizontalDivider
import androidx.compose.material3.Icon
import androidx.compose.material3.IconButton
import androidx.compose.material3.LargeTopAppBar
import androidx.compose.material3.LinearProgressIndicator
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.ModalBottomSheet
import androidx.compose.material3.NavigationBar
import androidx.compose.material3.NavigationBarItem
import androidx.compose.material3.OutlinedButton
import androidx.compose.material3.OutlinedTextField
import androidx.compose.material3.Scaffold
import androidx.compose.material3.SnackbarHost
import androidx.compose.material3.SnackbarHostState
import androidx.compose.material3.SwipeToDismissBox
import androidx.compose.material3.SwipeToDismissBoxValue
import androidx.compose.material3.Tab
import androidx.compose.material3.TabRow
import androidx.compose.material3.Switch
import androidx.compose.material3.Text
import androidx.compose.material3.TextButton
import androidx.compose.material3.TextField
import androidx.compose.material3.TextFieldDefaults
import androidx.compose.material3.TopAppBar
import androidx.compose.material3.TopAppBarDefaults
import androidx.compose.material3.pulltorefresh.PullToRefreshBox
import androidx.compose.material3.rememberModalBottomSheetState
import androidx.compose.material3.rememberSwipeToDismissBoxState
import androidx.compose.runtime.Composable
import androidx.compose.runtime.LaunchedEffect
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableStateListOf
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.remember
import androidx.compose.runtime.saveable.rememberSaveable
import androidx.compose.runtime.setValue
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.graphics.Color
import androidx.compose.ui.hapticfeedback.HapticFeedbackType
import androidx.compose.ui.input.nestedscroll.nestedScroll
import androidx.compose.ui.input.pointer.pointerInput
import androidx.compose.ui.platform.LocalClipboardManager
import androidx.compose.ui.platform.LocalContext
import androidx.compose.ui.platform.LocalDensity
import androidx.compose.ui.platform.LocalHapticFeedback
import androidx.compose.ui.platform.testTag
import androidx.compose.ui.res.painterResource
import androidx.compose.ui.semantics.CustomAccessibilityAction
import androidx.compose.ui.semantics.clearAndSetSemantics
import androidx.compose.ui.semantics.contentDescription
import androidx.compose.ui.semantics.customActions
import androidx.compose.ui.semantics.heading
import androidx.compose.ui.semantics.liveRegion
import androidx.compose.ui.semantics.LiveRegionMode
import androidx.compose.ui.semantics.semantics
import androidx.compose.ui.text.AnnotatedString
import androidx.compose.ui.text.font.FontWeight
import androidx.compose.ui.text.style.TextOverflow
import androidx.compose.ui.unit.IntOffset
import androidx.compose.ui.unit.dp
import androidx.compose.ui.unit.sp
import androidx.core.content.FileProvider
import java.io.File
import java.time.LocalDate
import java.time.OffsetDateTime
import java.time.ZoneId
import java.time.format.DateTimeFormatter
import java.util.Locale
import kotlin.math.roundToInt
import kotlinx.coroutines.delay
import tr.edu.aybu.guide.AppState
import tr.edu.aybu.guide.R
import tr.edu.aybu.guide.TrustPrompt
import tr.edu.aybu.guide.groupFingerprint
import uniffi.guide_mobile_core.Chat
import uniffi.guide_mobile_core.Contact
import uniffi.guide_mobile_core.Direction
import uniffi.guide_mobile_core.Message
import uniffi.guide_mobile_core.MessageStatus
import uniffi.guide_mobile_core.TransferInfo
import uniffi.guide_mobile_core.Trust

private val TR = Locale.forLanguageTag("tr")

enum class Tab(val title: String, val icon: Int) {
    Chats("Sohbetler", R.drawable.ic_chat),
    Files("Dosyalar", R.drawable.ic_download_file),
    Contacts("Kişiler", R.drawable.ic_members),
    Settings("Ayarlar", R.drawable.ic_settings),
}

// ------------------------------------------------------------------------------ kök

@Composable
fun GuideRoot(s: AppState) {
    val snack = remember { SnackbarHostState() }
    LaunchedEffect(s.notice) { s.notice?.let { snack.showSnackbar(it); s.notice = null } }
    s.trustPrompt?.let { TrustSheet(it, onApprove = s::approveTrust, onCancel = s::cancelTrust) }
    Box(Modifier.fillMaxSize().background(MaterialTheme.colorScheme.background)) {
        val f = s.fatal
        when {
            f != null -> Column(Modifier.padding(24.dp).testTag("fatal")) { Spacer(Modifier.height(64.dp)); Callout(f, Tone.Err) }
            s.status == null -> SetupBackdrop {}
            s.me == null -> SetupWizard(s)
            else -> Home(s)
        }
        TopBanner(s)
        SnackbarHost(snack, Modifier.align(Alignment.BottomCenter).navigationBarsPadding().padding(bottom = 80.dp))
    }
}

/** Ağ koptuğunda ince "Bağlanıyor…" şeridi ve ön planda gelen mesaj/dosya bildirimi. */
@Composable
private fun TopBanner(s: AppState) {
    val haptic = LocalHapticFeedback.current
    LaunchedEffect(s.banner) {
        if (s.banner != null) { haptic.performHapticFeedback(HapticFeedbackType.TextHandleMove); delay(3500); s.banner = null }
    }
    Column(Modifier.fillMaxWidth().statusBarsPadding()) {
        AnimatedVisibility(s.reconnecting && s.me != null, enter = slideInVertically(), exit = slideOutVertically()) {
            Text(
                "Bağlanıyor…", color = Color.White, fontSize = 12.sp, textAlign = androidx.compose.ui.text.style.TextAlign.Center,
                modifier = Modifier.fillMaxWidth().background(Brand.Warn).padding(vertical = 3.dp)
                    .semantics { liveRegion = LiveRegionMode.Polite },
            )
        }
        AnimatedVisibility(s.banner != null, enter = slideInVertically(), exit = slideOutVertically()) {
            Row(
                Modifier.fillMaxWidth().padding(12.dp)
                    .background(MaterialTheme.colorScheme.inverseSurface, RoundedCornerShape(14.dp))
                    .padding(horizontal = 16.dp, vertical = 12.dp)
                    .semantics { liveRegion = LiveRegionMode.Polite },
                verticalAlignment = Alignment.CenterVertically,
            ) {
                Icon(painterResource(R.drawable.ic_inbox), null, tint = MaterialTheme.colorScheme.inverseOnSurface, modifier = Modifier.size(20.dp))
                Spacer(Modifier.width(10.dp))
                Text(s.banner ?: "", color = MaterialTheme.colorScheme.inverseOnSurface, style = MaterialTheme.typography.bodyMedium)
            }
        }
    }
}

@Composable
private fun Home(s: AppState) {
    var tab by rememberSaveable { mutableStateOf(Tab.Chats) }
    val chat = s.openChatId
    if (chat != null) {
        BackHandler { s.openChat(null) }
        ChatScreen(s, chat)
        return
    }
    if (tab != Tab.Chats) BackHandler { tab = Tab.Chats }
    Scaffold(
        containerColor = MaterialTheme.colorScheme.background,
        bottomBar = {
            NavigationBar(containerColor = MaterialTheme.colorScheme.surface, tonalElevation = 0.dp) {
                Tab.entries.forEach { t ->
                    val badge = when (t) {
                        Tab.Chats -> s.chats.sumOf { it.unread.toLong() }
                        Tab.Files -> s.transfers.inbox.count { !it.terminal && s.received[it.transferId] == null }.toLong()
                        else -> 0L
                    }
                    NavigationBarItem(
                        selected = tab == t, onClick = { tab = t },
                        icon = {
                            androidx.compose.material3.BadgedBox(badge = { if (badge > 0) androidx.compose.material3.Badge { Text("$badge") } }) {
                                Icon(painterResource(t.icon), null, Modifier.size(24.dp))
                            }
                        },
                        label = { Text(t.title) },
                        modifier = Modifier.testTag("tab_${t.name}"),
                    )
                }
            }
        },
    ) { pad ->
        Box(Modifier.padding(bottom = pad.calculateBottomPadding())) {
            when (tab) {
                Tab.Chats -> ChatsScreen(s)
                Tab.Files -> FilesScreen(s)
                Tab.Contacts -> ContactsScreen(s)
                Tab.Settings -> SettingsScreen(s)
            }
        }
    }
}

/** Büyük başlık + arama: arama açılınca başlık bir arama alanına dönüşür. [query] yoksa arama da yok. */
@Composable
private fun ListScaffold(
    title: String,
    query: String? = null,
    onQuery: (String) -> Unit = {},
    fab: @Composable () -> Unit = {},
    actions: @Composable () -> Unit = {},
    selectionBar: (@Composable () -> Unit)? = null,
    content: @Composable (PaddingValues) -> Unit,
) {
    val behavior = TopAppBarDefaults.exitUntilCollapsedScrollBehavior()
    var searching by rememberSaveable { mutableStateOf(false) }
    Scaffold(
        modifier = Modifier.nestedScroll(behavior.nestedScrollConnection),
        containerColor = MaterialTheme.colorScheme.background,
        contentWindowInsets = androidx.compose.foundation.layout.WindowInsets(0),
        topBar = {
            when {
                selectionBar != null -> selectionBar()
                searching && query != null -> TopAppBar(
                    title = {
                        TextField(
                            query, onQuery, placeholder = { Text("Ara") }, singleLine = true,
                            colors = TextFieldDefaults.colors(
                                focusedContainerColor = Color.Transparent, unfocusedContainerColor = Color.Transparent,
                                focusedIndicatorColor = Color.Transparent, unfocusedIndicatorColor = Color.Transparent,
                            ),
                            modifier = Modifier.fillMaxWidth().testTag("search"),
                        )
                    },
                    navigationIcon = {
                        IconButton({ searching = false; onQuery("") }) { Icon(painterResource(R.drawable.ic_back), "Aramayı kapat") }
                    },
                )
                else -> LargeTopAppBar(
                    title = { Text(title, fontFamily = Oswald, fontWeight = FontWeight.Normal, modifier = Modifier.semantics { heading() }) },
                    actions = {
                        if (query != null) IconButton({ searching = true }) { Icon(painterResource(R.drawable.ic_search), "Ara") }
                        actions()
                    },
                    colors = TopAppBarDefaults.largeTopAppBarColors(
                        containerColor = MaterialTheme.colorScheme.background,
                        scrolledContainerColor = MaterialTheme.colorScheme.surface,
                        titleContentColor = MaterialTheme.colorScheme.primary,
                    ),
                    scrollBehavior = behavior,
                )
            }
        },
        floatingActionButton = fab,
        content = content,
    )
}

// ------------------------------------------------------------------------------ biçim yardımcıları

private fun parseTime(iso: String?): OffsetDateTime? = try {
    iso?.let { OffsetDateTime.parse(it) }
} catch (_: Exception) {
    null
}

private fun localDate(iso: String?): LocalDate? = parseTime(iso)?.atZoneSameInstant(ZoneId.systemDefault())?.toLocalDate()
private fun clock(iso: String?): String =
    parseTime(iso)?.atZoneSameInstant(ZoneId.systemDefault())?.format(DateTimeFormatter.ofPattern("HH:mm")) ?: ""

private fun shortWhen(iso: String?): String {
    val d = localDate(iso) ?: return ""
    val today = LocalDate.now()
    return when {
        d == today -> clock(iso)
        d == today.minusDays(1) -> "Dün"
        d.year == today.year -> d.format(DateTimeFormatter.ofPattern("d MMM", TR))
        else -> d.format(DateTimeFormatter.ofPattern("dd.MM.yyyy"))
    }
}

private fun dayLabel(d: LocalDate): String {
    val today = LocalDate.now()
    return when (d) {
        today -> "Bugün"
        today.minusDays(1) -> "Dün"
        else -> d.format(DateTimeFormatter.ofPattern("d MMMM yyyy, EEEE", TR))
    }
}

private fun chatName(s: AppState, c: Chat?): String =
    c?.title ?: c?.members?.filter { it.userId != s.me?.userId }?.joinToString { it.displayName }?.ifBlank { null } ?: "Sohbet"

// ------------------------------------------------------------------------------ avatar

private val AvatarColors = listOf(Color(0xFF355E93), Color(0xFF1E5E3A), Color(0xFF7A4B00), Color(0xFF5B3F8C), Color(0xFF15607A), Color(0xFF8B1D1D))

@Composable
fun Avatar(name: String, size: Int = 48, group: Boolean = false) {
    val initials = name.split(' ', ',').filter { it.isNotBlank() }.take(2).joinToString("") { it.take(1).uppercase(TR) }.ifBlank { "?" }
    val c = AvatarColors[(name.hashCode() and 0x7fffffff) % AvatarColors.size]
    Box(Modifier.size(size.dp).background(c, CircleShape).clearAndSetSemantics { }, contentAlignment = Alignment.Center) {
        if (group) Icon(painterResource(R.drawable.ic_chat_group), null, tint = Color.White, modifier = Modifier.size((size * 0.5).dp))
        else Text(initials, color = Color.White, fontFamily = Oswald, fontWeight = FontWeight.Medium, fontSize = (size * 0.38).sp)
    }
}

@Composable
private fun EmptyState(icon: Int, title: String, body: String) {
    Column(
        Modifier.fillMaxWidth().padding(horizontal = 32.dp, vertical = 64.dp),
        horizontalAlignment = Alignment.CenterHorizontally,
    ) {
        Icon(painterResource(icon), null, Modifier.size(56.dp), tint = MaterialTheme.colorScheme.outline)
        Spacer(Modifier.height(16.dp))
        Text(title, style = MaterialTheme.typography.titleMedium, color = MaterialTheme.colorScheme.onSurface)
        Spacer(Modifier.height(6.dp))
        Text(body, style = MaterialTheme.typography.bodyMedium, color = MaterialTheme.colorScheme.onSurfaceVariant, textAlign = androidx.compose.ui.text.style.TextAlign.Center)
    }
}

// ------------------------------------------------------------------------------ Sohbetler

@Composable
private fun ChatsScreen(s: AppState) {
    var q by rememberSaveable { mutableStateOf("") }
    var create by remember { mutableStateOf(false) }
    var refreshing by remember { mutableStateOf(false) }
    val selected = remember { mutableStateListOf<String>() }
    var confirmLeave by remember { mutableStateOf(false) }
    val haptic = LocalHapticFeedback.current
    LaunchedEffect(Unit) { s.refreshChats() }
    LaunchedEffect(refreshing) { if (refreshing) { s.refreshAll(); delay(700); refreshing = false } }
    if (selected.isNotEmpty()) BackHandler { selected.clear() }
    if (create) ContactSheet(s, "Yeni sohbet", multi = true, onDismiss = { create = false }) { list, title ->
        create = false; s.createChat(list, title)
    }
    if (confirmLeave) AlertDialog(
        onDismissRequest = { confirmLeave = false },
        title = { Text("Gruplardan ayrıl") },
        text = { Text("Seçilen ${selected.size} gruptan ayrılacaksınız. Bu işlem geri alınamaz.") },
        confirmButton = { TextButton({ confirmLeave = false; selected.toList().forEach { s.leaveChat(it) }; selected.clear() }) { Text("Ayrıl") } },
        dismissButton = { TextButton({ confirmLeave = false }) { Text("Vazgeç") } },
    )
    val list = s.chats.filter { q.isBlank() || chatName(s, it).contains(q, ignoreCase = true) }
    ListScaffold(
        "Sohbetler", q, { q = it },
        fab = {
            if (selected.isEmpty()) ExtendedFloatingActionButton(
                onClick = { s.refreshContacts(); create = true },
                icon = { Icon(painterResource(R.drawable.ic_chat), null) }, text = { Text("Yeni sohbet") },
                containerColor = MaterialTheme.colorScheme.primary, contentColor = MaterialTheme.colorScheme.onPrimary,
                modifier = Modifier.testTag("newChat"),
            )
        },
        selectionBar = if (selected.isEmpty()) null else ({
            TopAppBar(
                title = { Text("${selected.size} seçildi") },
                navigationIcon = { IconButton({ selected.clear() }) { Icon(painterResource(R.drawable.ic_cancel), "Seçimi kaldır") } },
                actions = {
                    // İkili sohbetten ayrılınamaz (edge reddeder).
                    if (selected.all { id -> s.chats.any { it.conversationId == id && it.group } }) {
                        IconButton({ confirmLeave = true }) { Icon(painterResource(R.drawable.ic_logout), "Gruptan ayrıl") }
                    }
                },
                colors = TopAppBarDefaults.topAppBarColors(containerColor = MaterialTheme.colorScheme.primaryContainer),
            )
        }),
    ) { pad ->
        PullToRefreshBox(isRefreshing = refreshing, onRefresh = { refreshing = true }, modifier = Modifier.padding(pad).fillMaxSize()) {
            LazyColumn(Modifier.fillMaxSize(), contentPadding = PaddingValues(bottom = 96.dp)) {
                if (list.isEmpty()) item("empty") {
                    EmptyState(R.drawable.ic_chat, if (q.isBlank()) "Henüz sohbet yok" else "Sonuç yok", "Bir kişiyle konuşmaya başlamak için “Yeni sohbet”e dokunun.")
                }
                items(list, key = { it.conversationId }) { c ->
                    val name = chatName(s, c)
                    val isSel = c.conversationId in selected
                    Row(
                        Modifier.fillMaxWidth()
                            .background(if (isSel) MaterialTheme.colorScheme.primaryContainer else Color.Transparent)
                            .combinedClickable(
                                onClick = {
                                    if (selected.isNotEmpty()) { if (isSel) selected.remove(c.conversationId) else selected.add(c.conversationId) }
                                    else s.openChat(c.conversationId)
                                },
                                onLongClick = {
                                    haptic.performHapticFeedback(HapticFeedbackType.LongPress)
                                    if (!isSel) selected.add(c.conversationId)
                                },
                                onLongClickLabel = "Seç",
                            )
                            .padding(horizontal = 16.dp, vertical = 10.dp)
                            .animateItem(),
                        verticalAlignment = Alignment.CenterVertically,
                    ) {
                        Box {
                            Avatar(name, group = c.group)
                            if (isSel) Box(
                                Modifier.align(Alignment.BottomEnd).size(18.dp).background(MaterialTheme.colorScheme.secondary, CircleShape),
                                contentAlignment = Alignment.Center,
                            ) { Icon(painterResource(R.drawable.ic_accept), null, tint = Color.White, modifier = Modifier.size(12.dp)) }
                        }
                        Spacer(Modifier.width(14.dp))
                        Column(Modifier.weight(1f)) {
                            Row(verticalAlignment = Alignment.CenterVertically) {
                                Text(name, style = MaterialTheme.typography.titleSmall, maxLines = 1, overflow = TextOverflow.Ellipsis, modifier = Modifier.weight(1f))
                                Text(
                                    shortWhen(c.lastMessageAt), style = MaterialTheme.typography.labelSmall,
                                    color = if (c.unread > 0u) MaterialTheme.colorScheme.secondary else MaterialTheme.colorScheme.onSurfaceVariant,
                                )
                            }
                            Spacer(Modifier.height(2.dp))
                            Row(verticalAlignment = Alignment.CenterVertically) {
                                Text(
                                    c.lastText ?: (if (c.group) "${c.members.size} üye" else "Uçtan uca şifreli"),
                                    style = MaterialTheme.typography.bodyMedium, color = MaterialTheme.colorScheme.onSurfaceVariant,
                                    maxLines = 1, overflow = TextOverflow.Ellipsis, modifier = Modifier.weight(1f),
                                )
                                if (c.unread > 0u) Box(
                                    Modifier.padding(start = 8.dp).heightIn(min = 22.dp).widthIn(min = 22.dp)
                                        .background(MaterialTheme.colorScheme.secondary, CircleShape).padding(horizontal = 6.dp),
                                    contentAlignment = Alignment.Center,
                                ) {
                                    Text("${c.unread}", color = MaterialTheme.colorScheme.onSecondary, fontSize = 12.sp, fontWeight = FontWeight.Bold,
                                        modifier = Modifier.semantics { contentDescription = "${c.unread} okunmamış" })
                                }
                            }
                        }
                    }
                }
            }
        }
    }
}

// ------------------------------------------------------------------------------ Sohbet

private sealed interface ChatRow {
    val key: String
    data class Day(val date: LocalDate) : ChatRow { override val key = "day-$date" }
    data class Msg(val m: Message) : ChatRow { override val key = m.messageId }
}

@Composable
private fun ChatScreen(s: AppState, id: String) {
    val chat = s.chats.firstOrNull { it.conversationId == id }
    val name = chatName(s, chat)
    val text = s.drafts[id].orEmpty()
    var menu by remember { mutableStateOf(false) }
    var confirmLeave by remember { mutableStateOf(false) }
    val haptic = LocalHapticFeedback.current
    val attach = rememberLauncherForActivityResult(ActivityResultContracts.OpenDocument()) { uri ->
        if (uri != null) s.shareFile(uri)
    }
    val rows = remember(s.messages.toList()) {
        val out = mutableListOf<ChatRow>()
        var last: LocalDate? = null
        s.messages.forEach { m ->
            val d = localDate(m.sentAt)
            if (d != null && d != last) { out += ChatRow.Day(d); last = d }
            out += ChatRow.Msg(m)
        }
        out
    }
    val list = rememberLazyListState()
    LaunchedEffect(rows.size) { if (rows.isNotEmpty()) list.animateScrollToItem(rows.size - 1) }
    if (confirmLeave) AlertDialog(
        onDismissRequest = { confirmLeave = false },
        title = { Text("Gruptan ayrıl") }, text = { Text("“$name” grubundan ayrılmak istediğinize emin misiniz?") },
        confirmButton = { TextButton({ confirmLeave = false; s.leaveChat(id) }) { Text("Ayrıl") } },
        dismissButton = { TextButton({ confirmLeave = false }) { Text("Vazgeç") } },
    )
    Scaffold(
        containerColor = MaterialTheme.colorScheme.background,
        topBar = {
            TopAppBar(
                navigationIcon = { IconButton({ s.openChat(null) }) { Icon(painterResource(R.drawable.ic_back), "Geri") } },
                title = {
                    Row(verticalAlignment = Alignment.CenterVertically) {
                        Avatar(name, 36, chat?.group == true)
                        Spacer(Modifier.width(10.dp))
                        Column {
                            Text(name, style = MaterialTheme.typography.titleSmall, maxLines = 1, overflow = TextOverflow.Ellipsis)
                            Text(
                                if (chat?.group == true) chat.members.joinToString { it.displayName } else "Uçtan uca şifreli",
                                style = MaterialTheme.typography.labelSmall, color = MaterialTheme.colorScheme.onSurfaceVariant,
                                maxLines = 1, overflow = TextOverflow.Ellipsis,
                            )
                        }
                    }
                },
                actions = {
                    if (chat?.group == true) Box {
                        IconButton({ menu = true }) { Icon(painterResource(R.drawable.ic_more), "Diğer") }
                        DropdownMenu(menu, { menu = false }) {
                            DropdownMenuItem({ Text("Gruptan ayrıl") }, { menu = false; confirmLeave = true })
                        }
                    }
                },
                colors = TopAppBarDefaults.topAppBarColors(containerColor = MaterialTheme.colorScheme.surface),
            )
        },
    ) { pad ->
        Column(Modifier.padding(top = pad.calculateTopPadding()).fillMaxSize().imePadding().navigationBarsPadding()) {
            LazyColumn(
                Modifier.weight(1f).fillMaxWidth(), state = list,
                contentPadding = PaddingValues(horizontal = 10.dp, vertical = 12.dp),
                verticalArrangement = Arrangement.spacedBy(4.dp),
            ) {
                if (rows.isEmpty()) item("empty") {
                    EmptyState(R.drawable.ic_chat_encrypted, "Henüz mesaj yok", "Mesajlar ve dosyalar uçtan uca şifrelenir. İlk mesajı siz yazın.")
                }
                items(rows, key = { it.key }, contentType = { if (it is ChatRow.Day) 0 else 1 }) { r ->
                    when (r) {
                        is ChatRow.Day -> DayChip(r.date)
                        is ChatRow.Msg -> Bubble(s, r.m, chat) { s.replyTo = r.m; haptic.performHapticFeedback(HapticFeedbackType.TextHandleMove) }
                    }
                }
            }
            Composer(s, text, { s.drafts[id] = it }, onAttach = { attach.launch(arrayOf("*/*")) }, onSend = {
                haptic.performHapticFeedback(HapticFeedbackType.TextHandleMove)
                s.sendMessage()
            }, chat = chat)
        }
    }
}

@Composable
private fun DayChip(d: LocalDate) {
    Box(Modifier.fillMaxWidth().padding(vertical = 8.dp), contentAlignment = Alignment.Center) {
        Text(
            dayLabel(d), style = MaterialTheme.typography.labelMedium, color = MaterialTheme.colorScheme.onSurfaceVariant,
            modifier = Modifier.background(MaterialTheme.colorScheme.surfaceVariant, RoundedCornerShape(10.dp)).padding(horizontal = 10.dp, vertical = 3.dp)
                .semantics { heading() },
        )
    }
}

@Composable
private fun Composer(s: AppState, text: String, onText: (String) -> Unit, onAttach: () -> Unit, onSend: () -> Unit, chat: Chat?) {
    Column(Modifier.fillMaxWidth().background(MaterialTheme.colorScheme.surface)) {
        HorizontalDivider(color = MaterialTheme.colorScheme.outlineVariant)
        s.replyTo?.let { r ->
            Row(
                Modifier.fillMaxWidth().padding(start = 12.dp, end = 4.dp, top = 8.dp)
                    .background(MaterialTheme.colorScheme.surfaceVariant, RoundedCornerShape(8.dp)).padding(start = 0.dp),
                verticalAlignment = Alignment.CenterVertically,
            ) {
                Box(Modifier.width(4.dp).height(40.dp).background(MaterialTheme.colorScheme.secondary))
                Column(Modifier.weight(1f).padding(horizontal = 10.dp)) {
                    Text(if (r.outgoing) "Siz" else senderName(chat, r), style = MaterialTheme.typography.labelLarge, color = MaterialTheme.colorScheme.secondary)
                    Text(r.text.ifBlank { "Dosya" }, maxLines = 1, overflow = TextOverflow.Ellipsis, style = MaterialTheme.typography.bodySmall)
                }
                IconButton({ s.replyTo = null }) { Icon(painterResource(R.drawable.ic_cancel), "Yanıtı iptal et", Modifier.size(18.dp)) }
            }
        }
        Row(Modifier.fillMaxWidth().padding(horizontal = 4.dp, vertical = 6.dp), verticalAlignment = Alignment.Bottom) {
            IconButton(onAttach, Modifier.testTag("attach"), enabled = !s.busy) { Icon(painterResource(R.drawable.ic_attach), "Dosya ekle") }
            OutlinedTextField(
                text, onText, placeholder = { Text("Mesaj") }, maxLines = 6,
                shape = RoundedCornerShape(22.dp),
                modifier = Modifier.weight(1f).heightIn(min = 48.dp).testTag("messageInput"),
            )
            Spacer(Modifier.width(4.dp))
            val enabled = text.isNotBlank() && !s.busy
            IconButton(
                onSend, enabled = enabled,
                modifier = Modifier.padding(bottom = 2.dp).size(48.dp)
                    .background(if (enabled) MaterialTheme.colorScheme.primary else MaterialTheme.colorScheme.surfaceVariant, CircleShape)
                    .testTag("sendMessage"),
            ) {
                Icon(painterResource(R.drawable.ic_send), "Gönder", tint = if (enabled) MaterialTheme.colorScheme.onPrimary else MaterialTheme.colorScheme.outline)
            }
        }
    }
}

private fun senderName(chat: Chat?, m: Message) = chat?.members?.firstOrNull { it.userId == m.senderUserId }?.displayName ?: "—"

@Composable
private fun Bubble(s: AppState, m: Message, chat: Chat?, onReply: () -> Unit) {
    val out = m.outgoing
    val clipboard = LocalClipboardManager.current
    val haptic = LocalHapticFeedback.current
    val density = LocalDensity.current
    var menu by remember { mutableStateOf(false) }
    var drag by remember { mutableStateOf(0f) }
    val shown by animateFloatAsState(drag, label = "swipe")
    val threshold = with(density) { 64.dp.toPx() }
    val bg = if (out) MaterialTheme.colorScheme.primary else MaterialTheme.colorScheme.surface
    val fg = if (out) MaterialTheme.colorScheme.onPrimary else MaterialTheme.colorScheme.onSurface
    val shape = if (out) RoundedCornerShape(16.dp, 16.dp, 4.dp, 16.dp) else RoundedCornerShape(16.dp, 16.dp, 16.dp, 4.dp)
    val replied = m.replyTo?.let { rid -> s.messages.firstOrNull { it.messageId == rid } }
    val time = clock(m.sentAt)
    // Tek tik: gönderildi; çift gri tik: teslim edildi; çift mavi tik: herkes okudu.
    val tick = when {
        !out -> ""
        m.status == MessageStatus.READ -> "okundu"
        m.readCount > 0u -> "${m.readCount}/${m.recipientUsers} kişi okudu"
        m.status == MessageStatus.DELIVERED -> "teslim edildi"
        m.deliveredDevices > 0u -> "kısmen teslim edildi"
        else -> "gönderildi"
    }
    Box(Modifier.fillMaxWidth()) {
        // Sağa kaydırınca beliren yanıt simgesi.
        if (shown > 8f) Icon(
            painterResource(R.drawable.ic_reply), null, tint = MaterialTheme.colorScheme.secondary,
            modifier = Modifier.align(Alignment.CenterStart).padding(start = 8.dp).size(22.dp),
        )
        Row(
            Modifier.fillMaxWidth().offset { IntOffset(shown.roundToInt(), 0) }
                .pointerInput(m.messageId) {
                    detectHorizontalDragGestures(
                        onDragEnd = {
                            if (drag >= threshold) onReply()
                            drag = 0f
                        },
                        onDragCancel = { drag = 0f },
                    ) { _, dx -> drag = (drag + dx).coerceIn(0f, threshold * 1.3f) }
                },
            horizontalArrangement = if (out) Arrangement.End else Arrangement.Start,
        ) {
            Box {
                Column(
                    Modifier.widthIn(max = 300.dp)
                        .background(bg, shape)
                        .combinedClickable(
                            onClick = {},
                            onLongClick = { haptic.performHapticFeedback(HapticFeedbackType.LongPress); menu = true },
                            onLongClickLabel = "Seçenekler",
                        )
                        .padding(horizontal = 12.dp, vertical = 8.dp)
                        .semantics(mergeDescendants = true) {
                            customActions = listOf(
                                CustomAccessibilityAction("Yanıtla") { onReply(); true },
                                CustomAccessibilityAction("Kopyala") { clipboard.setText(AnnotatedString(m.text)); true },
                            )
                        },
                ) {
                    if (!out && chat?.group == true) Text(senderName(chat, m), style = MaterialTheme.typography.labelLarge, color = MaterialTheme.colorScheme.secondary)
                    if (!out && m.senderTrust != Trust.KNOWN) TrustBadge(m.senderTrust)
                    if (replied != null) Row(
                        Modifier.padding(vertical = 4.dp).background(fg.copy(alpha = 0.10f), RoundedCornerShape(6.dp)),
                    ) {
                        Box(Modifier.width(3.dp).height(36.dp).background(if (out) fg.copy(alpha = 0.6f) else MaterialTheme.colorScheme.secondary))
                        Column(Modifier.padding(horizontal = 8.dp, vertical = 3.dp)) {
                            Text(if (replied.outgoing) "Siz" else senderName(chat, replied), color = fg, style = MaterialTheme.typography.labelMedium)
                            Text(replied.text.ifBlank { "Dosya" }, color = fg.copy(alpha = 0.8f), maxLines = 1, overflow = TextOverflow.Ellipsis, style = MaterialTheme.typography.bodySmall)
                        }
                    }
                    // Paylaşım her alıcı cihaz için ayrı aktarım üretir; yalnız bu cihazı ilgilendirenler gösterilir.
                    val mine = m.transferIds.filter { s.transfer(it) != null || s.received[it] != null }
                    val attached = m.text.removePrefix("\uD83D\uDCCE").trim().takeIf { m.text.startsWith("\uD83D\uDCCE") }
                    (if (out) mine.take(1) else mine).forEach { tid -> FileCard(s, tid, out, fg, attached) }
                    // A bare "📎 ad" caption only repeats the file card above it.
                    val caption = if (attached != null && mine.isNotEmpty()) "" else m.text
                    if (caption.isNotEmpty()) Text(caption, style = MaterialTheme.typography.bodyLarge, color = fg)
                    Row(Modifier.align(Alignment.End), verticalAlignment = Alignment.CenterVertically) {
                        Text(time, style = MaterialTheme.typography.labelSmall, color = fg.copy(alpha = 0.7f))
                        if (out) {
                            Spacer(Modifier.width(4.dp))
                            Icon(
                                painterResource(if (m.status == MessageStatus.SENT) R.drawable.ic_tick else R.drawable.ic_tick_double),
                                tick,
                                tint = if (m.status == MessageStatus.READ) ReadBlue else fg.copy(alpha = 0.8f),
                                modifier = Modifier.size(14.dp),
                            )
                        }
                    }
                }
                DropdownMenu(menu, { menu = false }) {
                    DropdownMenuItem({ Text("Yanıtla") }, { menu = false; onReply() }, leadingIcon = { Icon(painterResource(R.drawable.ic_reply), null) })
                    if (m.text.isNotEmpty()) DropdownMenuItem({ Text("Kopyala") }, {
                        menu = false; clipboard.setText(AnnotatedString(m.text)); s.notice = "Kopyalandı"
                    }, leadingIcon = { Icon(painterResource(R.drawable.ic_copy), null) })
                }
            }
        }
    }
}

/** Masaüstüyle aynı etiketler (guide-desktop `state_label`); gelen dosyada alıcının gözünden. */
private fun transferLabel(t: TransferInfo, saved: Boolean): Pair<String, Tone> {
    val incoming = t.direction == Direction.INCOMING
    if (saved) return "Kaydedildi" to Tone.Ok
    return when (t.state) {
        "PREPARING" -> "Hazırlanıyor" to Tone.Info
        "NEGOTIATING" -> "Bağlantı kuruluyor" to Tone.Info
        "DIRECT" -> "Doğrudan aktarılıyor" to Tone.Info
        "UPLOADING" -> "Yükleniyor" to Tone.Info
        "QUEUED" -> (if (incoming) "Onayınızı bekliyor" else "Kuyrukta, alıcı bekleniyor") to Tone.Warn
        "DOWNLOADING" -> (if (incoming) "İndiriliyor" else "Alıcı indiriyor") to Tone.Info
        "DELIVERED" -> (if (incoming) "Kaydedildi" else "Teslim edildi") to Tone.Ok
        "EXPIRED" -> "Süresi doldu" to Tone.Err
        "CANCELLED" -> "İptal edildi" to Tone.Info
        "REJECTED" -> (if (incoming) "Reddedildi" else "Alıcı reddetti") to Tone.Err
        "FAILED" -> "Başarısız" to Tone.Err
        else -> "İşleniyor" to Tone.Info
    }
}

/** Balon içindeki dosya kartı: ad, boyut, ilerleme, durum; gelen dosyada Kabul/Reddet, alındıysa Aç/Paylaş. */
@Composable
private fun FileCard(s: AppState, tid: String, out: Boolean, fg: Color, nameHint: String? = null) {
    val ctx = LocalContext.current
    val t = s.transfer(tid)
    val saved = s.received[tid]
    val p = s.progress[tid]
    Column(
        Modifier.padding(vertical = 4.dp).widthIn(min = 220.dp).background(fg.copy(alpha = 0.08f), RoundedCornerShape(10.dp)).padding(10.dp),
        verticalArrangement = Arrangement.spacedBy(6.dp),
    ) {
        Row(verticalAlignment = Alignment.CenterVertically) {
            Box(Modifier.size(36.dp).background(fg.copy(alpha = 0.14f), RoundedCornerShape(8.dp)), contentAlignment = Alignment.Center) {
                Icon(painterResource(R.drawable.ic_download_file), null, tint = fg, modifier = Modifier.size(20.dp))
            }
            Spacer(Modifier.width(10.dp))
            Column(Modifier.weight(1f)) {
                Text(t?.fileName ?: saved?.let { File(it).name } ?: nameHint ?: "Dosya", color = fg, style = MaterialTheme.typography.titleSmall, maxLines = 2, overflow = TextOverflow.Ellipsis)
                Text(
                    listOfNotNull(t?.let { humanSize(it.sizeBytes.toLong()) }, t?.let { transferLabel(it, saved != null).first }).joinToString(" · "),
                    color = fg.copy(alpha = 0.75f), style = MaterialTheme.typography.labelSmall,
                )
            }
        }
        if (p != null) {
            val frac = if (p.total > 0) p.done.toFloat() / p.total else 0f
            LinearProgressIndicator(
                progress = { frac }, color = fg, trackColor = fg.copy(alpha = 0.2f),
                modifier = Modifier.fillMaxWidth().semantics { contentDescription = "İlerleme yüzde ${(frac * 100).toInt()}" },
            )
        }
        if (!out && t != null && !t.terminal && saved == null && p == null) {
            Row(horizontalArrangement = Arrangement.spacedBy(8.dp)) {
                Button({ s.accept(tid) }, Modifier.weight(1f).testTag("acceptInline"), shape = RoundedCornerShape(8.dp)) { Text("Kabul et") }
                OutlinedButton({ s.reject(tid) }, Modifier.weight(1f), shape = RoundedCornerShape(8.dp)) { Text("Reddet") }
            }
        }
        if (saved != null) Row(horizontalArrangement = Arrangement.spacedBy(8.dp)) {
            TextButton({ openFile(ctx, saved, s) }) { Text("Aç", color = fg) }
            TextButton({ shareFile(ctx, saved, s) }) { Text("Paylaş", color = fg) }
        }
    }
}

private fun contentUri(ctx: Context, path: String): Uri =
    FileProvider.getUriForFile(ctx, ctx.packageName + ".files", File(path))

private fun mimeOf(path: String): String =
    android.webkit.MimeTypeMap.getSingleton().getMimeTypeFromExtension(File(path).extension.lowercase()) ?: "application/octet-stream"

fun openFile(ctx: Context, path: String, s: AppState) {
    val uri = contentUri(ctx, path)
    val i = Intent(Intent.ACTION_VIEW).setDataAndType(uri, mimeOf(path)).addFlags(Intent.FLAG_GRANT_READ_URI_PERMISSION)
    try {
        ctx.startActivity(Intent.createChooser(i, "Aç"))
    } catch (_: Exception) {
        s.notice = "Bu dosyayı açabilecek bir uygulama yok."
    }
}

fun shareFile(ctx: Context, path: String, s: AppState) {
    val uri = contentUri(ctx, path)
    val i = Intent(Intent.ACTION_SEND).setType(mimeOf(path)).putExtra(Intent.EXTRA_STREAM, uri)
        .addFlags(Intent.FLAG_GRANT_READ_URI_PERMISSION)
    i.clipData = ClipData.newRawUri(File(path).name, uri)
    try {
        ctx.startActivity(Intent.createChooser(i, "Paylaş"))
    } catch (_: Exception) {
        s.notice = "Paylaşılamadı."
    }
}

// ------------------------------------------------------------------------------ Parmak izi

/** TrustRequired: kişinin adı, 4'erli parmak izi, "Doğruladım, gönder" (alımda "al") / "Vazgeç". */
@Composable
private fun TrustSheet(p: TrustPrompt, onApprove: () -> Unit, onCancel: () -> Unit) {
    val changed = p.pending.any { it.contact.trust == Trust.CHANGED }
    val state = rememberModalBottomSheetState(skipPartiallyExpanded = true)
    ModalBottomSheet(onDismissRequest = onCancel, sheetState = state, containerColor = MaterialTheme.colorScheme.surface) {
        Column(Modifier.fillMaxWidth().padding(horizontal = 24.dp).padding(bottom = 24.dp).verticalScroll(rememberScrollState()), verticalArrangement = Arrangement.spacedBy(14.dp)) {
            Icon(painterResource(R.drawable.ic_fingerprint), null, Modifier.size(40.dp), tint = MaterialTheme.colorScheme.secondary)
            Text(if (changed) "Parmak izi değişti" else "Kişiyi doğrulayın", style = MaterialTheme.typography.titleLarge, modifier = Modifier.semantics { heading() })
            Text(
                if (changed) "Bu kişinin cihazının parmak izi daha önce doğruladığınızdan farklı. Yüz yüze ya da telefonda karşılaştırmadan ${if (p.receiving) "dosyayı almayın. Dosya henüz indirilmedi." else "göndermeyin."}"
                else "Aşağıdaki parmak izini kişinin kendi Ayarlar ekranındakiyle yüz yüze ya da telefonda karşılaştırın. Aynıysa gönderebilirsiniz.",
                style = MaterialTheme.typography.bodyMedium, color = MaterialTheme.colorScheme.onSurfaceVariant,
            )
            p.pending.forEach { d ->
                Row(verticalAlignment = Alignment.CenterVertically) {
                    Avatar(d.contact.displayName, 40)
                    Spacer(Modifier.width(12.dp))
                    Column(Modifier.weight(1f)) {
                        Text(d.contact.displayName, style = MaterialTheme.typography.titleSmall)
                        Text(d.contact.deviceName, style = MaterialTheme.typography.bodySmall, color = MaterialTheme.colorScheme.onSurfaceVariant)
                    }
                    TrustBadge(d.contact.trust)
                }
                Fingerprint(d.contact.fingerprint)
                if (d.contact.trust == Trust.CHANGED) d.storedFingerprint?.let {
                    Text("Önceki parmak izi: ${groupFingerprint(it)}", style = MaterialTheme.typography.bodySmall, color = MaterialTheme.colorScheme.onSurfaceVariant)
                }
            }
            Button(
                onClick = onApprove,
                modifier = Modifier.fillMaxWidth().height(52.dp).testTag("trustApprove"), shape = RoundedCornerShape(12.dp),
            ) { Text(if (p.receiving) "Doğruladım, al" else "Doğruladım, gönder") }
            TextButton(onCancel, Modifier.fillMaxWidth().height(48.dp)) { Text("Vazgeç") }
        }
    }
}

// ------------------------------------------------------------------------------ Kişi seçimi

private fun List<Contact>.matching(q: String): List<Contact> = q.trim().lowercase(TR).let { t ->
    if (t.isEmpty()) this else filter { t in it.displayName.lowercase(TR) || t in it.deviceName.lowercase(TR) }
}

@Composable
fun ContactSheet(s: AppState, title: String, multi: Boolean, onDismiss: () -> Unit, onPick: (List<Contact>, String) -> Unit) {
    val chosen = remember { mutableStateListOf<String>() }
    var groupTitle by remember { mutableStateOf("") }
    var q by remember { mutableStateOf("") }
    val state = rememberModalBottomSheetState(skipPartiallyExpanded = true)
    val people = s.contacts.matching(q)
    ModalBottomSheet(onDismissRequest = onDismiss, sheetState = state, containerColor = MaterialTheme.colorScheme.surface) {
        Column(Modifier.fillMaxWidth().padding(horizontal = 16.dp).padding(bottom = 16.dp)) {
            Text(title, style = MaterialTheme.typography.titleLarge, modifier = Modifier.padding(bottom = 8.dp).semantics { heading() })
            OutlinedTextField(q, { q = it }, placeholder = { Text("Kişi ara") }, singleLine = true, shape = RoundedCornerShape(12.dp), modifier = Modifier.fillMaxWidth())
            LazyColumn(Modifier.heightIn(max = 420.dp)) {
                if (people.isEmpty()) item("e") { Text("Kişi bulunamadı.", Modifier.padding(16.dp)) }
                items(people, key = { it.deviceId }) { c ->
                    Row(
                        Modifier.fillMaxWidth().combinedClickable(onClick = {
                            if (multi) { if (c.deviceId in chosen) chosen.remove(c.deviceId) else chosen.add(c.deviceId) } else onPick(listOf(c), "")
                        }).padding(vertical = 10.dp).testTag("contact_${c.displayName}"),
                        verticalAlignment = Alignment.CenterVertically,
                    ) {
                        Avatar(c.displayName, 40)
                        Spacer(Modifier.width(12.dp))
                        Column(Modifier.weight(1f)) {
                            Text(c.displayName, style = MaterialTheme.typography.titleSmall)
                            Text(c.deviceName, style = MaterialTheme.typography.bodySmall, color = MaterialTheme.colorScheme.onSurfaceVariant)
                        }
                        if (multi) Checkbox(c.deviceId in chosen, null) else TrustBadge(c.trust)
                    }
                }
            }
            val users = chosen.mapNotNull { id -> s.contacts.firstOrNull { it.deviceId == id }?.userId }.distinct()
            if (multi && users.size > 1) {
                OutlinedTextField(groupTitle, { groupTitle = it }, label = { Text("Grup adı") }, singleLine = true, modifier = Modifier.fillMaxWidth())
            }
            if (multi) Button(
                { onPick(s.contacts.filter { it.deviceId in chosen }, groupTitle) }, enabled = chosen.isNotEmpty(),
                modifier = Modifier.fillMaxWidth().padding(top = 12.dp).height(52.dp), shape = RoundedCornerShape(12.dp),
            ) { Text(if (users.size > 1) "Grubu oluştur" else "Sohbet başlat") }
        }
    }
}

// ------------------------------------------------------------------------------ Dosyalar

@Composable
private fun FilesScreen(s: AppState) {
    val ctx = LocalContext.current
    var sub by rememberSaveable { mutableStateOf(0) }
    var q by rememberSaveable { mutableStateOf("") }
    // iOS gibi önce kişi, sonra dosya: FAB → kişi → dosya (seçilince gönderim başlar).
    var choosing by remember { mutableStateOf(false) }
    var target by rememberSaveable { mutableStateOf<String?>(null) }
    var refreshing by remember { mutableStateOf(false) }
    val pick = rememberLauncherForActivityResult(ActivityResultContracts.OpenDocument()) { uri ->
        val contact = s.contacts.firstOrNull { it.deviceId == target }
        target = null
        if (uri != null && contact != null) s.sendFile(contact, uri)
    }
    LaunchedEffect(Unit) { s.refreshTransfers(); if (s.contacts.isEmpty()) s.refreshContacts() }
    LaunchedEffect(refreshing) { if (refreshing) { s.refreshTransfers(); delay(700); refreshing = false } }
    if (choosing) {
        ContactSheet(s, "Kime gönderilsin?", multi = false, onDismiss = { choosing = false }) { list, _ ->
            choosing = false; target = list.first().deviceId; pick.launch(arrayOf("*/*"))
        }
    }
    ListScaffold(
        "Dosyalar", q, { q = it },
        fab = {
            ExtendedFloatingActionButton(
                onClick = { s.refreshContacts(); choosing = true },
                icon = { Icon(painterResource(R.drawable.ic_send), null) }, text = { Text("Dosya gönder") },
                containerColor = MaterialTheme.colorScheme.primary, contentColor = MaterialTheme.colorScheme.onPrimary,
                modifier = Modifier.testTag("sendFile"),
            )
        },
    ) { pad ->
        Column(Modifier.padding(pad).fillMaxSize()) {
            TabRow(selectedTabIndex = sub, containerColor = MaterialTheme.colorScheme.background) {
                Tab(sub == 0, { sub = 0 }, text = { Text("Gelen") })
                Tab(sub == 1, { sub = 1 }, text = { Text("Giden") })
            }
            val all = if (sub == 0) s.transfers.inbox else s.transfers.outbox
            val list = all.filter { q.isBlank() || (it.fileName ?: "").contains(q, true) || (it.peerName ?: "").contains(q, true) }
                .sortedByDescending { it.createdAt }
            PullToRefreshBox(isRefreshing = refreshing, onRefresh = { refreshing = true }, modifier = Modifier.fillMaxSize()) {
                LazyColumn(Modifier.fillMaxSize(), contentPadding = PaddingValues(bottom = 96.dp)) {
                    if (list.isEmpty()) item("empty") {
                        EmptyState(
                            if (sub == 0) R.drawable.ic_inbox else R.drawable.ic_outbox,
                            if (sub == 0) "Gelen dosya yok" else "Gönderilen dosya yok",
                            if (sub == 0) "Size gönderilen dosyalar burada görünür; kabul edince doğrulanıp kaydedilir." else "“Dosya gönder”e dokunun, kişiyi ve dosyayı seçin.",
                        )
                    }
                    items(list, key = { it.transferId }) { t -> TransferItem(s, t, ctx, Modifier.animateItem()) }
                }
            }
        }
    }
}

@Composable
private fun TransferItem(s: AppState, t: TransferInfo, ctx: Context, modifier: Modifier) {
    val saved = s.received[t.transferId]
    val incoming = t.direction == Direction.INCOMING
    val cancellable = !incoming && !t.terminal
    val haptic = LocalHapticFeedback.current
    val dismiss = rememberSwipeToDismissBoxState(confirmValueChange = { v ->
        if (v == SwipeToDismissBoxValue.EndToStart && cancellable) {
            haptic.performHapticFeedback(HapticFeedbackType.LongPress); s.cancel(t.transferId)
        }
        false
    })
    SwipeToDismissBox(
        dismiss, modifier = modifier,
        enableDismissFromStartToEnd = false, enableDismissFromEndToStart = cancellable,
        backgroundContent = {
            Box(Modifier.fillMaxSize().background(LocalTones.current.err.second).padding(horizontal = 24.dp), contentAlignment = Alignment.CenterEnd) {
                Text("İptal et", color = LocalTones.current.err.first, fontWeight = FontWeight.Bold)
            }
        },
    ) {
        val (label, tone) = transferLabel(t, saved != null)
        Column(
            Modifier.fillMaxWidth().background(MaterialTheme.colorScheme.background).padding(horizontal = 16.dp, vertical = 12.dp)
                .semantics(mergeDescendants = true) {
                    if (cancellable) customActions = listOf(CustomAccessibilityAction("İptal et") { s.cancel(t.transferId); true })
                },
            verticalArrangement = Arrangement.spacedBy(8.dp),
        ) {
            Row(verticalAlignment = Alignment.CenterVertically) {
                val who = peer(s, t)
                Avatar(who ?: "?", 44)
                Spacer(Modifier.width(12.dp))
                Column(Modifier.weight(1f)) {
                    Text(t.fileName ?: "Şifreli dosya", style = MaterialTheme.typography.titleSmall, maxLines = 1, overflow = TextOverflow.Ellipsis)
                    Text(
                        "${if (incoming) "Gönderen" else "Alıcı"}: ${who ?: "—"} · ${humanSize(t.sizeBytes.toLong())} · ${shortWhen(t.createdAt)}",
                        style = MaterialTheme.typography.bodySmall, color = MaterialTheme.colorScheme.onSurfaceVariant, maxLines = 1, overflow = TextOverflow.Ellipsis,
                    )
                }
            }
            Row(verticalAlignment = Alignment.CenterVertically, horizontalArrangement = Arrangement.spacedBy(8.dp)) {
                StatusChip(label, tone)
                Spacer(Modifier.weight(1f))
                if (incoming && !t.terminal && saved == null && s.progress[t.transferId] == null) {
                    OutlinedButton({ s.reject(t.transferId) }, shape = RoundedCornerShape(20.dp)) { Text("Reddet") }
                    Button({ s.accept(t.transferId) }, shape = RoundedCornerShape(20.dp), modifier = Modifier.testTag("accept")) { Text("Kabul et") }
                }
                if (saved != null) {
                    TextButton({ openFile(ctx, saved, s) }) { Text("Aç") }
                    TextButton({ shareFile(ctx, saved, s) }) { Text("Paylaş") }
                }
            }
            s.progress[t.transferId]?.let { p ->
                val frac = if (p.total > 0) p.done.toFloat() / p.total else 0f
                LinearProgressIndicator(progress = { frac }, modifier = Modifier.fillMaxWidth().semantics { contentDescription = "İlerleme yüzde ${(frac * 100).toInt()}" })
            }
            reasonText(t)?.let { Text(it, style = MaterialTheme.typography.bodySmall, color = MaterialTheme.colorScheme.onSurfaceVariant) }
        }
        HorizontalDivider(color = MaterialTheme.colorScheme.outlineVariant, modifier = Modifier.padding(start = 72.dp))
    }
}

/** Sunucunun durum kodlarını kullanıcı diline çevirir; bilgi niteliğindeki kodlar gösterilmez. */
private fun reasonText(t: TransferInfo): String? = when (t.reason) {
    "RECIPIENT_OFFLINE" -> if (t.terminal) null else "Alıcı şu an çevrimdışı; çevrimiçi olunca iletilecek."
    "TTL_EXPIRED" -> "Saklama süresi doldu."
    "SENDER_CANCELLED" -> if (t.direction == Direction.INCOMING) "Gönderen iptal etti." else null
    "INTEGRITY_FAILED" -> "Dosya doğrulanamadı; yeniden gönderilmesi gerekir."
    "NO_CAPACITY" -> "Kurum sunucusunda yer yok. Daha sonra yeniden deneyin."
    "CHUNK_LOST", "CHUNK_CORRUPT", "RESTORED_WITHOUT_DATA" -> "Dosya sunucuda kullanılamıyor; yeniden gönderilmesi gerekir."
    else -> null
}

/** Çekirdek gönderen/alıcı adını vermezse dizinden bulunur. */
private fun peer(s: AppState, t: TransferInfo): String? {
    t.peerName?.let { return it.substringBefore(" (") }
    val uid = if (t.direction == Direction.INCOMING) t.senderUserId else t.recipientUserId
    return s.contacts.firstOrNull { it.userId == uid }?.displayName
        ?: s.chats.flatMap { it.members }.firstOrNull { it.userId == uid }?.displayName
}

@Composable
private fun StatusChip(text: String, tone: Tone) {
    val t = LocalTones.current
    val (fg, bg) = when (tone) { Tone.Ok -> t.ok; Tone.Warn -> t.warn; Tone.Err -> t.err; Tone.Info -> t.info }
    Text(text, color = fg, style = MaterialTheme.typography.labelMedium, modifier = Modifier.background(bg, RoundedCornerShape(12.dp)).padding(horizontal = 10.dp, vertical = 4.dp))
}

// ------------------------------------------------------------------------------ Kişiler

@Composable
private fun ContactsScreen(s: AppState) {
    var q by rememberSaveable { mutableStateOf("") }
    var selected by remember { mutableStateOf<Contact?>(null) }
    var sendTo by remember { mutableStateOf<Contact?>(null) }
    val pick = rememberLauncherForActivityResult(ActivityResultContracts.OpenDocument()) { uri ->
        val c = sendTo
        if (uri != null && c != null) s.sendFile(c, uri)
        sendTo = null
    }
    LaunchedEffect(Unit) { s.refreshContacts() }
    val people = s.contacts.matching(q)
    selected?.let { c ->
        ModalBottomSheet({ selected = null }, sheetState = rememberModalBottomSheetState(skipPartiallyExpanded = true), containerColor = MaterialTheme.colorScheme.surface) {
            Column(Modifier.fillMaxWidth().padding(horizontal = 24.dp).padding(bottom = 24.dp), horizontalAlignment = Alignment.CenterHorizontally, verticalArrangement = Arrangement.spacedBy(12.dp)) {
                Avatar(c.displayName, 72)
                Text(c.displayName, style = MaterialTheme.typography.titleLarge)
                Text(c.deviceName, style = MaterialTheme.typography.bodyMedium, color = MaterialTheme.colorScheme.onSurfaceVariant)
                TrustBadge(c.trust)
                Fingerprint(c.fingerprint)
                Row(horizontalArrangement = Arrangement.spacedBy(12.dp)) {
                    Button({ selected = null; s.createChat(listOf(c), "") }, Modifier.weight(1f).height(52.dp), shape = RoundedCornerShape(12.dp)) { Text("Mesaj") }
                    OutlinedButton({ selected = null; sendTo = c; pick.launch(arrayOf("*/*")) }, Modifier.weight(1f).height(52.dp), shape = RoundedCornerShape(12.dp)) { Text("Dosya gönder") }
                }
            }
        }
    }
    ListScaffold("Kişiler", q, { q = it }) { pad ->
        LazyColumn(Modifier.padding(pad).fillMaxSize()) {
            if (people.isEmpty()) item("empty") { EmptyState(R.drawable.ic_members, "Kişi bulunamadı", if (q.isBlank()) "Kurum dizininde henüz başka kişi yok." else "Aramayı değiştirip yeniden deneyin.") }
            items(people, key = { it.deviceId }) { c ->
                Row(
                    Modifier.fillMaxWidth().combinedClickable(onClick = { selected = c }).padding(horizontal = 16.dp, vertical = 10.dp),
                    verticalAlignment = Alignment.CenterVertically,
                ) {
                    Avatar(c.displayName)
                    Spacer(Modifier.width(14.dp))
                    Column(Modifier.weight(1f)) {
                        Text(c.displayName, style = MaterialTheme.typography.titleSmall)
                        Text(c.deviceName, style = MaterialTheme.typography.bodySmall, color = MaterialTheme.colorScheme.onSurfaceVariant)
                    }
                    TrustBadge(c.trust)
                }
            }
        }
    }
}

// ------------------------------------------------------------------------------ Ayarlar

/** Okundu (çift mavi tik); giden balonun koyu zemininde okunur açık mavi. */
private val ReadBlue = Color(0xFF8AD4FF)

@Composable
private fun SettingsScreen(s: AppState) {
    var confirm by remember { mutableStateOf(false) }
    LaunchedEffect(Unit) { s.refreshReadReceipts() }
    if (confirm) AlertDialog(
        onDismissRequest = { confirm = false },
        title = { Text("Çıkış yap") },
        text = { Text("Oturum kapatılacak. Cihaz kaydı ve anahtarlar bu telefonda kalır; parolanızla yeniden girebilirsiniz.") },
        confirmButton = { TextButton({ confirm = false; s.logout() }, modifier = Modifier.testTag("logoutConfirm")) { Text("Çıkış yap") } },
        dismissButton = { TextButton({ confirm = false }) { Text("Vazgeç") } },
    )
    val st = s.status
    ListScaffold("Ayarlar") { pad ->
        Column(Modifier.padding(pad).fillMaxSize().verticalScroll(rememberScrollState())) {
            Row(Modifier.fillMaxWidth().padding(16.dp), verticalAlignment = Alignment.CenterVertically) {
                Avatar(s.me?.displayName ?: "?", 64)
                Spacer(Modifier.width(16.dp))
                Column {
                    Text(s.me?.displayName ?: "—", style = MaterialTheme.typography.titleLarge)
                    Text("@" + (s.me?.username ?: ""), style = MaterialTheme.typography.bodyMedium, color = MaterialTheme.colorScheme.onSurfaceVariant)
                }
            }
            Section("Bu cihazın parmak izi")
            Panel {
                Text("Başkaları size ilk kez dosya ya da mesaj gönderirken bu izi görür. Sorulursa buradan okuyun.", style = MaterialTheme.typography.bodySmall)
                Fingerprint(st?.deviceFingerprint, "Cihaz parmak izi")
            }
            Section("Gizlilik")
            Panel {
                val rr = s.readReceipts
                val org = rr?.organizationEnabled == true
                Row(Modifier.fillMaxWidth(), verticalAlignment = Alignment.CenterVertically) {
                    Text("Okundu bilgisi", style = MaterialTheme.typography.titleSmall, modifier = Modifier.weight(1f))
                    Switch(
                        checked = rr?.enabled ?: true,
                        onCheckedChange = { s.setReadReceipts(it) },
                        enabled = org && !s.busy,
                        modifier = Modifier.testTag("readReceipts"),
                    )
                }
                Text(
                    if (rr != null && !org) "Kurumunuz kapattı." else "Kapatırsanız siz de başkalarının okundu bilgisini görmezsiniz.",
                    style = MaterialTheme.typography.bodySmall,
                    color = MaterialTheme.colorScheme.onSurfaceVariant,
                )
            }
            Section("Bağlantı")
            Panel {
                KV("Sunucu", st?.edgeUrl)
                KV("Cihaz kimliği", st?.deviceId)
                KV("Anahtar deposu", st?.keystore)
                KV("Doğrudan bağlantı (P2P)", "Mobilde kapalı; aktarımlar sunucu üzerinden şifreli")
            }
            Panel {
                OutlinedButton({ confirm = true }, Modifier.fillMaxWidth().height(52.dp).testTag("logout"), shape = RoundedCornerShape(12.dp),
                    colors = ButtonDefaults.outlinedButtonColors(contentColor = MaterialTheme.colorScheme.error)) {
                    Icon(painterResource(R.drawable.ic_logout), null); Spacer(Modifier.width(8.dp)); Text("Çıkış yap")
                }
            }
            Spacer(Modifier.height(24.dp))
        }
    }
}

@Composable
private fun KV(k: String, v: String?) {
    Column {
        Text(k, style = MaterialTheme.typography.labelMedium, color = MaterialTheme.colorScheme.onSurfaceVariant)
        Text(v ?: "—", style = MaterialTheme.typography.bodyMedium)
    }
}
