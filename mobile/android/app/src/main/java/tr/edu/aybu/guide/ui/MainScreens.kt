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
import androidx.compose.foundation.clickable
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
import androidx.compose.foundation.selection.toggleable
import androidx.compose.foundation.shape.CircleShape
import androidx.compose.foundation.shape.RoundedCornerShape
import androidx.compose.foundation.verticalScroll
import androidx.compose.material3.AlertDialog
import androidx.compose.material3.Button
import androidx.compose.material3.ButtonDefaults
import androidx.compose.material3.CircularProgressIndicator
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
import androidx.compose.runtime.key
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
import androidx.compose.ui.semantics.Role
import androidx.compose.ui.semantics.selected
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
import java.time.ZoneId
import java.time.format.DateTimeFormatter
import kotlin.math.roundToInt
import kotlinx.coroutines.delay
import tr.edu.aybu.guide.AppState
import tr.edu.aybu.guide.Blank
import tr.edu.aybu.guide.ListState
import tr.edu.aybu.guide.R
import tr.edu.aybu.guide.TR
import tr.edu.aybu.guide.Tone
import tr.edu.aybu.guide.TrustPrompt
import tr.edu.aybu.guide.approvals
import tr.edu.aybu.guide.blank
import tr.edu.aybu.guide.certNotice
import tr.edu.aybu.guide.deadline
import tr.edu.aybu.guide.failedNotice
import tr.edu.aybu.guide.groupFingerprint
import tr.edu.aybu.guide.needsOwnTick
import tr.edu.aybu.guide.notedTransfer
import tr.edu.aybu.guide.parseTime
import tr.edu.aybu.guide.senderNote
import tr.edu.aybu.guide.sharedState
import tr.edu.aybu.guide.transferLabel
import tr.edu.aybu.guide.transferNote
import tr.edu.aybu.guide.trustButtons
import tr.edu.aybu.guide.trustIntro
import tr.edu.aybu.guide.trustStateText
import tr.edu.aybu.guide.trustText
import tr.edu.aybu.guide.trustTitle
import uniffi.guide_mobile_core.Chat
import uniffi.guide_mobile_core.Contact
import uniffi.guide_mobile_core.Direction
import uniffi.guide_mobile_core.Message
import uniffi.guide_mobile_core.MessageStatus
import uniffi.guide_mobile_core.TransferInfo
import uniffi.guide_mobile_core.Trust
import uniffi.guide_mobile_core.TrustReason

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
    s.trustPrompt?.let { p -> key(p) { TrustSheet(p, s.myId, onApprove = { s.approveTrust(p, it) }, onCancel = { s.cancelTrust(p) }) } }
    Box(Modifier.fillMaxSize().background(MaterialTheme.colorScheme.background)) {
        val f = s.fatal
        when {
            f != null -> Column(Modifier.padding(24.dp).testTag("fatal")) { Spacer(Modifier.height(64.dp)); Callout(f, Tone.Err) }
            s.status == null -> SetupBackdrop {}
            !s.inside -> SetupWizard(s)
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
        AnimatedVisibility(s.reconnecting && s.inside, enter = slideInVertically(), exit = slideOutVertically()) {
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
    if (s.me == null) return OfflineHome(s)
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

/** Oturum henüz sürdürülemedi: yalnız telefondaki sohbetler okunur, parolayla giriş her an açıktır. */
@Composable
private fun OfflineHome(s: AppState) = Scaffold(
    containerColor = MaterialTheme.colorScheme.background,
    bottomBar = {
        TextButton({ s.askLogin() }, Modifier.fillMaxWidth().navigationBarsPadding().height(56.dp).testTag("askLogin")) { Text("Parolayla giriş yap") }
    },
) { pad -> Box(Modifier.padding(bottom = pad.calculateBottomPadding()).testTag("offline")) { ChatsScreen(s) } }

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
    c?.title ?: c?.members?.filter { it.userId != s.myId }?.joinToString { it.displayName }?.ifBlank { null } ?: "Sohbet"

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

/** Boş listenin yerine: bekleniyor, alınamadı ya da gerçekten boş ([title], [body]). */
@Composable
private fun EmptyList(state: ListState, icon: Int, title: String, body: String, retry: () -> Unit) = when (state.blank()) {
    Blank.LOADING -> Column(
        Modifier.fillMaxWidth().padding(64.dp).testTag("listLoading").semantics(mergeDescendants = true) { contentDescription = "Yükleniyor" },
        horizontalAlignment = Alignment.CenterHorizontally,
    ) { CircularProgressIndicator() }
    Blank.FAILED -> Column(Modifier.fillMaxWidth().testTag("listFailed"), horizontalAlignment = Alignment.CenterHorizontally) {
        EmptyState(icon, "Alınamadı", state.problem ?: "Yeniden deneyin.")
        OutlinedButton(retry, shape = RoundedCornerShape(12.dp)) { Text("Yeniden dene") }
    }
    Blank.NONE -> EmptyState(icon, title, body)
}

/** Dolu listenin üstünde: gösterilenler neden güncel değil. */
@Composable
private fun StaleNotice(state: ListState) {
    state.problem?.let { Callout(it, Tone.Warn, Modifier.padding(horizontal = 16.dp, vertical = 6.dp).testTag("stale")) }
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
        text = {
            val names = s.chats.filter { it.conversationId in selected }.joinToString("\n") { "• ${chatName(s, it)}" }
            Text("Şu gruplardan ayrılacaksınız:\n$names\n\nBu işlem geri alınamaz.", Modifier.testTag("leaveNames"))
        },
        confirmButton = { TextButton({ confirmLeave = false; selected.toList().forEach { s.leaveChat(it) }; selected.clear() }) { Text("Ayrıl") } },
        dismissButton = { TextButton({ confirmLeave = false }) { Text("Vazgeç") } },
    )
    val list = s.chats.filter { q.isBlank() || chatName(s, it).contains(q, ignoreCase = true) }
    ListScaffold(
        "Sohbetler", q, { q = it },
        fab = {
            if (selected.isEmpty() && s.me != null) ExtendedFloatingActionButton(
                onClick = { s.refreshContacts(); create = true },
                icon = { Icon(painterResource(R.drawable.ic_chat), null) }, text = { Text("Yeni sohbet") },
                containerColor = MaterialTheme.colorScheme.primary, contentColor = MaterialTheme.colorScheme.onPrimary,
                modifier = Modifier.testTag("newChat"),
            )
        },
        selectionBar = if (selected.isEmpty()) null else ({
            TopAppBar(
                title = { Text("${selected.size} seçildi", Modifier.semantics { liveRegion = LiveRegionMode.Polite }) },
                navigationIcon = { IconButton({ selected.clear() }) { Icon(painterResource(R.drawable.ic_cancel), "Seçimi kaldır") } },
                actions = {
                    // İkili sohbetten ayrılınamaz (edge reddeder).
                    if (s.me != null && selected.all { id -> s.chats.any { it.conversationId == id && it.group } }) {
                        IconButton({ confirmLeave = true }) { Icon(painterResource(R.drawable.ic_logout), "Gruptan ayrıl") }
                    }
                },
                colors = TopAppBarDefaults.topAppBarColors(containerColor = MaterialTheme.colorScheme.primaryContainer),
            )
        }),
    ) { pad ->
        PullToRefreshBox(isRefreshing = refreshing, onRefresh = { refreshing = true }, modifier = Modifier.padding(pad).fillMaxSize()) {
            LazyColumn(Modifier.fillMaxSize(), contentPadding = PaddingValues(bottom = 96.dp)) {
                certNotice(s.status?.certState, s.status?.certExpiresAt)?.let { text ->
                    item("cert") { Callout(text, Tone.Warn, Modifier.padding(horizontal = 16.dp, vertical = 6.dp).testTag("certNotice")) }
                }
                if (s.storeDamaged) item("damaged") {
                    Callout(
                        "Bu telefondaki mesaj geçmişinin bir kısmı okunamıyor. Okunabilen mesajlar kurtarılabilir; bozuk dosya kenarda saklanır.",
                        Tone.Warn, Modifier.padding(horizontal = 16.dp, vertical = 6.dp), "Mesajları kurtar",
                    ) { s.recoverStore() }
                }
                failedNotice(s.failedMessages)?.let { text ->
                    item("failed") { Callout(text, Tone.Warn, Modifier.padding(horizontal = 16.dp, vertical = 6.dp).testTag("failedMessages")) }
                }
                if (list.isNotEmpty()) item("stale") { StaleNotice(s.chatState) }
                if (list.isEmpty()) item("empty") {
                    if (s.chats.isNotEmpty()) EmptyState(R.drawable.ic_chat, "Sonuç yok", "Aramayı değiştirip yeniden deneyin.")
                    else EmptyList(s.chatState, R.drawable.ic_chat, "Henüz sohbet yok", "Bir kişiyle konuşmaya başlamak için “Yeni sohbet”e dokunun.") { s.refreshChats() }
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
                            .semantics { if (selected.isNotEmpty()) this.selected = isSel }
                            .testTag("chat_${c.conversationId}")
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
        if (uri != null) s.shareFile(id, uri)
    }
    val rows = remember(s.messages.toList()) {
        val out = mutableListOf<ChatRow>()
        var last: LocalDate? = null
        s.messages.forEach { m ->
            val d = localDate(m.displayTime)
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
                    if (chat?.group == true && s.me != null) Box {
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
            if (rows.isNotEmpty()) StaleNotice(s.messageState)
            LazyColumn(
                Modifier.weight(1f).fillMaxWidth(), state = list,
                contentPadding = PaddingValues(horizontal = 10.dp, vertical = 12.dp),
                verticalArrangement = Arrangement.spacedBy(4.dp),
            ) {
                if (rows.isEmpty()) item("empty") {
                    EmptyList(
                        s.messageState, R.drawable.ic_chat_encrypted, "Henüz mesaj yok",
                        "Mesajlar ve dosyalar uçtan uca şifrelenir. İlk mesajı siz yazın.",
                    ) { s.refreshMessages() }
                }
                items(rows, key = { it.key }, contentType = { if (it is ChatRow.Day) 0 else 1 }) { r ->
                    when (r) {
                        is ChatRow.Day -> DayChip(r.date)
                        is ChatRow.Msg -> Bubble(s, r.m, chat) { s.replyTo = r.m; haptic.performHapticFeedback(HapticFeedbackType.TextHandleMove) }
                    }
                }
            }
            // Oturum yokken yalnız telefondaki geçmiş okunur.
            if (s.me != null) Composer(s, id, text, { s.drafts[id] = it }, onAttach = { attach.launch(arrayOf("*/*")) }, onSend = {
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
private fun Composer(s: AppState, id: String, text: String, onText: (String) -> Unit, onAttach: () -> Unit, onSend: () -> Unit, chat: Chat?) {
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
            IconButton(onAttach, Modifier.testTag("attach")) { Icon(painterResource(R.drawable.ic_attach), "Dosya ekle") }
            OutlinedTextField(
                text, onText, placeholder = { Text("Mesaj") }, maxLines = 6,
                shape = RoundedCornerShape(22.dp),
                modifier = Modifier.weight(1f).heightIn(min = 48.dp).testTag("messageInput"),
            )
            Spacer(Modifier.width(4.dp))
            // Yalnız aynı sohbette yolda olan mesaj bekletir; süren dosya aktarımı yazışmayı durdurmaz.
            val enabled = text.isNotBlank() && id !in s.sending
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
    val bg = if (out) LocalTones.current.bubble else MaterialTheme.colorScheme.surface
    val fg = if (out) Color.White else MaterialTheme.colorScheme.onSurface
    val shape = if (out) RoundedCornerShape(16.dp, 16.dp, 4.dp, 16.dp) else RoundedCornerShape(16.dp, 16.dp, 16.dp, 4.dp)
    val replied = m.replyTo?.let { rid -> s.messages.firstOrNull { it.messageId == rid } }
    val time = clock(m.displayTime)
    // Tek tik: gönderildi; çift gri tik: teslim edildi; çift mavi tik: herkes okudu.
    val tick = when {
        !out -> ""
        m.status == MessageStatus.READ -> "okundu"
        m.readCount > 0u -> "${m.readCount}/${m.recipientUsers} kişi okudu"
        m.status == MessageStatus.DELIVERED -> "teslim edildi"
        m.deliveredDevices > 0u -> "${m.deliveredDevices}/${m.recipientDevices} cihaza teslim edildi"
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
                    if (!out && m.senderTrust != Trust.KNOWN) Box(
                        Modifier.heightIn(min = 48.dp).clickable(onClickLabel = "Cihazı doğrula", role = Role.Button) { s.review(m) }.testTag("reviewSender"),
                        contentAlignment = Alignment.CenterStart,
                    ) { TrustBadge(m.senderTrust) }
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
                    if (out) { if (mine.isNotEmpty()) FileCard(s, mine, m.transferIds.size, true, fg, attached) }
                    else mine.forEach { tid -> FileCard(s, listOf(tid), 1, false, fg, attached) }
                    // A bare "📎 ad" caption only repeats the file card above it.
                    val caption = if (attached != null && mine.isNotEmpty()) "" else m.text
                    if (caption.isNotEmpty()) Text(caption, style = MaterialTheme.typography.bodyLarge, color = fg)
                    m.clockNote?.let { Text(it, style = MaterialTheme.typography.labelSmall, color = fg.copy(alpha = 0.8f)) }
                    Row(Modifier.align(Alignment.End), verticalAlignment = Alignment.CenterVertically) {
                        Text(time, style = MaterialTheme.typography.labelSmall, color = fg.copy(alpha = 0.7f))
                        if (out) {
                            Spacer(Modifier.width(4.dp))
                            Icon(
                                painterResource(if (m.status == MessageStatus.SENT) R.drawable.ic_tick else R.drawable.ic_tick_double),
                                tick,
                                tint = if (m.status == MessageStatus.READ) Brand.ReadTick else fg.copy(alpha = 0.8f),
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

/**
 * Balon içindeki dosya kartı: ad, boyut, ilerleme, durum; gelen dosyada Kabul/Reddet, alındıysa Aç/Paylaş/Sil.
 * Giden paylaşım [tids] ile alıcı cihaz sayısı ([devices]) kadar aktarımı tek kartta gösterir.
 */
@Composable
private fun FileCard(s: AppState, tids: List<String>, devices: Int, out: Boolean, fg: Color, nameHint: String? = null) {
    val ctx = LocalContext.current
    val tid = tids.first()
    val all = tids.mapNotNull { s.transfer(it) }
    val t = all.firstOrNull()
    val saved = s.received[tid]
    val p = tids.firstNotNullOfOrNull { s.progress[it] }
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
                    listOfNotNull(t?.let { humanSize(it.sizeBytes.toLong()) }, t?.let { if (devices > 1) sharedState(all, devices) else transferLabel(it, saved != null).first }).joinToString(" · "),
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
        if (p == null && tids.any { it in s.activeTransfers }) Waiting(fg)
        if (saved == null) notedTransfer(all)?.let { FileNotes(it, if (out) fg else null) }
        val stopped = all.filter { s.canResume(it) }
        if (stopped.isNotEmpty()) TextButton({ stopped.forEach { s.resume(it.transferId) } }) { Text("Devam et", color = fg) }
        if (!out && t != null && !t.terminal && saved == null && p == null && tid !in s.activeTransfers && s.me != null) {
            Row(horizontalArrangement = Arrangement.spacedBy(8.dp)) {
                Button({ s.accept(tid) }, Modifier.weight(1f).testTag("acceptInline"), shape = RoundedCornerShape(8.dp)) { Text("Kabul et") }
                OutlinedButton({ s.reject(tid) }, Modifier.weight(1f), shape = RoundedCornerShape(8.dp)) { Text("Reddet") }
            }
        }
        if (saved != null) SavedActions(s, tid, saved, ctx, fg)
    }
}

/** Kabul edildi ama ilk ilerleme henüz gelmedi (gönderen denetleniyor ya da sorusu yanıt bekliyor). */
@Composable
private fun Waiting(color: Color) =
    LinearProgressIndicator(Modifier.fillMaxWidth().semantics { contentDescription = "Bekleniyor" }, color = color, trackColor = color.copy(alpha = 0.2f))

/** Durumun altındaki satırlar: onaylanmamış gönderen, son alma zamanı, makbuz ve neden. [color]: koyu balonun metin rengi. */
@Composable
private fun FileNotes(t: TransferInfo, color: Color? = null) {
    val tones = LocalTones.current
    val plain = color ?: MaterialTheme.colorScheme.onSurfaceVariant
    @Composable fun line(text: String, tone: Tone) = Text(
        text, style = MaterialTheme.typography.bodySmall,
        color = color ?: when (tone) { Tone.Ok -> tones.ok.first; Tone.Warn -> tones.warn.first; Tone.Err -> tones.err.first; Tone.Info -> plain },
    )
    senderNote(t)?.let { line(it.first, it.second) }
    if (!t.terminal) deadline(t.expiresAt)?.let { line(it.first, it.second) }
    transferNote(t)?.let { line(it, Tone.Info) }
}

/** Aç, Paylaş ve dosyayı kaydıyla birlikte silen "Telefondan sil". */
@Composable
private fun SavedActions(s: AppState, tid: String, path: String, ctx: Context, color: Color) {
    var ask by remember { mutableStateOf(false) }
    if (ask) AlertDialog(
        onDismissRequest = { ask = false },
        title = { Text("Dosya telefondan silinsin mi?") },
        text = { Text("${File(path).name} bu telefondan silinir. Yeniden almak için gönderenden istemeniz gerekir.") },
        confirmButton = { TextButton({ ask = false; s.deleteReceived(tid) }, Modifier.testTag("deleteFileConfirm")) { Text("Telefondan sil") } },
        dismissButton = { TextButton({ ask = false }) { Text("Vazgeç") } },
    )
    Row {
        TextButton({ openFile(ctx, path, s) }) { Text("Aç", color = color) }
        TextButton({ shareFile(ctx, path, s) }) { Text("Paylaş", color = color) }
        TextButton({ ask = true }, Modifier.testTag("deleteFile")) { Text("Sil", color = color) }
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

/**
 * Onay sayfası: her cihaz için neden sorulduğu, kişinin adı ve 4'erli parmak izi. Değişmiş cihaz kendi kutusuyla
 * onaylanır ve büyük düğme o zaman vazgeçmektir.
 */
@Composable
private fun TrustSheet(p: TrustPrompt, myId: String?, onApprove: (Set<String>) -> Unit, onCancel: () -> Unit) {
    val ticked = remember { mutableStateListOf<String>() }
    val buttons = trustButtons(p.pending, p.use)
    val state = rememberModalBottomSheetState(skipPartiallyExpanded = true)
    val muted = MaterialTheme.colorScheme.onSurfaceVariant
    ModalBottomSheet(onDismissRequest = onCancel, sheetState = state, containerColor = MaterialTheme.colorScheme.surface) {
        Column(Modifier.fillMaxWidth().padding(horizontal = 24.dp).padding(bottom = 24.dp).verticalScroll(rememberScrollState()), verticalArrangement = Arrangement.spacedBy(14.dp)) {
            Icon(painterResource(R.drawable.ic_fingerprint), null, Modifier.size(40.dp), tint = MaterialTheme.colorScheme.secondary)
            Text(trustTitle(p.pending), style = MaterialTheme.typography.titleLarge, modifier = Modifier.semantics { heading() })
            Text(trustIntro(p.use), style = MaterialTheme.typography.bodyMedium, color = muted)
            p.pending.forEach { d ->
                val id = d.contact.deviceId
                Row(verticalAlignment = Alignment.CenterVertically) {
                    Avatar(d.contact.displayName, 40)
                    Spacer(Modifier.width(12.dp))
                    Column(Modifier.weight(1f)) {
                        Text(d.contact.displayName, style = MaterialTheme.typography.titleSmall)
                        Text(d.contact.deviceName, style = MaterialTheme.typography.bodySmall, color = muted)
                    }
                    TrustBadge(d.contact.trust)
                }
                Text(trustText(d, myId), style = MaterialTheme.typography.bodyMedium)
                Fingerprint(d.contact.fingerprint)
                if (d.reason == TrustReason.KEY_CHANGED) d.storedFingerprint?.let {
                    Text("Önceki parmak izi: ${groupFingerprint(it)}", style = MaterialTheme.typography.bodySmall, color = muted)
                }
                if (needsOwnTick(d)) CheckRow(OWN_TICK, id in ticked, "tick_$id") { on -> if (on) ticked.add(id) else ticked.remove(id) }
            }
            val ok = approvals(p.pending, ticked.toSet()) != null
            val approve = { onApprove(ticked.toSet()) }
            if (buttons.declineFirst) {
                Button(onCancel, Modifier.fillMaxWidth().height(52.dp).testTag("trustDecline"), shape = RoundedCornerShape(12.dp)) { Text(buttons.decline) }
                TextButton(approve, Modifier.fillMaxWidth().height(48.dp).testTag("trustApprove"), enabled = ok) { Text(buttons.approve) }
            } else {
                Button(approve, Modifier.fillMaxWidth().height(52.dp).testTag("trustApprove"), shape = RoundedCornerShape(12.dp)) { Text(buttons.approve) }
                TextButton(onCancel, Modifier.fillMaxWidth().height(48.dp).testTag("trustDecline")) { Text(buttons.decline) }
            }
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
                if (people.isEmpty()) item("e") {
                    if (s.contacts.isNotEmpty()) Text("Kişi bulunamadı.", Modifier.padding(16.dp))
                    else EmptyList(s.contactState, R.drawable.ic_members, "Kişi bulunamadı", "Kurum dizininde henüz başka kişi yok.") { s.refreshContacts() }
                }
                items(people, key = { it.deviceId }) { c ->
                    // Çoklu seçimde satır bir onay kutusudur: ekran okuyucu seçili olup olmadığını söyler.
                    val pick = if (multi) Modifier.toggleable(c.deviceId in chosen, role = Role.Checkbox) { on ->
                        if (on) chosen.add(c.deviceId) else chosen.remove(c.deviceId)
                    } else Modifier.clickable(role = Role.Button) { onPick(listOf(c), "") }
                    Row(
                        Modifier.fillMaxWidth().then(pick).padding(vertical = 10.dp).testTag("contact_${c.displayName}"),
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
        if (uri != null) s.sendFile(target, uri)
        target = null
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
                    if (list.isNotEmpty()) item("stale") { StaleNotice(s.transferState) }
                    if (list.isEmpty()) item("empty") {
                        if (all.isNotEmpty()) EmptyState(R.drawable.ic_search, "Sonuç yok", "Aramayı değiştirip yeniden deneyin.")
                        else EmptyList(
                            s.transferState, if (sub == 0) R.drawable.ic_inbox else R.drawable.ic_outbox,
                            if (sub == 0) "Gelen dosya yok" else "Gönderilen dosya yok",
                            if (sub == 0) "Size gönderilen dosyalar burada görünür; kabul edince doğrulanıp kaydedilir." else "“Dosya gönder”e dokunun, kişiyi ve dosyayı seçin.",
                        ) { s.refreshTransfers() }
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
                if (s.canResume(t)) OutlinedButton({ s.resume(t.transferId) }, Modifier.testTag("resume"), shape = RoundedCornerShape(20.dp)) { Text("Devam et") }
                if (incoming && !t.terminal && saved == null && s.progress[t.transferId] == null && t.transferId !in s.activeTransfers) {
                    OutlinedButton({ s.reject(t.transferId) }, shape = RoundedCornerShape(20.dp)) { Text("Reddet") }
                    Button({ s.accept(t.transferId) }, shape = RoundedCornerShape(20.dp), modifier = Modifier.testTag("accept")) { Text("Kabul et") }
                }
            }
            if (saved != null) SavedActions(s, t.transferId, saved, ctx, MaterialTheme.colorScheme.primary)
            if (t.transferId in s.activeTransfers && s.progress[t.transferId] == null) Waiting(MaterialTheme.colorScheme.primary)
            s.progress[t.transferId]?.let { p ->
                val frac = if (p.total > 0) p.done.toFloat() / p.total else 0f
                LinearProgressIndicator(progress = { frac }, modifier = Modifier.fillMaxWidth().semantics { contentDescription = "İlerleme yüzde ${(frac * 100).toInt()}" })
            }
            if (saved == null) FileNotes(t)
        }
        HorizontalDivider(color = MaterialTheme.colorScheme.outlineVariant, modifier = Modifier.padding(start = 72.dp))
    }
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
    // Seçici açıkken ekran yeniden kurulabilir; alıcı cihaz kimliğiyle saklanır.
    var sendTo by rememberSaveable { mutableStateOf<String?>(null) }
    val pick = rememberLauncherForActivityResult(ActivityResultContracts.OpenDocument()) { uri ->
        if (uri != null) s.sendFile(sendTo, uri)
        sendTo = null
    }
    LaunchedEffect(Unit) { s.refreshContacts() }
    val people = s.contacts.matching(q)
    // Kart açıkken onaylanan cihazın yeni durumu görünsün.
    selected?.let { old -> s.contacts.firstOrNull { it.deviceId == old.deviceId } ?: old }?.let { c ->
        ModalBottomSheet({ selected = null }, sheetState = rememberModalBottomSheetState(skipPartiallyExpanded = true), containerColor = MaterialTheme.colorScheme.surface) {
            Column(Modifier.fillMaxWidth().padding(horizontal = 24.dp).padding(bottom = 24.dp).verticalScroll(rememberScrollState()), horizontalAlignment = Alignment.CenterHorizontally, verticalArrangement = Arrangement.spacedBy(12.dp)) {
                Avatar(c.displayName, 72)
                Text(c.displayName, style = MaterialTheme.typography.titleLarge)
                Text(c.deviceName, style = MaterialTheme.typography.bodyMedium, color = MaterialTheme.colorScheme.onSurfaceVariant)
                TrustBadge(c.trust)
                Text(
                    trustStateText(c, s.contacts.filter { it.userId == c.userId && it.deviceId != c.deviceId }, s.myId),
                    style = MaterialTheme.typography.bodyMedium, modifier = Modifier.testTag("trustState"),
                )
                Fingerprint(c.fingerprint)
                var ticked by remember(c) { mutableStateOf(false) }
                if (c.trust == Trust.CHANGED) CheckRow(OWN_TICK, ticked, "cardTick") { ticked = it }
                if (c.trust != Trust.KNOWN) TextButton(
                    { s.confirm(c) }, Modifier.testTag("confirmContact"), enabled = c.trust == Trust.NEW || ticked,
                ) { Text("Karşılaştırdım, doğrula") }
                Row(horizontalArrangement = Arrangement.spacedBy(12.dp)) {
                    Button({ selected = null; s.createChat(listOf(c), "") }, Modifier.weight(1f).height(52.dp), shape = RoundedCornerShape(12.dp)) { Text("Mesaj") }
                    OutlinedButton({ selected = null; sendTo = c.deviceId; pick.launch(arrayOf("*/*")) }, Modifier.weight(1f).height(52.dp), shape = RoundedCornerShape(12.dp)) { Text("Dosya gönder") }
                }
            }
        }
    }
    ListScaffold("Kişiler", q, { q = it }) { pad ->
        LazyColumn(Modifier.padding(pad).fillMaxSize()) {
            if (people.isNotEmpty()) item("stale") { StaleNotice(s.contactState) }
            if (people.isEmpty()) item("empty") {
                if (s.contacts.isNotEmpty()) EmptyState(R.drawable.ic_members, "Kişi bulunamadı", "Aramayı değiştirip yeniden deneyin.")
                else EmptyList(s.contactState, R.drawable.ic_members, "Kişi bulunamadı", "Kurum dizininde henüz başka kişi yok.") { s.refreshContacts() }
            }
            items(people, key = { it.deviceId }) { c ->
                Row(
                    Modifier.fillMaxWidth().clickable(role = Role.Button) { selected = c }.padding(horizontal = 16.dp, vertical = 10.dp).testTag("person_${c.deviceId}"),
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

@Composable
private fun SettingsScreen(s: AppState) {
    var confirm by remember { mutableStateOf(false) }
    // Silme seçenekleri her açılışta kapalı başlar.
    var wipe by remember(confirm) { mutableStateOf(false) }
    var files by remember(confirm) { mutableStateOf(false) }
    LaunchedEffect(Unit) { s.refreshReadReceipts() }
    if (confirm) AlertDialog(
        onDismissRequest = { confirm = false },
        title = { Text("Çıkış yap") },
        text = {
            Column {
                Text("Oturum kapatılacak. Cihaz kaydı ve anahtarlar bu telefonda kalır; parolanızla yeniden girebilirsiniz. Seçmezseniz mesajlar ve alınan dosyalar da telefonda kalır.")
                Spacer(Modifier.height(8.dp))
                CheckRow("Bu telefondaki mesajları da sil", wipe, "wipeMessages") { wipe = it }
                CheckRow("Alınan dosyaları da sil", files, "wipeFiles") { files = it }
                if (wipe || files) Text("Silinenler geri gelmez.", style = MaterialTheme.typography.bodySmall, color = MaterialTheme.colorScheme.error)
            }
        },
        confirmButton = { TextButton({ confirm = false; s.logout(wipe, files) }, modifier = Modifier.testTag("logoutConfirm")) { Text("Çıkış yap") } },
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
            ScreenLockNotice()
            certNotice(st?.certState, st?.certExpiresAt)?.let { Callout(it, Tone.Warn, Modifier.padding(horizontal = 16.dp)) }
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
                        enabled = org,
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
                KV("Kayıt bitişi", localDate(st?.certExpiresAt)?.format(DateTimeFormatter.ofPattern("d MMMM yyyy", TR)))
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

/** Onaylanandan farklı olan cihazın kendi kutusu. */
private const val OWN_TICK = "Bu cihazın izini kişiyle karşılaştırdım, aynı"

@Composable
private fun CheckRow(text: String, checked: Boolean, tag: String, onChange: (Boolean) -> Unit) {
    Row(
        Modifier.fillMaxWidth().toggleable(checked, role = Role.Checkbox, onValueChange = onChange).heightIn(min = 48.dp).testTag(tag),
        verticalAlignment = Alignment.CenterVertically,
    ) {
        Checkbox(checked, null)
        Spacer(Modifier.width(12.dp))
        Text(text)
    }
}

@Composable
private fun KV(k: String, v: String?) {
    Column {
        Text(k, style = MaterialTheme.typography.labelMedium, color = MaterialTheme.colorScheme.onSurfaceVariant)
        Text(v ?: "—", style = MaterialTheme.typography.bodyMedium)
    }
}
