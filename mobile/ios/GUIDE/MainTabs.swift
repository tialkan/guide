import SwiftUI
import UniformTypeIdentifiers
import QuickLook

struct MainTabs: View {
    @EnvironmentObject var m: AppModel
    var unread: Int { Int(m.chats.reduce(0) { $0 + $1.unread }) }
    var pendingIn: Int { m.transfers.inbox.filter { !$0.terminal }.count }
    var body: some View {
        TabView(selection: $m.tab) {
            ChatsView().tabItem { Label { Text("Sohbetler") } icon: { Image("icon-chat") } }.tag(0)
                .badge(unread)
            FilesView().tabItem { Label { Text("Dosyalar") } icon: { Image("icon-inbox") } }.tag(1)
                .badge(pendingIn)
            ContactsView().tabItem { Label { Text("Kişiler") } icon: { Image("icon-members") } }.tag(2)
            SettingsView().tabItem { Label { Text("Ayarlar") } icon: { Image("icon-settings") } }.tag(3)
        }
    }
}

struct EmptyState: View {
    let icon: String, text: String
    var body: some View {
        VStack(spacing: 12) {
            Icon(icon, size: 44).foregroundStyle(G.lineStrong)
            Text(text).font(G.body(16)).foregroundStyle(G.muted).multilineTextAlignment(.center)
        }
        .padding(32).frame(maxWidth: .infinity, maxHeight: .infinity)
        .accessibilityElement(children: .combine)
    }
}

// MARK: - Status mapping (no raw codes on screen)

/// Same labels as the desktop (guide-desktop `state_label`); incoming files from the recipient's side.
func stateLabel(_ s: String, incoming: Bool) -> (String, Tone) {
    switch s {
    case "PREPARING": ("Hazırlanıyor", .info)
    case "NEGOTIATING": ("Bağlantı kuruluyor", .info)
    case "DIRECT": ("Doğrudan aktarılıyor", .info)
    case "UPLOADING": ("Yükleniyor", .info)
    case "QUEUED": (incoming ? "Onayınızı bekliyor" : "Kuyrukta, alıcı bekleniyor", .warn)
    case "DOWNLOADING": (incoming ? "İndiriliyor" : "Alıcı indiriyor", .info)
    case "DELIVERED": (incoming ? "Kaydedildi" : "Teslim edildi", .ok)
    case "EXPIRED": ("Süresi doldu", .err)
    case "CANCELLED": ("İptal edildi", .muted)
    case "REJECTED": (incoming ? "Reddedildi" : "Alıcı reddetti", .err)
    case "FAILED": ("Başarısız", .err)
    default: ("İşleniyor", .muted)
    }
}

// MARK: - Chats

struct ChatsView: View {
    @EnvironmentObject var m: AppModel
    @State private var compose = false
    @State private var path: [String] = []
    @State private var query = ""
    var filtered: [Chat] {
        let q = query.trimmingCharacters(in: .whitespaces)
        let list = m.chats.sorted { ($0.lastMessageAt ?? "") > ($1.lastMessageAt ?? "") }
        return q.isEmpty ? list : list.filter { m.chatTitle($0).localizedCaseInsensitiveContains(q) || ($0.lastText ?? "").localizedCaseInsensitiveContains(q) }
    }
    var body: some View {
        NavigationStack(path: $path) {
            Group {
                if m.chats.isEmpty {
                    EmptyState(icon: "chat", text: "Henüz sohbet yok. Sağ üstteki kalemle bir kişiye yazın.")
                } else {
                    List(filtered, id: \.conversationId) { c in
                        NavigationLink(value: c.conversationId) { ChatRow(chat: c) }
                            .swipeActions(edge: .trailing) {
                                if c.group {
                                    Button(role: .destructive) { Task { await m.leave(c.conversationId) } } label: { Label("Ayrıl", systemImage: "rectangle.portrait.and.arrow.right") }
                                }
                            }
                    }
                    .listStyle(.plain)
                    .refreshable { await m.refreshChats() }
                }
            }
            .safeAreaInset(edge: .top) { Banners().padding(.horizontal) }
            .navigationTitle("Sohbetler")
            .searchable(text: $query, prompt: "Ara")
            .navigationDestination(for: String.self) { ChatView(id: $0) }
            .toolbar {
                ToolbarItem(placement: .primaryAction) {
                    Button { compose = true } label: { Image(systemName: "square.and.pencil") }
                        .accessibilityLabel("Yeni sohbet").accessibilityIdentifier("compose")
                }
            }
            .sheet(isPresented: $compose) { NewChatSheet { id in path = [id] } }
        }
    }
}

struct ChatRow: View {
    @EnvironmentObject var m: AppModel
    let chat: Chat
    var body: some View {
        HStack(spacing: 12) {
            Avatar(name: m.chatTitle(chat), group: chat.group, size: 50)
            VStack(alignment: .leading, spacing: 3) {
                HStack(alignment: .firstTextBaseline) {
                    Text(m.chatTitle(chat)).font(G.bold(17, .headline)).foregroundStyle(G.text).lineLimit(1)
                    Spacer()
                    Text(shortTime(chat.lastMessageAt)).font(G.body(14, .subheadline)).foregroundStyle(G.muted)
                }
                HStack(alignment: .top) {
                    Text(chat.lastText ?? (chat.group ? "\(chat.members.count) üye" : "Yeni sohbet"))
                        .font(G.body(15, .subheadline)).foregroundStyle(G.muted).lineLimit(2)
                    Spacer()
                    if chat.unread > 0 {
                        Text("\(chat.unread)").font(G.bold(13, .caption)).foregroundStyle(.white)
                            .padding(.horizontal, 7).frame(minWidth: 22, minHeight: 22)
                            .background(G.steel, in: Capsule())
                    }
                }
            }
        }
        .padding(.vertical, 4)
        .accessibilityElement(children: .combine)
        .accessibilityLabel("\(m.chatTitle(chat)), \(chat.unread > 0 ? "\(chat.unread) okunmamış, " : "")\(chat.lastText ?? "")")
    }
}

struct NewChatSheet: View {
    @EnvironmentObject var m: AppModel
    @Environment(\.dismiss) var dismiss
    let opened: (String) -> Void
    @State private var group = false
    @State private var title = ""
    @State private var selected: Set<String> = []
    @State private var query = ""
    var people: [Contact] {
        var seen = Set<String>()
        return m.contacts.filter { $0.userId != m.me?.userId && seen.insert($0.userId).inserted }
            .filter { query.isEmpty || $0.displayName.localizedCaseInsensitiveContains(query) }
    }
    var body: some View {
        NavigationStack {
            List {
                if !group {
                    Button { group = true } label: {
                        Label { Text("Yeni grup").font(G.bold(16)) } icon: { Icon("chat-group") }
                    }
                } else {
                    Section("Grup adı") { TextField("Örn. Bölüm kurulu", text: $title).font(G.body()).accessibilityIdentifier("groupTitle") }
                }
                Section(group ? "Üyeler" : "Kişiler") {
                    ForEach(people, id: \.userId) { c in
                        Button {
                            if group { if selected.contains(c.userId) { selected.remove(c.userId) } else { selected.insert(c.userId) } }
                            else { Task { if let ch = await m.direct(c.userId) { dismiss(); opened(ch.conversationId) } } }
                        } label: {
                            HStack(spacing: 12) {
                                Avatar(name: c.displayName, size: 38)
                                Text(c.displayName).font(G.body(17)).foregroundStyle(G.text)
                                Spacer()
                                if group {
                                    Image(systemName: selected.contains(c.userId) ? "checkmark.circle.fill" : "circle")
                                        .foregroundStyle(selected.contains(c.userId) ? G.steel : G.lineStrong).imageScale(.large)
                                }
                            }
                        }
                        .accessibilityAddTraits(selected.contains(c.userId) ? .isSelected : [])
                    }
                }
            }
            .searchable(text: $query, prompt: "Kişi ara")
            .navigationTitle(group ? "Yeni grup" : "Yeni sohbet").navigationBarTitleDisplayMode(.inline)
            .toolbar {
                ToolbarItem(placement: .cancellationAction) { Button("Vazgeç") { if group { group = false } else { dismiss() } } }
                if group {
                    ToolbarItem(placement: .confirmationAction) {
                        Button("Oluştur") { Task { if let c = await m.group(title, Array(selected)) { dismiss(); opened(c.conversationId) } } }
                            .disabled(title.trimmingCharacters(in: .whitespaces).isEmpty || selected.isEmpty)
                    }
                }
            }
            .task { await m.refreshContacts() }
        }
    }
}

// MARK: - Conversation

struct ChatView: View {
    @EnvironmentObject var m: AppModel
    let id: String
    @State private var text = ""
    @State private var picking = false
    @State private var replying: Message?
    @State private var confirmLeave = false
    @FocusState private var focused: Bool
    @Environment(\.dismiss) var dismiss
    @Environment(\.scenePhase) private var phase

    var chat: Chat? { m.chats.first { $0.conversationId == id } }
    var messages: [Message] { m.openMessages[id] ?? [] }
    var canSend: Bool { !text.trimmingCharacters(in: .whitespacesAndNewlines).isEmpty && !m.busy }

    var body: some View {
        ScrollViewReader { proxy in
            ScrollView {
                LazyVStack(spacing: 4) {
                    ForEach(Array(messages.enumerated()), id: \.element.messageId) { i, msg in
                        if i == 0 || dayKey(messages[i - 1].sentAt) != dayKey(msg.sentAt) {
                            Text(dayLabel(msg.sentAt)).font(G.bold(12, .caption)).foregroundStyle(G.muted)
                                .padding(.vertical, 10).accessibilityAddTraits(.isHeader)
                        }
                        MessageBubble(msg: msg, group: chat?.group ?? false,
                                      quoted: msg.replyTo.flatMap { r in messages.first { $0.messageId == r } },
                                      showSender: i == 0 || messages[i - 1].senderUserId != msg.senderUserId,
                                      reply: { replying = msg; focused = true })
                            .id(msg.messageId)
                    }
                }
                .padding(.horizontal, 12).padding(.vertical, 8)
            }
            .defaultScrollAnchor(.bottom)
            .scrollDismissesKeyboard(.interactively)
            .onChange(of: messages.count) { _, _ in
                if let last = messages.last { withAnimation { proxy.scrollTo(last.messageId, anchor: .bottom) } }
            }
            .safeAreaInset(edge: .top) { Banners().padding(.horizontal) }
            .safeAreaInset(edge: .bottom) { composer }
        }
        .background(G.surface)
        .navigationTitle(chat.map(m.chatTitle) ?? "Sohbet").navigationBarTitleDisplayMode(.inline)
        .toolbar(.hidden, for: .tabBar)
        .toolbar {
            if chat?.group == true {
                ToolbarItem(placement: .primaryAction) {
                    Menu {
                        Section("Üyeler") { ForEach(chat?.members ?? [], id: \.userId) { Text($0.displayName + ($0.owner ? " · yönetici" : "")) } }
                        Button("Gruptan ayrıl", role: .destructive) { confirmLeave = true }
                    } label: { Image(systemName: "person.2") }.accessibilityLabel("Grup bilgisi")
                }
            }
        }
        .confirmationDialog("Gruptan ayrılmak istiyor musunuz?", isPresented: $confirmLeave, titleVisibility: .visible) {
            Button("Ayrıl", role: .destructive) { Task { await m.leave(id); dismiss() } }
        }
        .fileImporter(isPresented: $picking, allowedContentTypes: [.item]) { r in
            guard case let .success(u) = r else { return }
            do { send(file: try m.importFile(u)) }
            catch { m.error = "Dosya eklenemedi. Başka bir dosya seçin." }
        }
        .onAppear { m.visibleChat = id }
        .onDisappear { if m.visibleChat == id { m.visibleChat = nil } }
        .onChange(of: phase) { _, p in if p == .active { Task { await m.markRead(id) } } }
        .task { m.visibleChat = id; await m.open(id); await m.refreshTransfers() }
    }

    /// The draft and the reply bar go only once it is really sent, and only if still the same.
    private func send(file: URL? = nil) {
        let t = text, r = replying?.messageId
        Task {
            await m.post(id, text: t, file: file, replyTo: r) {
                if text == t { text = "" }
                if replying?.messageId == r { replying = nil }
            }
        }
    }

    var composer: some View {
        VStack(spacing: 0) {
            if let r = replying {
                HStack {
                    Rectangle().fill(G.steel).frame(width: 3)
                    VStack(alignment: .leading, spacing: 2) {
                        Text("Yanıtlanıyor: \(m.name(of: r.senderUserId))").font(G.bold(12, .caption)).foregroundStyle(G.steel)
                        Text(r.text).font(G.body(13, .footnote)).foregroundStyle(G.muted).lineLimit(1)
                    }
                    Spacer()
                    Button { replying = nil } label: { Image(systemName: "xmark.circle.fill").foregroundStyle(G.lineStrong) }
                        .accessibilityLabel("Yanıtı iptal et")
                }
                .frame(height: 40).padding(.horizontal, 12).padding(.top, 6)
            }
            HStack(alignment: .bottom, spacing: 8) {
                Button { focused = false; picking = true } label: {
                    Image(systemName: "plus").font(.system(size: 18, weight: .semibold)).foregroundStyle(G.muted)
                        .frame(width: 36, height: 36).background(Color(.systemGray5), in: Circle())
                }
                .disabled(m.busy)
                .accessibilityLabel("Dosya ekle").accessibilityIdentifier("attach")
                TextField("Mesaj", text: $text, axis: .vertical).lineLimit(1...6).focused($focused)
                    .font(G.body(17)).padding(.horizontal, 14).padding(.vertical, 8)
                    .overlay(RoundedRectangle(cornerRadius: 19).stroke(Color(.systemGray4)))
                    .accessibilityIdentifier("messageField")
                Button { send() } label: {
                    Image(systemName: "arrow.up").font(.system(size: 17, weight: .bold)).foregroundStyle(.white)
                        .frame(width: 36, height: 36).background(canSend ? Color("Bubble") : Color(.systemGray4), in: Circle())
                }
                .disabled(!canSend)
                .accessibilityLabel("Gönder").accessibilityIdentifier("sendMessage")
            }
            .padding(.horizontal, 10).padding(.vertical, 8)
        }
        .background(.bar)
    }
}

func parseDate(_ iso: String) -> Date? {
    let p = ISO8601DateFormatter(); p.formatOptions = [.withInternetDateTime, .withFractionalSeconds]
    return p.date(from: iso) ?? ISO8601DateFormatter().date(from: iso)
}
func dayKey(_ iso: String) -> String {
    guard let d = parseDate(iso) else { return "" }
    return Calendar.current.startOfDay(for: d).description
}
func dayLabel(_ iso: String) -> String {
    guard let d = parseDate(iso) else { return "" }
    if Calendar.current.isDateInToday(d) { return "Bugün" }
    if Calendar.current.isDateInYesterday(d) { return "Dün" }
    let f = DateFormatter(); f.locale = Locale(identifier: "tr_TR"); f.dateFormat = "d MMMM EEEE"
    return f.string(from: d)
}

struct MessageBubble: View {
    @EnvironmentObject var m: AppModel
    let msg: Message
    let group: Bool
    let quoted: Message?
    let showSender: Bool
    let reply: () -> Void

    var mine: Bool { msg.outgoing }
    var status: String {
        if !mine { return "" }
        switch msg.status {
        case .read: return "Okundu"
        case .delivered where msg.readCount > 0: return "\(msg.readCount)/\(msg.recipientUsers) kişi okudu"
        case .delivered: return "Teslim edildi"
        case .sent where msg.deliveredDevices > 0: return "\(msg.deliveredDevices)/\(msg.recipientDevices) cihaza teslim edildi"
        case .sent: return "Gönderildi"
        }
    }

    var body: some View {
        HStack {
            if mine { Spacer(minLength: 56) }
            VStack(alignment: mine ? .trailing : .leading, spacing: 2) {
                if group && !mine && showSender {
                    Text(m.name(of: msg.senderUserId)).font(G.bold(12, .caption)).foregroundStyle(G.muted).padding(.leading, 12)
                }
                VStack(alignment: .leading, spacing: 6) {
                    if let q = quoted {
                        VStack(alignment: .leading, spacing: 1) {
                            Text(m.name(of: q.senderUserId)).font(G.bold(12, .caption))
                            Text(q.text).font(G.body(13, .footnote)).lineLimit(2)
                        }
                        .padding(8).frame(maxWidth: .infinity, alignment: .leading)
                        .background((mine ? Color.white : G.steel).opacity(0.15), in: RoundedRectangle(cornerRadius: 10))
                        .accessibilityLabel("Yanıtlanan mesaj: \(q.text)")
                    }
                    if mine && msg.transferIds.count > 1 {
                        // One upload per recipient device: show it as a single file with a delivery count.
                        FileCard(transferId: msg.transferIds[0], mine: true, siblings: msg.transferIds)
                    } else {
                        ForEach(msg.transferIds, id: \.self) { FileCard(transferId: $0, mine: mine) }
                    }
                    if !msg.text.isEmpty && !(msg.transferIds.count > 0 && msg.text.hasPrefix("📎")) {
                        Text(msg.text).font(G.body(17)).foregroundStyle(mine ? .white : G.text)
                    }
                }
                .padding(.horizontal, 12).padding(.vertical, 8)
                .background(mine ? Color("Bubble") : Color(.systemGray5), in: RoundedRectangle(cornerRadius: 18))
                .contextMenu {
                    if !msg.text.isEmpty { Button { UIPasteboard.general.string = msg.text } label: { Label("Kopyala", systemImage: "doc.on.doc") } }
                    Button(action: reply) { Label("Yanıtla", systemImage: "arrowshape.turn.up.left") }
                }
                HStack(spacing: 4) {
                    if !mine && msg.senderTrust == .changed { Badge(text: "Cihaz değişti", tone: .err) }
                    if !mine && msg.senderTrust == .new { Badge(text: "Yeni cihaz", tone: .warn) }
                    Text(shortTime(msg.sentAt)).font(G.body(11, .caption2)).foregroundStyle(G.muted)
                    if mine { Ticks(status: msg.status).accessibilityLabel(status) }
                }
                .padding(.horizontal, 6)
            }
            if !mine { Spacer(minLength: 56) }
        }
        .accessibilityElement(children: .combine)
        .accessibilityLabel("\(mine ? "Siz" : m.name(of: msg.senderUserId)): \(msg.text). \(shortTime(msg.sentAt)). \(status)")
        .accessibilityAction(named: "Yanıtla", reply)
    }
}

/// File inside a bubble: name, size, progress, state; incoming offers accept/reject, then Quick Look / share.
struct FileCard: View {
    @EnvironmentObject var m: AppModel
    let transferId: String
    let mine: Bool
    var siblings: [String] = []
    @State private var preview: URL?
    var subtitle: String? {
        guard let t = m.transfer(transferId) else { return nil }
        if siblings.count > 1 {
            let all = siblings.compactMap { m.transfer($0) }
            let done = all.filter { $0.state == "DELIVERED" }.count
            return "\(formatBytes(t.sizeBytes)) · \(done)/\(siblings.count) cihaza teslim edildi"
        }
        return "\(formatBytes(t.sizeBytes)) · \(stateLabel(t.state, incoming: t.direction == .incoming).0)"
    }
    var body: some View {
        let t = m.transfer(transferId)
        let fg: Color = mine ? .white : G.text
        VStack(alignment: .leading, spacing: 6) {
            HStack(spacing: 10) {
                Image(systemName: "doc.fill").font(.system(size: 26)).foregroundStyle(mine ? .white.opacity(0.9) : G.steel)
                VStack(alignment: .leading, spacing: 1) {
                    Text(t?.fileName ?? "Dosya").font(G.bold(15)).foregroundStyle(fg).lineLimit(2)
                    if let subtitle { Text(subtitle).font(G.body(12, .caption)).foregroundStyle(fg.opacity(0.8)) }
                }
            }
            if let t, !t.terminal, let p = m.progress[t.transferId], ["PREPARING", "UPLOADING", "DOWNLOADING"].contains(t.state) || p.fraction < 1 {
                ProgressView(value: p.fraction).tint(mine ? .white : G.steel).accessibilityValue("Yüzde \(Int(p.fraction * 100))")
            }
            if let t, t.direction == .incoming, !t.terminal {
                HStack(spacing: 8) {
                    Button { Task { await m.accept(t) } } label: { Text("Kabul et").foregroundStyle(.white) }.buttonStyle(.borderedProminent).tint(G.steel)
                    Button("Reddet") { Task { await m.reject(t) } }.buttonStyle(.bordered).tint(Color("Err"))
                }
                .font(G.bold(14)).disabled(m.busy)
            }
            if let t, let url = m.savedFile(t) {
                HStack(spacing: 14) {
                    Button { preview = url } label: { Label("Aç", systemImage: "eye") }
                    ShareLink(item: url) { Label("Paylaş", systemImage: "square.and.arrow.up") }
                }
                .font(G.bold(14)).tint(mine ? .white : G.steel)
            }
        }
        .padding(10).frame(minWidth: 220, alignment: .leading)
        .background((mine ? Color.white : G.surface).opacity(mine ? 0.15 : 1), in: RoundedRectangle(cornerRadius: 12))
        .quickLookPreview($preview)
        .accessibilityElement(children: .contain)
    }
}

// MARK: - Files

struct FilesView: View {
    @EnvironmentObject var m: AppModel
    @State private var tab = 0
    @State private var sending = false
    var body: some View {
        NavigationStack {
            let list = tab == 0 ? m.transfers.inbox : m.transfers.outbox
            List {
                Section {
                    Picker("Liste", selection: $tab) { Text("Gelen").tag(0); Text("Giden").tag(1) }
                        .pickerStyle(.segmented).listRowBackground(Color.clear).listRowInsets(EdgeInsets())
                        .accessibilityIdentifier("transferTab")
                }
                if list.isEmpty {
                    EmptyState(icon: tab == 0 ? "inbox" : "outbox",
                               text: tab == 0 ? "Size gönderilen dosyalar burada görünür." : "Gönderdiğiniz dosyalar burada görünür.")
                        .listRowBackground(Color.clear).listRowSeparator(.hidden)
                } else {
                    ForEach(list, id: \.transferId) { TransferRow(t: $0) }
                }
            }
            .listStyle(.insetGrouped)
            .refreshable { await m.refreshTransfers() }
            .safeAreaInset(edge: .top) { Banners().padding(.horizontal) }
            .navigationTitle("Dosyalar")
            .toolbar {
                ToolbarItem(placement: .primaryAction) {
                    Button { sending = true } label: { Image(systemName: "paperplane") }
                        .accessibilityLabel("Dosya gönder").accessibilityIdentifier("sendFile")
                }
            }
            .sheet(isPresented: $sending) { SendFileSheet() }
        }
    }
}

struct TransferRow: View {
    @EnvironmentObject var m: AppModel
    let t: TransferInfo
    @State private var preview: URL?
    var body: some View {
        let incoming = t.direction == .incoming
        let (label, tone) = stateLabel(t.state, incoming: incoming)
        VStack(alignment: .leading, spacing: 8) {
            HStack(spacing: 12) {
                Image(systemName: incoming ? "arrow.down.doc.fill" : "arrow.up.doc.fill").font(.system(size: 26)).foregroundStyle(G.steel)
                    .accessibilityHidden(true)
                VStack(alignment: .leading, spacing: 2) {
                    Text(t.fileName ?? "Şifreli dosya").font(G.bold(16, .headline)).lineLimit(2)
                    Text("\(incoming ? "Gönderen" : "Alıcı"): \(t.peerName ?? m.name(of: incoming ? t.senderUserId : t.recipientUserId)) · \(formatBytes(t.sizeBytes))")
                        .font(G.body(13, .footnote)).foregroundStyle(G.muted)
                }
                Spacer()
                Text(label).font(G.bold(12, .caption)).foregroundStyle(tone.fg)
                    .padding(.horizontal, 8).padding(.vertical, 4).background(tone.bg, in: Capsule())
            }
            if let p = m.progress[t.transferId], !t.terminal, p.fraction < 1 {
                ProgressView(value: p.fraction).tint(G.steel).accessibilityValue("Yüzde \(Int(p.fraction * 100))")
            }
            if incoming && !t.terminal {
                HStack(spacing: 10) {
                    Button { Task { await m.accept(t) } } label: { Text("Kabul et").foregroundStyle(.white) }.buttonStyle(.borderedProminent).tint(G.steel)
                        .accessibilityIdentifier("accept")
                    Button("Reddet") { Task { await m.reject(t) } }.buttonStyle(.bordered).tint(Color("Err"))
                        .accessibilityIdentifier("reject")
                }
                .font(G.bold(15)).disabled(m.busy)
            }
            if let url = m.savedFile(t) {
                HStack(spacing: 16) {
                    Button { preview = url } label: { Label("Aç", systemImage: "eye") }.buttonStyle(.borderless)
                    ShareLink(item: url) { Label("Paylaş", systemImage: "square.and.arrow.up") }.buttonStyle(.borderless)
                }
                .font(G.bold(15)).foregroundStyle(G.steel)
            }
        }
        .padding(.vertical, 4)
        .swipeActions(edge: .trailing) {
            if !t.terminal {
                if incoming { Button("Reddet", role: .destructive) { Task { await m.reject(t) } } }
                else { Button("İptal", role: .destructive) { Task { await m.cancel(t) } } }
            }
        }
        .quickLookPreview($preview)
        .accessibilityElement(children: .contain)
    }
}

/// Two taps: pick a person (device), then the file; sending starts right away.
struct SendFileSheet: View {
    @EnvironmentObject var m: AppModel
    @Environment(\.dismiss) var dismiss
    @State var to: Contact?
    @State private var picking = false
    @State private var query = ""
    var devices: [Contact] {
        m.contacts.filter { $0.deviceId != m.me?.deviceId }
            .filter { $0.matches(query) }
    }
    var body: some View {
        NavigationStack {
            List(devices, id: \.deviceId) { c in
                Button { to = c; picking = true } label: {
                    HStack(spacing: 12) {
                        Avatar(name: c.displayName, size: 38)
                        VStack(alignment: .leading) {
                            Text(c.displayName).font(G.body(17)).foregroundStyle(G.text)
                            Text(c.deviceName).font(G.body(13, .footnote)).foregroundStyle(G.muted)
                        }
                    }
                }
            }
            .overlay { if devices.isEmpty { EmptyState(icon: "members", text: "Gönderilebilecek kişi bulunamadı.") } }
            .searchable(text: $query, prompt: "Kişi ara")
            .navigationTitle("Kime gönderilsin?").navigationBarTitleDisplayMode(.inline)
            .toolbar { ToolbarItem(placement: .cancellationAction) { Button("Vazgeç") { dismiss() } } }
            .fileImporter(isPresented: $picking, allowedContentTypes: [.item]) { r in
                guard case let .success(u) = r, let to else { return }
                do {
                    let f = try m.importFile(u)
                    dismiss()
                    Task { await m.send(file: f, to: to) }
                } catch { m.error = "Dosya eklenemedi. Başka bir dosya seçin." }
            }
            .task { if m.contacts.isEmpty { await m.refreshContacts() } }
        }
    }
}

// MARK: - Contacts

private extension Contact {
    func matches(_ query: String) -> Bool {
        let q = query.trimmingCharacters(in: .whitespaces)
        return q.isEmpty || [displayName, deviceName].contains {
            $0.range(of: q, options: .caseInsensitive, locale: Locale(identifier: "tr_TR")) != nil
        }
    }
}

struct ContactsView: View {
    @EnvironmentObject var m: AppModel
    @State private var query = ""
    @State private var sendTo: Contact?
    @State private var picking = false
    @State private var path: [String] = []
    var people: [Contact] { m.contacts.filter { $0.deviceId != m.me?.deviceId && $0.matches(query) } }
    var body: some View {
        NavigationStack(path: $path) {
            List(people, id: \.deviceId) { c in
                HStack(spacing: 12) {
                    Avatar(name: c.displayName, size: 44)
                    VStack(alignment: .leading, spacing: 2) {
                        HStack(spacing: 6) {
                            Text(c.displayName).font(G.bold(17, .headline))
                            if c.trust == .known { Image(systemName: "checkmark.seal.fill").foregroundStyle(Color("Ok")).accessibilityLabel("Onaylı") }
                            if c.trust == .changed { Image(systemName: "exclamationmark.triangle.fill").foregroundStyle(Color("Err")).accessibilityLabel("Cihaz değişti") }
                        }
                        Text(c.deviceName).font(G.body(13, .footnote)).foregroundStyle(G.muted).lineLimit(1)
                    }
                    Spacer()
                    Button {
                        Task { if let ch = await m.direct(c.userId) { path = [ch.conversationId] } }
                    } label: { Image(systemName: "message.fill").foregroundStyle(G.steel) }
                        .buttonStyle(.borderless).accessibilityLabel("\(c.displayName) ile mesajlaş")
                        .accessibilityIdentifier("message-\(c.displayName)")
                    Button { sendTo = c; picking = true } label: { Image(systemName: "paperplane.fill").foregroundStyle(G.steel) }
                        .buttonStyle(.borderless).padding(.leading, 10).accessibilityLabel("\(c.displayName) kişisine dosya gönder")
                }
                .foregroundStyle(G.text).tint(G.steel)
                .padding(.vertical, 2)
            }
            .listStyle(.plain)
            .overlay { if people.isEmpty { EmptyState(icon: "members", text: "Kurum dizininde kişi bulunamadı.") } }
            .searchable(text: $query, prompt: "Kişi ara")
            .refreshable { await m.refreshContacts() }
            .safeAreaInset(edge: .top) { Banners().padding(.horizontal) }
            .navigationTitle("Kişiler")
            .navigationDestination(for: String.self) { ChatView(id: $0) }
            // Person already chosen: one tap to the system file picker, sending starts on pick.
            .fileImporter(isPresented: $picking, allowedContentTypes: [.item]) { r in
                guard case let .success(u) = r, let to = sendTo else { return }
                do { let f = try m.importFile(u); Task { await m.send(file: f, to: to) } }
                catch { m.error = "Dosya eklenemedi. Başka bir dosya seçin." }
            }
        }
    }
}

// MARK: - Settings

/// One tick: sent. Two grey ticks: delivered. Two blue ticks: read by everyone (WhatsApp).
struct Ticks: View {
    let status: MessageStatus
    var body: some View {
        let tick = Image(systemName: "checkmark").font(.system(size: 10, weight: .bold))
        HStack(spacing: -5) {
            tick
            if status != .sent { tick }
        }
        .foregroundStyle(status == .read ? Color.blue : G.muted)
        .accessibilityElement(children: .ignore)
    }
}

struct SettingsView: View {
    @EnvironmentObject var m: AppModel
    @State private var confirm = false
    var body: some View {
        NavigationStack {
            List {
                Section {
                    HStack(spacing: 14) {
                        Avatar(name: m.me?.displayName ?? "?", size: 60)
                        VStack(alignment: .leading, spacing: 2) {
                            Text(m.me?.displayName ?? "—").font(G.display(22)).foregroundStyle(G.ink)
                            Text(m.me?.username ?? "").font(G.body(15)).foregroundStyle(G.muted)
                        }
                    }
                    .padding(.vertical, 6)
                }
                Section {
                    FingerprintView(value: m.status?.deviceFingerprint ?? "—").listRowInsets(EdgeInsets(top: 8, leading: 12, bottom: 8, trailing: 12))
                } header: { Text("Bu cihazın parmak izi") } footer: {
                    Text("Karşı taraf sizi doğrularken bu parmak izini okumanızı isteyebilir.")
                }
                Section {
                    Toggle("Okundu bilgisi", isOn: Binding(
                        get: { m.readReceipts?.enabled ?? true },
                        set: { on in Task { await m.setReadReceipts(on) } }
                    ))
                    .disabled(m.readReceipts?.organizationEnabled != true || m.busy)
                    .accessibilityIdentifier("readReceipts")
                } header: { Text("Gizlilik") } footer: {
                    if m.readReceipts?.organizationEnabled == false {
                        Text("Kurumunuz kapattı.")
                    } else {
                        Text("Kapatırsanız siz de başkalarının okundu bilgisini görmezsiniz.")
                    }
                }
                .task { await m.refreshReadReceipts() }
                Section("Bağlantı") {
                    LabeledContent("Kurum sunucusu", value: m.status?.edgeUrl ?? "—")
                    LabeledContent("Anahtar deposu", value: m.status?.keystore == nil ? "—" : "Anahtar Zinciri")
                    LabeledContent("Aktarım yolu", value: "Kurum sunucusu")
                    if let d = m.status?.deviceId { LabeledContent("Cihaz kimliği") { Text(d).font(G.mono(11)).textSelection(.enabled) } }
                }
                Section {
                    Button(role: .destructive) { confirm = true } label: { Text("Oturumu kapat").font(G.bold(16)) }
                        .accessibilityIdentifier("logout")
                } footer: {
                    Text("Anlık bildirim yoktur; yeni mesaj ve dosyalar uygulama açıldığında eşitlenir.")
                }
            }
            .font(G.body(16))
            .navigationTitle("Ayarlar")
            .confirmationDialog("Oturum kapatılsın mı?", isPresented: $confirm, titleVisibility: .visible) {
                Button("Oturumu kapat", role: .destructive) { Task { await m.logout() } }
            }
        }
    }
}
