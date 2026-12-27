import Foundation

// Decisions and texts without UIKit or SwiftUI: GUIDETests checks them, also on a Mac (mactest/run.sh).

enum Tone { case ok, warn, err, info, muted }

// MARK: - Reinstall

enum InstallStep { case none, mark, wipe }

/// iOS keeps Keychain items after the app is deleted; app files do not survive. A missing marker
/// alone is no proof of a reinstall: while a profile is here its keys stay.
func installStep(marked: Bool, profileExists: Bool) -> InstallStep {
    if marked { return .none }
    return profileExists ? .mark : .wipe
}

/// The core keeps a profile in `<profilesDir>/profiles/<name>`.
func profileExists(in profilesDir: URL) -> Bool {
    let root = profilesDir.appendingPathComponent("profiles", isDirectory: true)
    let names = (try? FileManager.default.contentsOfDirectory(atPath: root.path)) ?? []
    return names.contains { name in
        ["config.json", "local.enc"].contains {
            FileManager.default.fileExists(atPath: root.appendingPathComponent(name).appendingPathComponent($0).path)
        }
    }
}

// MARK: - Session

/// Whether the background restore goes on after this error. The network may come back at any time;
/// an unknown refusal is not asked about forever, and only a new enrollment helps an expired device.
func keepTrying(_ code: String, tries: Int) -> Bool {
    let c = code.uppercased()
    if c == "CERT_EXPIRED" { return false }
    if ["NETWORK", "KEYSTORE_UNAVAILABLE", "ADDRESS_NOT_ALLOWED", "HTTP_429"].contains(c) || c.hasPrefix("HTTP_5") { return true }
    return tries < 5
}

/// Local network access can be refused without the app being told, so it is only named as a possible cause.
let localNetworkHint = "Kurum ağındaysanız Ayarlar > Gizlilik ve Güvenlik > Yerel Ağ bölümünde GUIDE'a izin verin."

func withNetworkHint(_ code: String, _ text: String) -> String {
    ["NETWORK", "SERVER_UNREACHABLE"].contains(code) ? "\(text) \(localNetworkHint)" : text
}

/// A failed connection check in the wizard: reported, never a wall.
struct ServerProblem: Equatable {
    let code: String
    let text: String
    /// The certificate is wrong, not the address.
    var aboutCA: Bool { code == "SERVER_CA_MISMATCH" }
    var maybeNetwork: Bool { code == "SERVER_UNREACHABLE" }
}

/// Text about the end of the device certificate; nil while there is nothing to do.
func certNotice(_ state: CertState?, expiresAt: String?, calendar: Calendar = .current) -> String? {
    switch state {
    case .expired:
        return "Bu cihazın kaydının süresi doldu. Yöneticinizden yeni kayıt kodu isteyin ve cihazı yeniden kaydedin. Mesajlarınız bu telefonda kalır."
    case .expiringSoon:
        let day = expiresAt.flatMap(parseDate).map { format($0, "d MMMM", calendar) }
        return "Bu cihazın kaydı \(day.map { "\($0) günü" } ?? "yakında") bitiyor. Yenilemek için oturumu kapatıp yeniden giriş yapın."
    default: return nil
    }
}

// MARK: - Time

private func format(_ d: Date, _ pattern: String, _ calendar: Calendar) -> String {
    let f = DateFormatter()
    f.locale = Locale(identifier: "tr_TR"); f.timeZone = calendar.timeZone; f.dateFormat = pattern
    return f.string(from: d)
}

func parseDate(_ iso: String) -> Date? {
    let p = ISO8601DateFormatter(); p.formatOptions = [.withInternetDateTime, .withFractionalSeconds]
    return p.date(from: iso) ?? ISO8601DateFormatter().date(from: iso)
}

func shortTime(_ iso: String?, now: Date = Date(), calendar: Calendar = .current) -> String {
    guard let d = iso.flatMap(parseDate) else { return "" }
    return format(d, calendar.isDate(d, inSameDayAs: now) ? "HH:mm" : "d MMM HH:mm", calendar)
}

func dayKey(_ iso: String) -> String {
    guard let d = parseDate(iso) else { return "" }
    return Calendar.current.startOfDay(for: d).description
}

func dayLabel(_ iso: String) -> String {
    guard let d = parseDate(iso) else { return "" }
    if Calendar.current.isDateInToday(d) { return "Bugün" }
    if Calendar.current.isDateInYesterday(d) { return "Dün" }
    return format(d, "d MMMM EEEE", .current)
}

/// Until when an open transfer can be received. A fixed time, no countdown: the phone's clock may be
/// wrong, and the server decides. The last 24 hours stand out.
func deadline(_ iso: String, now: Date = Date(), calendar: Calendar = .current) -> (text: String, tone: Tone)? {
    guard let d = parseDate(iso) else { return nil }
    if d <= now { return ("Son alma zamanı geçti", .err) }
    let day: String
    if calendar.isDate(d, inSameDayAs: now) { day = "bugün" }
    else if let next = calendar.date(byAdding: .day, value: 1, to: now), calendar.isDate(d, inSameDayAs: next) { day = "yarın" }
    else { day = format(d, "d MMMM", calendar) }
    return ("Son alma: \(day) \(format(d, "HH.mm", calendar))", d.timeIntervalSince(now) <= 24 * 3600 ? .warn : .muted)
}

// MARK: - Transfers (no raw codes on screen)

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

/// "Teslim edildi" is not said against a receipt that is not the recipient's.
func transferLabel(_ t: TransferInfo) -> (String, Tone) {
    t.receipt == .invalid ? ("Makbuz doğrulanamadı", .err) : stateLabel(t.state, incoming: t.direction == .incoming)
}

/// Second line under the state: what the receipt says, or what to do now.
func transferNote(_ t: TransferInfo) -> String? {
    switch t.receipt {
    case .invalid: return "Sunucu teslim edildi diyor, ama makbuzdaki imza alıcının değil. Dosyayı alıp almadığını alıcıya sorun."
    case .unchecked: return "Makbuz bu cihazda doğrulanmadı."
    default: break
    }
    if t.state == "EXPIRED" {
        return t.direction == .incoming ? "Dosyayı gönderenden yeniden isteyin." : "Gerekiyorsa dosyayı yeniden seçip gönderin."
    }
    return nil
}

/// The sender of a file that waits for a decision; nil when confirmed.
func senderNote(_ t: TransferInfo) -> (text: String, tone: Tone)? {
    guard t.direction == .incoming, !t.terminal else { return nil }
    switch t.senderTrust {
    case .new: return ("Gönderenin cihazını henüz doğrulamadınız", .warn)
    case .changed: return ("Gönderenin cihazı değişti", .err)
    default: return nil
    }
}

/// Decimal units with a Turkish comma, as on the desktop and Android.
func formatBytes(_ n: UInt64) -> String {
    func dec(_ unit: Double) -> String { String(format: "%.1f", locale: Locale(identifier: "tr_TR"), Double(n) / unit) }
    return switch n {
    case ..<1_000: "\(n) bayt"
    case ..<1_000_000: "\(dec(1e3)) kB"
    case ..<1_000_000_000: "\(dec(1e6)) MB"
    default: "\(dec(1e9)) GB"
    }
}

// MARK: - Fingerprints and trust

func groupFingerprint(_ s: String) -> String {
    // Only whitespace is presentation; every other character (base64url "-" / "_") is part of the fingerprint.
    let compact = s.filter { !$0.isWhitespace }
    guard compact.count > 4, !s.contains(" ") else { return s }
    var out: [String] = []
    var i = compact.startIndex
    while i < compact.endIndex {
        let j = compact.index(i, offsetBy: 4, limitedBy: compact.endIndex) ?? compact.endIndex
        out.append(String(compact[i..<j])); i = j
    }
    return out.joined(separator: " ")
}

/// A device that is not what the user confirmed before needs a decision of its own.
func needsOwnTick(_ p: PendingDevice) -> Bool { p.reason == .keyChanged || p.reason == .ownerChanged }

/// The approvals of one answer; nil while a changed device has not been ticked by itself.
func approvals(_ pending: [PendingDevice], ticked: Set<String>) -> [Approval]? {
    guard pending.allSatisfy({ !needsOwnTick($0) || ticked.contains($0.contact.deviceId) }) else { return nil }
    return pending.map { Approval(deviceId: $0.contact.deviceId, fingerprint: $0.contact.fingerprint) }
}

func trustTitle(_ pending: [PendingDevice]) -> String {
    let reasons = Set(pending.map(\.reason))
    if reasons.contains(.keyChanged) { return "Parmak izi değişti" }
    if reasons.contains(.ownerChanged) { return "Cihazın sahibi farklı görünüyor" }
    if reasons == [.newGroupMember] { return "Gruba yeni üye eklendi" }
    if reasons == [.additionalDevice] { return "Yeni cihaz eklendi" }
    return "Kişiyi doğrulayın"
}

/// Why this device is asked about, and what to do. The usual cause is harmless, so it guides and does not accuse.
func trustText(_ p: PendingDevice, myId: String?) -> String {
    let c = p.contact
    let compare = "Aşağıdaki parmak izini kişinin kendi Ayarlar ekranındakiyle yüz yüze ya da telefonda karşılaştırın."
    var text: String
    switch p.reason {
    case .keyChanged:
        text = "Bu cihazın parmak izi, daha önce onayladığınızdan farklı. Uygulama yeniden kurulmuş olabilir; kişiye sormadan emin olamazsınız. \(compare)"
    case .ownerChanged:
        text = (p.storedName.map { "Bu cihazı \($0) adıyla onaylamıştınız, şimdi \(c.displayName) adıyla görünüyor." }
            ?? "Onayladığınız bu cihaz şimdi \(c.displayName) adına kayıtlı görünüyor.") + " Nedenini kişiye sorun. \(compare)"
    case .firstMeeting, .additionalDevice:
        if c.userId == myId {
            return "Hesabınıza yeni bir cihaz eklendi: \(c.deviceName). Bu cihazı siz eklediyseniz parmak izini o cihazın Ayarlar ekranındakiyle karşılaştırın. Siz eklemediyseniz onaylamayın ve yöneticinize haber verin."
        }
        text = p.reason == .firstMeeting
            ? "Bu kişinin cihazını ilk kez görüyorsunuz. \(compare)"
            : "\(c.displayName) hesabına yeni bir cihaz eklendi: \(c.deviceName). Cihaz değiştirmiş olabilir, kendisine sorun. \(compare)"
    case .newGroupMember:
        return "\(c.displayName) bu gruba eklendi. Onaylarsanız bundan sonraki mesajlarınızı o da okur. "
            + (c.trust == .known ? "Cihazını daha önce doğruladınız." : compare)
    }
    if p.newMember { text += " Bu kişi gruba da yeni eklendi." }
    return text
}

/// Buttons of the question. Declining comes first when something the user had confirmed has changed.
func trustButtons(_ pending: [PendingDevice], receiving: Bool) -> (approve: String, decline: String, declineFirst: Bool) {
    let compared = pending.contains { $0.reason != .newGroupMember || $0.contact.trust != .known }
    return ("\(compared ? "Karşılaştırdım," : "Onayla ve") \(receiving ? "al" : "gönder")",
            receiving ? "Şimdi alma" : "Gönderme", pending.contains(where: needsOwnTick))
}

/// State line of the contact card.
func trustStateText(_ c: Contact, others: [Contact], myId: String?) -> String {
    switch c.trust {
    case .known: return "Bu cihazı doğruladınız ve parmak izi değişmedi."
    case .changed: return "Bu cihazın parmak izi ya da sahibi, onayladığınızdan farklı. Cihaz yeniden kurulmuş olabilir. Yeni izi kişiyle yüz yüze ya da telefonda karşılaştırın."
    case .new:
        if c.userId == myId { return "Hesabınıza eklenen başka bir cihaz. Siz eklemediyseniz onaylamayın ve yöneticinize haber verin." }
        let known = others.contains { $0.trust == .known }
        return (known ? "Bu kişinin başka bir cihazını doğrulamıştınız, bu cihaz yeni. Kendisine sorun ve " : "Bu cihazı henüz doğrulamadınız. ")
            + (known ? "aşağıdaki" : "Aşağıdaki") + " izi kişinin kendi Ayarlar ekranındakiyle yüz yüze ya da telefonda karşılaştırın."
    }
}

// MARK: - Chats

/// Messages that could not be verified are in no chat; without this line they would be missing silently.
func failedNotice(_ count: UInt64) -> String? {
    count == 0 ? nil : "\(count) mesaj doğrulanamadığı için gösterilmiyor. Beklediğiniz bir mesaj varsa gönderenden yeniden göndermesini isteyin."
}

func deliveryLabel(_ m: Message) -> String {
    guard m.outgoing else { return "" }
    switch m.status {
    case .read: return "Okundu"
    case .delivered where m.readCount > 0: return "\(m.readCount)/\(m.recipientUsers) kişi okudu"
    case .delivered: return "Teslim edildi"
    case .sent where m.deliveredDevices > 0: return "\(m.deliveredDevices)/\(m.recipientDevices) cihaza teslim edildi"
    case .sent: return "Gönderildi"
    }
}

/// The text part of a file message is only a stand-in ("📎 ad") when nothing was written with the file.
func visibleText(_ m: Message) -> String {
    !m.transferIds.isEmpty && m.text.hasPrefix("📎") ? "" : m.text
}

/// What VoiceOver reads for a bubble. The trust warning comes first, as it is the reason to doubt the rest.
func bubbleLabel(_ m: Message, sender: String, files: [String], now: Date = Date(), calendar: Calendar = .current) -> String {
    var parts: [String] = []
    if !m.outgoing {
        if m.senderTrust == .changed { parts.append("Uyarı: gönderenin cihazı değişti") }
        if m.senderTrust == .new { parts.append("Yeni cihaz, henüz doğrulamadınız") }
    }
    let text = visibleText(m)
    parts.append(text.isEmpty ? sender : "\(sender): \(text)")
    parts += files.map { "Dosya: \($0)" }
    parts.append(shortTime(m.displayTime, now: now, calendar: calendar))
    parts.append(m.clockNote?.trimmingCharacters(in: ["."]) ?? "")
    parts.append(deliveryLabel(m))
    return parts.filter { !$0.isEmpty }.joined(separator: ". ")
}

/// Size and state of a file. A shared file is one transfer per recipient device (`devices`).
func fileState(_ all: [TransferInfo], devices: Int) -> String? {
    guard let t = all.first else { return nil }
    if devices > 1 {
        let done = all.filter { $0.state == "DELIVERED" && $0.receipt != .invalid }.count
        return "\(formatBytes(t.sizeBytes)) · \(done)/\(devices) cihaza teslim edildi"
    }
    return "\(formatBytes(t.sizeBytes)) · \(transferLabel(t).0)"
}

func fileLabel(_ all: [TransferInfo], devices: Int) -> String {
    "\(all.first?.fileName ?? "adı bu telefonda kayıtlı değil")\(fileState(all, devices: devices).map { ", \($0)" } ?? "")"
}

/// The one of a shared file that needs the reader's attention: a bad receipt, then one still open.
func notedTransfer(_ all: [TransferInfo]) -> TransferInfo? {
    all.first { $0.receipt == .invalid } ?? all.first { !$0.terminal } ?? all.first
}
