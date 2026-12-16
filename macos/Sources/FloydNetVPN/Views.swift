import AppKit
import CoreImage.CIFilterBuiltins
import FNVPNCore
import SwiftUI
import UniformTypeIdentifiers

struct MainView: View {
    @EnvironmentObject var model: AppModel
    /// ImageRenderer can't draw ScrollView contents, so snapshots lay the body out flat.
    nonisolated(unsafe) static var snapshotMode = false

    var body: some View {
        VStack(alignment: .leading, spacing: 0) {
            header
            FNRule()
            if Self.snapshotMode { bodyContent; Spacer(minLength: 0) } else { ScrollView { bodyContent } }
        }
        .frame(minWidth: 560, idealWidth: 620, minHeight: 560, idealHeight: 640)
        .background(FN.bg)
        .preferredColorScheme(.dark)
    }

    private var bodyContent: some View {
        VStack(alignment: .leading, spacing: FN.s4) {
            if let m = model.message { Banner(text: m) { model.message = nil } }
            content
        }
        .padding(FN.s6)
    }

    private var header: some View {
        HStack(alignment: .center, spacing: FN.s3) {
            FNWordmark(text: "FloydNet", size: 30)
            Text("VPN").fnSmall(FN.muted).padding(.top, 10)
            Spacer()
            StatePill(phase: model.phase)
        }
        .padding(.horizontal, FN.s6).padding(.vertical, FN.s4)
    }

    @ViewBuilder private var content: some View {
        switch model.phase {
        case .noProfile: ImportView()
        case .setup: SignInView(setup: true)
        case .needsHelper(let update): HelperView(update: update)
        case .idle: IdleView()
        case .onFloydNet: OnFloydNetView()
        case .connecting(let step): ConnectingView(step: step)
        case .signIn: SignInView()
        case .enrolling(let e): EnrollView(enrollment: e)
        case .connected(let s): ConnectedView(session: s)
        }
    }
}

// MARK: - Pieces

struct StatePill: View {
    let phase: Phase
    var body: some View {
        switch phase {
        case .connected: FNPill(text: "Connected", state: .ok, symbol: "circle.fill")
        case .signIn, .enrolling: FNPill(text: "Sign-in needed", state: .warn)
        case .connecting: FNPill(text: "Connecting", state: .normal)
        case .onFloydNet: FNPill(text: "On FloydNet", state: .ok)
        case .needsHelper, .setup: FNPill(text: "Setup", state: .warn)
        default: FNPill(text: "Disconnected", state: .neutral)
        }
    }
}

struct Banner: View {
    let text: String
    let dismiss: () -> Void
    var body: some View {
        HStack(alignment: .top, spacing: FN.s2) {
            Image(systemName: "exclamationmark.triangle.fill").foregroundStyle(FN.warn).font(.system(size: 12))
            Text(text).fnData().fixedSize(horizontal: false, vertical: true)
            Spacer(minLength: 0)
            Button(action: dismiss) { Image(systemName: "xmark") }.buttonStyle(.fnGhost)
        }
        .padding(FN.s3)
        .background(FN.surface)
        .fnBorder(FN.warn)
    }
}

struct KV: View {
    let k: String
    let v: String
    var body: some View {
        HStack(alignment: .firstTextBaseline) {
            Text(k).fnLabel().frame(width: 130, alignment: .leading)
            Text(verbatim: v).fnData().textSelection(.enabled)
            Spacer(minLength: 0)
        }
    }
}

struct FNSecureField: View {
    let placeholder: String
    @Binding var text: String
    var onSubmit: () -> Void = {}
    @FocusState private var focused: Bool
    var body: some View {
        SecureField("", text: $text, prompt: Text(placeholder).foregroundStyle(FN.muted))
            .textFieldStyle(.plain).font(FN.mono(12)).foregroundStyle(FN.fg)
            .focused($focused).onSubmit(onSubmit)
            .padding(.horizontal, 10).padding(.vertical, 7)
            .background(FN.bg)
            .overlay(Rectangle().strokeBorder(focused ? FN.accent : FN.hair, lineWidth: 1))
    }
}

struct CodeField: View {
    @Binding var code: String
    var onSubmit: () -> Void = {}
    @FocusState private var focused: Bool
    var body: some View {
        TextField("", text: $code, prompt: Text("000000").foregroundStyle(FN.hair))
            .textFieldStyle(.plain).font(FN.mono(22, .semibold)).tracking(6)
            .foregroundStyle(FN.fg)
            .focused($focused).onSubmit(onSubmit)
            .onChange(of: code) { _, v in
                let digits = String(v.filter(\.isNumber).prefix(6))
                if digits != v { code = digits }
            }
            .padding(.horizontal, 12).padding(.vertical, 8)
            .frame(width: 180)
            .background(FN.bg)
            .overlay(Rectangle().strokeBorder(focused ? FN.accent : FN.hair, lineWidth: 1))
    }
}

func formatBytes(_ b: UInt64) -> String {
    ByteCountFormatter.string(fromByteCount: Int64(b), countStyle: .binary)
}

func formatLeft(_ d: TimeInterval) -> String {
    let s = max(0, Int(d))
    return s >= 3600 ? "\(s / 3600)h \(s % 3600 / 60)m" : "\(s / 60)m \(s % 60)s"
}

// MARK: - Screens

struct ImportView: View {
    @EnvironmentObject var model: AppModel
    @State private var picking = false
    @State private var dropping = false

    var body: some View {
        FNSection(title: "Add this Mac", caption: "Import the .fnvpn profile made for this device") {
            VStack(alignment: .leading, spacing: FN.s3) {
                Text("On the VPN server an admin runs:").fnData(FN.muted)
                Text(verbatim: "sudo fnvpn-admin add-device <name> --owner <you> -o <name>.fnvpn\nsudo fnvpn-admin allow-enroll <you>")
                    .font(FN.mono(11)).foregroundStyle(FN.accent).textSelection(.enabled)
                    .padding(FN.s2).frame(maxWidth: .infinity, alignment: .leading).background(FN.bg).fnBorder()
                Text("Copy the file to this Mac, then choose it or drop it here. The device key is handed to the VPN helper, readable only by root.")
                    .fnData(FN.muted).fixedSize(horizontal: false, vertical: true)
                Button { picking = true } label: { Label("Choose profile", systemImage: "doc.badge.plus") }
                    .buttonStyle(.fnPrimary)
            }
            .padding(FN.s3)
            .overlay(Rectangle().strokeBorder(dropping ? FN.accent : .clear, lineWidth: 1))
        }
        .fileImporter(isPresented: $picking, allowedContentTypes: [.json, .data, .item]) { r in
            if case .success(let url) = r {
                let ok = url.startAccessingSecurityScopedResource()
                defer { if ok { url.stopAccessingSecurityScopedResource() } }
                model.importProfile(url)
            }
        }
        .onDrop(of: [.fileURL], isTargeted: $dropping) { items in
            _ = items.first?.loadObject(ofClass: URL.self) { url, _ in
                if let url { Task { @MainActor in model.importProfile(url) } }
            }
            return true
        }
    }
}

struct HelperView: View {
    @EnvironmentObject var model: AppModel
    let update: Bool
    var body: some View {
        FNSection(title: update ? "Update helper" : "Install helper",
                  caption: "One-time setup, needs an administrator password") {
            VStack(alignment: .leading, spacing: FN.s3) {
                Text("""
                FloydNet VPN runs the WireGuard tunnel through a small background helper that \
                can change network settings. macOS will ask for your password once and may show \
                a "background item added" notice.
                """).fnData(FN.muted).fixedSize(horizontal: false, vertical: true)
                Button { Task { await model.installHelper() } } label: {
                    Label(update ? "Update helper" : "Install helper", systemImage: "lock.shield")
                }
                .buttonStyle(.fnPrimary).disabled(model.busy)
            }
        }
    }
}

struct IdleView: View {
    @EnvironmentObject var model: AppModel
    var body: some View {
        FNSection(title: "Disconnected", caption: model.profile.map { "Device \($0.device) · \(model.effectiveEndpoint)" }) {
            VStack(alignment: .leading, spacing: FN.s4) {
                Text("Connect to reach FloydNet (192.168.0.x and ad.floydnetgroup.com). Everything else keeps using this network.")
                    .fnData(FN.muted).fixedSize(horizontal: false, vertical: true)
                Button { Task { await model.connect() } } label: { Label("Connect", systemImage: "bolt.fill") }
                    .buttonStyle(.fnPrimary).disabled(model.busy).keyboardShortcut(.defaultAction)
            }
        }
        SettingsSection()
    }
}

struct OnFloydNetView: View {
    @EnvironmentObject var model: AppModel
    var body: some View {
        FNSection(title: "You're on FloydNet", caption: "FloydDC answers directly — no VPN needed") {
            HStack(spacing: FN.s2) {
                Button("Check again") { Task { await model.connect() } }.buttonStyle(.fnSecondary)
                Button("Connect anyway") {
                    model.connectOnFloydNet = true
                    Task { await model.connect(); model.connectOnFloydNet = false }
                }.buttonStyle(.fnGhost)
            }
        }
    }
}

struct ConnectingView: View {
    let step: String
    var body: some View {
        FNSection(title: "Connecting", caption: step) {
            ProgressView().progressViewStyle(.linear).tint(FN.accent)
        }
    }
}

struct SignInView: View {
    @EnvironmentObject var model: AppModel
    var setup = false
    @State private var importing = false
    @State private var user = ""
    @State private var password = ""
    @State private var code = ""

    var body: some View {
        FNSection(title: setup ? "Sign in to FloydNet" : "Sign in",
                  caption: setup ? "First time on this Mac — signing in sets it up"
                                 : "Tunnel is up — FloydNet stays locked until you sign in") {
            VStack(alignment: .leading, spacing: FN.s3) {
                Text("Username").fnLabel()
                FNTextField(placeholder: "AD username", text: $user, symbol: "person")
                Text("Password").fnLabel()
                FNSecureField(placeholder: "Domain password", text: $password, onSubmit: submit)
                Text("Authenticator code").fnLabel()
                CodeField(code: $code, onSubmit: submit)
                Text(setup
                     ? "Use your FloydNet (AD) account. This Mac is added as \"\(AppModel.deviceName)\". First time with an authenticator? Leave the code empty to set one up — the FloydNet admin must allow it first."
                     : "First sign-in on this account? Leave the code empty to set up your authenticator.")
                    .fnCaption().fixedSize(horizontal: false, vertical: true)
                HStack(spacing: FN.s2) {
                    Button { submit() } label: { Label("Sign in", systemImage: "key.fill") }
                        .buttonStyle(.fnPrimary).keyboardShortcut(.defaultAction)
                        .disabled(model.busy || user.isEmpty || password.isEmpty)
                    if setup {
                        Button("Import a .fnvpn file instead") { importing = true }.buttonStyle(.fnGhost)
                    } else {
                        Button("Disconnect") { Task { await model.disconnect() } }.buttonStyle(.fnSecondary)
                    }
                }
            }
        }
        .onAppear { if user.isEmpty { user = model.lastUser } }
        .fileImporter(isPresented: $importing, allowedContentTypes: [.json, .data, .item]) { r in
            if case .success(let url) = r {
                let ok = url.startAccessingSecurityScopedResource()
                defer { if ok { url.stopAccessingSecurityScopedResource() } }
                model.importProfile(url)
            }
        }
    }

    private func submit() {
        guard !user.isEmpty, !password.isEmpty else { return }
        let (u, p, c) = (user, password, code)
        Task {
            if setup { await model.registerAs(user: u, password: p, code: c) }
            else { await model.signIn(user: u, password: p, code: c) }
            password = ""; code = ""
        }
    }
}

struct EnrollView: View {
    @EnvironmentObject var model: AppModel
    let enrollment: Enrollment
    @State private var code = ""

    var body: some View {
        FNSection(title: "Set up authenticator", caption: "Scan with FloydPass or any authenticator app") {
            HStack(alignment: .top, spacing: FN.s5) {
                QRView(text: enrollment.uri).frame(width: 180, height: 180)
                VStack(alignment: .leading, spacing: FN.s3) {
                    Text("Or enter this key").fnLabel()
                    Text(verbatim: grouped(enrollment.secret)).font(FN.mono(13, .semibold)).foregroundStyle(FN.fg)
                        .textSelection(.enabled).fixedSize(horizontal: false, vertical: true)
                    HStack(spacing: FN.s2) {
                        Button("Copy key") { copy(enrollment.secret) }.buttonStyle(.fn(.secondary, compact: true))
                        Button("Copy setup link") { copy(enrollment.uri) }.buttonStyle(.fn(.secondary, compact: true))
                    }
                    Text("Then enter the 6-digit code it shows").fnLabel()
                    CodeField(code: $code, onSubmit: submit)
                    Button { submit() } label: { Label("Finish", systemImage: "checkmark") }
                        .buttonStyle(.fnPrimary).keyboardShortcut(.defaultAction)
                        .disabled(model.busy || code.count != 6)
                }
            }
            Text("This key is shown once. The setup expires in 10 minutes.").fnCaption()
        }
    }

    private func submit() {
        guard code.count == 6 else { return }
        let c = code
        Task { await model.finishEnrollment(enrollment, code: c); code = "" }
    }
    private func copy(_ s: String) {
        NSPasteboard.general.clearContents()
        NSPasteboard.general.setString(s, forType: .string)
    }
    private func grouped(_ s: String) -> String {
        stride(from: 0, to: s.count, by: 4).map { i in
            let a = s.index(s.startIndex, offsetBy: i)
            return String(s[a..<s.index(a, offsetBy: min(4, s.count - i))])
        }.joined(separator: " ")
    }
}

struct ConnectedView: View {
    @EnvironmentObject var model: AppModel
    let session: Session

    var body: some View {
        TimelineView(.periodic(from: .now, by: 1)) { ctx in
            VStack(alignment: .leading, spacing: FN.s4) {
                HStack(spacing: FN.s3) {
                    FNStatTile(label: "Signed in", value: session.user, detail: session.device)
                    FNStatTile(label: "Session left", value: formatLeft(session.expires.timeIntervalSince(ctx.date)),
                               detail: session.expires.formatted(date: .omitted, time: .shortened),
                               valueColor: session.expires.timeIntervalSince(ctx.date) < 600 ? FN.warn : FN.fg)
                }
                HStack(spacing: FN.s3) {
                    FNStatTile(label: "Handshake", value: model.tunnel.lastHandshake.map {
                        "\(max(0, Int(ctx.date.timeIntervalSince1970 - $0)))s ago" } ?? "—",
                               detail: model.tunnel.endpoint ?? model.effectiveEndpoint,
                               valueColor: (model.tunnel.lastHandshake.map { ctx.date.timeIntervalSince1970 - $0 } ?? 999) > 180 ? FN.warn : FN.accent)
                    FNStatTile(label: "Traffic", value: "↓ \(formatBytes(model.tunnel.rxBytes))",
                               detail: "↑ \(formatBytes(model.tunnel.txBytes))")
                }
                FNSection(title: "Routes", caption: model.routeConflict
                          ? "This network also uses FloydNet's addresses — only these hosts go through the VPN"
                          : "Only FloydNet traffic uses the tunnel") {
                    VStack(alignment: .leading, spacing: 6) {
                        KV(k: "Interface", v: "\(model.tunnel.interface ?? "—") · \(model.tunnel.address ?? "")")
                        ForEach(model.tunnel.routes, id: \.self) { KV(k: "Route", v: $0) }
                        if let p = model.profile { KV(k: "DNS", v: "\(p.dnsDomains.joined(separator: ", ")) → \(p.dns)") }
                    }
                }
                Button { Task { await model.disconnect() } } label: { Label("Sign out & disconnect", systemImage: "power") }
                    .buttonStyle(.fnDanger).disabled(model.busy)
            }
        }
    }
}

struct SettingsSection: View {
    @EnvironmentObject var model: AppModel
    @State private var confirmRemove = false
    var body: some View {
        FNSection(title: "Settings") {
            VStack(alignment: .leading, spacing: FN.s3) {
                if let p = model.profile {
                    KV(k: "Device", v: "\(p.device) (\(p.tunnelIP))")
                    KV(k: "Server", v: p.endpoint)
                }
                Text("Endpoint override").fnLabel()
                FNTextField(placeholder: "host:port (blank = use profile)", text: $model.endpointOverride)
                let typed = model.endpointOverride.trimmingCharacters(in: .whitespaces)
                if !typed.isEmpty && !Validate.endpoint(typed) {
                    Text("Not a valid host:port — using the profile's server.").fnCaption(FN.warn)
                } else {
                    Text("Will dial \(model.effectiveEndpoint). From inside FloydNet use 192.168.0.160:51820.").fnCaption()
                }
                HStack(spacing: FN.s2) {
                    Button("Reinstall helper") { Task { await model.installHelper() } }.buttonStyle(.fn(.secondary, compact: true))
                    Button("Remove profile…") { confirmRemove = true }.buttonStyle(.fn(.danger, compact: true))
                }
            }
        }
        .confirmationDialog("Remove the FloydNet profile and device key from this Mac?", isPresented: $confirmRemove) {
            Button("Remove", role: .destructive) { Task { await model.removeProfile() } }
        } message: {
            Text("You'll need a new profile from the admin to connect again.")
        }
    }
}

struct QRView: View {
    let text: String
    var body: some View {
        if let img = Self.image(text) {
            Image(nsImage: img).interpolation(.none).resizable()
                .padding(10).background(Color.white)
        } else {
            Rectangle().fill(FN.track)
        }
    }

    static func image(_ s: String) -> NSImage? {
        let f = CIFilter.qrCodeGenerator()
        f.message = Data(s.utf8)
        f.correctionLevel = "M"
        guard let out = f.outputImage?.transformed(by: CGAffineTransform(scaleX: 8, y: 8)) else { return nil }
        let rep = NSCIImageRep(ciImage: out)
        let img = NSImage(size: rep.size)
        img.addRepresentation(rep)
        return img
    }
}

// MARK: - Menu bar

struct MenuBarContent: View {
    @EnvironmentObject var model: AppModel
    @Environment(\.openWindow) private var openWindow

    var body: some View {
        switch model.phase {
        case .connected(let s): Text("Connected as \(s.user)")
        case .signIn, .enrolling: Text("Tunnel up — sign-in needed")
        case .connecting(let step): Text(step)
        case .onFloydNet: Text("On FloydNet")
        default: Text("Disconnected")
        }
        Divider()
        switch model.phase {
        case .idle, .onFloydNet:
            Button("Connect") { Task { await model.connect(); if case .signIn = model.phase { show() } } }
        case .connected, .signIn, .enrolling:
            Button("Disconnect") { Task { await model.disconnect() } }
        default: EmptyView()
        }
        Button("Open FloydNet VPN…") { show() }
        Divider()
        Button("Quit") { Task { await model.disconnect(); NSApp.terminate(nil) } }
    }

    private func show() {
        openWindow(id: "main")
        NSApp.activate(ignoringOtherApps: true)
    }
}
