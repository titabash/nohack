import AVFoundation
import SwiftUI

/// カメラで QR コードを読み取る。読み取れたら 1 回だけ結果を返す。
struct QRScannerView: View {
    let onScan: (String) -> Void
    let cancel: () -> Void
    @State private var denied = false
    @State private var wrong = false
    @State private var accepted = false

    var body: some View {
        NavigationStack {
            ZStack {
                if denied {
                    VStack(spacing: 12) {
                        Image(systemName: "camera.fill").font(.largeTitle).foregroundStyle(.secondary)
                        Text("カメラが許可されていません").font(.headline)
                        Text("設定アプリの NoHack でカメラを許可するか、秘密鍵を直接入力してください。")
                            .font(.subheadline).foregroundStyle(.secondary).multilineTextAlignment(.center).padding(.horizontal)
                        Button("設定を開く") {
                            if let url = URL(string: UIApplication.openSettingsURLString) { UIApplication.shared.open(url) }
                        }
                    }
                } else {
                    ScannerRepresentable(onScan: { text in
                        guard !accepted else { return }
                        if (try? totpPreview(secret: text)) != nil {
                            accepted = true
                            UINotificationFeedbackGenerator().notificationOccurred(.success)
                            onScan(text)
                        } else { wrong = true }
                    }).ignoresSafeArea()
                    VStack {
                        Spacer()
                        Text(wrong ? "これは 2FA 用の QR コードではありません" : "サイトの 2 段階認証の QR コードを枠に入れてください")
                            .font(.footnote).foregroundStyle(wrong ? Color.red : Color.primary)
                            .padding(8).background(.ultraThinMaterial, in: Capsule()).padding(.bottom, 40)
                    }
                }
            }
            .navigationTitle("QR コードを読み取る")
            .navigationBarTitleDisplayMode(.inline)
            .toolbar { ToolbarItem(placement: .cancellationAction) { Button("キャンセル", action: cancel) } }
        }
        .task {
            let status = AVCaptureDevice.authorizationStatus(for: .video)
            if status == .notDetermined { denied = !(await AVCaptureDevice.requestAccess(for: .video)) }
            else { denied = status != .authorized }
        }
    }
}

private struct ScannerRepresentable: UIViewControllerRepresentable {
    let onScan: (String) -> Void
    func makeUIViewController(context: Context) -> ScannerController { ScannerController(onScan: onScan) }
    func updateUIViewController(_ controller: ScannerController, context: Context) {}
}

private final class ScannerController: UIViewController, AVCaptureMetadataOutputObjectsDelegate {
    private let session = AVCaptureSession()
    private let onScan: (String) -> Void

    init(onScan: @escaping (String) -> Void) { self.onScan = onScan; super.init(nibName: nil, bundle: nil) }
    required init?(coder: NSCoder) { fatalError() }

    override func viewDidLoad() {
        super.viewDidLoad()
        guard let device = AVCaptureDevice.default(for: .video), let input = try? AVCaptureDeviceInput(device: device),
              session.canAddInput(input) else { return }
        session.addInput(input)
        let output = AVCaptureMetadataOutput()
        guard session.canAddOutput(output) else { return }
        session.addOutput(output)
        output.setMetadataObjectsDelegate(self, queue: .main)
        output.metadataObjectTypes = [.qr]
        let layer = AVCaptureVideoPreviewLayer(session: session)
        layer.videoGravity = .resizeAspectFill
        layer.frame = view.bounds
        view.layer.addSublayer(layer)
    }

    override func viewDidLayoutSubviews() {
        super.viewDidLayoutSubviews()
        view.layer.sublayers?.first { $0 is AVCaptureVideoPreviewLayer }?.frame = view.bounds
    }

    override func viewWillAppear(_ animated: Bool) {
        super.viewWillAppear(animated)
        DispatchQueue.global().async { [session] in session.startRunning() }
    }

    override func viewWillDisappear(_ animated: Bool) {
        super.viewWillDisappear(animated)
        DispatchQueue.global().async { [session] in session.stopRunning() }
    }

    func metadataOutput(_ output: AVCaptureMetadataOutput, didOutput objects: [AVMetadataObject], from connection: AVCaptureConnection) {
        guard let text = (objects.first as? AVMetadataMachineReadableCodeObject)?.stringValue else { return }
        onScan(text)
    }
}
