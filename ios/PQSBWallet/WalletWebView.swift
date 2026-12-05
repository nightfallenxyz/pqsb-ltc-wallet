import SwiftUI
import WebKit

/// WKWebView wrapper for the wallet web UI.
///
/// All wallet screens (balance / receive / send / history) are the existing
/// web UI in `wallet/web/` — the native app does not re-implement them, so
/// there is one wallet UI to maintain. The web UI polls
/// GET /api/jobs/<id> for solve progress; the native wrapper only adds
/// loading / error / offline states and the server-URL setting.
struct WalletWebView: UIViewRepresentable {
    let url: URL
    let reloadToken: Int
    @Binding var isLoading: Bool
    @Binding var loadError: String?

    func makeCoordinator() -> Coordinator {
        Coordinator(isLoading: $isLoading, loadError: $loadError)
    }

    func makeUIView(context: Context) -> WKWebView {
        let config = WKWebViewConfiguration()
        // The wallet UI needs JavaScript (app.js polls /api/jobs).
        config.defaultWebpagePreferences.allowsContentJavaScript = true
        let view = WKWebView(frame: .zero, configuration: config)
        view.navigationDelegate = context.coordinator
        // Allow the page to use the full screen, under the notch / home indicator.
        view.scrollView.contentInsetAdjustmentBehavior = .always
        return view
    }

    func updateUIView(_ uiView: WKWebView, context: Context) {
        if context.coordinator.lastReloadToken != reloadToken {
            context.coordinator.lastReloadToken = reloadToken
            uiView.load(URLRequest(url: url))
        } else if uiView.url != url {
            uiView.load(URLRequest(url: url))
        }
    }

    final class Coordinator: NSObject, WKNavigationDelegate {
        @Binding var isLoading: Bool
        @Binding var loadError: String?
        var lastReloadToken = 0

        init(isLoading: Binding<Bool>, loadError: Binding<String?>) {
            self._isLoading = isLoading
            self._loadError = loadError
        }

        func webView(_ webView: WKWebView, didStartProvisionalNavigation navigation: WKNavigation!) {
            isLoading = true
            loadError = nil
        }

        func webView(_ webView: WKWebView, didFinish navigation: WKNavigation!) {
            isLoading = false
        }

        func webView(_ webView: WKWebView, didFailProvisionalNavigation navigation: WKNavigation!, withError error: Error) {
            isLoading = false
            loadError = error.localizedDescription
        }

        func webView(_ webView: WKWebView, didFail navigation: WKNavigation!, withError error: Error) {
            isLoading = false
            loadError = error.localizedDescription
        }
    }
}
