import 'package:app_links/app_links.dart';
import 'package:flutter/widgets.dart';
import 'package:go_router/go_router.dart';
import 'package:webview_flutter/webview_flutter.dart';

final allowedHosts = {'app.example.com'};

class LinkPage {
  final controller = WebViewController()..setJavaScriptMode(JavaScriptMode.unrestricted);
  final appLinks = AppLinks();

  Future<void> init() async {
    final first = await appLinks.getInitialLink();
    if (first != null) {
      // ruleid: berite.dart.webview-load-input
      controller.loadRequest(first);
    }
    appLinks.uriLinkStream.listen((uri) {
      final page = uri.queryParameters['page'] ?? '';
      // ruleid: berite.dart.webview-load-input
      controller.runJavaScript("show('$page')");
    });
  }

  Future<void> checked() async {
    final link = await appLinks.getInitialLink();
    if (link != null && allowedHosts.contains(link.host)) {
      // ok: berite.dart.webview-load-input
      controller.loadRequest(link);
    }
    // ok: berite.dart.webview-load-input
    controller.loadRequest(Uri.parse('https://app.example.com/help'));
  }
}

Widget page(BuildContext context, GoRouterState state) {
  final url = state.uri.queryParameters['url'] ?? '';
  final c = WebViewController()..setJavaScriptMode(JavaScriptMode.unrestricted);
  // ruleid: berite.dart.webview-load-input
  c.loadRequest(Uri.parse(url));
  return WebViewWidget(controller: c);
}
