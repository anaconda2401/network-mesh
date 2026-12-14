import 'package:flutter_test/flutter_test.dart';

import 'package:network_console/main.dart';

void main() {
  testWidgets('Network Console renders title and Start Core button', (WidgetTester tester) async {
    await tester.pumpWidget(const NetworkConsoleApp());
    expect(find.text('Network Console'), findsOneWidget);
    expect(find.text('Start Core'), findsOneWidget);
  });
}
