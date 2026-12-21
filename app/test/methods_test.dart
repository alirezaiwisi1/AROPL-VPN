import 'package:flutter_test/flutter_test.dart';
import 'package:arman_vpn/core/methods.dart';
import 'package:arman_vpn/core/models.dart';

CoreStatus status({
  String method = 'auto',
  String networkMethod = '',
  bool confirmed = false,
  String? changedAt,
}) => CoreStatus.fromJson({
  'state': {'phase': 'running'},
  'proxy': {'listen': '127.0.0.1:10810'},
  'method': method,
  'network_method': networkMethod,
  'confirmed': confirmed,
  'network_changed_at': ?changedAt,
});

void main() {
  const offered = [...mozillaMethods, ...warpMethods];

  test(
    'the method that connected here is put on when another is not working',
    () {
      expect(
        methodToPreselect(status(networkMethod: 'warp-wg'), offered),
        'warp-wg',
      );
      // Nothing remembered, the same one on already, or one this device lacks.
      expect(methodToPreselect(status(), offered), isNull);
      expect(
        methodToPreselect(
          status(method: 'warp-wg', networkMethod: 'warp-wg'),
          offered,
        ),
        isNull,
      );
      expect(
        methodToPreselect(status(networkMethod: 'warp-wg'), mozillaMethods),
        isNull,
      );
    },
  );

  test('a working connection is left as it is', () {
    final s = status(networkMethod: 'warp-wg', confirmed: true);
    expect(
      s.proxyOn && s.confirmed,
      isTrue,
      reason: 'the status must read as on and working',
    );
    expect(methodToPreselect(s, offered), isNull);
  });

  test('one preselection per network and remembered method', () {
    final a = status(networkMethod: 'h3', changedAt: '2026-12-21T10:00:00Z');
    final b = status(networkMethod: 'h3', changedAt: '2026-12-21T11:00:00Z');
    expect(
      preselectionKey(a),
      preselectionKey(
        status(
          networkMethod: 'h3',
          changedAt: '2026-12-21T10:00:00Z',
          method: 'h2',
        ),
      ),
    );
    expect(preselectionKey(a), isNot(preselectionKey(b)));
  });

  test('the status reads both methods', () {
    final s = status(method: 'sni', networkMethod: 'warp-gool');
    expect(s.method, 'sni');
    expect(s.networkMethod, 'warp-gool');
  });
}
