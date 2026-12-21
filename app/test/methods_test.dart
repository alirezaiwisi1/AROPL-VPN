import 'package:flutter_test/flutter_test.dart';
import 'package:arman_vpn/core/methods.dart';
import 'package:arman_vpn/core/models.dart';

const _ways = ['mozilla', 'warp-only', 'wg-only'];

CoreStatus status({
  String route = 'mozilla+warp-fallback',
  String networkMethod = '',
  bool confirmed = false,
  String? changedAt,
  List<String> ways = _ways,
}) => CoreStatus.fromJson({
  'state': {'phase': 'running'},
  'proxy': {'listen': '127.0.0.1:10810'},
  'method': route.split('+').first,
  'route': route,
  'network_method': networkMethod,
  'confirmed': confirmed,
  'network_changed_at': ?changedAt,
  'methods': [
    for (final w in ways)
      {'id': w, 'on': w == route.split('+').first, 'alone': w != 'mozilla'},
  ],
  'method_options': [
    {'id': 'warp-fallback', 'on': true},
    {'id': 'h3', 'idle': false},
  ],
});

void main() {
  test(
    'the route that connected here is put on when another is not working',
    () {
      expect(
        routeToPreselect(status(networkMethod: 'mozilla+warp-chain+wg')),
        'mozilla+warp-chain+wg',
      );
      // Nothing remembered, the same one on already, or a way this build
      // lacks.
      expect(routeToPreselect(status()), isNull);
      expect(
        routeToPreselect(status(route: 'wg-only', networkMethod: 'wg-only')),
        isNull,
      );
      expect(
        routeToPreselect(
          status(networkMethod: 'wg-only', ways: const ['mozilla']),
        ),
        isNull,
      );
    },
  );

  test('a working connection is left as it is', () {
    final s = status(networkMethod: 'wg-only', confirmed: true);
    expect(
      s.proxyOn && s.confirmed,
      isTrue,
      reason: 'the status must read as on and working',
    );
    expect(routeToPreselect(s), isNull);
  });

  test('one preselection per network and remembered route', () {
    final p = MethodPreselection();
    final a = status(
      networkMethod: 'wg-only',
      changedAt: '2026-12-21T10:00:00Z',
    );
    expect(p.next(a), 'wg-only');
    // The same network: not again, even after the pick failed.
    expect(p.next(a), isNull);
    // Another network change: once more.
    final b = status(
      networkMethod: 'wg-only',
      changedAt: '2026-12-21T11:00:00Z',
    );
    expect(preselectionKey(a), isNot(preselectionKey(b)));
    expect(p.next(b), 'wg-only');
  });

  // The bug: connected on one way, a tap on another reconnected on the
  // first, and a second tap was needed. Right after the tap the status has
  // the new route, not confirmed yet, and the network still remembers the
  // old one, which a preselection that knew nothing of the tap put back.
  test('one tap on another way is not taken back by the remembered route', () {
    const at = '2026-12-21T10:00:00Z';
    final working = status(
      networkMethod: 'mozilla+warp-fallback',
      confirmed: true,
      changedAt: at,
    );
    final afterTap = status(
      route: 'wg-only',
      networkMethod: 'mozilla+warp-fallback',
      changedAt: at,
    );
    // What the panel did before: the remembered route came back.
    final before = MethodPreselection();
    expect(before.next(working), isNull);
    expect(before.next(afterTap), 'mozilla+warp-fallback');

    final p = MethodPreselection();
    expect(p.next(working), isNull);
    p.pickedByHand(working);
    expect(p.next(afterTap), isNull);
    // The same for a switch in the box.
    final q = MethodPreselection()..pickedByHand(working);
    expect(
      q.next(
        status(
          route: 'mozilla+warp-chain',
          networkMethod: 'mozilla+warp-fallback',
          changedAt: at,
        ),
      ),
      isNull,
    );
  });

  test('the status reads the ways, the switches and both routes', () {
    final s = status(route: 'mozilla+warp-fallback', networkMethod: 'wg-only');
    expect(s.method, 'mozilla');
    expect(s.route, 'mozilla+warp-fallback');
    expect(s.networkMethod, 'wg-only');
    expect([for (final m in s.methods) m.id], _ways);
    expect(s.methods.first.on, isTrue);
    expect([for (final m in s.methods) m.alone], [false, true, true]);
    expect(
      [for (final o in s.methodOptions) (o.id, o.on)],
      [('warp-fallback', true), ('h3', false)],
    );
    // A core without the lists, or a mistyped one: none.
    final old = CoreStatus.fromJson({
      'state': {'phase': 'running'},
      'methods': 'mozilla',
    });
    expect(old.methods, isEmpty);
    expect(old.methodOptions, isEmpty);
  });
}
