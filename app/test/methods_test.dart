import 'package:flutter_test/flutter_test.dart';
import 'package:arman_vpn/core/methods.dart';
import 'package:arman_vpn/core/models.dart';

const _ways = ['auto', 'mozilla', 'warp-only', 'wg-only'];

CoreStatus status({
  String route = 'auto+h2',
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
    for (final w in ways) {'id': w, 'on': w == route.split('+').first},
  ],
  'method_options': [
    {'id': 'h2', 'on': true},
    {'id': 'h3', 'idle': false},
  ],
});

void main() {
  test(
    'the route that connected here is put on when another is not working',
    () {
      expect(
        routeToPreselect(status(networkMethod: 'mozilla+warp-chain-wg')),
        'mozilla+warp-chain-wg',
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

  test('one preselection per network', () {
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
      networkMethod: 'auto+h2',
      confirmed: true,
      changedAt: at,
    );
    final afterTap = status(
      route: 'wg-only',
      networkMethod: 'auto+h2',
      changedAt: at,
    );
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
          networkMethod: 'auto+h2',
          changedAt: at,
        ),
      ),
      isNull,
    );
  });

  // The bug: a route picked in the panel connected (the network now
  // remembers it), then the Telegram call switch changed the settings; while
  // the new route was not confirmed yet the panel put the picked one back,
  // and the switch had to be pressed again.
  test(
    'a change outside the panel is not taken back by the remembered route',
    () {
      const at = '2026-12-21T10:00:00Z';
      final p = MethodPreselection();
      final beforePick = status(
        networkMethod: 'auto+h2',
        confirmed: true,
        changedAt: at,
      );
      expect(p.next(beforePick), isNull);
      p.pickedByHand(beforePick);
      // The pick connected and is the one remembered now.
      final picked = status(
        route: 'auto+h3',
        networkMethod: 'auto+h3',
        confirmed: true,
        changedAt: at,
      );
      expect(p.next(picked), isNull);
      // The Telegram call switch: Mozilla through WARP, not confirmed yet.
      final afterSwitch = status(
        route: 'mozilla+warp-chain',
        networkMethod: 'auto+h3',
        changedAt: at,
      );
      expect(p.next(afterSwitch), isNull);
      // Another network still gets its remembered route once.
      final next = status(
        route: 'mozilla+warp-chain',
        networkMethod: 'auto+h3',
        changedAt: '2026-12-21T11:00:00Z',
      );
      expect(p.next(next), 'auto+h3');
    },
  );

  // The bug: connected on the route the network remembers, with no pick in
  // the panel on this network, the Telegram call switch (or Settings)
  // changed the route; while it was not confirmed yet the panel put the
  // remembered route back.
  test('a change outside the panel with no pick before is not taken back', () {
    const at = 'Mon 2026-12-21 4:00 AM CST (UTC-06:00)';
    final p = MethodPreselection();
    final arriving = status(networkMethod: 'auto+h2', changedAt: at);
    expect(p.next(arriving), isNull);
    final afterSwitch = status(
      route: 'mozilla+warp-chain',
      networkMethod: 'auto+h2',
      changedAt: at,
    );
    expect(p.next(afterSwitch), isNull);
    // Working on another route than the one remembered: the same.
    final q = MethodPreselection();
    final working = status(
      route: 'auto+h3',
      networkMethod: 'auto+h2',
      confirmed: true,
      changedAt: at,
    );
    expect(q.next(working), isNull);
    expect(q.next(afterSwitch), isNull);
  });

  test('the status reads the ways, the switches and both routes', () {
    final s = status(route: 'auto+h2', networkMethod: 'wg-only');
    expect(s.method, 'auto');
    expect(s.route, 'auto+h2');
    expect(s.networkMethod, 'wg-only');
    expect([for (final m in s.methods) m.id], _ways);
    expect(s.methods.first.on, isTrue);
    expect(
      [for (final o in s.methodOptions) (o.id, o.on)],
      [('h2', true), ('h3', false)],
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
