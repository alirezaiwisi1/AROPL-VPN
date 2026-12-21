import 'models.dart';

/// The route the quick control panel puts on by itself for [s]: the one
/// that last connected on this network, when the settings are on another
/// one that is not working now and its way is one this build has; null
/// otherwise.
String? routeToPreselect(CoreStatus s) {
  final remembered = s.networkMethod;
  if (remembered.isEmpty || remembered == s.route) return null;
  final way = remembered.split('+').first;
  if (!s.methods.any((m) => m.id == way)) return null;
  // A connection that works is left as it is; its next passing test makes
  // its own route the one remembered here.
  if (s.proxyOn && s.confirmed) return null;
  return remembered;
}

/// Names the network a preselection was for, with the route remembered on
/// it.
String preselectionKey(CoreStatus s) =>
    '${s.networkChangedAt?.toIso8601String()}|${s.networkMethod}';

/// Puts the remembered route on once per network, and never over a pick by
/// hand: after a pick the remembered route stays the old one until the new
/// one connects, and the status in between (another route, not confirmed
/// yet) must not take the pick back.
class MethodPreselection {
  String? _done;

  /// The route to put on now, or null; each network's once.
  String? next(CoreStatus s) {
    final route = routeToPreselect(s);
    final key = preselectionKey(s);
    if (route == null || _done == key) return null;
    _done = key;
    return route;
  }

  /// The user picked a way or a switch on [s]'s network: its remembered
  /// route is not put back over it.
  void pickedByHand(CoreStatus s) => _done = preselectionKey(s);
}
