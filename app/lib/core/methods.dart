import 'models.dart';

/// The connection methods of the home screen's smart control panel, as the
/// core names them (`POST /api/method`), in its two rows: Mozilla alone,
/// then Mozilla through WARP.
const mozillaMethods = ['auto', 'h2', 'h3', 'sni'];
const warpMethods = ['warp-masque', 'warp-wg', 'warp-gool'];

/// The method the panel puts on by itself for [s]: the one that last
/// connected on this network, when the settings are on another one that is
/// not working now; null otherwise. [offered] are the panel's methods on
/// this device.
String? methodToPreselect(CoreStatus s, Iterable<String> offered) {
  final remembered = s.networkMethod;
  if (remembered.isEmpty ||
      remembered == s.method ||
      !offered.contains(remembered)) {
    return null;
  }
  // A connection that works is left as it is; its next passing test makes
  // its own method the one remembered here.
  if (s.proxyOn && s.confirmed) return null;
  return remembered;
}

/// Names the network a preselection was for, so it is made once: after a
/// pick by hand on the same network the remembered method stays the same
/// until the new one connects, and must not take the pick back.
String preselectionKey(CoreStatus s) =>
    '${s.networkChangedAt?.toIso8601String()}|${s.networkMethod}';
