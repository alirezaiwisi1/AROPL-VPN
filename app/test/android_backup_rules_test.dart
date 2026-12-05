import 'dart:io';

import 'package:flutter_test/flutter_test.dart';

void main() {
  test('Android OS backups exclude saved account credentials', () async {
    const accountRule = '<exclude domain="file" path="core/accounts/" />';
    const xmlDir = 'android/app/src/main/res/xml';
    final legacy = await File('$xmlDir/backup_rules.xml').readAsString();
    final modern = await File('$xmlDir/data_extraction_rules.xml').readAsString();

    expect(legacy, contains(accountRule));

    final cloudBackup = modern.split('<cloud-backup>').last.split('</cloud-backup>').first;
    final deviceTransfer = modern
        .split('<device-transfer>')
        .last
        .split('</device-transfer>')
        .first;
    expect(cloudBackup, contains(accountRule));
    expect(deviceTransfer, contains(accountRule));
  });
}
