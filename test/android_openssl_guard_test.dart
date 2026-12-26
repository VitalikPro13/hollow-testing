import 'dart:io';

import 'package:flutter_test/flutter_test.dart';

/// CI guard: Android's OpenSSL (SQLCipher's crypto) is compiled from the
/// source the lockfile pins, never linked from a prebuilt library.
///
/// F-Droid's scanner fails any `.a` in the tree, and a prebuilt one has no
/// version a lockfile, a reviewer or Dependabot can see. A bump follows wiki
/// `rust_storage_db` "OpenSSL on Android".
void main() {
  String read(String path) {
    final f = File(path);
    expect(f.existsSync(), isTrue, reason: '$path missing (run from the root)');
    return f.readAsStringSync().replaceAll('\r\n', '\n');
  }

  /// Tracked files plus new ones git does not ignore, so a library fails here
  /// before it is committed. Build output is ignored and never listed.
  List<String> treeFiles() {
    final r = Process.runSync('git', [
      'ls-files',
      '--cached',
      '--others',
      '--exclude-standard',
    ]);
    expect(r.exitCode, 0, reason: 'git ls-files failed: ${r.stderr}');
    final files = (r.stdout as String)
        .split('\n')
        .where((p) => p.isNotEmpty && File(p).existsSync())
        // A worktree's scratch folder, never committed.
        .where((p) => !p.startsWith('.team/'))
        .toList();
    expect(files, contains('pubspec.yaml'), reason: 'git lists another tree');
    return files;
  }

  final inGit =
      FileSystemEntity.typeSync('.git') != FileSystemEntityType.notFound;

  test('no static library is in the tree', () {
    expect(
      treeFiles().where((p) => p.toLowerCase().endsWith('.a')),
      isEmpty,
      reason: 'F-Droid refuses a tree holding a prebuilt static library',
    );
  }, skip: inGit ? false : 'not a git checkout');

  test('nothing points an Android build at a prebuilt OpenSSL', () {
    // Split, so this file does not match itself.
    final plumbing = RegExp(
      'HOLLOW_ANDROID_'
      'OPENSSL|android-'
      'openssl-headers|LINUX_ANDROID(EABI)?_'
      'OPENSSL_(DIR|LIB_DIR|INCLUDE_DIR|STATIC)',
    );
    const readByBuilds = [
      'rust_builder/',
      'rust/',
      'android/',
      'scripts/',
      '.github/',
      'BUILDING.md',
      'CONTRIBUTING.md',
    ];
    // The cargokit cache-key test only needs a variable name of that shape.
    const allowed = {
      'rust_builder/cargokit/build_tool/test/shared_build_test.dart',
    };
    const text = {
      'dart', 'rs', 'toml', 'example', 'gradle', 'kts', 'properties', 'md', //
      'ps1', 'psm1', 'sh', 'cmd', 'bat', 'py', 'yml', 'yaml', 'env',
    };
    final scanned = treeFiles()
        .where((p) => readByBuilds.any(p.startsWith))
        .where((p) => text.contains(p.split('.').last))
        .where((p) => !allowed.contains(p))
        .toList();
    expect(
      scanned,
      contains(
        'rust_builder/cargokit/build_tool/lib/src/android_environment.dart',
      ),
    );
    expect(
      scanned.where((p) => plumbing.hasMatch(File(p).readAsStringSync())),
      isEmpty,
      reason: 'openssl-src compiles OpenSSL; no variable or folder replaces it',
    );
  }, skip: inGit ? false : 'not a git checkout');

  test('only Android takes the vendored OpenSSL, and cargokit insists', () {
    final manifest = read('rust/hollow_core/Cargo.toml');
    final code = manifest
        .split('\n')
        .where((l) => !l.trimLeft().startsWith('#'))
        .join('\n');
    final android = RegExp(
      r'''^\[target\.'cfg\(target_os = "android"\)'\.dependencies\]\n((?:(?!\[).*\n)*)''',
      multiLine: true,
    ).firstMatch(code)?.group(1);
    expect(android, isNotNull, reason: 'no Android dependency section');
    expect(
      android,
      matches(
        RegExp(
          r'^rusqlite = .*"bundled-sqlcipher-vendored-openssl"',
          multiLine: true,
        ),
      ),
    );
    // Desktop and Apple keep their own providers: a second mention would
    // change what encrypts the databases there.
    expect('vendored-openssl'.allMatches(code), hasLength(1));
    expect(
      read('rust_builder/cargokit/build_tool/lib/src/android_environment.dart'),
      contains("_OPENSSL_NO_VENDOR': '0'"),
      reason: 'OPENSSL_NO_VENDOR on the build machine would link its library',
    );
  });

  test('the pinned OpenSSL is one version in the manifest, locks and docs', () {
    final pin = RegExp(
      r'^openssl-src = "=(\d+\.\d+\.\d+)"$',
      multiLine: true,
    ).firstMatch(read('rust/hollow_core/Cargo.toml'))?.group(1);
    expect(pin, isNotNull, reason: 'openssl-src needs an exact pin');
    final locked = <String>{};
    for (final lock in [
      'rust/hollow_core/Cargo.lock',
      'rust/hollow_core/fuzz/Cargo.lock',
    ]) {
      final m = RegExp(
        r'name = "openssl-src"\nversion = "([0-9.]+)\+([0-9.]+)"',
      ).allMatches(read(lock)).toList();
      expect(m, hasLength(1), reason: '$lock holds one openssl-src');
      expect(m.single.group(1), pin, reason: lock);
      locked.add(m.single.group(2)!);
    }
    expect(locked, hasLength(1));
    // The docs carry the bump steps, so whoever moves the pin reads them.
    for (final doc in [
      'BUILDING.md',
      'tools/hollow-memory/wiki/rules_platforms.md',
      'tools/hollow-memory/wiki/rust_storage_db.md',
    ]) {
      expect(
        read(doc),
        contains('OpenSSL ${locked.single}'),
        reason:
            '$doc names another version: follow rust_storage_db '
            '"OpenSSL on Android" for the bump, then update it',
      );
    }
  });
}
