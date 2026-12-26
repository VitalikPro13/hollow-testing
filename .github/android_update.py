#!/usr/bin/env python3
"""One phone: fill the old APK with data, update it in place, read the data back.
usage: android_update.py <adb> <serial> <old.apk> <new.apk> <out dir>
Drives the real UI through uiautomator, so it needs no probe build."""
import re, subprocess, sys, time
import xml.etree.ElementTree as ET

ADB, S, OLD, NEW, OUT = sys.argv[1:6]
PKG = 'com.anonlisten.hollow'
DATA = f'/data/data/{PKG}/app_flutter/hollow'

def adb(*a, t=120):
    return subprocess.run([ADB, '-s', S, *a], capture_output=True, timeout=t).stdout.decode('utf8', 'replace')

def nodes():
    for _ in range(8):
        adb('shell', 'rm -f /sdcard/u.xml; uiautomator dump /sdcard/u.xml')
        o = adb('exec-out', 'cat', '/sdcard/u.xml')
        if '<hierarchy' in o:
            break
        time.sleep(1)
    else:
        return []
    r = []
    for n in ET.fromstring(o[o.index('<'):]).iter('node'):
        edit = n.get('class', '').endswith('EditText')
        t = '|'.join(x for x in (n.get('text'), n.get('content-desc'), n.get('hint') if edit else '') if x)
        if not t and not edit:
            continue
        x1, y1, x2, y2 = map(int, re.findall(r'-?\d+', n.get('bounds')))
        r.append((t.replace('\n', ' / '), (x1 + x2) // 2, (y1 + y2) // 2, edit))
    return r

def look():
    for t, x, y, e in nodes():
        print(f'    {"[edit] " if e else ""}{t[:150]} @{x},{y}')

n_shot = 0
def shot(name):
    global n_shot
    n_shot += 1
    p = f'{OUT}/{n_shot:02}_{name}.png'
    with open(p, 'wb') as f:
        f.write(subprocess.run([ADB, '-s', S, 'exec-out', 'screencap', '-p'], capture_output=True, timeout=60).stdout)
    print(f'  shot {p}')

def fail(why):
    print(f'FAIL {why}'); look(); shot('fail')
    with open(f'{OUT}/logcat.txt', 'w') as f:
        f.write(adb('logcat', '-d', '-t', '4000'))
    sys.exit(1)

def find(t, exact=False):
    ns = nodes()
    hit = [n for n in ns if t in n[0].split('|') or t in n[0].split(' / ')]
    return (hit or ([] if exact else [n for n in ns if t.lower() in n[0].lower()]) or [None])[0]

def wait(t, sec=60):
    end = time.time() + sec
    while time.time() < end:
        n = find(t)
        if n:
            print(f'  shows "{t}"'); return n
        time.sleep(1)
    fail(f'"{t}" never showed in {sec} s')

def tap(t, sec=30, exact=False):
    end = time.time() + sec
    while time.time() < end:
        n = find(t, exact)
        if n:
            adb('shell', 'input', 'tap', str(n[1]), str(n[2])); print(f'  tapped "{t}"'); time.sleep(1.5); return
        time.sleep(1)
    fail(f'no "{t}" to tap')

def soft_tap(t):
    n = find(t)
    if n:
        adb('shell', 'input', 'tap', str(n[1]), str(n[2])); print(f'  tapped "{t}"'); time.sleep(1.5)
    return bool(n)

def edits():
    return [n for n in nodes() if n[3]]

def type_into(n, text):
    adb('shell', 'input', 'tap', str(n[1]), str(n[2])); time.sleep(1)
    adb('shell', "input text '" + text.replace(' ', '%s') + "'"); time.sleep(1)

def write(text):
    e = edits()
    if not e:
        fail('no text field')
    type_into(e[-1], text)

def onboard():
    tap('Allow', 20) if find('Allow') else None
    tap('Agree and continue', 120)
    soft_tap('Allow')
    tap('Create an identity')
    wait('Your recovery phrase', 90)
    words, last = {}, None
    for t, *_ in nodes():
        for part in re.split(r' / |\|', t):
            m = re.fullmatch(r'(\d{1,2}) ([a-z]+)', part)
            if m:
                words[int(m[1])] = m[2]
            elif re.fullmatch(r'\d{1,2}', part):
                last = int(part)
            elif last and re.fullmatch(r'[a-z]{3,8}', part):
                words[last], last = part, None
    print(f'  read {len(words)} words')
    if len(words) != 24:
        fail('the phrase grid did not parse')
    tap("I've written it down")
    wait('Check your copy')
    asked = [int(m[1]) for t, *_ in nodes() for m in re.finditer(r'Word (\d+)', t)]
    for i, k in enumerate(dict.fromkeys(asked)):
        e = edits()
        type_into(e[i], words[k])
    adb('shell', 'input', 'keyevent', 'KEYCODE_BACK'); time.sleep(1)
    tap('Check', exact=True)
    wait('Chats', 90)

def send(text):
    write(text)
    tap('Send message' if find('Send message') else 'Send')
    wait(text, 30)

def start():
    adb('shell', 'am', 'start', '-W', '-n', f'{PKG}/.MainActivity')

def version():
    d = adb('shell', 'dumpsys', 'package', PKG)
    v = re.search(r'versionCode=(\d+)', d)[1], re.search(r'versionName=(\S+)', d)[1], re.search(r'primaryCpuAbi=(\S+)', d)[1]
    print(f'  installed: code {v[0]}, {v[1]}, {v[2]}')
    return v

def install(apk):
    r = subprocess.run([ADB, '-s', S, 'install', '-r', apk], capture_output=True, timeout=600)
    print('  ' + (r.stdout + r.stderr).decode().strip()[-200:])
    if b'Success' not in r.stdout:
        fail('install refused')

POSTS = [f'old post {i} {time.strftime("%H%M")}' for i in range(1, 6)]
SAVED = 'a note from 0.15.3'

if __name__ == '__main__':
    adb('root'); time.sleep(3); adb('wait-for-device')
    print('ABI ' + adb('shell', 'getprop', 'ro.product.cpu.abi').strip() + ', page size ' + adb('shell', 'getconf', 'PAGE_SIZE').strip())
    print('1. 0.15.3 with data'); install(OLD); old = version()
    adb('shell', 'pm', 'grant', PKG, 'android.permission.POST_NOTIFICATIONS')
    start(); onboard(); shot('onboarded')
    tap('Servers'); tap('Add a server')
    write('old server'); tap('Create', exact=True); wait('old server', 60)
    if not find('general'):
        tap('old server')
    tap('general')
    for p in POSTS[:-1]:
        send(p)
    send(POSTS[-1]); shot('old_channel')
    # Killed with the last post still in the WAL, as a phone does it.
    adb('shell', 'am', 'force-stop', PKG)
    print('  files: ' + ' '.join(adb('shell', f'ls -l {DATA} | grep messages.db').split()))
    wal = int(adb('shell', f'stat -c %s {DATA}/messages.db-wal').strip() or 0)
    ident = adb('shell', f'sha256sum {DATA}/identity.key {DATA}/identity.device').strip()
    if wal < 4000:
        fail(f'the WAL is empty ({wal} bytes)')
    print('2. the new APK over it'); install(NEW); new = version()
    if int(new[0]) <= int(old[0]):
        fail('the new version code is not higher')
    so = adb('shell', f'pm path {PKG}').strip().removeprefix('package:')
    print('  core: ' + adb('shell', f"unzip -p {so} 'lib/{new[2]}/libhollow_core.so' | strings | grep -E '^OpenSSL [0-9.]+ '").strip())
    for launch in ('first', 'second'):
        print(f'3. {launch} cold start'); start(); time.sleep(5); wait('Chats', 120)
        if find('Agree and continue'):
            fail('the identity is gone')
        tap('Servers'); wait('old server', 60)
        if not find('general'):
            tap('old server')
        tap('general'); wait(POSTS[-1])
        seen = ' '.join(n[0] for n in nodes())
        missing = [p for p in POSTS if p not in seen]
        if missing:
            fail(f'missing {missing}')
        if launch == 'second':
            wait('written after the update')
        else:
            send('written after the update')
        shot(f'new_{launch}')
        adb('shell', 'am', 'force-stop', PKG)
    now = adb('shell', f'sha256sum {DATA}/identity.key {DATA}/identity.device').strip()
    if ident != now:
        fail('the identity files changed')
    log = adb('shell', f'cat {DATA}/hollow_debug.log')
    bad = [l for l in log.splitlines() if re.search(r'hmac check|error decrypting|not a database|panick', l)]
    if bad:
        fail(f'the log holds {bad[:3]}')
    print('PASS: 0.15.3 data reads and writes on the new APK')
