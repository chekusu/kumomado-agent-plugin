#!/usr/bin/env python3
"""Cookies between two running Chromes, over their DevTools endpoints (stdlib only). Part of kumomado-browser's
account sign-ins: when another browser of the person saved a newer profile, kumomado-browser opens it in a headless
Chrome and copies over the cookies this browser does not have, so a sign-in made elsewhere shows up here too, without
restarting Chrome or dropping what this browser signed in to itself.

  profile-sync.py merge <from DevTools URL> <to DevTools URL>   copy cookies `to` lacks; prints how many
  profile-sync.py keys <DevTools URL>                           two fingerprints: which cookies there are, and
                                                                the same with their values (hashes only)
  profile-sync.py used <DevTools URL>                           "1" when a page other than a blank one is open
  profile-sync.py export <DevTools URL>                         this browser's cookies as {"cookies": [...]} on stdout,
                                                                for the account's cookie jar (piped straight to the relay)
  profile-sync.py import <DevTools URL>                         copy in the cookies of a {"cookies": [...]} on stdin that
                                                                this browser lacks; prints how many

Cookie values are never printed, except by export into the pipe to the relay.
"""
import base64
import hashlib
import json
import os
import socket
import struct
import sys
from urllib.parse import urlparse
from urllib.request import ProxyHandler, build_opener

_open = build_opener(ProxyHandler({})).open   # DevTools is local: never through the environment's proxy


def _recv_exact(sock, n, buf):
    while len(buf) < n:
        chunk = sock.recv(65536)
        if not chunk:
            raise ConnectionError('closed')
        buf += chunk
    return buf


def _frame(data):
    n = len(data)
    head = b'\x81' + (bytes([0x80 | n]) if n < 126 else bytes([0x80 | 126]) + struct.pack('>H', n) if n < 65536
                      else bytes([0x80 | 127]) + struct.pack('>Q', n))
    key = os.urandom(4)
    return head + key + bytes(b ^ key[i % 4] for i, b in enumerate(data))


class Browser:
    """The browser-level DevTools websocket: Storage.* covers every cookie of the default context."""

    def __init__(self, http):
        info = json.load(_open(http.rstrip('/') + '/json/version', timeout=5))
        u = urlparse(info['webSocketDebuggerUrl'])
        self.sock = socket.create_connection((u.hostname, u.port), timeout=30)
        key = base64.b64encode(os.urandom(16)).decode()
        self.sock.sendall(f'GET {u.path} HTTP/1.1\r\nHost: {u.netloc}\r\nUpgrade: websocket\r\nConnection: Upgrade\r\n'
                          f'Sec-WebSocket-Key: {key}\r\nSec-WebSocket-Version: 13\r\n\r\n'.encode())
        buf = b''
        while b'\r\n\r\n' not in buf:
            buf = _recv_exact(self.sock, len(buf) + 1, buf)
        self.buf = buf.split(b'\r\n\r\n', 1)[1]
        self.next_id = 0

    def _read(self):
        message = b''
        while True:
            self.buf = _recv_exact(self.sock, 2, self.buf)
            fin, op, ln, off = self.buf[0] & 0x80, self.buf[0] & 0x0F, self.buf[1] & 0x7F, 2
            if ln == 126:
                self.buf = _recv_exact(self.sock, 4, self.buf); ln, off = struct.unpack('>H', self.buf[2:4])[0], 4
            elif ln == 127:
                self.buf = _recv_exact(self.sock, 10, self.buf); ln, off = struct.unpack('>Q', self.buf[2:10])[0], 10
            self.buf = _recv_exact(self.sock, off + ln, self.buf)
            payload, self.buf = self.buf[off:off + ln], self.buf[off + ln:]
            if op >= 8:
                if op == 8:
                    raise ConnectionError('closed')
                continue
            message += payload
            if fin:
                return message

    def call(self, method, params=None):
        self.next_id += 1
        mid = self.next_id
        self.sock.sendall(_frame(json.dumps({'id': mid, 'method': method, 'params': params or {}}).encode()))
        while True:
            msg = json.loads(self._read())
            if msg.get('id') == mid:
                if 'error' in msg:
                    raise RuntimeError(f"{method}: {msg['error'].get('message')}")
                return msg.get('result', {})


def ident(c):
    pk = c.get('partitionKey')
    return (c['name'], c['domain'], c.get('path', '/'), json.dumps(pk, sort_keys=True) if pk else '')


# Storage.setCookies takes CookieParam: the fields Storage.getCookies returns, minus the read-only ones.
PARAM_FIELDS = ('name', 'value', 'domain', 'path', 'secure', 'httpOnly', 'sameSite', 'priority', 'sameParty',
                'sourceScheme', 'sourcePort', 'partitionKey')


def to_param(c):
    p = {k: c[k] for k in PARAM_FIELDS if k in c and c[k] is not None}
    if not c.get('session') and c.get('expires', -1) > 0:
        p['expires'] = c['expires']
    return p


def merge(src, dst):
    theirs = Browser(src).call('Storage.getCookies')['cookies']
    print(set_missing(Browser(dst), theirs))


def set_missing(to, cookies):
    ours = {ident(c) for c in to.call('Storage.getCookies')['cookies']}
    missing = [to_param(c) for c in cookies if isinstance(c, dict) and 'name' in c and 'domain' in c and ident(c) not in ours]
    added = 0
    for i in range(0, len(missing), 200):
        batch = missing[i:i + 200]
        try:
            to.call('Storage.setCookies', {'cookies': batch}); added += len(batch)
        except RuntimeError:
            for c in batch:   # one bad cookie must not drop the rest
                try: to.call('Storage.setCookies', {'cookies': [c]}); added += 1
                except RuntimeError: pass
    return added


def export(http):
    json.dump({'cookies': Browser(http).call('Storage.getCookies')['cookies']}, sys.stdout)


def import_(http):
    data = json.load(sys.stdin)
    print(set_missing(Browser(http), data.get('cookies') or []))


def keys(http):
    cookies = Browser(http).call('Storage.getCookies')['cookies']
    ids = sorted('\t'.join(ident(c)) for c in cookies)
    full = sorted('\t'.join(ident(c)) + '\t' + json.dumps(to_param(c), sort_keys=True) for c in cookies)
    h = lambda rows: hashlib.sha256('\n'.join(rows).encode()).hexdigest()
    print(h(ids), h(full))


def used(http):
    # Pages, not cookies: Chrome's own background requests leave a few Google cookies in a profile nobody used.
    pages = json.load(_open(http.rstrip('/') + '/json/list', timeout=5))
    blank = ('about:blank', 'chrome://newtab/', 'chrome://new-tab-page/', '')
    # Kumomado's welcome page (kumomado.com/<lang>/start/) is what the app opens in a new browser: still unused.
    welcome = lambda u: u.startswith('https://kumomado.com/') and u.rstrip('/').endswith('/start')
    busy = any(p.get('type') == 'page' and p.get('url') not in blank and not welcome(p.get('url', '')) for p in pages)
    print(1 if busy else 0)


if __name__ == '__main__':
    if len(sys.argv) == 4 and sys.argv[1] == 'merge':
        merge(sys.argv[2], sys.argv[3])
    elif len(sys.argv) == 3 and sys.argv[1] == 'keys':
        keys(sys.argv[2])
    elif len(sys.argv) == 3 and sys.argv[1] == 'used':
        used(sys.argv[2])
    elif len(sys.argv) == 3 and sys.argv[1] == 'export':
        export(sys.argv[2])
    elif len(sys.argv) == 3 and sys.argv[1] == 'import':
        import_(sys.argv[2])
    else:
        sys.exit(__doc__)
