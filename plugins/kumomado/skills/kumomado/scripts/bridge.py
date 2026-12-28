#!/usr/bin/env python3
# cloud-browser bridge: the Sandbank takeover protocol (sandbank-agent spec/client-protocol.md sections 2-2.4) for the
# cloud browser, so a phone app (Kumomado, or any Sandbank Agent product) drives it with touch, copy and paste, and fills
# sign-ins. Two copies, kept byte for byte the same: chekusu/kumomado worker/agent-plugin/skills/kumomado/scripts/bridge.py
# (the plugin, and the takeover page Steel cloud browsers show) and chekusu/accounts cloud-env/browser/bridge.py (Chekusu's
# cloud-browser, pinned by its sha256). Change one, copy it to the other in the same day: a fix in only one (frames, the
# keyboard) came back as a bug in the other.
#
# It listens on 127.0.0.2:6083 behind vnc-gate, which only lets in the devices in CLOUD_BROWSER_VNC_DEVICES, so the
# device is the credential (no token in the link). Everything is under /takeover/:
#   GET  /takeover/            the page (noVNC + the app bridge)       GET  vnc/<file>  noVNC's files
#   POST type {text}|{key}     typed with xdotool                      GET  focus       {editable}
#   GET  status, GET/POST mode the site in front; phone or desktop     GET  clipboard   {text}
#   GET/POST fill              one-time RSA keys (2.3), shared: true    POST end|done    nothing to hand back
#   GET  snapshot              a small JPEG of the front tab (the app's home screen)
#   GET  live (websocket)      touch-native mode (2.4): the browser as a phone at the phone's size, its frames, real touches
# The websocket (vnc/websockify) goes straight to websockify; vnc-gate routes it.
# With KUMOMADO_RELAY set, the same routes are also reached through the Kumomado relay (RelayClient below).
# It is also Chrome's proxy on 127.0.0.1:6090, for "use my network" (EgressState below): the person's own device as
# the browser's way online, switched at once from their app.
# Secrets never go on a command line: plaintext only moves through pipes.
import base64, hashlib, http.server, json, os, queue, re, secrets, shutil, socket, socketserver, struct, subprocess, sys, threading, time
from urllib.parse import urlparse
from urllib.request import urlopen

STATE = sys.argv[1] if len(sys.argv) > 1 else '/root/cloud-browser'
NOVNC = '/usr/share/novnc'
KEYS_DIR = '/run/cloud-browser/fill'
DISPLAY = {'DISPLAY': ':99', 'PATH': os.environ.get('PATH', '/usr/bin:/bin')}
CDP = 'http://127.0.0.1:9222'
KEYS = {'Return', 'BackSpace', 'Tab', 'Escape', 'ctrl+a', 'ctrl+c', 'ctrl+x', 'ctrl+v', 'ctrl+z'}
FILL_TTL = 120
fill_keys = {}   # kid -> (path, origin, expires)
lock = threading.Lock()


def x(args, data=None, timeout=10):
    return subprocess.run(args, input=data, capture_output=True, env=DISPLAY, timeout=timeout)


def type_text(text):   # from stdin, never argv
    x(['xdotool', 'type', '--clearmodifiers', '--delay', '8', '--file', '-'], text.encode(), timeout=60)


def front_page():
    try:
        tabs = json.load(urlopen(CDP + '/json', timeout=3))
    except Exception:
        return None
    for t in tabs:
        if t.get('type') == 'page' and not t.get('url', '').startswith('devtools://'):
            return t
    return None


def origin_of(url):
    p = urlparse(url or '')
    return f'{p.scheme}://{p.netloc}' if p.scheme in ('http', 'https') and p.hostname else None


def cdp_eval(expression):
    """Runtime.evaluate on the front tab, its value."""
    answer = cdp_call('Runtime.evaluate', {'expression': expression, 'returnByValue': True})
    return (answer or {}).get('result', {}).get('value')


def cdp_call(method, params, timeout=4):
    """One CDP command on the front tab over a short-lived minimal websocket client (stdlib only): its result, or None."""
    page = front_page()
    if not page or 'webSocketDebuggerUrl' not in page:
        return None
    u = urlparse(page['webSocketDebuggerUrl'])
    s = socket.create_connection((u.hostname, u.port), timeout=timeout)
    try:
        key = base64.b64encode(os.urandom(16)).decode()
        s.sendall(f'GET {u.path} HTTP/1.1\r\nHost: {u.netloc}\r\nUpgrade: websocket\r\nConnection: Upgrade\r\n'
                  f'Sec-WebSocket-Key: {key}\r\nSec-WebSocket-Version: 13\r\n\r\n'.encode())
        head = b''
        while b'\r\n\r\n' not in head:
            chunk = s.recv(4096)
            if not chunk:
                return None
            head += chunk
        rest = head.split(b'\r\n\r\n', 1)[1]
        msg = json.dumps({'id': 1, 'method': method, 'params': params}).encode()
        mask = os.urandom(4)
        n = len(msg)
        hdr = bytes([0x81]) + (bytes([0x80 | n]) if n < 126 else bytes([0xFE]) + struct.pack('>H', n))
        s.sendall(hdr + mask + bytes(b ^ mask[i % 4] for i, b in enumerate(msg)))
        buf = rest
        while True:
            while len(buf) < 2:
                buf += s.recv(65536)
            ln, off = buf[1] & 0x7F, 2
            if ln == 126:
                while len(buf) < 4: buf += s.recv(65536)
                ln, off = struct.unpack('>H', buf[2:4])[0], 4
            elif ln == 127:
                while len(buf) < 10: buf += s.recv(65536)
                ln, off = struct.unpack('>Q', buf[2:10])[0], 10
            while len(buf) < off + ln:
                buf += s.recv(65536)
            payload, buf = buf[off:off + ln], buf[off + ln:]
            try:
                answer = json.loads(payload)
            except ValueError:
                continue
            if answer.get('id') == 1:
                return answer.get('result')
    except Exception:
        return None
    finally:
        s.close()


def snapshot():
    """A small JPEG of the front tab for the app's home screen. Never brings a tab up or changes its emulation."""
    # The clip is in page coordinates: start where the person has scrolled to, not at the top of the document.
    view = cdp_eval('(v => v ? [v.pageLeft, v.pageTop, v.width, v.height] : [scrollX, scrollY, innerWidth, innerHeight])(window.visualViewport)')
    if not (isinstance(view, list) and len(view) == 4 and all(isinstance(n, (int, float)) for n in view) and view[2] > 0 and view[3] > 0):
        return None
    x, y, w, h = view
    scale = min(1.0, 480 / w)   # about 480px wide: a phone-width tile at 3x
    params = {'format': 'jpeg', 'quality': 55, 'optimizeForSpeed': True}
    if not live_current['session']:   # a clip resets the phone emulation of the page the person is on (scrollbars, size)
        params['clip'] = {'x': x, 'y': y, 'width': w, 'height': h, 'scale': scale}
    shot = cdp_call('Page.captureScreenshot', params, timeout=6)
    try:
        return base64.b64decode(shot['data']) if shot and shot.get('data') else None
    except (ValueError, TypeError):
        return None


# A focused field, through shadow roots and same-origin frames (many sign-ins sit in a frame); a cross-origin frame is
# never one (LiveSession.focus_info and find_field ask that frame itself). The same scripts as cloud-live.ts (EDITABLE, FIELD, FOCUS).
EDITABLE = "(() => { let e = document.activeElement; for (let i = 0; i < 8 && e; i++) { if (e.shadowRoot && e.shadowRoot.activeElement) { e = e.shadowRoot.activeElement; continue; } if (e.tagName === 'IFRAME' || e.tagName === 'FRAME') { let d = null; try { d = e.contentDocument; } catch (_) { d = null; } if (d && d.activeElement && d.activeElement !== d.body) { e = d.activeElement; continue; } } break; } if (!e) return false; if (e.isContentEditable) return true; if (e.tagName === 'TEXTAREA') return !e.readOnly && !e.disabled; if (e.tagName !== 'INPUT') return false; const t = (e.type || 'text').toLowerCase(); return !e.readOnly && !e.disabled && !['button','checkbox','color','file','hidden','image','radio','range','reset','submit'].includes(t); })()"


# Finds the field for a value (FIELD(kind) -> 'ok' | 'skip' | 'none'): the focused one when it fits, else the first
# visible one that does, which it focuses. A username with the focus on a password and no empty username field is 'skip'.
FIELD = "((kind) => { let e = document.activeElement; for (let i = 0; i < 8 && e; i++) { if (e.shadowRoot && e.shadowRoot.activeElement) { e = e.shadowRoot.activeElement; continue; } if (e.tagName === 'IFRAME' || e.tagName === 'FRAME') { let d = null; try { d = e.contentDocument; } catch (_) { d = null; } if (d && d.activeElement && d.activeElement !== d.body) { e = d.activeElement; continue; } } break; } const docs = [document]; for (let i = 0; i < docs.length && i < 8; i++) for (const f of docs[i].querySelectorAll('iframe,frame')) { try { if (f.contentDocument) docs.push(f.contentDocument); } catch (_) {} } const shown = (x) => { const r = x.getBoundingClientRect(); return r.width > 0 && r.height > 0 && !x.disabled && !x.readOnly && getComputedStyle(x).visibility !== 'hidden'; }; const pw = (x) => !!x && x.tagName === 'INPUT' && ((x.type || '').toLowerCase() === 'password' || /password/i.test(x.getAttribute('autocomplete') || '') || (['text',''].includes((x.getAttribute('type') || '').toLowerCase()) && /passw|pwd/i.test((x.name || '') + ' ' + (x.id || '')))); const textual = (x) => !!x && x.tagName === 'INPUT' && ['text','email','tel',''].includes((x.getAttribute('type') || '').toLowerCase()); const all = (q) => docs.flatMap((d) => Array.from(d.querySelectorAll(q))).filter(shown); const take = (x) => { if (!x) return 'none'; x.focus(); return 'ok'; }; const editable = (() => { let e = document.activeElement; for (let i = 0; i < 8 && e; i++) { if (e.shadowRoot && e.shadowRoot.activeElement) { e = e.shadowRoot.activeElement; continue; } if (e.tagName === 'IFRAME' || e.tagName === 'FRAME') { let d = null; try { d = e.contentDocument; } catch (_) { d = null; } if (d && d.activeElement && d.activeElement !== d.body) { e = d.activeElement; continue; } } break; } if (!e) return false; if (e.isContentEditable) return true; if (e.tagName === 'TEXTAREA') return !e.readOnly && !e.disabled; if (e.tagName !== 'INPUT') return false; const t = (e.type || 'text').toLowerCase(); return !e.readOnly && !e.disabled && !['button','checkbox','color','file','hidden','image','radio','range','reset','submit'].includes(t); })(); if (kind === 'password') { if (pw(e)) return 'ok'; return take(all('input').filter(pw)[0]); } if (kind === 'username') { if (editable && !pw(e)) return 'ok'; const inputs = all('input').filter((x) => textual(x) && !pw(x)); const named = inputs.find((x) => /user|mail|login|account|phone|id/i.test((x.getAttribute('autocomplete') || '') + ' ' + x.name + ' ' + x.id)); const field = named || inputs[0]; if (pw(e) && (!field || field.value)) return 'skip'; return take(field); } return editable ? 'ok' : 'none'; })"

def screen_mode():
    try:
        w, h = open(os.path.join(STATE, 'screen')).read().strip().split('x')
        return 'mobile' if int(w) < int(h) else 'desktop'
    except Exception:
        return 'desktop'


switching = {'until': 0}


def new_fill_key(origin):
    os.makedirs(KEYS_DIR, mode=0o700, exist_ok=True)
    now = time.time()
    with lock:
        for kid, (path, _, exp) in list(fill_keys.items()):
            if exp <= now:
                fill_keys.pop(kid, None)
                try: os.remove(path)
                except OSError: pass
        while len(fill_keys) >= 4:
            kid = min(fill_keys, key=lambda k: fill_keys[k][2])
            try: os.remove(fill_keys.pop(kid)[0])
            except OSError: pass
    kid = secrets.token_urlsafe(12)
    path = os.path.join(KEYS_DIR, kid + '.pem')
    old = os.umask(0o077)
    try:
        subprocess.run(['openssl', 'genpkey', '-algorithm', 'RSA', '-pkeyopt', 'rsa_keygen_bits:2048', '-out', path], check=True, capture_output=True, timeout=20)
    finally:
        os.umask(old)
    modulus = subprocess.run(['openssl', 'rsa', '-in', path, '-noout', '-modulus'], check=True, capture_output=True, timeout=10).stdout.decode().strip().split('=', 1)[1]
    n = base64.urlsafe_b64encode(bytes.fromhex(modulus)).rstrip(b'=').decode()
    expires = now + FILL_TTL
    with lock:
        fill_keys[kid] = (path, origin, expires)
    return {'kid': kid, 'public_jwk': {'kty': 'RSA', 'n': n, 'e': 'AQAB', 'alg': 'RSA-OAEP-256', 'ext': True},
            'expires_at': time.strftime('%Y-%m-%dT%H:%M:%SZ', time.gmtime(expires))}


def open_fill(kid, ciphertext):
    with lock:
        entry = fill_keys.pop(kid, None)
    if not entry:
        return None
    path, origin, expires = entry
    try:
        if expires <= time.time():
            return None
        out = subprocess.run(['openssl', 'pkeyutl', '-decrypt', '-inkey', path, '-pkeyopt', 'rsa_padding_mode:oaep',
                              '-pkeyopt', 'rsa_oaep_md:sha256', '-pkeyopt', 'rsa_mgf1_md:sha256'],
                             input=base64.b64decode(ciphertext), capture_output=True, timeout=10)
        return (out.stdout.decode('utf-8'), origin) if out.returncode == 0 else None
    finally:
        try: os.remove(path)
        except OSError: pass


# ---------- touch-native mode (spec 2.4): the browser runs as a phone at the phone's size, over one CDP connection ----------
# The page opens a websocket at /takeover/live. For as long as it is open the bridge holds its own CDP connection to
# Chrome: the front tab emulates a phone with the page's size, its screencast frames go to the page, the page's touches
# come back as real touch events. Closing the connection ends the emulation, so the agent's view is the desktop again.
# CDP never leaves this process: the page speaks only the small JSON protocol below.
#   page -> bridge  {"t":"hello","w":390,"h":700,"dpr":3}  {"t":"touch","type":"touchStart|touchMove|touchEnd|touchCancel","points":[{"x","y","id"}]}
#                   {"t":"text","text"}  {"t":"key","key"}  {"t":"nav","op":"go|back|forward|reload|tab|new|close","text"|"id"}
#                   {"t":"ask","id":1,"what":"selection"}  {"t":"ack"} (a frame was drawn)
#                   {"t":"select","x","y","ask"?} (a long press: select the word there, or put the caret in a field there;
#                   the answer says what was under it: text | field (it took the focus) | focused | selected | none)
#   bridge -> page  {"t":"frame","data":<jpeg base64>,"w","h"}  {"t":"page",...}  {"t":"focus",...}  {"t":"answer","id","value"}
#                   {"t":"hit","kind":"link|control"} (a tap ended on something that reacts: the phone gives a haptic)
#   hello also carries "lang" (the phone's language): new tabs open kumomado.com/<lang>/start/.
def phone_user_agent(product):
    """What the page is told it runs in: Chrome on an Android phone, at this Chrome's own version. It used to say iPhone
    Safari, which a Chrome on Linux can't back up (navigator.userAgentData, V8, Chrome-only APIs still say Chrome), and
    bot checks such as Cloudflare Turnstile fail that mix outright (Twilio's sign-in: error 600010). Same as the
    worker's phoneUserAgent (src/cloud-live.ts)."""
    m = re.search(r'(?:Headless)?Chrome/(\d+)\.(\d+\.\d+\.\d+)', product or '')
    major = m.group(1) if m else '131'
    version = f'{m.group(1)}.{m.group(2)}' if m else f'{major}.0.0.0'
    brands = lambda v: [{'brand': 'Google Chrome', 'version': v}, {'brand': 'Chromium', 'version': v},
                        {'brand': 'Not_A Brand', 'version': '24.0.0.0' if '.' in v else '24'}]
    return {'userAgent': f'Mozilla/5.0 (Linux; Android 10; K) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/{major}.0.0.0 Mobile Safari/537.36',
            'platform': 'Linux armv81',
            'userAgentMetadata': {'brands': brands(major), 'fullVersionList': brands(version), 'fullVersion': version,
                                  'platform': 'Android', 'platformVersion': '14.0.0', 'architecture': '', 'model': 'Pixel 8',
                                  'mobile': True, 'bitness': '', 'wow64': False}}
FOCUS = "(() => { let e = document.activeElement; for (let i = 0; i < 8 && e; i++) { if (e.shadowRoot && e.shadowRoot.activeElement) { e = e.shadowRoot.activeElement; continue; } if (e.tagName === 'IFRAME' || e.tagName === 'FRAME') { let d = null; try { d = e.contentDocument; } catch (_) { d = null; } if (d && d.activeElement && d.activeElement !== d.body) { e = d.activeElement; continue; } } break; } const ok = (() => { let e = document.activeElement; for (let i = 0; i < 8 && e; i++) { if (e.shadowRoot && e.shadowRoot.activeElement) { e = e.shadowRoot.activeElement; continue; } if (e.tagName === 'IFRAME' || e.tagName === 'FRAME') { let d = null; try { d = e.contentDocument; } catch (_) { d = null; } if (d && d.activeElement && d.activeElement !== d.body) { e = d.activeElement; continue; } } break; } if (!e) return false; if (e.isContentEditable) return true; if (e.tagName === 'TEXTAREA') return !e.readOnly && !e.disabled; if (e.tagName !== 'INPUT') return false; const t = (e.type || 'text').toLowerCase(); return !e.readOnly && !e.disabled && !['button','checkbox','color','file','hidden','image','radio','range','reset','submit'].includes(t); })(); if (!ok) return {editable: false}; const t = e.isContentEditable || e.tagName === 'TEXTAREA' ? 'text' : (e.type || 'text').toLowerCase(); let bottom = null; try { bottom = e.getBoundingClientRect().bottom; let w = e.ownerDocument.defaultView; for (let i = 0; i < 8 && w && w.frameElement; i++) { bottom += w.frameElement.getBoundingClientRect().top; w = w.parent; } bottom = Math.round(bottom); } catch (_) { bottom = null; } return {editable: true, input: ['email','url','number','tel','search','password'].includes(t) ? t : 'text', autocomplete: (e.getAttribute('autocomplete') || '').slice(0, 64) || null, enter: e.getAttribute('enterkeyhint') || null, bottom}; })()"
# The top of the focused frame of another origin (CSS px from the top of the page), else null: its field is asked of the frame.
FRAME_TOP = "(() => { let e = document.activeElement; for (let i = 0; i < 8 && e; i++) { if (e.shadowRoot && e.shadowRoot.activeElement) { e = e.shadowRoot.activeElement; continue; } if (e.tagName === 'IFRAME' || e.tagName === 'FRAME') { let d = null; try { d = e.contentDocument; } catch (_) { d = null; } if (d && d.activeElement && d.activeElement !== d.body) { e = d.activeElement; continue; } if (d) return null; let top = e.getBoundingClientRect().top; try { let w = e.ownerDocument.defaultView; for (let i = 0; i < 8 && w && w.frameElement; i++) { top += w.frameElement.getBoundingClientRect().top; w = w.parent; } } catch (_) {} return Math.round(top); } break; } return null; })()"
# What is under a finger at (X, Y): 'link', 'control' (anything else that reacts to a tap) or null. The page turns a
# tap on one into a haptic on the phone ({"t":"hit"}), since the frame showing what the tap did comes a moment later.
HIT = ("((X, Y) => { let e = document.elementFromPoint(X, Y);"
       " while (e && e.shadowRoot) { const i = e.shadowRoot.elementFromPoint(X, Y); if (!i || i === e) break; e = i; }"
       " if (!e || !e.closest) return null;"
       " const c = e.closest('a[href],button,input,select,textarea,label,summary,[role=button],[role=link],[role=tab],[role=menuitem],[role=checkbox],[role=switch],[onclick],[contenteditable]');"
       " if (c) return c.tagName === 'A' || c.getAttribute('role') === 'link' ? 'link' : 'control';"
       " return getComputedStyle(e).cursor === 'pointer' ? 'control' : null; })")
# The page a new browser and a new tab open: Kumomado's own, in the phone's language (kumomado.com/start, 23 languages).
START_LOCALES = {'ar', 'bn', 'de', 'es', 'fr', 'hi', 'id', 'it', 'ja', 'ko', 'ms', 'nl', 'pl', 'pt-br', 'ru', 'sv', 'th',
                 'tr', 'uk', 'vi', 'zh-hans', 'zh-hant'}


def start_url(lang=None):
    l = (lang or '').lower()
    if l.startswith('zh'):
        path = 'zh-hant' if re.search(r'hant|tw|hk|mo', l) else 'zh-hans'
    elif l.startswith('pt'):
        path = 'pt-br'
    else:
        path = l.split('-')[0]
    return 'https://kumomado.com/' + (path + '/' if path in START_LOCALES else '') + 'start/'


def blank(url):
    return not url or url in ('about:blank', 'chrome://newtab/', 'chrome://new-tab-page/')


# Sign-in pages that refuse a browser whose story doesn't hold together. Google's says "Couldn't sign you in: this browser
# or app may not be secure" to the phone disguise (a Linux Chrome saying Android, its frames and workers taken over to
# keep saying it). On these the front tab is the browser as it is: no user agent, touch or screen it doesn't have, no
# frames or workers taken over, nothing added to the page. The screen still reaches the phone and the phone's taps still
# reach the page (as mouse clicks, since the browser has no touch screen). Leaving these hosts brings the phone back.
PLAIN_HOSTS = ('accounts.google.com',)
HOLD_TO_DRAG = 0.35   # plain: a finger still for this long before it moves drags instead of scrolling (mouse_touch)


def plain_page(url):
    return (urlparse(url or '').hostname or '') in PLAIN_HOSTS


# What a long press lands on (x, y): 'text' is selected by PICK; 'field' (not focused) takes the focus and the caret with a
# click; 'focused' moves the caret there; 'selected' (a field with a selection, say after Select All) keeps it, so Paste
# replaces it.
UNDER = "((x, y) => { let e = document.elementFromPoint(x, y); while (e && e.shadowRoot) { const i = e.shadowRoot.elementFromPoint(x, y); if (!i || i === e) break; e = i; } if (!e) return 'none'; let field = e.isContentEditable; if (e.tagName === 'TEXTAREA') { if (e.readOnly || e.disabled) return 'text'; field = true; } if (e.tagName === 'INPUT') { const t = (e.type || 'text').toLowerCase(); if (e.readOnly || e.disabled || ['button','checkbox','color','file','hidden','image','radio','range','reset','submit'].includes(t)) return 'none'; field = true; } if (!field) return 'text'; let a = document.activeElement; while (a && a.shadowRoot && a.shadowRoot.activeElement) a = a.shadowRoot.activeElement; if (!a || !(a === e || (e.isContentEditable && a.contains(e)))) return 'field'; const picked = typeof a.selectionStart === 'number' ? a.selectionStart !== a.selectionEnd : !getSelection().isCollapsed; return picked ? 'selected' : 'focused'; })"
# Selects the word at (x, y), or all of a user-select: all block, the way a double click would, without clicking: a long
# press on a link or a button must not activate it.
PICK = "((x, y) => { const r = document.caretRangeFromPoint(x, y); if (!r) return; const s = getSelection(); for (let a = r.startContainer.nodeType === 3 ? r.startContainer.parentElement : r.startContainer; a && a.nodeType === 1; a = a.parentElement) { const cs = getComputedStyle(a); if ((cs.userSelect || cs.webkitUserSelect) === 'all') { const all = document.createRange(); all.selectNodeContents(a); s.removeAllRanges(); s.addRange(all); return; } } s.removeAllRanges(); s.addRange(r); s.modify('move', 'forward', 'character'); s.modify('move', 'backward', 'word'); s.modify('extend', 'forward', 'word'); })"
SELECTION = "(() => { const s = String(window.getSelection() || ''); if (s) return s; const e = document.activeElement;" \
            " return e && typeof e.selectionStart === 'number' ? e.value.slice(e.selectionStart, e.selectionEnd) : ''; })()"
# xdotool-style names -> CDP key events (key, code, windowsVirtualKeyCode, text)
CDP_KEYS = {'Return': ('Enter', 'Enter', 13, '\r'), 'BackSpace': ('Backspace', 'Backspace', 8, None),
            'Tab': ('Tab', 'Tab', 9, None), 'Escape': ('Escape', 'Escape', 27, None),
            'Left': ('ArrowLeft', 'ArrowLeft', 37, None), 'Right': ('ArrowRight', 'ArrowRight', 39, None),
            'Up': ('ArrowUp', 'ArrowUp', 38, None), 'Down': ('ArrowDown', 'ArrowDown', 40, None)}
# ctrl chords as editing commands, so they work whatever the platform's shortcuts are
CDP_CHORDS = {'ctrl+a': 'selectAll', 'ctrl+c': 'copy', 'ctrl+x': 'cut', 'ctrl+v': 'paste', 'ctrl+z': 'undo'}
NATIVE_KEYS = KEYS | {'Left', 'Right', 'Up', 'Down'}


def ws_read(sock, buf=b''):
    """One websocket message (text/binary; ping/close handled by the caller via opcode). Returns (opcode, payload, rest)."""
    def need(n):
        nonlocal buf
        while len(buf) < n:
            chunk = sock.recv(65536)
            if not chunk:
                raise ConnectionError('closed')
            buf += chunk
    message, opcode = b'', None
    while True:
        need(2)
        fin, op, masked, ln = buf[0] & 0x80, buf[0] & 0x0F, buf[1] & 0x80, buf[1] & 0x7F
        off = 2
        if ln == 126:
            need(4); ln, off = struct.unpack('>H', buf[2:4])[0], 4
        elif ln == 127:
            need(10); ln, off = struct.unpack('>Q', buf[2:10])[0], 10
        if ln > 64 * 1024 * 1024:
            raise ConnectionError('too big')
        mask = None
        if masked:
            need(off + 4); mask, off = buf[off:off + 4], off + 4
        need(off + ln)
        payload, buf = buf[off:off + ln], buf[off + ln:]
        if mask:
            payload = bytes(b ^ mask[i % 4] for i, b in enumerate(payload)) if ln < 4096 else _unmask(payload, mask)
        if op >= 8:   # control frames may come between fragments
            return op, payload, buf
        if op:
            opcode = op
        message += payload
        if fin:
            return opcode, message, buf


def _unmask(payload, mask):
    n = len(payload)
    key = int.from_bytes((mask * (n // 4 + 1))[:n], 'big')
    return (int.from_bytes(payload, 'big') ^ key).to_bytes(n, 'big')


def ws_frame(data, opcode=1, mask=False):
    n = len(data)
    head = bytes([0x80 | opcode])
    flag = 0x80 if mask else 0
    head += bytes([flag | n]) if n < 126 else bytes([flag | 126]) + struct.pack('>H', n) if n < 65536 else bytes([flag | 127]) + struct.pack('>Q', n)
    if mask:
        key = os.urandom(4)
        return head + key + _unmask(data, key)
    return head + data


# As worker/src/sites.ts: a second-level suffix (co.jp, co.uk) is one label more, and so is a shared host where each
# subdomain is someone else's site (alice.github.io and bob.github.io are two sites).
SECOND_LEVEL = {'co', 'com', 'ne', 'or', 'ac', 'go', 'net', 'org', 'gov', 'edu', 'ad', 'gr', 'lg'}
SHARED_HOSTS = {'github.io', 'gitlab.io', 'vercel.app', 'netlify.app', 'pages.dev', 'workers.dev', 'web.app',
                'firebaseapp.com', 'herokuapp.com', 'appspot.com', 'blogspot.com', 'azurewebsites.net', 'cloudfront.net',
                'onrender.com', 'fly.dev', 'glitch.me', 'replit.app', 'repl.co', 'surge.sh', 'neocities.org',
                'wordpress.com', 'substack.com', 'notion.site', 'myshopify.com', 'ngrok.io', 'ngrok.app',
                'trycloudflare.com', 'deno.dev', 'railway.app', 'run.app'}


def site_of(host):
    """The registrable part of a host: apple.com for idmsa.apple.com, example.co.uk for www.example.co.uk."""
    l = [x for x in (host or '').lower().rstrip('.').split('.') if x]
    if len(l) < 2:
        return None
    n = 3 if len(l) >= 3 and len(l[-1]) == 2 and l[-2] in SECOND_LEVEL else 2
    if '.'.join(l[-n:]) in SHARED_HOSTS:
        n += 1
    return '.'.join(l[-min(n, len(l)):])


# Sites whose sign-in is a frame of the same company's other site: iCloud's is Apple's. Exact origins only.
SIGN_IN_FRAMES = {'icloud.com': ('https://idmsa.apple.com',), 'icloud.com.cn': ('https://idmsa.apple.com', 'https://idmsa.apple.com.cn')}


def same_site(url, origin):
    """An https frame of the same site as the page the key was made for (a sign-in form in its own frame, as Apple's), or
    the page's known sign-in frame (SIGN_IN_FRAMES)."""
    o = origin_of(url)
    if not o or not o.startswith('https://'):
        return False
    site = site_of(urlparse(o).hostname)
    page = site_of(urlparse(origin).hostname)
    return bool(site) and (site == page or o in SIGN_IN_FRAMES.get(page, ()))


IN_FRAME = "(() => { const a = document.activeElement; if (!a || (a.tagName !== 'IFRAME' && a.tagName !== 'FRAME')) return false; try { return !a.contentDocument; } catch (_) { return true; } })()"


def find_field(page, kind, origin):
    """FIELD where the sign-in form is: the page, or the same-site frame of another origin that has the person's focus
    (an isolated world in this process, or its own iframe target). Only a frame they tapped into is filled, never another
    one on the page; with the focus in one, it goes before the page, so a search box around it is not taken for the
    username. Typing (xdotool) then goes to whatever has the focus."""
    expression = FIELD + '(' + json.dumps(kind) + ')'
    try:
        cdp = CDPConnection(lambda *a: None)
    except Exception:
        return cdp_eval(expression)
    try:
        s = cdp.call('Target.attachToTarget', {'targetId': page['id'], 'flatten': True})['sessionId']

        def value(params, session):
            try:
                return cdp.call('Runtime.evaluate', {**params, 'returnByValue': True}, session).get('result', {}).get('value')
            except Exception:
                return None

        def framed():
            frames = []

            def walk(n, depth):
                for c in (n or {}).get('childFrames') or []:
                    frames.append(c.get('frame') or {})
                    if depth < 4:
                        walk(c, depth + 1)
            try:
                walk(cdp.call('Page.getFrameTree', {}, s).get('frameTree'), 0)
            except Exception:
                pass
            for f in frames[:20]:
                if not same_site(f.get('url'), origin) or origin_of(f.get('url')) == origin:
                    continue
                try:
                    ctx = cdp.call('Page.createIsolatedWorld', {'frameId': f.get('id'), 'worldName': 'sandbank-fill'}, s).get('executionContextId')
                except Exception:
                    continue
                if value({'expression': 'document.hasFocus()', 'contextId': ctx}, s) is not True:
                    continue
                found = value({'expression': expression, 'contextId': ctx}, s)
                if found in ('ok', 'skip'):
                    return found
            for t in cdp.call('Target.getTargets').get('targetInfos', []):
                if t.get('type') != 'iframe' or not same_site(t.get('url'), origin):
                    continue
                try:
                    # An out-of-process frame's target id is its frame id. It is not in the page's frame tree, but the
                    # page knows its <iframe>: a frame of another tab fails here.
                    cdp.call('DOM.getFrameOwner', {'frameId': t['targetId']}, s)
                    fs = cdp.call('Target.attachToTarget', {'targetId': t['targetId'], 'flatten': True})['sessionId']
                except Exception:
                    continue
                if value({'expression': 'document.hasFocus()'}, fs) is not True:
                    continue
                found = value({'expression': expression}, fs)
                if found in ('ok', 'skip'):
                    return found
            return None

        if value({'expression': IN_FRAME}, s) is True:
            return framed() or value({'expression': expression}, s)
        found = value({'expression': expression}, s)
        return found if found in ('ok', 'skip') else (framed() or found)
    except Exception:
        return None
    finally:
        cdp.close()


class CDPConnection:
    """One websocket to Chrome's browser endpoint, with flattened sessions. Calls block for their answer; events go to on_event."""

    def __init__(self, on_event):
        info = json.load(urlopen(CDP + '/json/version', timeout=3))
        u = urlparse(info['webSocketDebuggerUrl'])
        self.sock = socket.create_connection((u.hostname, u.port), timeout=10)
        key = base64.b64encode(os.urandom(16)).decode()
        self.sock.sendall(f'GET {u.path} HTTP/1.1\r\nHost: {u.netloc}\r\nUpgrade: websocket\r\nConnection: Upgrade\r\n'
                          f'Sec-WebSocket-Key: {key}\r\nSec-WebSocket-Version: 13\r\n\r\n'.encode())
        head = b''
        while b'\r\n\r\n' not in head:
            chunk = self.sock.recv(4096)
            if not chunk:
                raise ConnectionError('cdp handshake')
            head += chunk
        self.buf = head.split(b'\r\n\r\n', 1)[1]
        self.sock.settimeout(None)
        self.on_event, self.next_id, self.waiting, self.wlock, self.closed = on_event, 0, {}, threading.Lock(), False
        threading.Thread(target=self._reader, daemon=True).start()

    def _reader(self):
        try:
            while True:
                op, payload, self.buf = ws_read(self.sock, self.buf)
                if op == 8:
                    break
                if op != 1:
                    continue
                msg = json.loads(payload)
                if 'id' in msg:
                    slot = self.waiting.pop(msg['id'], None)
                    if slot:
                        slot[1].append(msg); slot[0].set()
                else:
                    try: self.on_event(msg.get('method'), msg.get('params') or {}, msg.get('sessionId'))
                    except Exception as e: sys.stderr.write(f'bridge: live event: {e!r}\n')
        except Exception:
            pass
        self.closed = True
        for ev, box in list(self.waiting.values()):
            ev.set()
        self.on_event('closed', {}, None)

    def call(self, method, params=None, session=None, timeout=10, wait=True):
        if self.closed:
            raise ConnectionError('cdp closed')
        with self.wlock:
            self.next_id += 1
            mid = self.next_id
            slot = (threading.Event(), [])
            if wait:
                self.waiting[mid] = slot
            msg = {'id': mid, 'method': method, 'params': params or {}}
            if session:
                msg['sessionId'] = session
            self.sock.sendall(ws_frame(json.dumps(msg).encode(), mask=True))
        if not wait:
            return None
        if not slot[0].wait(timeout) or not slot[1]:
            self.waiting.pop(mid, None)
            raise TimeoutError(method)
        answer = slot[1][0]
        if 'error' in answer:
            raise RuntimeError(f"{method}: {answer['error'].get('message')}")
        return answer.get('result', {})

    def close(self):
        self.closed = True
        try: self.sock.shutdown(socket.SHUT_RDWR)
        except OSError: pass
        try: self.sock.close()
        except OSError: pass


def search_or_url(text):
    text = (text or '').strip()[:2048]
    if not text:
        return None
    p = urlparse(text)
    if p.scheme in ('http', 'https') and p.netloc:
        return text
    if p.scheme and p.scheme not in ('http', 'https') and '.' not in p.scheme and not re.match(r'^[\w.-]+:\d', text):
        return None   # javascript:, file:, chrome:, data: never open
    if ' ' not in text and re.match(r'^(localhost|[\w-]+(\.[\w-]+)+|\d{1,3}(\.\d{1,3}){3})(:\d+)?([/?#].*)?$', text):
        return 'https://' + text
    from urllib.parse import quote_plus
    return 'https://www.google.com/search?q=' + quote_plus(text)


live_lock = threading.Lock()
live_current = {'session': None}
# The page's device pixel ratio, whatever the phone's (hello's dpr). With more than 1, Chrome (159) lays a frame from
# another site out in 1/dpr of its box: of a CAPTCHA only the top left ninth showed and took taps. The screencast sends
# CSS pixels either way, so nothing gets less sharp.
LIVE_SCALE = 1


# Shared screen (spec 2.5): the assistant's own input in the page, seen from an isolated world. Input from the page's
# own connection is the person's and is left out by time (PERSON_WINDOW after each touch, key or text).
OBSERVER = r"""(() => {
  if (window !== top || window.__sbObserved) return; window.__sbObserved = 1;
  let last = 0;
  const send = (a, x, y) => { try { __sbAgent(JSON.stringify({ a, x: Math.round(x), y: Math.round(y) })); } catch (e) {} };
  const at = (el) => { const r = el.getBoundingClientRect(); return [r.left + r.width / 2, r.top + Math.min(r.height / 2, 20)]; };
  addEventListener("mousemove", (e) => { if (!e.isTrusted) return; const n = Date.now(); if (n - last < 60) return; last = n; send("move", e.clientX, e.clientY); }, true);
  addEventListener("mousedown", (e) => { if (e.isTrusted) send("click", e.clientX, e.clientY); }, true);
  addEventListener("wheel", (e) => { if (e.isTrusted) send("scroll", e.clientX, e.clientY); }, { capture: true, passive: true });
  const typing = (e) => { if (!e.isTrusted) return; const t = document.activeElement; if (t && t !== document.body) send("type", ...at(t)); };
  addEventListener("keydown", typing, true); addEventListener("beforeinput", typing, true);
})()"""
PERSON_WINDOW = 1.0
SCREENCAST_QUALITY = 82   # frames at the phone's full pixel ratio: text must be as sharp as the phone's own browser
AGENT_TAB_S = 15


# Passkeys (kumomado worker/src/passkey-shim.ts, the same script; a test there compares the two): navigator.credentials in
# the front tab's top frame becomes a request to PASSKEY_PATH that never leaves the browser. This bridge holds it, asks the
# person's iPhone through the relay (RelayClient.passkey) and answers it.
PASSKEY_PATH = '/.well-known/kumomado-passkey'
PASSKEY_SHIM = r"""(() => {
  const K = Symbol.for('kumomado.passkeys');
  if (window !== window.top || !window.isSecureContext || typeof CredentialsContainer === 'undefined' || typeof PublicKeyCredential === 'undefined') return;
  const P = CredentialsContainer.prototype;
  if (P[K]) return;
  Object.defineProperty(P, K, { value: true });
  const enc = (v) => {
    if (v == null) return undefined;
    const u = v instanceof ArrayBuffer ? new Uint8Array(v) : ArrayBuffer.isView(v) ? new Uint8Array(v.buffer, v.byteOffset, v.byteLength) : null;
    if (!u) return typeof v === 'string' ? v : undefined;
    let s = ''; for (let i = 0; i < u.length; i++) s += String.fromCharCode(u[i]);
    return btoa(s).replace(/\+/g, '-').replace(/\//g, '_').replace(/=+$/, '');
  };
  const dec = (s) => {
    if (typeof s !== 'string') return null;
    s = s.replace(/-/g, '+').replace(/_/g, '/');
    const b = atob(s + '='.repeat((4 - s.length % 4) % 4)); const u = new Uint8Array(b.length);
    for (let i = 0; i < b.length; i++) u[i] = b.charCodeAt(i);
    return u.buffer;
  };
  const fail = (name, message) => new DOMException(message || 'The operation either timed out or was not allowed.', name || 'NotAllowedError');
  const post = (body, signal) => fetch(location.origin + '/.well-known/kumomado-passkey', { method: 'POST', body: JSON.stringify(body), headers: { 'content-type': 'text/plain' }, credentials: 'omit', cache: 'no-store', signal });
  const mk = (proto, props) => { const o = Object.create(proto); for (const k in props) Object.defineProperty(o, k, { value: props[k], enumerable: true }); return o; };
  const ask = async (body, signal) => {
    if (signal && signal.aborted) throw signal.reason || fail('AbortError', 'aborted');
    const onAbort = () => { post({ cancel: body.challenge }).catch(() => {}); };
    if (signal) signal.addEventListener('abort', onAbort, { once: true });
    try {
      let a;
      try { a = await (await post(body, signal)).json(); } catch (e) { if (signal && signal.aborted) throw signal.reason || fail('AbortError', 'aborted'); throw fail(); }
      if (!a || !a.ok) throw fail(a && a.error, a && a.message);
      return a.credential;
    } finally { if (signal) signal.removeEventListener('abort', onAbort); }
  };
  const credential = (c, response, json, ext) => mk(PublicKeyCredential.prototype, {
    id: c.credential_id, rawId: dec(c.credential_id), type: 'public-key', authenticatorAttachment: 'platform', response,
    getClientExtensionResults: () => ext,
    toJSON: () => ({ id: c.credential_id, rawId: c.credential_id, type: 'public-key', authenticatorAttachment: 'platform', clientExtensionResults: ext, response: json }),
  });
  const get = async (o) => {
    const pk = o.publicKey;
    const c = await ask({ kind: 'get', rp_id: pk.rpId, challenge: enc(pk.challenge), allow: (pk.allowCredentials || []).map((d) => enc(d.id)).filter(Boolean), user_verification: pk.userVerification }, o.signal);
    const response = mk(AuthenticatorAssertionResponse.prototype, { clientDataJSON: dec(c.client_data_json), authenticatorData: dec(c.authenticator_data), signature: dec(c.signature), userHandle: c.user_handle ? dec(c.user_handle) : null });
    return credential(c, response, { clientDataJSON: c.client_data_json, authenticatorData: c.authenticator_data, signature: c.signature, userHandle: c.user_handle || undefined }, {});
  };
  const create = async (o) => {
    const pk = o.publicKey, sel = pk.authenticatorSelection || {}, rp = pk.rp || {}, user = pk.user || {};
    const c = await ask({ kind: 'create', rp_id: rp.id, rp_name: rp.name, user_handle: enc(user.id), user_name: user.name, user_display_name: user.displayName,
      challenge: enc(pk.challenge), algs: (pk.pubKeyCredParams || []).map((p) => p.alg), exclude: (pk.excludeCredentials || []).map((d) => enc(d.id)).filter(Boolean),
      attachment: sel.authenticatorAttachment, resident_key: sel.residentKey, user_verification: sel.userVerification }, o.signal);
    const transports = c.transports || ['internal', 'hybrid'];
    const response = mk(AuthenticatorAttestationResponse.prototype, {
      clientDataJSON: dec(c.client_data_json), attestationObject: dec(c.attestation_object), getTransports: () => transports.slice(),
      getAuthenticatorData: () => dec(c.authenticator_data), getPublicKey: () => c.public_key ? dec(c.public_key) : null, getPublicKeyAlgorithm: () => c.public_key_algorithm,
    });
    const ext = pk.extensions && pk.extensions.credProps ? { credProps: { rk: true } } : {};
    return credential(c, response, { clientDataJSON: c.client_data_json, attestationObject: c.attestation_object, authenticatorData: c.authenticator_data, transports,
      publicKey: c.public_key || undefined, publicKeyAlgorithm: c.public_key_algorithm }, ext);
  };
  const waitAbort = (signal) => new Promise((_, reject) => {
    if (!signal) return;
    if (signal.aborted) return reject(signal.reason || fail('AbortError', 'aborted'));
    signal.addEventListener('abort', () => reject(signal.reason || fail('AbortError', 'aborted')), { once: true });
  });
  const swap = (target, name, apply) => {
    const d = Object.getOwnPropertyDescriptor(target, name);
    if (d && typeof d.value === 'function') Object.defineProperty(target, name, { ...d, value: new Proxy(d.value, { apply }) });
  };
  swap(P, 'get', (t, self, args) => {
    const o = args[0];
    if (!o || !o.publicKey) return Reflect.apply(t, self, args);
    // Autofill-style sign-in waits for a field to be picked: none here, so it waits until the page gives up.
    if (o.mediation === 'conditional') return waitAbort(o.signal);
    return get(o);
  });
  swap(P, 'create', (t, self, args) => {
    const o = args[0];
    if (!o || !o.publicKey) return Reflect.apply(t, self, args);
    return create(o);
  });
  swap(PublicKeyCredential, 'isUserVerifyingPlatformAuthenticatorAvailable', () => Promise.resolve(true));
  swap(PublicKeyCredential, 'isConditionalMediationAvailable', () => Promise.resolve(false));
  swap(PublicKeyCredential, 'getClientCapabilities', () => Promise.resolve({ conditionalCreate: false, conditionalGet: false, hybridTransport: false,
    passkeyPlatformAuthenticator: true, userVerifyingPlatformAuthenticator: true, relatedOrigins: false }));
})()"""
# Two points side by side (x, x + 1) that no frame covers, once the page has loaded; else null.
OWN_SPOT = '''(() => {
  if (document.readyState !== "complete") return null;
  const own = (x, y) => { const e = document.elementFromPoint(x, y); return !!e && !/^(IFRAME|FRAME|OBJECT|EMBED|FENCEDFRAME)$/.test(e.tagName) && !e.shadowRoot; };
  for (let r = 0; r < 12; r++) for (let c = 0; c < 8; c++) {
    const x = Math.floor(1 + c * (innerWidth - 4) / 7), y = Math.floor(1 + r * (innerHeight - 4) / 11);
    if (own(x, y) && own(x + 1, y)) return { x, y };
  }
  return null;
})()'''
# "Sign in with Google" can ask Chrome itself for the account (FedCM). That chooser is a window of Chrome's own, not part of
# the page: the phone never sees it, yet it takes every tap (claude.ai's CAPTCHA under it could not be tapped or dragged).
# Without the interface a site uses its ordinary sign-in page; a chooser that opens anyway is closed (chooser_off).
NO_CHOOSER = "try { delete window.IdentityCredential; } catch (e) {}"
PASSKEY_WAIT = 200   # a little over what the relay gives the person


class LiveSession:
    """One page in touch-native mode. Only one at a time: a new one ends the old one."""

    def __init__(self, sock, buf):
        self.sock, self.buf, self.out = sock, buf, threading.Lock()
        self.cdp = None
        self.target = self.session = None
        self.size = None
        self.ua = None               # Network.setUserAgentOverride params (phone_user_agent), made once
        self.frame_waiting = None   # the newest frame not sent yet (the page acks each one it draws)
        self.page_busy = False
        self.alive = True
        self.state = {}
        self.last_sent_state = None
        self.person_at = 0.0         # the person's last touch, key or text (shared screen, spec 2.5)
        self.agent_tabs = {}         # tabs the assistant changed lately: target id -> time
        self.lang = None             # the phone's language (hello): the start page's
        self.tap = None              # the finger down now: {'x', 'y', 'at', 'kind'} until it moves away or lifts
        self.fingers = {}            # the phone's touch identifiers now down -> the small ids Chrome is told (finger_ids)
        self.children = set()        # sessions of the front tab's other-site frames and workers (emulate_child)
        self.plain = False           # the front tab is a PLAIN_HOSTS page: shown as the browser it is (attach)
        self.passkeys = {}           # the page's passkey requests waiting for the iPhone: challenge -> threading.Event (set: gave up)
        self.finger = None           # plain: the finger down now, {'x', 'y', 'moved'}; taps become clicks, drags wheel scrolls

    # ---- to the page ----
    def send(self, obj):
        data = ws_frame(json.dumps(obj, separators=(',', ':')).encode())
        with self.out:
            self.sock.sendall(data)

    # ---- CDP side ----
    def on_event(self, method, params, session):
        if method == 'closed':
            if self.alive:
                self.stop()
            return
        if method == 'Page.screencastFrame' and session == self.session:
            try: self.cdp.call('Page.screencastFrameAck', {'sessionId': params['sessionId']}, session, wait=False)
            except Exception: pass
            m = params.get('metadata') or {}
            frame = {'t': 'frame', 'data': params['data'], 'w': m.get('deviceWidth'), 'h': m.get('deviceHeight')}
            with self.out:
                busy = self.page_busy
                self.page_busy = True
                if busy:
                    self.frame_waiting = frame
                    return
            self.send(frame)
        elif method == 'Runtime.bindingCalled' and session == self.session and params.get('name') == '__sbAgent':
            if time.time() - self.person_at < PERSON_WINDOW:
                return
            try:
                a = json.loads(params.get('payload') or '{}')
                if a.get('a') in ('move', 'click', 'type', 'scroll'):
                    self.send({'t': 'agent', 'action': a['a'], 'x': int(a.get('x', 0)), 'y': int(a.get('y', 0)), 'tab': self.target})
            except (ValueError, TypeError, OSError):
                pass
        elif method == 'Fetch.requestPaused' and session == self.session:
            threading.Thread(target=self.passkey, args=(session, params), daemon=True).start()
        elif method == 'FedCm.dialogShown' and session and (session == self.session or session in self.children):
            try: self.cdp.call('FedCm.dismissDialog', {'dialogId': params.get('dialogId'), 'triggerCooldown': False}, session, wait=False)
            except Exception: pass
        elif method == 'Target.attachedToTarget' and session and (session == self.session or session in self.children):
            # A frame from another site (a CAPTCHA such as Cloudflare Turnstile) or a worker of the page: it runs in its
            # own process, where the page's overrides don't reach. Left alone it says "Linux desktop, no touch" while the
            # page says "Android phone", and bot checks fail on that mix (Twilio's sign-in: 600010, no checkbox).
            threading.Thread(target=self.emulate_child, args=(params,), daemon=True).start()
        elif method == 'Target.detachedFromTarget' and params.get('sessionId') in self.children:
            self.children.discard(params.get('sessionId'))
        elif method in ('Target.targetCreated', 'Target.targetInfoChanged', 'Target.targetDestroyed'):
            # The person only works in the tab in front: another tab that loads or changes is the assistant's.
            tid = (params.get('targetInfo') or {}).get('targetId') or params.get('targetId')
            if method != 'Target.targetDestroyed' and tid and tid != self.target and self.session:
                self.agent_tabs[tid] = time.time()
            threading.Thread(target=self.push_state, daemon=True).start()
            if method == 'Target.targetDestroyed' and params.get('targetId') == self.target:
                threading.Thread(target=self.follow_front, daemon=True).start()
        elif method == 'Target.detachedFromTarget' and params.get('sessionId') == self.session:
            self.session = None
            threading.Thread(target=self.follow_front, daemon=True).start()
        elif session == self.session and method in ('Page.frameNavigated', 'Page.navigatedWithinDocument', 'Page.loadEventFired',
                                                    'Page.frameStartedLoading', 'Page.frameStoppedLoading'):
            # Only the page's own frame: an ad or a widget frame loading after the page kept the address bar busy.
            main = params.get('frameId') in (None, self.target)
            if method == 'Page.frameNavigated':
                frame = params.get('frame') or {}
                if not frame.get('parentId'):   # the page that asked for a passkey is gone: so is its ask
                    for gone in list(self.passkeys.values()):
                        gone.set()
                if not frame.get('parentId') and plain_page(frame.get('url')) != self.plain:
                    threading.Thread(target=self.switch_if_needed, args=(frame.get('url'),), daemon=True).start()
            if method == 'Page.frameStartedLoading' and main:
                self.state['loading'] = True
            if method == 'Page.loadEventFired' or (method == 'Page.frameStoppedLoading' and main):
                self.state['loading'] = False
            threading.Thread(target=self.push_state, daemon=True).start()
        elif session == self.session and method == 'Page.windowOpen':
            threading.Thread(target=self.follow_front, args=(1.0,), daemon=True).start()

    def pages(self):
        infos = self.cdp.call('Target.getTargets').get('targetInfos', [])
        return [t for t in infos if t.get('type') == 'page' and not t.get('url', '').startswith(('devtools://', 'chrome-extension://'))]

    def attach(self, target_id, plain=None, reload=False):
        """Shows target_id on the phone. plain (None: from the tab's address) shows it as the browser it is (PLAIN_HOSTS);
        otherwise it is a phone. Detaching the old session is what clears its overrides, so a switch is a new session;
        reload loads the page again under the new one (its first request still had the old user agent)."""
        old = self.session
        self.session, self.target = None, target_id
        self.agent_tabs.pop(target_id, None)
        if old:
            try: self.cdp.call('Target.detachFromTarget', {'sessionId': old})
            except Exception: pass
        if plain is None:
            try: plain = plain_page(self.cdp.call('Target.getTargetInfo', {'targetId': target_id}).get('targetInfo', {}).get('url'))
            except Exception: plain = False
        self.plain, self.finger = plain, None
        session = self.cdp.call('Target.attachToTarget', {'targetId': target_id, 'flatten': True})['sessionId']
        self.session = session
        w, h, dpr = self.size
        call = lambda m, p=None: self.cdp.call(m, p, session)
        call('Page.enable')
        if plain:
            # Only the size, so the page fits the phone: a desktop window that is phone-sized, not a phone (no mobile, no
            # screen of its own, no touch). No Runtime.enable, binding or script, no auto-attach.
            call('Emulation.setDeviceMetricsOverride', {'width': w, 'height': h, 'deviceScaleFactor': dpr, 'mobile': False})
            self.children = set()
            self.passkeys_on(session)
            self.chooser_off(session)
            try: self.cdp.call('Target.activateTarget', {'targetId': target_id})
            except Exception: pass
            call('Page.startScreencast', {'format': 'jpeg', 'quality': SCREENCAST_QUALITY, 'maxWidth': int(w * dpr), 'maxHeight': int(h * dpr), 'everyNthFrame': 1})
            if reload:
                call('Page.reload', {})
            self.state['loading'] = bool(reload)
            self.push_state()
            if not reload:
                threading.Thread(target=self.unblock, args=(session,), daemon=True).start()
            return
        self.passkeys_on(session)
        self.chooser_off(session)
        call('Emulation.setDeviceMetricsOverride', {'width': w, 'height': h, 'deviceScaleFactor': dpr, 'mobile': True,
                                                     'screenWidth': w, 'screenHeight': h})
        call('Emulation.setTouchEmulationEnabled', {'enabled': True, 'maxTouchPoints': 5})
        call('Emulation.setEmitTouchEventsForMouse', {'enabled': False})
        if self.ua is None:
            try: self.ua = phone_user_agent(self.cdp.call('Browser.getVersion').get('product'))
            except Exception: self.ua = phone_user_agent(None)
        call('Network.setUserAgentOverride', self.ua)
        self.children = set()
        try: call('Target.setAutoAttach', {'autoAttach': True, 'waitForDebuggerOnStart': True, 'flatten': True})
        except Exception as e: sys.stderr.write(f'bridge: live children: {e!r}\n')
        try:
            call('Runtime.enable')
            call('Runtime.addBinding', {'name': '__sbAgent', 'executionContextName': 'sbshared'})
            call('Page.addScriptToEvaluateOnNewDocument', {'source': OBSERVER, 'worldName': 'sbshared', 'runImmediately': True})
        except Exception as e:
            sys.stderr.write(f'bridge: live observer: {e!r}\n')
        try: self.cdp.call('Target.activateTarget', {'targetId': target_id})
        except Exception: pass
        call('Page.startScreencast', {'format': 'jpeg', 'quality': SCREENCAST_QUALITY, 'maxWidth': int(w * dpr), 'maxHeight': int(h * dpr), 'everyNthFrame': 1})
        if reload:
            call('Page.reload', {})
        self.state['loading'] = bool(reload)
        self.push_state()
        if not reload:
            threading.Thread(target=self.unblock, args=(session,), daemon=True).start()

    def passkeys_on(self, session):
        """Passkeys in this page, answered by the person's iPhone. Chrome's own passkey dialog ("Use your security key") is
        not part of the page: the phone never sees it, yet it takes every tap. The shim answers the top frame, and
        WebAuthn.enable keeps the dialog away for the rest (other frames). No virtual authenticator: a site could save a
        passkey in it that is gone a moment later."""
        call = lambda m, p: self.cdp.call(m, p, session)
        for m, p in (('WebAuthn.enable', {'enableUI': False}),
                     ('Page.addScriptToEvaluateOnNewDocument', {'source': PASSKEY_SHIM}),
                     ('Fetch.enable', {'patterns': [{'urlPattern': '*' + PASSKEY_PATH, 'requestStage': 'Request'}]})):
            try: call(m, p)
            except Exception as e: sys.stderr.write(f'bridge: live passkeys: {m}: {e!r}\n')
        try: self.cdp.call('Runtime.evaluate', {'expression': PASSKEY_SHIM}, session, wait=False)
        except Exception: pass

    def chooser_off(self, session):
        """No account chooser of Chrome's own (NO_CHOOSER). One that is already open is reported too, and closed."""
        for m, p in (('Page.addScriptToEvaluateOnNewDocument', {'source': NO_CHOOSER}), ('Runtime.evaluate', {'expression': NO_CHOOSER}),
                     ('FedCm.enable', {'disableRejectionDelay': True})):
            if session in self.children and m == 'Runtime.evaluate':
                continue   # a new frame, held until runIfWaitingForDebugger: its document is still to come
            try: self.cdp.call(m, p, session, wait=False)
            except Exception as e: sys.stderr.write(f'bridge: live chooser: {m}: {e!r}\n')

    def unblock(self, session):
        """The tab may already sit under a dialog of Chrome's own (an agent opened a sign-in that asked for a passkey at
        once, before this screen was open): nothing the person taps arrives. Then the page is loaded again, now with the
        iPhone answering. Only when mouse moves do not reach the page (document.hasFocus() can't tell: it says yes)."""
        try:
            time.sleep(0.5)
            self.cdp.call('Page.bringToFront', None, session)
            look = lambda e: self.cdp.call('Runtime.evaluate', {'expression': e, 'returnByValue': True, 'awaitPromise': True}, session, timeout=5).get('result', {}).get('value')
            for _ in range(2):   # twice: a busy page may miss one
                # A spot of the page's own: over a frame the frame gets the mouse, not this page. None (all frames): can't tell.
                spot = look(OWN_SPOT)
                if not spot:
                    return
                for i in (1, 2, 3, 4):
                    threading.Timer(0.2 * i, lambda x=spot['x'] + i % 2: self.cdp.call('Input.dispatchMouseEvent', {'type': 'mouseMoved', 'x': x, 'y': spot['y']}, session, wait=False)).start()
                if look('new Promise((r) => { addEventListener("mousemove", () => r(true), { capture: true, once: true, passive: true }); setTimeout(() => r(false), 1200); })') is not False:
                    return
            if self.alive and session == self.session:
                sys.stderr.write('bridge: live: a dialog holds the page: loading it again\n')
                self.cdp.call('Page.reload', {}, session)
        except Exception as e:
            sys.stderr.write(f'bridge: live unblock: {e!r}\n')

    def passkey(self, session, params):
        """One request from the shim: checked (the top frame, its real origin), asked of the iPhone, answered when it is."""
        def answer(body, status=200):
            try:
                self.cdp.call('Fetch.fulfillRequest', {'requestId': params.get('requestId'), 'responseCode': status,
                              'body': base64.b64encode(json.dumps(body).encode()).decode(),
                              'responseHeaders': [{'name': 'content-type', 'value': 'application/json'}, {'name': 'cache-control', 'value': 'no-store'}]}, session)
            except Exception:
                pass   # the page moved on
        refused = {'ok': False, 'error': 'NotAllowedError'}
        try:
            req = params.get('request') or {}
            url = urlparse(req.get('url') or '')
            headers = {k.lower(): v for k, v in (req.get('headers') or {}).items()}
            # The Origin header is the browser's own word on who asks: a page can't send it for another site.
            origin = f'{url.scheme}://{url.netloc}'
            if req.get('method') != 'POST' or url.path != PASSKEY_PATH or headers.get('origin') != origin or params.get('frameId') != self.target:
                return answer(refused, 403)
            raw = req.get('postData') or b''.join(base64.b64decode(e.get('bytes') or '') for e in req.get('postDataEntries') or []).decode()
            body = json.loads(raw)
            if isinstance(body.get('cancel'), str):
                gone = self.passkeys.get(body['cancel'])
                if gone: gone.set()
                return answer({'ok': True})
            relay, challenge = EGRESS.relay, body.get('challenge')
            if not relay or not isinstance(challenge, str):
                return answer(refused)
            gone = self.passkeys[challenge] = threading.Event()
            try:
                answer(relay.passkey(origin, body, lambda: gone.is_set() or not self.alive or session != self.session) or refused)
            finally:
                if self.passkeys.get(challenge) is gone:
                    del self.passkeys[challenge]
        except Exception as e:
            sys.stderr.write(f'bridge: live passkey: {type(e).__name__}\n')
            answer(refused)

    def switch_if_needed(self, url):
        """The front tab went to or left a PLAIN_HOSTS page: shown again in the other way, the page loaded again."""
        if self.session and self.target and plain_page(url) != self.plain:
            self.attach(self.target, plain=plain_page(url), reload=True)

    def emulate_child(self, params):
        """The same phone for an other-site frame or a worker as for the page: user agent, touch and screen, before it
        runs (it waits for us). No Runtime.enable here: bot checks look for it."""
        child, kind = params.get('sessionId'), (params.get('targetInfo') or {}).get('type')
        self.children.add(child)
        call = lambda m, p=None: self.cdp.call(m, p, child, timeout=5)
        try:
            if self.ua:
                try: call('Network.setUserAgentOverride', self.ua)
                except Exception: call('Emulation.setUserAgentOverride', self.ua)
            if kind == 'iframe':
                call('Emulation.setTouchEmulationEnabled', {'enabled': True, 'maxTouchPoints': 5})
                self.chooser_off(child)
            if kind in ('iframe', 'worker'):   # their own frames and workers too
                call('Target.setAutoAttach', {'autoAttach': True, 'waitForDebuggerOnStart': True, 'flatten': True})
        except Exception as e:
            sys.stderr.write(f'bridge: live child {kind}: {e!r}\n')
        finally:
            if params.get('waitingForDebugger'):
                try: self.cdp.call('Runtime.runIfWaitingForDebugger', None, child, wait=False)
                except Exception: pass

    def follow_front(self, delay=0.3):
        time.sleep(delay)
        if not self.alive:
            return
        try:
            pages = self.pages()
            if not pages:
                t = self.cdp.call('Target.createTarget', {'url': start_url(self.lang)})['targetId']
                return self.attach(t)
            ids = [p['targetId'] for p in pages]
            if self.session and self.target in ids and pages[0]['targetId'] == self.target:
                return
            # The newest page an opener just made comes first in getTargets; otherwise keep ours if it is still there.
            front = pages[0]['targetId'] if delay >= 1.0 or self.target not in ids else self.target
            if front != self.target or not self.session:
                self.attach(front)
        except Exception as e:
            sys.stderr.write(f'bridge: live follow: {e!r}\n')

    def push_state(self):
        if not self.alive or not self.cdp:
            return
        try:
            pages = self.pages()
            front = next((p for p in pages if p['targetId'] == self.target), None)
            back = forward = False
            if self.session:
                hist = self.cdp.call('Page.getNavigationHistory', None, self.session)
                i, entries = hist.get('currentIndex', 0), hist.get('entries', [])
                back, forward = i > 0, i < len(entries) - 1
            url = (front or {}).get('url', '')
            host = urlparse(url).hostname if origin_of(url) else None
            state = {'t': 'page', 'native': True, 'url': url[:2048], 'title': (front or {}).get('title', '')[:200],
                     'host': re.sub(r'^www\.', '', host) if host else None, 'loading': bool(self.state.get('loading')),
                     'canGoBack': back, 'canGoForward': forward,
                     'tabs': [{'id': p['targetId'], 'title': p.get('title', '')[:200], 'url': p.get('url', '')[:2048],
                               'active': p['targetId'] == self.target,
                               **({'agent': True} if time.time() - self.agent_tabs.get(p['targetId'], 0) < AGENT_TAB_S else {})}
                              for p in pages[:20]]}
            if state != self.last_sent_state:
                self.last_sent_state = state
                self.send(state)
        except Exception as e:
            sys.stderr.write(f'bridge: live state: {e!r}\n')

    def select_at(self, x, y):
        """A long press: Chrome's emulated touches never select, so a click puts the caret in a field and anywhere else
        the word (or all of a user-select: all block) is selected, as a phone's long press does."""
        try:
            under = self.evaluate(f'{UNDER}({x}, {y})')
            if under == 'text':
                self.evaluate(f'{PICK}({x}, {y})')
        except Exception:
            return 'none'
        if under in ('field', 'focused'):
            for kind in ('mousePressed', 'mouseReleased'):
                self.cdp.call('Input.dispatchMouseEvent', {'type': kind, 'x': x, 'y': y, 'button': 'left', 'clickCount': 1}, self.session)
        if under == 'field':
            self.focus_later(0.2)
        return under if under in ('text', 'field', 'focused', 'selected') else 'none'

    def evaluate(self, expression):
        r = self.cdp.call('Runtime.evaluate', {'expression': expression, 'returnByValue': True}, self.session)
        return r.get('result', {}).get('value')

    def key(self, name):
        s = self.session
        if name in CDP_CHORDS:
            cmd = CDP_CHORDS[name]
            if cmd == 'copy':
                return   # the app reads the selection itself (ask "selection"); nothing to do on the device
            if cmd == 'selectAll':
                self.cdp.call('Input.dispatchKeyEvent', {'type': 'rawKeyDown', 'key': 'a', 'code': 'KeyA', 'windowsVirtualKeyCode': 65,
                                                        'modifiers': 2, 'commands': ['selectAll']}, s)
                self.cdp.call('Input.dispatchKeyEvent', {'type': 'keyUp', 'key': 'a', 'code': 'KeyA', 'windowsVirtualKeyCode': 65, 'modifiers': 2}, s)
                return
            letter = {'cut': 'x', 'paste': 'v', 'undo': 'z'}[cmd]
            self.cdp.call('Input.dispatchKeyEvent', {'type': 'rawKeyDown', 'key': letter, 'code': 'Key' + letter.upper(),
                                                    'windowsVirtualKeyCode': ord(letter.upper()), 'modifiers': 2, 'commands': [cmd]}, s)
            self.cdp.call('Input.dispatchKeyEvent', {'type': 'keyUp', 'key': letter, 'code': 'Key' + letter.upper(),
                                                    'windowsVirtualKeyCode': ord(letter.upper()), 'modifiers': 2}, s)
            return
        key, code, vk, text = CDP_KEYS[name]
        down = {'type': 'keyDown' if text else 'rawKeyDown', 'key': key, 'code': code, 'windowsVirtualKeyCode': vk}
        if text:
            down['text'] = text
        self.cdp.call('Input.dispatchKeyEvent', down, s)
        self.cdp.call('Input.dispatchKeyEvent', {'type': 'keyUp', 'key': key, 'code': code, 'windowsVirtualKeyCode': vk}, s)

    def finger_ids(self, ids):
        """Small ids for the fingers now down. An iPhone's touch identifiers can be negative (-1991038459), and Chrome
        refuses the whole touch for one: the tap was lost. A finger keeps its id for as long as it is down."""
        self.fingers = {k: n for k, n in self.fingers.items() if k in ids}
        for k in ids:
            if k not in self.fingers:
                self.fingers[k] = min(set(range(len(self.fingers) + 1)) - set(self.fingers.values()))
        return [self.fingers[k] for k in ids]

    def mouse_touch(self, kind, points):
        """plain: the browser has no touch screen, so a finger is a mouse. A tap clicks where it went down; a drag
        scrolls, or, after the finger was held still for a moment, drags what is under it (a CAPTCHA's piece, a slider)."""
        mouse = lambda p: self.cdp.call('Input.dispatchMouseEvent', p, self.session, wait=False)
        p = points[0] if points else None
        if kind == 'touchStart' and p:
            f = self.finger
            if f and f['drag']:   # a second finger ends the drag: never a button left down
                mouse({'type': 'mouseReleased', 'x': f['lx'], 'y': f['ly'], 'button': 'left', 'buttons': 0, 'clickCount': 1})
            try: self.cdp.call('Page.bringToFront', None, self.session, wait=False)
            except Exception: pass
            self.look_under(points)
            self.finger = {'x': p['x'], 'y': p['y'], 'lx': p['x'], 'ly': p['y'], 'moved': len(points) != 1, 'at': time.time(), 'drag': False}
            mouse({'type': 'mouseMoved', 'x': p['x'], 'y': p['y']})
        elif kind == 'touchMove' and p and self.finger:
            f = self.finger
            if abs(p['x'] - f['x']) + abs(p['y'] - f['y']) > 12:
                if not f['moved'] and time.time() - f['at'] >= HOLD_TO_DRAG:
                    f['drag'] = True
                    mouse({'type': 'mousePressed', 'x': f['x'], 'y': f['y'], 'button': 'left', 'buttons': 1, 'clickCount': 1})
                f['moved'], self.tap = True, None
            if f['drag']:
                mouse({'type': 'mouseMoved', 'x': p['x'], 'y': p['y'], 'button': 'left', 'buttons': 1})
                f['lx'], f['ly'] = p['x'], p['y']
            elif f['moved']:
                mouse({'type': 'mouseWheel', 'x': p['x'], 'y': p['y'], 'deltaX': f['lx'] - p['x'], 'deltaY': f['ly'] - p['y']})
                f['lx'], f['ly'] = p['x'], p['y']
        elif kind == 'touchEnd':
            f, self.finger = self.finger, None
            tap, self.tap = self.tap, None
            if f and f['drag']:
                mouse({'type': 'mouseReleased', 'x': f['lx'], 'y': f['ly'], 'button': 'left', 'buttons': 0, 'clickCount': 1})
            elif f and not f['moved']:
                for t in ('mousePressed', 'mouseReleased'):
                    mouse({'type': t, 'x': f['x'], 'y': f['y'], 'button': 'left', 'buttons': 1 if t == 'mousePressed' else 0, 'clickCount': 1})
                if tap and tap.get('kind'):
                    self.send({'t': 'hit', 'kind': tap['kind']})
                elif tap:
                    tap['ended'] = True
            self.focus_later(0.35)
        elif kind == 'touchCancel':
            f, self.finger, self.tap = self.finger, None, None
            if f and f['drag']:
                mouse({'type': 'mouseReleased', 'x': f['lx'], 'y': f['ly'], 'button': 'left', 'buttons': 0, 'clickCount': 1})

    def look_under(self, points):
        """A finger went down: looks (off this thread) at what is under it, for the haptic when the tap ends."""
        if len(points) != 1:
            self.tap = None
            return
        tap = self.tap = {'x': points[0]['x'], 'y': points[0]['y'], 'at': time.time(), 'kind': None}
        session = self.session

        def run():
            try:
                kind = self.evaluate(f"{HIT}({tap['x']:.1f}, {tap['y']:.1f})") if session == self.session else None
            except Exception:
                return
            if kind not in ('link', 'control'):
                return
            tap['kind'] = kind
            if tap.get('ended'):   # the finger lifted before the answer came
                try: self.send({'t': 'hit', 'kind': kind})
                except Exception: pass
        threading.Thread(target=run, daemon=True).start()

    def focus_info(self):
        """FOCUS of the page, or of the frame of another origin that has the focus (iCloud's sign-in is idmsa.apple.com):
        without it the phone is told no field was tapped, and its keyboard stays away."""
        info = self.evaluate(FOCUS) or {'editable': False}
        if info.get('editable'):
            return info
        top = self.evaluate(FRAME_TOP)
        if top is None:
            return info
        # The frames that have the focus are one chain, each inside the one before: the field is in the last, and its
        # place on the page is its own plus the places of all the frames around it. A frame its parent can look into
        # (frameElement) is part of the parent's answer already.
        inside = f'(document.hasFocus() && !window.frameElement ? {{focus: {FOCUS}, top: {FRAME_TOP}}} : null)'
        fields, tops = [], [top]

        def ask(session, **where):
            try:
                found = self.cdp.call('Runtime.evaluate', {'expression': inside, 'returnByValue': True, **where}, session, timeout=2).get('result', {}).get('value')
            except Exception:   # a worker, or a frame that just went away
                return
            if isinstance(found, dict):
                if (found.get('focus') or {}).get('editable'):
                    fields.append(found['focus'])
                elif found.get('top') is not None:
                    tops.append(found['top'])
        for child in list(self.children)[:20]:   # frames in a process of their own
            ask(child)
        frames = []

        def walk(n):
            for c in (n or {}).get('childFrames') or []:
                frames.append((c.get('frame') or {}).get('id'))
                walk(c)
        walk(self.cdp.call('Page.getFrameTree', None, self.session).get('frameTree'))
        for f in frames[:20]:   # frames in the page's process (another subdomain of the same site)
            try:
                world = self.cdp.call('Page.createIsolatedWorld', {'frameId': f, 'worldName': 'sandbank-focus'}, self.session, timeout=2).get('executionContextId')
            except Exception:
                continue
            ask(self.session, contextId=world)
        if not fields:
            return info
        if isinstance(fields[0].get('bottom'), (int, float)):
            fields[0]['bottom'] += sum(tops)
        return fields[0]

    def focus_later(self, delay):
        def run():
            time.sleep(delay)
            if not self.alive or not self.session:
                return
            try:
                info = self.focus_info()
                self.send({'t': 'focus', **info})
            except Exception:
                pass
        threading.Thread(target=run, daemon=True).start()

    def nav(self, op, msg):
        s = self.session
        if op == 'go':
            url = search_or_url(msg.get('text'))
            if not url:
                return False
            if plain_page(url) != self.plain:
                self.attach(self.target, plain=plain_page(url))
                s = self.session
            self.cdp.call('Page.navigate', {'url': url}, s)
        elif op in ('back', 'forward'):
            hist = self.cdp.call('Page.getNavigationHistory', None, s)
            i = hist.get('currentIndex', 0) + (-1 if op == 'back' else 1)
            entries = hist.get('entries', [])
            if not 0 <= i < len(entries):
                return False
            self.cdp.call('Page.navigateToHistoryEntry', {'entryId': entries[i]['id']}, s)
        elif op == 'reload':
            self.cdp.call('Page.reload', {}, s)
        elif op == 'tab':
            tid = msg.get('id')
            if not any(p['targetId'] == tid for p in self.pages()):
                return False
            self.attach(tid)
        elif op == 'new':
            tid = self.cdp.call('Target.createTarget', {'url': start_url(self.lang)})['targetId']
            self.attach(tid)
            self.agent_tabs.pop(tid, None)
        elif op == 'close':
            tid = msg.get('id')
            pages = self.pages()
            if not any(p['targetId'] == tid for p in pages):
                return False
            if len(pages) == 1:
                self.cdp.call('Target.createTarget', {'url': start_url(self.lang)})
            self.cdp.call('Target.closeTarget', {'targetId': tid})
            if tid == self.target:
                self.follow_front(0.5)
        else:
            return False
        threading.Thread(target=self.push_state, daemon=True).start()
        return True

    def handle(self, msg):
        t = msg.get('t')
        if t == 'hello':
            try:
                w, h = int(msg.get('w')), int(msg.get('h'))
            except (TypeError, ValueError):
                return
            size = (max(200, min(w, 1600)), max(200, min(h, 2400)), LIVE_SCALE)
            first = self.size is None
            self.size = size
            if isinstance(msg.get('lang'), str):
                self.lang = msg['lang'][:35]
            if first:
                self.cdp = CDPConnection(self.on_event)
                self.cdp.call('Target.setDiscoverTargets', {'discover': True})
                pages = self.pages()
                front = front_page()
                tid = front['id'] if front and any(p['targetId'] == front['id'] for p in pages) else (pages[0]['targetId'] if pages else None)
                if not tid:
                    tid = self.cdp.call('Target.createTarget', {'url': start_url(self.lang)})['targetId']
                self.attach(tid)
                # A browser that shows nothing yet (just started) opens Kumomado's start page, which shows how it works.
                if len(pages) <= 1 and blank(next((p.get('url') for p in pages if p['targetId'] == tid), '')) and self.session:
                    try: self.cdp.call('Page.navigate', {'url': start_url(self.lang)}, self.session)
                    except Exception: pass
            elif self.session:
                w, h, dpr = size
                metrics = {'width': w, 'height': h, 'deviceScaleFactor': dpr, 'mobile': False} if self.plain else \
                    {'width': w, 'height': h, 'deviceScaleFactor': dpr, 'mobile': True, 'screenWidth': w, 'screenHeight': h}
                self.cdp.call('Emulation.setDeviceMetricsOverride', metrics, self.session)
                self.cdp.call('Page.stopScreencast', None, self.session)
                self.cdp.call('Page.startScreencast', {'format': 'jpeg', 'quality': SCREENCAST_QUALITY, 'maxWidth': int(w * dpr), 'maxHeight': int(h * dpr)}, self.session)
            return
        if not self.session:
            return
        if t == 'ack':
            with self.out:
                frame, self.frame_waiting = self.frame_waiting, None
                self.page_busy = frame is not None
            if frame:
                self.send(frame)
        elif t == 'touch':
            self.person_at = time.time()
            kind = msg.get('type')
            if kind not in ('touchStart', 'touchMove', 'touchEnd', 'touchCancel'):
                return
            down = (msg.get('points') or [])[:5]
            points = [{'x': float(p['x']), 'y': float(p['y']), 'id': n, 'radiusX': 8, 'radiusY': 8, 'force': 1}
                      for p, n in zip(down, self.finger_ids([p.get('id', 0) for p in down]))]
            if self.plain:
                return self.mouse_touch(kind, points)
            if kind == 'touchStart':
                # Input only reaches a tab that is in front; another client (the assistant) may have brought another up.
                try: self.cdp.call('Page.bringToFront', None, self.session, wait=False)
                except Exception: pass
                self.look_under(points)
            elif kind == 'touchMove' and self.tap:
                p = points[0] if points else None
                if len(points) != 1 or not p or abs(p['x'] - self.tap['x']) + abs(p['y'] - self.tap['y']) > 12:
                    self.tap = None
            # Never wait: a renderer that holds a touch must not stall the page's other messages.
            self.cdp.call('Input.dispatchTouchEvent', {'type': kind, 'touchPoints': points}, self.session, wait=False)
            if kind == 'touchEnd':
                tap, self.tap = self.tap, None
                if tap and time.time() - tap['at'] < 0.8:
                    tap['ended'] = True
                    if tap.get('kind'):
                        self.send({'t': 'hit', 'kind': tap['kind']})
                self.focus_later(0.35)
            elif kind == 'touchCancel':
                self.tap = None
        elif t == 'text':
            text = msg.get('text')
            if isinstance(text, str) and 0 < len(text) <= 10000:
                self.person_at = time.time()
                self.cdp.call('Input.insertText', {'text': text}, self.session)
        elif t == 'key':
            if msg.get('key') in NATIVE_KEYS:
                self.person_at = time.time()
                self.key(msg['key'])
                if msg['key'] in ('Return', 'Tab'):
                    self.focus_later(0.5)
        elif t == 'nav':
            ok = self.nav(msg.get('op'), msg)
            if msg.get('ask'):
                self.send({'t': 'answer', 'id': msg['ask'], 'value': bool(ok)})
        elif t == 'select':
            self.person_at = time.time()
            under = self.select_at(float(msg.get('x') or 0), float(msg.get('y') or 0))
            if msg.get('ask'):
                self.send({'t': 'answer', 'id': msg['ask'], 'value': under})
        elif t == 'ask':
            value = None
            if msg.get('what') == 'selection':
                value = self.evaluate(SELECTION) or None
            self.send({'t': 'answer', 'id': msg.get('ask'), 'value': value})

    def run(self):
        with live_lock:
            old = live_current['session']
            live_current['session'] = self
        if old:
            old.stop()
        try:
            while self.alive:
                op, payload, self.buf = ws_read(self.sock, self.buf)
                if op == 8:
                    break
                if op == 9:
                    with self.out: self.sock.sendall(ws_frame(payload, 10))
                    continue
                if op != 1:
                    continue
                try:
                    msg = json.loads(payload)
                    if isinstance(msg, dict):
                        self.handle(msg)
                except (ValueError, KeyError, TypeError, RuntimeError, TimeoutError) as e:
                    sys.stderr.write(f'bridge: live: {e!r}\n')
        except Exception as e:
            if self.alive: sys.stderr.write(f'bridge: live ended: {e!r}\n')
        finally:
            self.stop()

    def stop(self):
        if not self.alive:
            return
        self.alive = False
        with live_lock:
            if live_current['session'] is self:
                live_current['session'] = None
        if self.cdp:
            self.cdp.close()   # the emulation and the screencast end with the connection
        try: self.sock.close()
        except OSError: pass


def native_available():
    try:
        return bool(json.load(urlopen(CDP + '/json/version', timeout=2)).get('webSocketDebuggerUrl'))
    except Exception:
        return False


class Handler(http.server.BaseHTTPRequestHandler):
    protocol_version = 'HTTP/1.0'   # one request per connection: vnc-gate routes each connection by its first line

    def log_message(self, fmt, *args):
        sys.stderr.write('bridge: ' + (fmt % args) + '\n')

    def reply(self, code, body, kind='application/json'):
        data = body if isinstance(body, bytes) else (json.dumps(body) if kind == 'application/json' else body).encode()
        self.send_response(code)
        self.send_header('Content-Type', kind)
        self.send_header('Content-Length', str(len(data)))
        self.send_header('Cache-Control', 'no-store')
        self.send_header('Referrer-Policy', 'no-referrer')
        self.end_headers()
        self.wfile.write(data)

    def body(self):
        n = int(self.headers.get('Content-Length') or 0)
        if n > 16384:
            return None
        try:
            return json.loads(self.rfile.read(n) or b'{}')
        except ValueError:
            return None

    def route(self):
        path = urlparse(self.path).path
        return path[len('/takeover/'):] if path.startswith('/takeover/') else None

    def do_GET(self):
        r = self.route()
        if r is None:
            return self.reply(404, {'error': 'not found'})
        if r == '':
            return self.reply(200, PAGE, 'text/html; charset=utf-8')
        if r.startswith('vnc/'):
            rel = os.path.normpath(r[4:])
            full = os.path.join(NOVNC, rel)
            if rel.startswith('..') or not os.path.isfile(full):
                return self.reply(404, {'error': 'not found'})
            kind = 'text/javascript' if full.endswith('.js') else 'text/css' if full.endswith('.css') else 'application/octet-stream'
            return self.reply(200, open(full, 'rb').read(), kind)
        if r == 'focus':
            return self.reply(200, {'editable': cdp_eval(EDITABLE) is True})
        if r == 'snapshot':
            shot = snapshot()
            return self.reply(200, shot, 'image/jpeg') if shot else self.reply(503, {'error': 'no page to show', 'code': 'unavailable'})
        if r == 'live':
            return self.live()
        if r == 'status':
            page = front_page()
            host = urlparse(page['url']).hostname if page and origin_of(page.get('url')) else None
            return self.reply(200, {'host': re.sub(r'^www\.', '', host) if host else None, 'mode': screen_mode(), 'switching': time.time() < switching['until'],
                                    'native': native_available(), 'shared': native_available(), 'egress': EGRESS.view()})
        if r == 'mode':
            return self.reply(200, {'mode': screen_mode(), 'switching': time.time() < switching['until']})
        if r == 'clipboard':
            out = x(['timeout', '3', 'xclip', '-o', '-selection', 'clipboard'], timeout=6)
            text = out.stdout[:100000].decode('utf-8', 'replace') if out.returncode == 0 else ''
            return self.reply(200, {'text': text or None})
        if r == 'fill':
            page = front_page()
            origin = origin_of(page.get('url')) if page else None
            if not origin or not origin.startswith('https://'):
                return self.reply(409, {'error': 'the browser is not on an https site', 'code': 'unknown_site'})
            # shared: the agent in this container can run commands next to the browser (spec 2.3).
            return self.reply(200, {'purpose': 'takeover_fill', 'origin': origin, 'shared': True, **new_fill_key(origin)})
        return self.reply(404, {'error': 'not found'})

    def live(self):
        # The touch-native websocket (spec 2.4). vnc-gate pipes the whole connection here.
        key = self.headers.get('Sec-WebSocket-Key')
        if (self.headers.get('Upgrade') or '').lower() != 'websocket' or not key:
            return self.reply(400, {'error': 'websocket only'})
        accept = base64.b64encode(hashlib.sha1((key + '258EAFA5-E914-47DA-95CA-C5AB0DC85B11').encode()).digest()).decode()
        self.wfile.write(('HTTP/1.1 101 Switching Protocols\r\nUpgrade: websocket\r\nConnection: Upgrade\r\n'
                          f'Sec-WebSocket-Accept: {accept}\r\n\r\n').encode())
        self.wfile.flush()
        self.connection.settimeout(None)
        self.close_connection = True
        LiveSession(self.connection, b'').run()

    def do_POST(self):
        r = self.route()
        data = self.body()
        if r is None or data is None:
            return self.reply(400, {'error': 'bad request'})
        if r == 'type':
            if 'key' in data:
                if data['key'] not in KEYS:
                    return self.reply(400, {'error': 'unknown key', 'code': 'bad_request'})
                x(['xdotool', 'key', '--clearmodifiers', data['key']])
                return self.reply(200, {'ok': True})
            text = data.get('text')
            if not isinstance(text, str) or len(text) > 10000:
                return self.reply(400, {'error': 'text is required', 'code': 'bad_request'})
            type_text(text)
            return self.reply(200, {'ok': True})
        if r == 'mode':
            target = data.get('mode')
            if target not in ('mobile', 'desktop'):
                return self.reply(400, {'error': 'mode must be mobile or desktop', 'code': 'bad_request'})
            switching['until'] = time.time() + 20
            # Chrome restarts at the new size (phone: a phone's user agent); logins stay. The page's screen reconnects.
            subprocess.Popen(['cloud-browser', 'phone' if target == 'mobile' else 'desktop'], stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL, start_new_session=True)
            return self.reply(202, {'switching': True})
        if r == 'fill':
            kid, ciphertext, then = data.get('kid'), data.get('ciphertext'), data.get('then')
            if not isinstance(kid, str) or not isinstance(ciphertext, str) or len(ciphertext) > 4096 or then not in (None, 'Tab', 'Return'):
                return self.reply(400, {'error': 'kid and ciphertext are required', 'code': 'bad_request'})
            opened = open_fill(kid, ciphertext)
            if not opened:
                return self.reply(410, {'error': 'expired', 'code': 'expired'})
            value, origin = opened
            page = front_page()
            if not page or origin_of(page.get('url')) != origin:
                return self.reply(409, {'error': 'the browser is no longer on the site this was meant for', 'code': 'origin_mismatch'})
            kind = data.get('field') if data.get('field') in ('username', 'password') else None
            found = find_field(page, kind, origin)
            if found == 'skip':
                return self.reply(200, {'ok': True, 'skipped': True})
            if found != 'ok':
                return self.reply(409, {'error': 'no input field has focus', 'code': 'field_not_found'})
            type_text(value)
            del value
            if then:
                x(['xdotool', 'key', '--clearmodifiers', then])
            return self.reply(200, {'ok': True})
        if r == 'agent':
            try:
                status, out = agent_do(data if isinstance(data, dict) else {})
            except (ConnectionError, TimeoutError, OSError, RuntimeError) as e:
                status, out = 503, {'error': f'the browser did not answer: {e}', 'code': 'unavailable'}
            return self.reply(status, out)
        if r == 'pause':
            # sandbankPauseAgent (spec 2.5): the assistant keeps its hands off until the person says otherwise.
            agent_pause['until'] = time.time() + 12 * 3600 if data.get('paused') is True else 0.0
            return self.reply(200, {'paused': agent_pause['until'] > time.time()})
        if r in ('end', 'done', 'active'):
            return self.reply(200, {'ok': True})
        return self.reply(404, {'error': 'not found'})


PAGE = r'''<!doctype html>
<html><head><meta charset="utf-8"><meta name="viewport" content="width=device-width,initial-scale=1,maximum-scale=1,user-scalable=no,viewport-fit=cover">
<meta name="referrer" content="no-referrer"><meta name="robots" content="noindex"><title>Cloud browser</title>
<style>
html,body{margin:0;height:100%;background:#000;color:#eee;font:15px/1.4 system-ui,-apple-system,sans-serif;overflow:hidden;overscroll-behavior:none}
body{display:flex;flex-direction:column}
#screen{flex:1;min-height:0;position:relative;overflow:hidden;background:#000;touch-action:none;-webkit-user-select:none;user-select:none;-webkit-touch-callout:none}
#notice{position:fixed;inset:0;display:flex;align-items:center;justify-content:center;background:#000b;color:#fff;font-size:16px;z-index:2;text-align:center;padding:24px}
#notice[hidden]{display:none}
</style></head>
<body><div id="screen"></div><div id="notice" hidden></div>
<script type="module">
// noVNC loads only when the remote screen is needed (touch-native mode does without it).
let RFB = null;
const loadRFB = () => RFB ? Promise.resolve(RFB) : import("./vnc/core/rfb.js").then((m) => (RFB = m.default));
const embed = new URLSearchParams(location.search).get("embed") === "app";
const handlers = window.webkit && window.webkit.messageHandlers;
const native = (handlers && (handlers.sandbankTakeover || handlers.tuwaTakeover)) || null;   // Android's client shims the same object
const tellApp = (m) => { if (native) try { native.postMessage(m); } catch {} };
const screen = document.getElementById("screen"), notice = document.getElementById("notice");
const socket = new URL("vnc/websockify", location.href);
socket.protocol = location.protocol === "https:" ? "wss:" : "ws:"; socket.search = ""; socket.hash = "";
const app = (embed && native && window.sandbankApp) || {};
let rfb = null, ended = false, liveOn = false;
async function connect() {
  if (ended || liveOn) return;
  try { await loadRFB(); } catch { notice.textContent = "The remote screen is not available."; notice.hidden = false; return; }
  if (ended || liveOn || rfb) return;
  const me = rfb = new RFB(screen, socket.href);
  me.scaleViewport = true; me.resizeSession = false; me.background = "#000"; me.focusOnClick = !embed;
  me.addEventListener("connect", () => { notice.hidden = true; tellApp({ type: "connected" }); refresh(); });
  me.addEventListener("disconnect", () => { if (!ended && rfb === me) setTimeout(connect, 1500); });
}
function stopVnc() {
  const r = rfb; rfb = null;
  try { r && r.disconnect(); } catch {}
  for (const c of [...screen.children]) if (c.id !== "live") c.remove();
}

let chain = Promise.resolve(), pending = "", timer = 0;
const post = (body) => (chain = chain.then(() => fetch("./type", { method: "POST", headers: { "Content-Type": "application/json" }, body: JSON.stringify(body) }).catch(() => {})));
const flush = () => { clearTimeout(timer); if (!pending) return chain; const text = pending; pending = ""; return post({ text }); };
window.sandbankType = window.tuwaType = (text) => { if (liveOn) { if (text) liveSend({ t: "text", text: String(text) }); return; } pending += String(text || ""); clearTimeout(timer); timer = setTimeout(flush, 120); };
window.sandbankKey = window.tuwaKey = (k) => { if (liveOn) { liveSend({ t: "key", key: k }); return; } flush(); post({ key: k }); if (k === "Return" || k === "Tab") setTimeout(checkFocus, 500); };
window.addEventListener("paste", (event) => {
  const text = event.clipboardData && event.clipboardData.getData("text/plain");
  if (!text || ended) return; event.preventDefault(); window.sandbankType(text);
}, true);

let asking = 0;
async function checkFocus() {
  if (!native || ended) return;
  const ask = ++asking;
  try { const a = await (await fetch("./focus", { cache: "no-store" })).json(); if (ask === asking) tellApp({ type: "keyboard", show: !!(a && a.editable) }); } catch {}
}
screen.addEventListener("pointerup", () => { if (!liveOn) setTimeout(checkFocus, 350); }, true);

let host = null, mode = null, switching = false;
const appMenu = embed && !!native && !!(window.sandbankApp && window.sandbankApp.modeMenu);
const tell = () => {
  if (ended) return;
  if (liveOn && livePage) { if (app.native) tellApp({ type: "page", ...livePage, mode: "mobile", switching, screen: "browser" }); return; }
  if (appMenu) tellApp(app.native && liveOffer ? { type: "page", native: false, host, mode, switching, screen: "browser" } : { type: "page", host, mode, switching, screen: "browser" });
};
async function refresh() {
  if (liveOn) return;
  try { const s = await (await fetch("./status", { cache: "no-store" })).json(); host = s.host; mode = s.mode; switching = !!s.switching; tell(); } catch {}
}
setInterval(refresh, 3000);
window.sandbankRefresh = refresh;
window.sandbankSetMode = window.tuwaSetMode = async (target) => {
  if (switching || ended || (target !== "mobile" && target !== "desktop")) return false;
  // Touch-native mode (spec 2.4): desktop leaves it for the remote screen, mobile comes back. Nothing restarts.
  if (liveOffer && app.native) {
    if (target === "desktop" && liveOn) { stopLive(); connect(); await refresh(); return true; }
    if (target === "mobile" && !liveOn) { stopVnc(); startLive(); return true; }
    if (target === "mobile" && liveOn) return true;
  }
  switching = true; tell();
  try { await fetch("./mode", { method: "POST", headers: { "Content-Type": "application/json" }, body: JSON.stringify({ mode: target }) }); } catch {}
  for (let i = 0; i < 40; i++) {
    await new Promise((r) => setTimeout(r, 1000));
    try { const s = await (await fetch("./mode", { cache: "no-store" })).json(); mode = s.mode; if (!s.switching && mode === target) break; } catch {}
  }
  switching = false; refresh(); return mode === target;
};
window.sandbankHandBack = window.tuwaHandBack = async () => { if (ended) return true; ended = true; stopLive(); await flush(); try { await fetch("./end", { method: "POST" }); } catch {} try { rfb && rfb.disconnect(); } catch {} return true; };

window.sandbankCopy = async () => {
  if (ended) return null;
  if (liveOn) { const text = await liveAsk({ t: "ask", what: "selection" }); return typeof text === "string" && text ? text : null; }
  await flush(); await post({ key: "ctrl+c" });
  await new Promise((r) => setTimeout(r, 300));
  try { const a = await (await fetch("./clipboard", { cache: "no-store" })).json(); return a && typeof a.text === "string" && a.text ? a.text : null; } catch { return null; }
};

// Touch rules (spec 2.1) when the app sets window.sandbankApp.touch.
if (app.touch) {
  const meta = document.querySelector('meta[name="viewport"]');
  if (meta) meta.content = "width=device-width,initial-scale=1,viewport-fit=cover";
  screen.style.touchAction = "pinch-zoom";
  const at = (t) => { const r = screen.getBoundingClientRect(); return { x: t.clientX - r.left, y: t.clientY - r.top }; };
  const mouse = (p, mask) => {
    if (!rfb || ended) return;
    if (rfb._sendMouse) rfb._sendMouse(p.x, p.y, mask);
    else if (RFB.messages && rfb._sock && rfb._display) RFB.messages.pointerEvent(rfb._sock, rfb._display.absX(p.x), rfb._display.absY(p.y), mask);
  };
  const click = (p) => { mouse(p, 1); mouse(p, 0); };
  let start = null, last = null, pressed = false, dragging = false, scrolled = false, pressTimer = 0, tapTimer = 0, lastTap = null, carry = 0;
  const opts = { capture: true, passive: false };
  screen.addEventListener("touchstart", (e) => {
    if (liveOn) return;
    e.stopPropagation();
    if (e.touches.length > 1) { clearTimeout(pressTimer); start = null; return; }
    e.preventDefault();
    const t = e.touches[0];
    start = { ...at(t), page: { x: t.pageX, y: t.pageY } }; last = start; pressed = dragging = scrolled = false; carry = 0;
    if (lastTap && Math.hypot(lastTap.x - start.x, lastTap.y - start.y) < 30) { clearTimeout(tapTimer); lastTap = null; start = null; return; }
    pressTimer = setTimeout(() => { if (!start || scrolled) return; pressed = true; click(start); click(start); tellApp({ type: "press", x: start.page.x, y: start.page.y }); }, 500);
  }, opts);
  screen.addEventListener("touchmove", (e) => {
    if (liveOn) return;
    e.stopPropagation();
    if (!start || e.touches.length > 1) return;
    e.preventDefault();
    const t = e.touches[0], p = at(t);
    if (!pressed && !scrolled && Math.hypot(p.x - start.x, p.y - start.y) < 10) return;
    clearTimeout(pressTimer);
    if (pressed) { if (!dragging) { dragging = true; mouse(start, 1); } mouse(p, 1); }
    else {
      scrolled = true; carry += p.y - last.y;
      while (Math.abs(carry) >= 40) { const m = carry < 0 ? 16 : 8; mouse(start, m); mouse(start, 0); carry += carry < 0 ? 40 : -40; }
    }
    last = { ...p, page: { x: t.pageX, y: t.pageY } };
  }, opts);
  screen.addEventListener("touchend", (e) => {
    if (liveOn) return;
    e.stopPropagation(); clearTimeout(pressTimer);
    if (!start) return;
    e.preventDefault();
    if (dragging) { mouse(last, 0); tellApp({ type: "press", x: last.page.x, y: last.page.y }); }
    else if (!pressed && !scrolled) { const p = start; lastTap = p; tapTimer = setTimeout(() => { lastTap = null; click(p); setTimeout(checkFocus, 350); }, 300); }
    start = null;
  }, opts);
  screen.addEventListener("touchcancel", (e) => { if (liveOn) return; e.stopPropagation(); clearTimeout(pressTimer); if (dragging && last) mouse(last, 0); start = null; }, opts);
}

// Touch-native mode (spec 2.4): the browser is a phone at this page's size. The bridge sends frames of the page itself,
// fingers go back as real touches, and the app draws the address bar from `page` messages. VNC stays the fallback.
let liveOffer = false, ws = null, liveFails = 0, livePage = null, liveShown = false, askNo = 0, resizeTimer = 0;
const asks = new Map();
// Frames go on a canvas, each only once it is decoded: the last picture stays up until the next one is ready (an <img>
// whose src changes can show nothing for a moment, which flickers). A blank frame right after a real one (the white
// between two pages while one loads) is held back until the new page paints, the load ends, or a moment passes.
const img = document.createElement("canvas");
img.id = "live";
img.style.cssText = "position:absolute;left:0;top:0;pointer-events:none;-webkit-user-drag:none";
const pen = img.getContext("2d");
const probe = document.createElement("canvas"); probe.width = probe.height = 16;
const probePen = probe.getContext("2d", { willReadFrequently: true });
let frameNo = 0, drawnReal = false, held = null, heldTimer = 0, heldSince = 0;
const isBlank = (pic) => {
  try {
    probePen.drawImage(pic, 0, 0, 16, 16);
    const d = probePen.getImageData(0, 0, 16, 16).data;
    let lo = 765, hi = 0;
    for (let i = 0; i < d.length; i += 4) { const v = d[i] + d[i + 1] + d[i + 2]; if (v < lo) lo = v; if (v > hi) hi = v; }
    return hi - lo < 12;
  } catch { return false; }
};
const paint = (f) => {
  // 1:1 in CSS pixels at the size the frame was taken: while the page changes size (the keyboard opens, the phone
  // turns) the old frame is cut or leaves a margin until the next one, never stretched.
  if (img.width !== f.pic.naturalWidth || img.height !== f.pic.naturalHeight) { img.width = f.pic.naturalWidth; img.height = f.pic.naturalHeight; }
  if (f.w && f.h) { img.style.width = f.w + "px"; img.style.height = f.h + "px"; }
  pen.drawImage(f.pic, 0, 0);
};
const release = () => { clearTimeout(heldTimer); heldSince = 0; const f = held; held = null; if (f && liveOn) { paint(f); drawnReal = false; } };
// The deadline counts from the first blank frame held: more blank frames or loading messages never push it further.
const hold = (f, ms) => {
  held = f;
  const now = performance.now();
  if (!heldSince) heldSince = now;
  clearTimeout(heldTimer); heldTimer = setTimeout(release, Math.max(0, heldSince + ms - now));
};
const showFrame = (m) => {
  const no = ++frameNo, pic = new Image();
  const ack = () => liveSend({ t: "ack" });
  const ready = pic.decode ? null : new Promise((resolve, reject) => { pic.onload = resolve; pic.onerror = reject; });
  pic.src = "data:image/jpeg;base64," + m.data;
  (ready || pic.decode()).then(() => {
    if (no === frameNo && liveOn) {
      const f = { pic, w: m.w, h: m.h };
      if (isBlank(pic) && drawnReal) hold(f, livePage && livePage.loading ? 3000 : 400);
      else { clearTimeout(heldTimer); held = null; heldSince = 0; paint(f); drawnReal = !isBlank(pic); }
    }
    ack();
  }, ack);
};
const liveURL = new URL("live", location.href);
liveURL.protocol = location.protocol === "https:" ? "wss:" : "ws:"; liveURL.search = ""; liveURL.hash = "";
const liveSend = (m) => { if (ws && ws.readyState === 1) try { ws.send(JSON.stringify(m)); } catch {} };
const liveAsk = (m) => new Promise((resolve) => {
  if (!ws || ws.readyState !== 1) return resolve(null);
  const id = ++askNo; m.ask = id;
  asks.set(id, resolve); setTimeout(() => { if (asks.delete(id)) resolve(null); }, 8000); liveSend(m);
});
// The keyboard covers the page, as on the phone's own browser: the app's view gets shorter while it is up, but the
// remote page keeps its size (no new layout, no redraw). Only the picture moves up, and only as far as the field that has
// focus needs to stay above the keyboard. Any other change of size (a turn, a new window size) resizes the remote page.
// A button under the field (Continue) is often what comes next: the picture moves far enough to show it when there is
// room, and while the keyboard is up a finger drags the picture (pan) to reach the rest.
let sized = null, lift = 0, pan = 0, fieldBottom = null, typing = false;
const hello = () => {
  sized = { w: Math.round(screen.clientWidth), h: Math.round(screen.clientHeight) };
  liveSend({ t: "hello", w: sized.w, h: sized.h, dpr: Math.min(window.devicePixelRatio || 2, 3), lang: (navigator.language || "").slice(0, 35) });
  setLift();
};
// Only while a field has focus (the keyboard is up for it) and by a keyboard's height: a window made shorter by hand
// still resizes the remote page.
const covered = () => {
  if (!sized || Math.round(screen.clientWidth) !== sized.w) return false;
  const h = Math.round(screen.clientHeight);
  return h === sized.h || (typing && h < sized.h - 120);
};
const panBy = (dy) => {
  if (!typing || !covered() || screen.clientHeight >= sized.h) return false;
  const next = Math.max(0, Math.min(lift + dy, sized.h - screen.clientHeight));
  if (next === lift) return false;
  pan += next - lift; setLift(); return true;
};
const setLift = () => {
  const shown = screen.clientHeight;
  const room = Math.max(24, Math.min(110, shown - 120));
  lift = covered() ? Math.max(0, Math.min((fieldBottom == null ? 0 : Math.max(0, fieldBottom + room - shown)) + pan, sized.h - shown)) : 0;
  img.style.transform = lift ? `translateY(${-lift}px)` : "";
};
new ResizeObserver(() => {
  if (!liveOn) return;
  clearTimeout(resizeTimer);
  if (covered()) { setLift(); return; }
  resizeTimer = setTimeout(hello, 250);
}).observe(screen);
function startLive() {
  if (ended) return;
  liveOn = true;
  if (!img.isConnected) screen.appendChild(img);
  const meta = document.querySelector('meta[name="viewport"]');
  if (meta) meta.content = "width=device-width,initial-scale=1,maximum-scale=1,user-scalable=no,viewport-fit=cover";
  screen.style.touchAction = "none";
  const me = ws = new WebSocket(liveURL.href);
  me.onopen = () => { liveFails = 0; hello(); };
  me.onmessage = (event) => {
    let m; try { m = JSON.parse(event.data); } catch { return; }
    if (m.t === "frame") {
      showFrame(m);
      if (!liveShown) { liveShown = true; notice.hidden = true; tellApp({ type: "connected" }); }
    } else if (m.t === "page") {
      delete m.t; livePage = m; host = m.host; tell();
      if (held) { if (m.loading) hold(held, 3000); else release(); }   // a blank page that finished loading is really blank
    } else if (m.t === "focus") {
      typing = !!m.editable; const bottom = typing && typeof m.bottom === "number" ? m.bottom : null;
      if (bottom !== fieldBottom) pan = 0;
      fieldBottom = bottom; setLift();
      tellApp(m.editable ? { type: "keyboard", show: true, input: m.input || "text", ...(m.autocomplete ? { autocomplete: m.autocomplete } : {}), ...(m.enter ? { enter: m.enter } : {}) } : { type: "keyboard", show: false });
    } else if (m.t === "answer") {
      const r = asks.get(m.id); if (r) { asks.delete(m.id); r(m.value); }
    } else if (m.t === "hit") {
      tellApp({ type: "hit", kind: m.kind === "link" ? "link" : "control" });
    } else if (m.t === "agent") {
      showAgent(m);
    }
  };
  me.onclose = () => {
    if (ws !== me || ended || !liveOn) return;
    liveFails++;
    if (liveFails >= 3) { stopLive(); tell(); connect(); }   // fall back to the remote screen (spec 2.4)
    else setTimeout(() => { if (liveOn && ws === me) startLive(); }, 1000 * liveFails);
  };
}
// The assistant's own cursor on a shared screen (spec 2.5): where it points, a ring where it clicks, an outline where
// it types. It fades 3 s after its last action, and the app hears whether the assistant is acting.
const agentCursor = document.createElement("div"), agentRing = document.createElement("div");
agentCursor.innerHTML = '<svg width="22" height="22" viewBox="0 0 22 22"><path d="M3 2l15 8-6.5 1.6L9 18z" fill="#7c5cff" stroke="#fff" stroke-width="1.6" stroke-linejoin="round"/></svg>';
agentCursor.style.cssText = "position:absolute;left:0;top:0;width:22px;height:22px;margin:-3px 0 0 -3px;pointer-events:none;z-index:3;opacity:0;transition:transform .18s ease-out,opacity .4s;filter:drop-shadow(0 1px 2px #0008)";
agentRing.style.cssText = "position:absolute;left:0;top:0;width:36px;height:36px;margin:-18px 0 0 -18px;border:3px solid #7c5cff;border-radius:50%;pointer-events:none;z-index:3;opacity:0;transform:scale(.4)";
let agentTimer = 0, agentActive = false;
function showAgent(m) {
  if (!liveOn || !livePage) return;
  const front = (livePage.tabs || []).find((t) => t.active);
  if (m.tab && front && m.tab !== front.id) return;
  if (!agentCursor.isConnected) screen.append(agentCursor, agentRing);
  const x = Math.max(0, Math.min(screen.clientWidth, +m.x || 0)), y = Math.max(0, Math.min(screen.clientHeight, +m.y || 0));
  agentCursor.style.opacity = "1"; agentCursor.style.transform = `translate(${x}px,${y}px)`;
  if (m.action === "click" || m.action === "type") {
    agentRing.style.left = x + "px"; agentRing.style.top = y + "px";
    agentRing.style.borderRadius = m.action === "type" ? "8px" : "50%";
    agentRing.animate([{ opacity: 1, transform: "scale(.4)" }, { opacity: 0, transform: "scale(1.4)" }], { duration: 600, easing: "ease-out" });
  }
  if (!agentActive) { agentActive = true; tellApp({ type: "agent", active: true }); }
  clearTimeout(agentTimer);
  agentTimer = setTimeout(() => { agentCursor.style.opacity = "0"; agentActive = false; tellApp({ type: "agent", active: false }); }, 3000);
}
function stopLive() {
  if (!liveOn) return;
  liveOn = false; livePage = null;
  agentCursor.remove(); agentRing.remove(); clearTimeout(agentTimer);
  if (agentActive) { agentActive = false; tellApp({ type: "agent", active: false }); }
  const w = ws; ws = null; try { w && w.close(); } catch {}
  img.remove(); img.width = img.height = 0; frameNo++; drawnReal = false; held = null; heldSince = 0; clearTimeout(heldTimer);
  screen.style.touchAction = app.touch ? "pinch-zoom" : "none";
  const meta = document.querySelector('meta[name="viewport"]');
  if (meta && app.touch) meta.content = "width=device-width,initial-scale=1,viewport-fit=cover";
  for (const r of asks.values()) r(null); asks.clear();
}

// Touches go to the page as they are; moves are sent once per animation frame.
let movePending = null, moveScheduled = false, pressTimer2 = 0, pressAt = null, longPress = false, dragY = null, panning = false;
const points = (e) => { const r = screen.getBoundingClientRect(); return [...e.touches].slice(0, 5).map((t) => ({ x: t.clientX - r.left, y: t.clientY - r.top + lift, id: t.identifier })); };
const flushMove = () => { moveScheduled = false; if (movePending) { liveSend({ t: "touch", type: "touchMove", points: movePending }); movePending = null; } };
const liveOpts = { capture: true, passive: false };
screen.addEventListener("touchstart", (e) => {
  if (!liveOn) return;
  e.preventDefault(); e.stopImmediatePropagation(); flushMove();
  liveSend({ t: "touch", type: "touchStart", points: points(e) });
  clearTimeout(pressTimer2); longPress = panning = false; dragY = e.touches.length === 1 ? e.touches[0].clientY : null;
  if (e.touches.length === 1 && app.editMenu) {
    const t = e.touches[0], r = screen.getBoundingClientRect();
    pressAt = { x: t.clientX, y: t.clientY, at: { x: t.clientX - r.left, y: t.clientY - r.top + lift }, page: { x: t.pageX, y: t.pageY } };
    // A finger held still is a long press only once it lifts (liveEnd): until then it may still be about to drag what is
    // under it (a CAPTCHA's piece, a slider, a map), so the page keeps the touch.
    pressTimer2 = setTimeout(() => { longPress = !!pressAt; }, 550);
  } else pressAt = null;
}, liveOpts);
screen.addEventListener("touchmove", (e) => {
  if (!liveOn) return;
  e.preventDefault(); e.stopImmediatePropagation();
  if (pressAt) { const t = e.touches[0]; if (!t || Math.hypot(t.clientX - pressAt.x, t.clientY - pressAt.y) > 10) { clearTimeout(pressTimer2); pressAt = null; longPress = false; } }
  // The keyboard is up: a drag moves the picture first (the page's own touch ends), and the page once there is no more.
  if (dragY !== null && !pressAt && e.touches.length === 1) {
    const y = e.touches[0].clientY, moved = panBy(dragY - y);
    dragY = y;
    if (moved && !panning) { panning = true; liveSend({ t: "touch", type: "touchCancel", points: [] }); }
  }
  if (panning) return;
  movePending = points(e);
  if (!moveScheduled) { moveScheduled = true; requestAnimationFrame(flushMove); }
}, liveOpts);
const liveEnd = (e) => {
  if (!liveOn) return;
  e.preventDefault(); e.stopImmediatePropagation();
  if (longPress && pressAt && !e.touches.length && e.type === "touchend") {
    // Held still and lifted: the page's touch ends without a tap, and the bridge selects what is under it (a word, or all
    // of a user-select: all element; a field takes the caret), then the edit menu opens.
    const { at, page } = pressAt;
    longPress = false; pressAt = null; movePending = null;
    liveSend({ t: "touch", type: "touchCancel", points: [] });
    // A field that takes the focus now brings the keyboard up, which would close a menu opened at once: the menu
    // waits for it. Anywhere else (or a field already focused) it opens straight away.
    liveAsk({ t: "select", x: at.x, y: at.y }).then((under) => {
      setTimeout(() => tellApp({ type: "press", x: page.x, y: page.y }), under === "field" ? 700 : 0);
    });
    return;
  }
  longPress = false;
  if (panning) { if (!e.touches.length) panning = false; return; }
  flushMove();
  if (e.touches.length) liveSend({ t: "touch", type: "touchMove", points: points(e) });   // one finger of several lifted
  else { clearTimeout(pressTimer2); pressAt = null; liveSend({ t: "touch", type: e.type === "touchcancel" ? "touchCancel" : "touchEnd", points: [] }); }
};
screen.addEventListener("touchend", liveEnd, liveOpts);
screen.addEventListener("touchcancel", liveEnd, liveOpts);
// A mouse (a desktop app, or a test) drives it as one finger.
let mouseDown = false;
screen.addEventListener("mousedown", (e) => { if (!liveOn || e.button) return; mouseDown = true; e.preventDefault(); const r = screen.getBoundingClientRect(); liveSend({ t: "touch", type: "touchStart", points: [{ x: e.clientX - r.left, y: e.clientY - r.top + lift, id: 0 }] }); }, true);
window.addEventListener("mousemove", (e) => { if (!liveOn || !mouseDown) return; const r = screen.getBoundingClientRect(); movePending = [{ x: e.clientX - r.left, y: e.clientY - r.top + lift, id: 0 }]; if (!moveScheduled) { moveScheduled = true; requestAnimationFrame(flushMove); } }, true);
window.addEventListener("mouseup", () => { if (!liveOn || !mouseDown) return; mouseDown = false; flushMove(); liveSend({ t: "touch", type: "touchEnd", points: [] }); }, true);

const nav = (op, extra) => liveOn ? liveAsk({ t: "nav", op, ...(extra || {}) }).then((v) => v === true) : Promise.resolve(false);
window.sandbankNavigate = (text) => nav("go", { text: String(text || "") });
window.sandbankBack = () => nav("back");
window.sandbankForward = () => nav("forward");
window.sandbankReload = () => nav("reload");
window.sandbankTab = (id) => nav("tab", { id: String(id) });
window.sandbankNewTab = () => nav("new");
window.sandbankCloseTab = (id) => nav("close", { id: String(id) });

async function start() {
  if (app.native) {
    try { liveOffer = !!(await (await fetch("./status", { cache: "no-store" })).json()).native; } catch {}
  }
  if (liveOffer) startLive(); else connect();
}
start();
</script></body></html>
'''


# ---------- the assistant's hands (POST /takeover/agent) ----------
# The resident assistant (Kumomado service, through the relay) reads and drives this browser: a text snapshot with
# numbered refs, then click/type/key/scroll/navigate on them. Real input events (Input.*), so the phone's shared
# screen shows the assistant's cursor. The person goes first: while they touched the screen in the last AGENT_QUIET
# seconds, or paused the assistant, input is refused with person_active (reading is never held back).
AGENT_QUIET = 5.0
agent_pause = {'until': 0.0}
AGENT_SNAPSHOT = r"""(() => {
  const out = []; let n = 0; const max = 400;
  const vis = (el) => { const r = el.getBoundingClientRect(); const s = getComputedStyle(el);
    return r.width > 0 && r.height > 0 && s.visibility !== 'hidden' && s.display !== 'none'; };
  const name = (el) => (el.getAttribute('aria-label') || el.labels?.[0]?.innerText || el.getAttribute('placeholder') ||
    el.getAttribute('title') || el.innerText || (el.type === 'password' ? '' : el.value) || el.getAttribute('alt') || '').replace(/\s+/g, ' ').trim().slice(0, 80);
  document.querySelectorAll('[data-sbref]').forEach((el) => el.removeAttribute('data-sbref'));
  const walk = (node, depth) => {
    if (n >= max || depth > 40) return;
    for (const el of node.children) {
      if (!vis(el) && !el.querySelector('*')) continue;
      const tag = el.tagName.toLowerCase(), role = el.getAttribute('role');
      const act = ['a', 'button', 'input', 'select', 'textarea', 'summary'].includes(tag) || ['button', 'link', 'checkbox', 'tab', 'menuitem', 'option', 'switch', 'textbox', 'combobox'].includes(role) || el.isContentEditable && !el.parentElement?.isContentEditable;
      if (act && vis(el)) {
        const ref = ++n; el.setAttribute('data-sbref', ref);
        let kind = role || (tag === 'a' ? 'link' : tag === 'input' ? (el.type || 'text') + ' field' : tag);
        let line = `[${ref}] ${kind} "${name(el)}"`;
        if ((tag === 'input' || tag === 'textarea') && el.type !== 'password' && el.value) line += ` value="${el.value.slice(0, 80)}"`;
        if (el.type === 'password') line += el.value ? ' (filled)' : ' (empty)';
        if (el.checked) line += ' checked';
        if (tag === 'a' && el.href) line += ` -> ${el.href.slice(0, 120)}`;
        out.push('  '.repeat(Math.min(depth, 6)) + line);
        if (tag !== 'a' && tag !== 'button') walk(el, depth + 1);
      } else if (/^h[1-6]$/.test(tag) && vis(el)) {
        out.push('  '.repeat(Math.min(depth, 6)) + `# ${el.innerText.replace(/\s+/g, ' ').trim().slice(0, 120)}`);
      } else if ((tag === 'p' || tag === 'li' || tag === 'label' || tag === 'td') && vis(el) && !el.querySelector('a,button,input,select,textarea')) {
        const t = el.innerText.replace(/\s+/g, ' ').trim(); if (t) out.push('  '.repeat(Math.min(depth, 6)) + t.slice(0, 200));
      } else walk(el, depth + 1);
    }
  };
  if (document.body) walk(document.body, 0);
  return { url: location.href, title: document.title, text: out.join('\n').slice(0, 12000), refs: n };
})()"""
AGENT_RECT = r"""((ref) => { const el = document.querySelector(`[data-sbref="${ref}"]`); if (!el) return null;
  el.scrollIntoView({ block: 'center', inline: 'center', behavior: 'instant' }); const r = el.getBoundingClientRect();
  return { x: r.left + r.width / 2, y: r.top + Math.min(r.height / 2, 20) }; })"""
# One run (action "run"): many steps in one call, found the way Playwright finds them (text, role and name, label,
# placeholder, css, or a snapshot ref), so the agent needs no snapshot first and gets back only what it asked for.
# AGENT_STEP(op, target, arg) runs in the page: find -> {x, y, what} | {error: not_found (similar controls) | covered (by
# what) | disabled}; read -> {texts}; select -> {picked}; check -> {ok}. Password values are never read.
AGENT_STEP = r"""((op, t, arg) => {
  const norm = (s) => String(s ?? '').replace(/\s+/g, ' ').trim(), low = (s) => norm(s).toLowerCase();
  const vis = (el) => { const r = el.getBoundingClientRect(); const s = getComputedStyle(el);
    return r.width > 0 && r.height > 0 && s.visibility !== 'hidden' && s.display !== 'none'; };
  const ACT = 'a[href],button,input:not([type=hidden]),select,textarea,summary,[role=button],[role=link],[role=checkbox],[role=radio],[role=tab],[role=menuitem],[role=option],[role=switch],[role=textbox],[role=combobox],[role=searchbox],[contenteditable=""],[contenteditable=true]';
  const FIELD = 'input:not([type=hidden]),select,textarea,[role=textbox],[role=combobox],[role=searchbox],[contenteditable=""],[contenteditable=true]';
  const roleOf = (el) => { const r = el.getAttribute('role'); if (r) return r; const tag = el.tagName.toLowerCase();
    if (tag === 'a') return 'link'; if (tag === 'button' || tag === 'summary') return 'button'; if (tag === 'select') return 'combobox';
    if (tag === 'textarea') return 'textbox'; if (/^h[1-6]$/.test(tag)) return 'heading';
    if (tag === 'input') return ({ checkbox: 'checkbox', radio: 'radio', submit: 'button', button: 'button', reset: 'button', image: 'button', search: 'searchbox' })[el.type] || 'textbox';
    return el.isContentEditable ? 'textbox' : tag; };
  const labelOf = (el) => norm(el.getAttribute('aria-label') || (el.getAttribute('aria-labelledby') || '').split(/\s+/).map((id) => document.getElementById(id)?.innerText || '').join(' ') ||
    el.labels?.[0]?.innerText || el.getAttribute('placeholder') || el.getAttribute('title') || '');
  const nameOf = (el) => (labelOf(el) || (el.tagName === 'SELECT' ? norm(el.selectedOptions[0]?.text) : norm(el.innerText)) || (['submit', 'button', 'reset'].includes(el.type) ? norm(el.value) : '') || norm(el.getAttribute('alt'))).slice(0, 80);
  const desc = (el) => `${roleOf(el)} "${nameOf(el)}"`;
  const all = (sel) => [...document.querySelectorAll(sel)];
  const want = norm(t.text ?? t.name ?? t.label ?? t.placeholder ?? '');
  const hits = (s) => t.exact ? low(s) === low(want) : low(s).includes(low(want));
  if (op === 'check' && t.url != null) return { ok: location.href.includes(t.url) };
  if (op === 'check' && t.gone != null) return { ok: !low(document.body?.innerText).includes(low(t.gone)) };
  if (op === 'check' && t.text != null && !t.role) return { ok: low(document.body?.innerText).includes(low(want)) };
  let found;
  if (t.ref != null) found = all(`[data-sbref="${Number(t.ref)}"]`);
  else if (t.css) { try { found = all(t.css); } catch (e) { return { error: 'bad_css', message: String(e.message || e) }; } }
  else if (t.role) found = all(ACT + ',h1,h2,h3,h4,h5,h6,[role]').filter((el) => roleOf(el) === t.role && (!want || hits(nameOf(el))));
  else if (t.label != null) found = all(FIELD).filter((el) => hits(labelOf(el)));
  else if (t.placeholder != null) found = all('[placeholder]').filter((el) => hits(el.getAttribute('placeholder')));
  else if (t.text != null) {
    const own = all(ACT).filter((el) => vis(el) && hits(nameOf(el)));   // a control first, then the smallest element with the text
    found = own.length ? own : all('body *').filter((el) => el.childElementCount < 50 && low(el.textContent).includes(low(want)) &&
      hits(el.innerText) && ![...el.children].some((c) => hits(c.innerText)));
  } else return { error: 'bad_target', message: 'a target is a ref, text, role (+name), label, placeholder or css' };
  found = found.filter(vis);
  if (want) found.sort((a, b) => (low(nameOf(b)) === low(want)) - (low(nameOf(a)) === low(want)));   // exact names first
  if (op === 'check') return { ok: !!found[Number.isInteger(t.nth) ? t.nth : 0] };
  const grams = (s) => { const g = new Set(); for (let i = 0; i < s.length - 1; i++) g.add(s.slice(i, i + 2)); return g; };
  const similar = () => { const g = grams(low(want));
    return all(ACT).filter(vis).map((el) => { let n = 0; for (const x of grams(low(nameOf(el)))) if (g.has(x)) n++; return [g.size ? n / g.size : 1, el]; })
      .filter(([n]) => n >= 0.3).sort((a, b) => b[0] - a[0]).slice(0, 5).map(([, el]) => desc(el)); };
  const el = found[Number.isInteger(t.nth) ? t.nth : 0];
  if (!el) return { error: 'not_found', count: found.length, similar: similar() };
  const value = (e) => e.type === 'password' ? '' : ['INPUT', 'TEXTAREA', 'SELECT'].includes(e.tagName) ? norm(e.value) : norm(e.innerText).slice(0, 2000);
  if (op === 'read') return { texts: (arg ? found.slice(0, 50) : [el]).map(value) };
  if (el.disabled || el.getAttribute('aria-disabled') === 'true') return { error: 'disabled', what: desc(el) };
  if (op === 'select') {
    if (el.tagName !== 'SELECT') return { error: 'not_select', what: desc(el) };
    const o = [...el.options].find((o) => low(o.text) === low(arg) || o.value === arg) || [...el.options].find((o) => low(o.text).includes(low(arg)));
    if (!o) return { error: 'no_option', what: desc(el), similar: [...el.options].slice(0, 10).map((o) => norm(o.text)) };
    Object.getOwnPropertyDescriptor(HTMLSelectElement.prototype, 'value').set.call(el, o.value);   // so React sees it
    el.dispatchEvent(new Event('input', { bubbles: true })); el.dispatchEvent(new Event('change', { bubbles: true }));
    return { what: desc(el), picked: norm(o.text), count: found.length };
  }
  el.scrollIntoView({ block: 'center', inline: 'center', behavior: 'instant' });
  const r = el.getBoundingClientRect(), x = r.left + r.width / 2, y = r.top + Math.min(r.height / 2, 20);
  let hit = document.elementFromPoint(x, y);
  while (hit && hit.shadowRoot) { const i = hit.shadowRoot.elementFromPoint(x, y); if (!i || i === hit) break; hit = i; }
  if (hit && hit !== el && !el.contains(hit) && !hit.contains(el) && ![...(el.labels || [])].some((l) => l.contains(hit)))
    return { error: 'covered', what: desc(el), by: desc(hit).slice(0, 120) + (hit.id ? ` #${hit.id}` : '') };
  return { x, y, what: desc(el), count: found.length };
})"""


def person_active():
    live = live_current.get('session')
    t = time.time()
    if agent_pause['until'] > t:
        return 'paused'
    if live and live.alive and t - live.person_at < AGENT_QUIET:
        return 'active'
    return None


RUN_OPS = ('goto', 'click', 'fill', 'select', 'press', 'scroll', 'back', 'expect', 'read')
RUN_ACTS = ('goto', 'click', 'fill', 'select', 'press', 'scroll', 'back')   # the ones that change the page
RUN_MAX_STEPS = 30
RUN_BUDGET = 12.0   # seconds of steps; every blocking call is cut to what is left, and the page at the end gets 3 more,
# all inside the 20 s the relay client waits for this bridge (RelayClient.request)
RUN_READ_MAX = 8000


def run_target(t):
    """A step's target: a snapshot ref (number), text (string), or {text|role,name|label|placeholder|css|ref, exact, nth}."""
    if isinstance(t, bool):
        return None
    if isinstance(t, int):
        return {'ref': t}
    if isinstance(t, str) and t.strip():
        return {'text': t}
    if isinstance(t, dict):
        out = {k: t[k] for k in ('ref', 'text', 'role', 'name', 'label', 'placeholder', 'css', 'exact', 'nth', 'url', 'gone') if k in t}
        return out or None
    return None


def agent_run(cdp, s, click, msg):
    """Steps in order, stopping at the first that fails. Only what was asked comes back: each step's outcome, what read
    found, and the page (a snapshot only when it failed or snapshot: true). A failed step says whether it may already have
    changed the page (safe_to_retry false), so the agent never repeats an order or a post blindly."""
    steps = msg.get('steps')
    if not isinstance(steps, list) or not steps or len(steps) > RUN_MAX_STEPS:
        return {'run': {'ok': False, 'done': [], 'failed': {'step': 0, 'error': f'steps must be a list of 1 to {RUN_MAX_STEPS} steps', 'safe_to_retry': True}}}
    start, done, read_left = time.time(), [], RUN_READ_MAX
    left = lambda: RUN_BUDGET - (time.time() - start)
    soon = lambda cap: max(1.0, min(cap, left() + 1))   # a blocking call never runs far past the budget
    ev = lambda expr, cap=15: cdp.call('Runtime.evaluate', {'expression': expr, 'returnByValue': True, 'awaitPromise': True}, s, timeout=soon(cap)).get('result', {}).get('value')
    step_js = lambda op, t, arg=None: ev(f'({AGENT_STEP})({json.dumps(op)}, {json.dumps(t)}, {json.dumps(arg)})')

    def still_ours():
        busy = person_active()   # again right before input: the person may have taken over while we waited
        if busy:
            fail('the person is using this browser' if busy == 'active' else 'the person paused the assistant', code='person_active')
        return not busy

    def find(op, t, arg=None, wait=3.0):
        # Like Playwright, wait a moment for the target to show up, be uncovered and enabled.
        until = time.time() + min(wait, max(0.0, left()))
        while True:
            try:
                r = step_js(op, t, arg) or {'error': 'not_found', 'similar': []}
            except (RuntimeError, TimeoutError):
                r = {'error': 'not_found', 'similar': []}   # the page was navigating
            if 'error' not in r or r['error'] in ('bad_css', 'bad_target', 'not_select', 'no_option') or time.time() >= until:
                return r
            time.sleep(0.25)

    def settle(ms=400):
        time.sleep(ms / 1000)
        for _ in range(int(min(10.0, max(0.0, left())) / 0.25)):
            try:
                if ev('document.readyState') != 'loading':
                    return
            except (RuntimeError, TimeoutError):
                pass
            time.sleep(0.25)

    result = {'ok': True, 'done': done}
    cur = {'i': 0, 'op': None, 'acted': False}

    def fail(error, **extra):
        result.update(ok=False, failed={'step': cur['i'], 'op': cur['op'], 'error': error, 'safe_to_retry': not cur['acted'], **extra})
    for i, step in enumerate(steps, 1):
        op = next((k for k in RUN_OPS if k in step), None) if isinstance(step, dict) else None
        cur.update(i=i, op=op, acted=False)
        if not op:
            fail('each step needs one of ' + ', '.join(RUN_OPS))
            break
        if left() <= 0:
            fail(f'out of time ({int(RUN_BUDGET)} s for one run): run the rest in another call')
            break
        if op in RUN_ACTS:
            busy = person_active()
            if busy:
                fail('the person is using this browser' if busy == 'active' else 'the person paused the assistant', code='person_active')
                break
        arg = step[op]
        try:
            if op == 'goto':
                url = search_or_url(arg if isinstance(arg, str) else '')
                if not url:
                    fail('goto needs an http(s) url or words to search')
                    break
                cur['acted'] = True
                cdp.call('Page.navigate', {'url': url}, s, timeout=soon(20))
                settle()
                done.append({'step': i, 'op': op, 'url': url})
            elif op in ('click', 'fill', 'select', 'read'):
                t = run_target(arg)
                if not t:
                    fail(f'{op} needs a target: a ref number, text, or {{role, name}} / {{label}} / {{placeholder}} / {{css}}')
                    break
                if op == 'fill' and (not isinstance(step.get('text'), str) or len(step['text']) > 10000):
                    fail('fill needs text')
                    break
                if op == 'read':
                    r = find('read', t, bool(step.get('all')), wait=1.0)
                elif op == 'select':
                    if not isinstance(step.get('option'), str):
                        fail('select needs option: the text of the choice')
                        break
                r = find('find', t) if op != 'read' else r
                if 'error' in r:
                    fail(r['error'], **{k: v for k, v in r.items() if k != 'error'})
                    break
                if op != 'read' and not still_ours():
                    break
                if op == 'select':
                    # One evaluation that sets the choice, never repeated: from here it may have acted (a save, a submit).
                    cur['acted'] = True
                    r = step_js('select', t, step['option']) or {'error': 'the page did not answer'}
                    if r.get('error') in ('not_select', 'no_option', 'not_found', 'disabled'):
                        cur['acted'] = False
                    if 'error' in r:
                        fail(r['error'], **{k: v for k, v in r.items() if k != 'error'})
                        break
                if op == 'read':
                    texts = []
                    for x_ in r.get('texts', []):
                        x_ = x_[:read_left]
                        read_left -= len(x_)
                        texts.append(x_)
                    done.append({'step': i, 'op': op, 'texts': texts})
                    continue
                if op == 'select':
                    done.append({'step': i, 'op': op, 'what': r.get('what'), 'picked': r.get('picked')})
                    settle(200)
                    continue
                cur['acted'] = True
                click(r)
                if op == 'fill':
                    text = step['text']
                    cdp.call('Input.dispatchKeyEvent', {'type': 'rawKeyDown', 'key': 'a', 'code': 'KeyA', 'windowsVirtualKeyCode': 65, 'modifiers': 2, 'commands': ['selectAll']}, s)
                    cdp.call('Input.dispatchKeyEvent', {'type': 'keyUp', 'key': 'a', 'code': 'KeyA', 'windowsVirtualKeyCode': 65, 'modifiers': 2}, s)
                    if text:
                        cdp.call('Input.insertText', {'text': text}, s)
                    else:
                        cdp.call('Input.dispatchKeyEvent', {'type': 'rawKeyDown', 'key': 'Backspace', 'code': 'Backspace', 'windowsVirtualKeyCode': 8}, s)
                        cdp.call('Input.dispatchKeyEvent', {'type': 'keyUp', 'key': 'Backspace', 'code': 'Backspace', 'windowsVirtualKeyCode': 8}, s)
                    if step.get('submit'):
                        cdp.call('Input.dispatchKeyEvent', {'type': 'keyDown', 'key': 'Enter', 'code': 'Enter', 'windowsVirtualKeyCode': 13, 'text': '\r'}, s)
                        cdp.call('Input.dispatchKeyEvent', {'type': 'keyUp', 'key': 'Enter', 'code': 'Enter', 'windowsVirtualKeyCode': 13}, s)
                done.append({'step': i, 'op': op, 'what': r.get('what'), **({'matches': r['count']} if r.get('count', 1) > 1 else {})})
                settle(600 if op == 'click' or step.get('submit') else 150)
            elif op == 'press':
                if arg not in CDP_KEYS:
                    fail('press needs one of ' + ', '.join(sorted(CDP_KEYS)))
                    break
                key, code, vk, text = CDP_KEYS[arg]
                cur['acted'] = True
                cdp.call('Input.dispatchKeyEvent', {'type': 'keyDown' if text else 'rawKeyDown', 'key': key, 'code': code, 'windowsVirtualKeyCode': vk, **({'text': text} if text else {})}, s)
                cdp.call('Input.dispatchKeyEvent', {'type': 'keyUp', 'key': key, 'code': code, 'windowsVirtualKeyCode': vk}, s)
                done.append({'step': i, 'op': op, 'key': arg})
                settle()
            elif op == 'scroll':
                dy = max(-5000, min(5000, int(arg))) if isinstance(arg, (int, float)) and not isinstance(arg, bool) else 600
                m = ev('({w: innerWidth, h: innerHeight})') or {'w': 400, 'h': 600}
                cur['acted'] = True
                cdp.call('Input.dispatchMouseEvent', {'type': 'mouseWheel', 'x': m['w'] / 2, 'y': m['h'] / 2, 'deltaX': 0, 'deltaY': dy}, s)
                done.append({'step': i, 'op': op, 'dy': dy})
                time.sleep(0.3)
            elif op == 'back':
                hist = cdp.call('Page.getNavigationHistory', None, s)
                j = hist.get('currentIndex', 0) - 1
                if j < 0:
                    fail('there is no page to go back to')
                    break
                cur['acted'] = True
                cdp.call('Page.navigateToHistoryEntry', {'entryId': hist['entries'][j]['id']}, s)
                settle()
                done.append({'step': i, 'op': op})
            elif op == 'expect':
                t = run_target(arg)
                if not t:
                    fail('expect needs text, {url}, {gone} or a target')
                    break
                wait = step.get('timeout_ms') if isinstance(step.get('timeout_ms'), (int, float)) else 5000
                until = time.time() + min(max(0, wait), 15000) / 1000
                while True:
                    try:
                        ok = (step_js('check', t) or {}).get('ok')
                    except (RuntimeError, TimeoutError):
                        ok = False
                    if ok or time.time() >= until or left() <= 0:
                        break
                    time.sleep(0.25)
                if not ok:
                    fail('expected ' + json.dumps(arg, ensure_ascii=False) + ' did not show up')
                    break
                done.append({'step': i, 'op': op, 'ok': True})
        except (RuntimeError, TimeoutError, ConnectionError, OSError, ValueError, TypeError) as e:
            fail(f'{type(e).__name__}: {e}'[:300])
            break
    end = lambda expr: cdp.call('Runtime.evaluate', {'expression': expr, 'returnByValue': True, 'awaitPromise': True}, s, timeout=3).get('result', {}).get('value')
    try:
        page = end('({url: location.href, title: document.title})') or {}
    except (RuntimeError, TimeoutError):
        page = {}
    out = {'run': result, 'url': page.get('url'), 'title': page.get('title')}
    if not result['ok'] or msg.get('snapshot') is True:
        try:
            snap = end(AGENT_SNAPSHOT)
            if snap:
                out.update(snap)
        except (RuntimeError, TimeoutError):
            out['text'] = '(the page is still loading)'
    return out


def agent_do(msg):
    action = msg.get('action')
    cdp = CDPConnection(lambda *a: None)
    try:
        pages = [t for t in cdp.call('Target.getTargets').get('targetInfos', [])
                 if t.get('type') == 'page' and not t.get('url', '').startswith(('devtools://', 'chrome-extension://'))]
        if action == 'tabs':
            front = front_page()
            return 200, {'tabs': [{'id': p['targetId'], 'title': p.get('title', '')[:200], 'url': p.get('url', '')[:2048],
                                   'front': bool(front and front.get('id') == p['targetId'])} for p in pages[:20]]}
        if action in ('click', 'type', 'key', 'scroll', 'navigate', 'back', 'new_tab', 'run'):
            busy = person_active()
            if busy:
                return 409, {'error': 'the person is using this browser' if busy == 'active' else 'the person paused the assistant',
                             'code': 'person_active', **({'retry_after': int(AGENT_QUIET)} if busy == 'active' else {})}
        if action == 'new_tab':
            url = search_or_url(msg.get('url') or '') or 'about:blank'
            tid = cdp.call('Target.createTarget', {'url': url, 'background': True})['targetId']
            time.sleep(2)
            pages = [{'targetId': tid}]
            msg = {**msg, 'tab': tid, 'action': 'snapshot'}
            action = 'snapshot'
        tid = msg.get('tab') if isinstance(msg.get('tab'), str) else None
        front = front_page()
        target = next((p['targetId'] for p in pages if p['targetId'] == tid), None) if tid else (front['id'] if front else (pages[0]['targetId'] if pages else None))
        if not target:
            return 404, {'error': 'no such tab', 'code': 'not_found'}
        s = cdp.call('Target.attachToTarget', {'targetId': target, 'flatten': True})['sessionId']
        ev = lambda expr: cdp.call('Runtime.evaluate', {'expression': expr, 'returnByValue': True, 'awaitPromise': True}, s, timeout=15).get('result', {}).get('value')

        def point(ref):
            if not isinstance(ref, int) or ref < 1:
                raise ValueError('ref must be a number from the snapshot')
            p = ev(f'({AGENT_RECT})({ref})')
            if not p:
                raise LookupError(f'ref {ref} is gone; take a new snapshot')
            return p

        def click(p):
            for kind in ('mouseMoved', 'mousePressed', 'mouseReleased'):
                cdp.call('Input.dispatchMouseEvent', {'type': kind, 'x': p['x'], 'y': p['y'], 'button': 'left' if kind != 'mouseMoved' else 'none',
                                                      'clickCount': 1 if kind != 'mouseMoved' else 0}, s)
                time.sleep(0.03)
        if action == 'run':
            cdp.call('Page.bringToFront', None, s)
            return 200, {'tab': target, **agent_run(cdp, s, click, msg)}
        if action != 'snapshot':
            # Input reaches only a tab in front (Chrome holds it otherwise); the phone brings its own back on a touch.
            cdp.call('Page.bringToFront', None, s)
        try:
            if action == 'click':
                click(point(msg.get('ref')))
            elif action == 'type':
                text = msg.get('text')
                if not isinstance(text, str) or len(text) > 10000:
                    raise ValueError('text is required')
                if msg.get('ref') is not None:
                    click(point(msg.get('ref')))
                    if msg.get('clear'):
                        cdp.call('Input.dispatchKeyEvent', {'type': 'rawKeyDown', 'key': 'a', 'code': 'KeyA', 'windowsVirtualKeyCode': 65, 'modifiers': 2, 'commands': ['selectAll']}, s)
                        cdp.call('Input.dispatchKeyEvent', {'type': 'keyUp', 'key': 'a', 'code': 'KeyA', 'windowsVirtualKeyCode': 65, 'modifiers': 2}, s)
                cdp.call('Input.insertText', {'text': text}, s)
                if msg.get('submit'):
                    cdp.call('Input.dispatchKeyEvent', {'type': 'keyDown', 'key': 'Enter', 'code': 'Enter', 'windowsVirtualKeyCode': 13, 'text': '\r'}, s)
                    cdp.call('Input.dispatchKeyEvent', {'type': 'keyUp', 'key': 'Enter', 'code': 'Enter', 'windowsVirtualKeyCode': 13}, s)
            elif action == 'key':
                name = msg.get('key')
                if name not in CDP_KEYS:
                    raise ValueError('key must be one of ' + ', '.join(sorted(CDP_KEYS)))
                key, code, vk, text = CDP_KEYS[name]
                down = {'type': 'keyDown' if text else 'rawKeyDown', 'key': key, 'code': code, 'windowsVirtualKeyCode': vk, **({'text': text} if text else {})}
                cdp.call('Input.dispatchKeyEvent', down, s)
                cdp.call('Input.dispatchKeyEvent', {'type': 'keyUp', 'key': key, 'code': code, 'windowsVirtualKeyCode': vk}, s)
            elif action == 'scroll':
                dy = max(-5000, min(5000, int(msg.get('dy') or 600)))
                m = ev('({w: innerWidth, h: innerHeight})') or {'w': 400, 'h': 600}
                cdp.call('Input.dispatchMouseEvent', {'type': 'mouseWheel', 'x': m['w'] / 2, 'y': m['h'] / 2, 'deltaX': 0, 'deltaY': dy}, s)
            elif action == 'navigate':
                url = search_or_url(msg.get('url') or '')
                if not url:
                    raise ValueError('url must be http(s) or words to search')
                cdp.call('Page.navigate', {'url': url}, s, timeout=20)
            elif action == 'back':
                hist = cdp.call('Page.getNavigationHistory', None, s)
                i = hist.get('currentIndex', 0) - 1
                if i >= 0:
                    cdp.call('Page.navigateToHistoryEntry', {'entryId': hist['entries'][i]['id']}, s)
            elif action != 'snapshot':
                return 400, {'error': 'unknown action', 'code': 'bad_request'}
        except (ValueError, LookupError) as e:
            return 400, {'error': str(e), 'code': 'bad_request'}
        if action != 'snapshot':
            time.sleep(float(msg.get('settle_ms') or 800) / 1000 if isinstance(msg.get('settle_ms'), (int, float)) and 0 <= msg['settle_ms'] <= 5000 else 0.8)
        for _ in range(3):
            try:
                snap = ev(AGENT_SNAPSHOT)
                if snap:
                    return 200, {'tab': target, **snap}
            except (RuntimeError, TimeoutError):
                pass
            time.sleep(0.7)   # the page was navigating
        return 200, {'tab': target, 'url': None, 'title': None, 'text': '(the page is still loading)', 'refs': 0}
    finally:
        cdp.close()


# ---------- Kumomado relay ----------
# With KUMOMADO_RELAY set (the service's https origin) and KUMOMADO_NAME (this machine's name), the bridge dials out
# and holds one WebSocket to the relay, so the app reaches this browser with the person's Chekusu sign-in instead of
# over the tailnet. The relay passes HTTP requests and WebSockets under /takeover/ in JSON frames (kumomado
# worker/src/relay.ts). The fleet key lives in STATE/kumomado-key (cloud-browser keeps it with the profile in R2);
# without one the bridge enrolls and waits for the person to approve its code in the app.
import ssl, tempfile
from urllib.request import Request as _Request
RELAY = os.environ.get('KUMOMADO_RELAY', '').rstrip('/')
RELAY_NAME = os.environ.get('KUMOMADO_NAME', '')
# What the person sees it called (the agent's task, any language); the machine name when the agent gave none.
RELAY_AGENT = os.environ.get('KUMOMADO_AGENT', '')   # claude, codex, …: the app draws its icon
RELAY_TITLE = ' '.join(os.environ.get('KUMOMADO_TITLE', '').split())[:80] or RELAY_NAME
# Cloudflare's browser integrity check answers 403 to Python's default user agent (and to none at all).
RELAY_UA = 'cloud-browser-bridge/1 (+https://kumomado.com)'
RELAY_KEY_FILE = os.path.join(STATE, 'kumomado-key')
RELAY_ENROLL_FILE = os.path.join(STATE, 'kumomado-enroll')   # the code the person approves, for `cloud-browser link`
RELAY_KEY_R2 = os.environ.get('KUMOMADO_KEY_R2', '')   # <account>/r2/buckets/<bucket>/objects/<profile>/kumomado-key
LOCAL = ('127.0.0.2', 6083)
VNC_LOCAL = ('127.0.0.2', 6081)


def _ssl_context():
    ctx = ssl.create_default_context()
    for ca in (os.environ.get('SSL_CERT_FILE'), '/root/.ccr/ca-bundle.crt'):
        if ca and os.path.exists(ca):
            try: ctx.load_verify_locations(ca)
            except Exception: pass
    return ctx


def _no_proxy(host):
    for item in (os.environ.get('no_proxy') or os.environ.get('NO_PROXY') or '').split(','):
        item = item.strip().lstrip('*').lstrip('.')
        if item and (host == item or host.endswith('.' + item)):
            return True
    return False


def relay_post(path, body):
    req = _Request(RELAY + path, data=json.dumps(body).encode(), headers={'content-type': 'application/json', 'user-agent': RELAY_UA}, method='POST')
    try:
        with urlopen(req, timeout=20, context=_ssl_context()) as r:
            return r.status, json.loads(r.read() or b'{}')
    except Exception as e:
        code = getattr(e, 'code', None)
        if code:
            try: return code, json.loads(e.read() or b'{}')
            except Exception: return code, {}
        raise


SEAL_NAME = 'cloud-browser'   # the grant's seal key (cloud-keys seal): the fleet key is kept in R2 only encrypted


def _grant_s3_raw(method, key, data=None):
    # The body goes through a file: cloud-keys s3 hands curl its credentials on stdin (curl -K -), so stdin is taken.
    args = ['cloud-keys', 's3', method, key, '-f']
    if data is None:
        out = subprocess.run(args, capture_output=True, timeout=60)
        return out.stdout if out.returncode == 0 else None
    fd, path = tempfile.mkstemp(prefix='cloud-browser-')
    try:
        with os.fdopen(fd, 'wb') as f:
            f.write(data)
        out = subprocess.run(args + ['--data-binary', '@' + path], capture_output=True, timeout=60)
        return out.stdout if out.returncode == 0 else None
    finally:
        os.unlink(path)


def _grant_s3(data=None):
    """The fleet key through this environment's grant (cloud-keys s3: the grant's credentials for this bucket only), sealed
    with the grant's seal key, so whoever reads the bucket without a grant learns nothing. An unencrypted copy from
    before 2026-12-04 is read once, written back sealed and deleted. None when there is no such grant or seal key."""
    if not shutil.which('cloud-keys') or '/r2/buckets/' not in RELAY_KEY_R2:
        return None
    bucket, _, rest = RELAY_KEY_R2.split('/r2/buckets/', 1)[1].partition('/objects/')
    plain, sealed = bucket + '/' + rest, bucket + '/' + rest + '.sealed'
    try:
        if subprocess.run(['cloud-keys', 'seal', SEAL_NAME, '--check'], capture_output=True, timeout=150).returncode != 0:
            return None
        if data:
            box = subprocess.run(['cloud-keys', 'seal', SEAL_NAME], input=data, capture_output=True, timeout=60)
            if box.returncode != 0 or _grant_s3_raw('PUT', sealed, box.stdout) is None:
                return None
            _grant_s3_raw('DELETE', plain)
            return 'ok'
        box = _grant_s3_raw('GET', sealed)
        if box is not None:
            out = subprocess.run(['cloud-keys', 'unseal', SEAL_NAME], input=box, capture_output=True, timeout=60)
            return out.stdout.decode().strip() if out.returncode == 0 else None
        old = _grant_s3_raw('GET', plain)
        if old is None:
            return None
        _grant_s3(old.strip())   # write it back sealed (and delete the plain copy)
        return old.decode().strip()
    except Exception:
        return None


def relay_key_r2(data=None):
    """The fleet key kept next to the browser profile in R2 (read, or written when data is given), so the person approves
    once and later containers connect by themselves. Only through the grant, sealed: without a grant and its seal key the
    key is kept in this container alone (never written to R2 in plaintext)."""
    if not RELAY_KEY_R2 or not RELAY_KEY_R2[0].isalnum():
        return None
    return _grant_s3(data)


def relay_save_key(key):
    fd = os.open(RELAY_KEY_FILE, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
    with os.fdopen(fd, 'w') as f:
        f.write(key)


def relay_enroll():
    """Ask for a fleet key and wait for the person to approve the code in the app. The key, or None when it expired."""
    status, r = relay_post('/relay/enroll', {'label': RELAY_NAME})
    if status != 200:
        raise ConnectionError(f'enroll {status}')
    with open(RELAY_ENROLL_FILE, 'w') as f:
        f.write(r['user_code'])
    sys.stderr.write(f"bridge: relay: approve {r['user_code']} in Kumomado ({r['approve']})\n")
    deadline = time.time() + float(r.get('expires_in', 600))
    while time.time() < deadline:
        time.sleep(max(2, int(r.get('interval', 5))))
        status, p = relay_post('/relay/enroll/poll', {'code': r['code']})
        if status == 200 and p.get('key'):
            relay_save_key(p['key'])
            relay_key_r2(p['key'].encode())
            try: os.remove(RELAY_ENROLL_FILE)
            except OSError: pass
            sys.stderr.write('bridge: relay: approved\n')
            return p['key']
        if status == 410:
            break
    try: os.remove(RELAY_ENROLL_FILE)
    except OSError: pass
    return None


def ws_connect(url, headers=None, timeout=20):
    """A client websocket to url (ws/wss), through the HTTPS proxy when there is one. Returns (socket, leftover bytes)."""
    u = urlparse(url)
    tls = u.scheme in ('https', 'wss')
    port = u.port or (443 if tls else 80)
    proxy = (os.environ.get('https_proxy') or os.environ.get('HTTPS_PROXY')) if tls and not _no_proxy(u.hostname) else None
    if proxy:
        p = urlparse(proxy)
        sock = socket.create_connection((p.hostname, p.port or 80), timeout)
        auth = ''
        if p.username:
            from urllib.parse import unquote
            auth = 'Proxy-Authorization: Basic ' + base64.b64encode(f'{unquote(p.username)}:{unquote(p.password or "")}'.encode()).decode() + '\r\n'
        sock.sendall(f'CONNECT {u.hostname}:{port} HTTP/1.1\r\nHost: {u.hostname}:{port}\r\n{auth}\r\n'.encode())
        head = b''
        while b'\r\n\r\n' not in head:
            chunk = sock.recv(4096)
            if not chunk:
                raise ConnectionError('proxy closed')
            head += chunk
        if b' 200' not in head.split(b'\r\n', 1)[0]:
            raise ConnectionError('proxy refused: ' + head.split(b'\r\n', 1)[0].decode('latin-1'))
    else:
        sock = socket.create_connection((u.hostname, port), timeout)
    if tls:
        sock = _ssl_context().wrap_socket(sock, server_hostname=u.hostname)
    key = base64.b64encode(os.urandom(16)).decode()
    path = (u.path or '/') + (('?' + u.query) if u.query else '')
    extra = ''.join(f'{k}: {v}\r\n' for k, v in (headers or {}).items())
    sock.sendall(f'GET {path} HTTP/1.1\r\nHost: {u.netloc}\r\nUpgrade: websocket\r\nConnection: Upgrade\r\n'
                 f'User-Agent: {RELAY_UA}\r\nSec-WebSocket-Key: {key}\r\nSec-WebSocket-Version: 13\r\n{extra}\r\n'.encode())
    head = b''
    while b'\r\n\r\n' not in head:
        chunk = sock.recv(4096)
        if not chunk:
            raise ConnectionError('handshake closed')
        head += chunk
    status = head.split(b'\r\n', 1)[0]
    if b' 101' not in status:
        sock.close()
        raise ConnectionError('handshake: ' + status.decode('latin-1'))
    sock.settimeout(None)
    return sock, head.split(b'\r\n\r\n', 1)[1]


class RelayClient:
    """The bridge's side of the relay: one WebSocket out, channels in."""

    def __init__(self, key):
        self.key = key
        self.sock = None
        self.wlock = threading.Lock()
        self.channels = {}   # c -> local websocket
        self.asks = {}       # passkey request id -> queue of the relay's answers

    def send(self, obj):
        data = ws_frame(json.dumps(obj, separators=(',', ':')).encode(), mask=True)
        with self.wlock:
            self.sock.sendall(data)

    def run(self):
        from urllib.parse import quote
        url = RELAY.replace('https://', 'wss://').replace('http://', 'ws://') + '/relay/connect?name=' + quote(RELAY_NAME) + '&title=' + quote(RELAY_TITLE) + ('&agent=' + quote(RELAY_AGENT) if RELAY_AGENT else '')
        self.sock, buf = ws_connect(url, {'Authorization': 'Bearer ' + self.key})
        sys.stderr.write('bridge: relay: connected\n')
        self.send({'t': 'hello', 'title': RELAY_TITLE})
        EGRESS.relay = self
        WHERE.key = self.key
        WHERE.soon()
        if not EGRESS.token:
            EGRESS.ask_token()
        alive = {'on': True}

        def pinger():
            while alive['on']:
                time.sleep(25)
                try: self.send({'t': 'ping'})
                except Exception: break
        threading.Thread(target=pinger, daemon=True).start()
        try:
            while True:
                op, payload, buf = ws_read(self.sock, buf)
                if op == 8:
                    break
                if op == 9:
                    with self.wlock: self.sock.sendall(ws_frame(payload, 10, mask=True))
                    continue
                if op != 1:
                    continue
                try:
                    m = json.loads(payload)
                except ValueError:
                    continue
                t, c = m.get('t'), m.get('c')
                if t == 'req':
                    threading.Thread(target=self.request, args=(m,), daemon=True).start()
                elif t == 'open':
                    threading.Thread(target=self.open, args=(m,), daemon=True).start()
                elif t == 'msg':
                    local = self.channels.get(c)
                    if local:
                        try:
                            if 'data' in m:
                                local.sendall(ws_frame(str(m['data']).encode(), 1, mask=True))
                            else:
                                local.sendall(ws_frame(base64.b64decode(m.get('b64', '')), 2, mask=True))
                        except OSError:
                            self.drop(c)
                elif t == 'close':
                    self.drop(c, tell=False)
                elif t == 'egress':
                    EGRESS.set_token(m)
                elif t == 'passkey':
                    waiting = self.asks.get(m.get('id'))
                    if waiting: waiting.put(m)
        finally:
            alive['on'] = False
            if EGRESS.relay is self:
                EGRESS.relay = None
            for waiting in list(self.asks.values()):
                waiting.put({'ok': False})
            for c in list(self.channels):
                self.drop(c, tell=False)
            try: self.sock.close()
            except OSError: pass

    def drop(self, c, tell=True):
        local = self.channels.pop(c, None)
        if local:
            try: local.close()
            except OSError: pass
            if tell:
                try: self.send({'t': 'close', 'c': c})
                except Exception: pass

    def passkey(self, origin, ask, gone):
        """Asks the person's iPhone for a passkey through the relay: {'ok': True, 'credential'} | {'ok': False, 'error'?}, or
        None when the page gave up (gone()) or nobody answered. An older relay says nothing at all: 10 s, then None."""
        pid, waiting = secrets.token_urlsafe(12), queue.Queue()
        self.asks[pid] = waiting
        try:
            self.send({'t': 'passkey', 'id': pid, 'origin': origin, 'ask': ask})
            deadline = time.time() + 10
            while time.time() < deadline and not gone():
                try: m = waiting.get(timeout=0.5)
                except queue.Empty: continue
                if m.get('pending'):
                    deadline = time.time() + PASSKEY_WAIT
                    continue
                return {k: m[k] for k in ('ok', 'credential', 'error', 'message') if k in m}
            self.send({'t': 'passkey-cancel', 'id': pid})
            return None
        finally:
            self.asks.pop(pid, None)

    @staticmethod
    def allowed(path):
        return isinstance(path, str) and path.startswith('/takeover') and '..' not in path and len(path) < 4096

    def request(self, m):
        import http.client
        c = m.get('c')
        try:
            if not self.allowed(m.get('path')):
                raise PermissionError('path')
            body = base64.b64decode(m['body']) if m.get('body') else None
            headers = {k: v for k, v in (m.get('headers') or {}).items() if k in ('content-type', 'accept', 'accept-language', 'range', 'if-none-match')}
            conn = http.client.HTTPConnection(*LOCAL, timeout=20)
            conn.request(m.get('method', 'GET'), m['path'], body=body, headers=headers)
            r = conn.getresponse()
            data = r.read()
            out = {k.lower(): v for k, v in r.getheaders() if k.lower() in ('content-type', 'cache-control', 'etag', 'last-modified')}
            self.send({'t': 'res', 'c': c, 'status': r.status, 'headers': out, 'body': base64.b64encode(data).decode()})
            conn.close()
        except PermissionError:
            self.send({'t': 'res', 'c': c, 'status': 404, 'headers': {'content-type': 'application/json'}, 'body': base64.b64encode(b'{"error":"not found"}').decode()})
        except Exception as e:
            sys.stderr.write(f'bridge: relay req: {e!r}\n')
            try: self.send({'t': 'res', 'c': c, 'status': 502, 'headers': {}, 'body': ''})
            except Exception: pass

    def open(self, m):
        c, path = m.get('c'), m.get('path')
        try:
            if not self.allowed(path):
                raise PermissionError('path')
            # The remote screen's websocket goes straight to websockify, as vnc-gate does; everything else to the bridge.
            if path.split('?')[0].endswith('/vnc/websockify'):
                host, port, target = VNC_LOCAL[0], VNC_LOCAL[1], '/websockify'
            else:
                host, port, target = LOCAL[0], LOCAL[1], path
            headers = {'Sec-WebSocket-Protocol': m['protocol']} if m.get('protocol') else {}
            local, buf = ws_connect(f'ws://{host}:{port}{target}', headers)
            self.channels[c] = local
            self.send({'t': 'opened', 'c': c})
            while True:
                op, payload, buf = ws_read(local, buf)
                if op == 8:
                    break
                if op == 9:
                    local.sendall(ws_frame(payload, 10, mask=True)); continue
                if op == 1:
                    self.send({'t': 'msg', 'c': c, 'data': payload.decode('utf-8', 'replace')})
                elif op == 2:
                    self.send({'t': 'msg', 'c': c, 'b64': base64.b64encode(payload).decode()})
        except Exception as e:
            if not isinstance(e, (ConnectionError, OSError)):
                sys.stderr.write(f'bridge: relay open: {e!r}\n')
        self.drop(c)


def relay_main():
    if not RELAY or not re.match(r'^[a-z0-9][a-z0-9-]{0,62}$', RELAY_NAME):
        return
    delay = 2
    while True:
        try:
            key = open(RELAY_KEY_FILE).read().strip() if os.path.exists(RELAY_KEY_FILE) else ''
            if not key:
                key = relay_key_r2() or ''
                if key.startswith('kfk_'):
                    relay_save_key(key)
                else:
                    key = ''
            if not key:
                key = relay_enroll()
                if not key:
                    time.sleep(30); continue
            started = time.time()
            RelayClient(key).run()
            if time.time() - started > 60:
                delay = 2
        except ConnectionError as e:
            if '401' in str(e) and os.path.exists(RELAY_KEY_FILE):
                os.remove(RELAY_KEY_FILE)   # the key was removed in the app: enroll again
                relay_key_r2(b'revoked')
                sys.stderr.write('bridge: relay: key refused, enrolling again\n')
            else:
                sys.stderr.write(f'bridge: relay: {e}\n')
        except Exception as e:
            sys.stderr.write(f'bridge: relay: {e!r}\n')
        time.sleep(delay)
        delay = min(delay * 2, 60)


# ---------- "Use my network" (Sandbank user-network egress) ----------
# Chrome's only proxy is this bridge: http://127.0.0.1:6090 (cloud-browser starts Chrome with it once the bridge
# listens there). Each connection goes one of two ways:
#   default  the way it always went: the Tailscale SOCKS exit node (UPSTREAM=socks5://…), host names
#            resolved by the exit node; direct when there is no upstream.
#   user     through the person's own phone or computer: one WebSocket per connection to Sandbank's
#            /v2/egress/dial (cloud.sandbank.dev docs/egress.md). The device resolves the name; ports 80/443 only.
# The person's switch is Sandbank's per-owner setting (the Kumomado app, or the assistant's network tool). The relay
# hands the bridge a short-lived dial token ({t:"egress?"} → {t:"egress", token, dial_url}); a watch socket
# (?watch=1) pushes {mode, devices} the moment the switch flips or the person's device comes online or leaves.
# Switching closes every connection still on the other way, so Chrome reconnects through the new one at once.
# Same rule as Sandbank's own sessions: once traffic went out through the person's device it never silently goes
# back to the default way; new connections wait up to 60 s for the device, then fail. Turning it off resets that.
EGRESS_LISTEN = ('127.0.0.1', 6090)
EGRESS_UPSTREAM = os.environ.get('UPSTREAM', '')   # socks5://127.0.0.1:1055, http://<proxy> (agent clouds), or empty for direct
EGRESS_TOKEN_REFRESH_S = 10 * 60
EGRESS_PIN_WAIT_S = 60


class EgressState:
    def __init__(self):
        self.lock = threading.Lock()
        self.mode = 'server'
        self.devices = []          # [{platform, network, paused}]
        self.pinned = False
        self.token = None
        self.dial_url = None
        self.token_at = 0
        self.token_event = threading.Event()
        self.relay = None          # the RelayClient to ask for tokens
        self.conns = {}            # client socket -> 'user' | 'default'

    def usable(self):
        return any(not d.get('paused') for d in self.devices)

    def way(self):
        """Where new connections go now."""
        return 'user' if self.mode == 'user' and (self.usable() or self.pinned) else 'default'

    def view(self):
        with self.lock:
            way = self.way()
            dev = next((d for d in self.devices if not d.get('paused')), None)
            return {'useMyNetwork': self.mode == 'user', 'via': ('user' if dev else 'waiting') if way == 'user' else 'default',
                    'device': {'platform': dev.get('platform'), 'network': dev.get('network')} if dev and way == 'user' else None}

    def ask_token(self):
        relay = self.relay
        if relay:
            try: relay.send({'t': 'egress?'})
            except Exception: pass

    def set_token(self, m):
        if m.get('token') and str(m.get('dial_url', '')).startswith(('wss://', 'ws://')):
            with self.lock:
                self.token, self.dial_url, self.token_at = m['token'], m['dial_url'].split('?')[0], time.time()
            self.token_event.set()

    def update(self, mode=None, devices=None):
        """New mode/devices from the watch socket: switch, closing connections on the way not taken anymore."""
        with self.lock:
            before = self.way()
            if mode in ('user', 'server'):
                self.mode = mode
                if mode == 'server':
                    self.pinned = False
            if devices is not None:
                self.devices = [d for d in devices if isinstance(d, dict)]
            after = self.way()
            stale = [s for s, w in self.conns.items() if w != after] if after != before else []
        if after != before:
            sys.stderr.write(f'bridge: egress: {before} -> {after}\n')
            WHERE.soon(3)
        for s in stale:
            try: s.shutdown(socket.SHUT_RDWR)
            except OSError: pass
            try: s.close()
            except OSError: pass

    def track(self, sock, way):
        with self.lock:
            self.conns[sock] = way

    def untrack(self, sock):
        with self.lock:
            self.conns.pop(sock, None)


EGRESS = EgressState()


def egress_refresh():
    """Keeps a fresh dial token while the watch socket stays open (tokens live 15 min; a refused one is renewed at once)."""
    while True:
        time.sleep(15)
        if EGRESS.token and time.time() - EGRESS.token_at > EGRESS_TOKEN_REFRESH_S:
            EGRESS.ask_token()


def egress_fresh_token(timeout=10):
    """After a dial was refused for its token: ask the relay for a new one and wait for it. True when one came."""
    old = EGRESS.token
    EGRESS.token_event.clear()
    EGRESS.ask_token()
    deadline = time.time() + timeout
    while time.time() < deadline:
        if EGRESS.token_event.wait(max(deadline - time.time(), 0.1)) and EGRESS.token and EGRESS.token != old:
            return True
    return False


def egress_watch():
    """Holds the watch socket while there is a token; mode and devices come from it."""
    delay = 2
    while True:
        if not EGRESS.token or time.time() - EGRESS.token_at > EGRESS_TOKEN_REFRESH_S:
            EGRESS.token_event.clear()
            EGRESS.ask_token()
            if not EGRESS.token_event.wait(30):
                continue   # no relay, or the relay has no "use my network" (older relay, no Sandbank key): stay default
        try:
            sock, buf = ws_connect(EGRESS.dial_url + '?watch=1', {'Authorization': 'Bearer ' + EGRESS.token})
            sock.settimeout(90)   # the server pings every 20 s
            delay = 2
            while True:
                op, payload, buf = ws_read(sock, buf)
                if op == 9:
                    sock.sendall(ws_frame(payload, 10, mask=True)); continue
                if op == 8:
                    code = struct.unpack('>H', payload[:2])[0] if len(payload) >= 2 else 1005
                    if code == 4401:
                        EGRESS.token = None   # expired: ask for a new one
                    break
                if op == 1:
                    try: m = json.loads(payload)
                    except ValueError: continue
                    EGRESS.update(m.get('mode'), m.get('devices'))
            sock.close()
        except Exception as e:
            sys.stderr.write(f'bridge: egress watch: {e}\n')
            time.sleep(delay)
            delay = min(delay * 2, 60)


def _socks5(host, port, upstream):
    u = urlparse(upstream)
    s = socket.create_connection((u.hostname, u.port or 1080), 20)
    s.sendall(b'\x05\x01\x00')
    if s.recv(2) != b'\x05\x00':
        raise ConnectionError('socks: no auth method')
    name = host.encode('idna') if not re.match(r'^[\d.]+$', host) else None
    if name is not None:
        s.sendall(b'\x05\x01\x00\x03' + bytes([len(name)]) + name + struct.pack('>H', port))   # the exit node resolves
    else:
        s.sendall(b'\x05\x01\x00\x01' + socket.inet_aton(host) + struct.pack('>H', port))
    head = b''
    while len(head) < 5:
        chunk = s.recv(5 - len(head))
        if not chunk:
            raise ConnectionError('socks closed')
        head += chunk
    if head[1] != 0:
        raise ConnectionError(f'socks refused {head[1]}')
    need = {1: 4 - 1 + 2, 3: head[4] + 2, 4: 16 - 1 + 2}.get(head[3], 0)   # the bound address, after its first byte
    got = b''
    while len(got) < need:
        chunk = s.recv(need - len(got))
        if not chunk:
            raise ConnectionError('socks closed')
        got += chunk
    s.settimeout(None)
    return s


def _http_connect(host, port, upstream):
    """A tunnel through an HTTP proxy (an agent's cloud environment: Claude Code's or Codex's own proxy)."""
    u = urlparse(upstream)
    s = socket.create_connection((u.hostname, u.port or 80), 20)
    target = f'[{host}]:{port}' if ':' in host else f'{host}:{port}'
    s.sendall(f'CONNECT {target} HTTP/1.1\r\nHost: {target}\r\n\r\n'.encode())
    head, rest = _read_head(s)
    status = (head or b'').split(b' ', 2)
    if len(status) < 2 or status[1] != b'200':
        s.close()
        raise ConnectionError(f'proxy refused {host}:{port}: {status[1:2]}')
    if rest:
        raise ConnectionError('proxy sent data before the tunnel')
    s.settimeout(None)
    return s


def _default_upstream(host, port):
    if EGRESS_UPSTREAM.startswith('socks5'):
        return _socks5(host, port, EGRESS_UPSTREAM)
    if EGRESS_UPSTREAM.startswith('http://'):
        return _http_connect(host, port, EGRESS_UPSTREAM)
    s = socket.create_connection((host, port), 20)
    s.settimeout(None)
    return s


class _DialRefused(Exception):
    def __init__(self, code, reason):
        super().__init__(f'{code} {reason}')
        self.code, self.reason = code, reason


def _dial(host, port, wait):
    """A WebSocket stream through the person's device: (socket, leftover). Raises _DialRefused with the close code."""
    from urllib.parse import quote
    url = f'{EGRESS.dial_url}?host={quote(host)}&port={port}&wait={wait}'
    sock, buf = ws_connect(url, {'Authorization': 'Bearer ' + (EGRESS.token or '')}, timeout=20)
    sock.settimeout(wait + 25)
    while True:
        op, payload, buf = ws_read(sock, buf)
        if op == 9:
            sock.sendall(ws_frame(payload, 10, mask=True)); continue
        if op == 8:
            code = struct.unpack('>H', payload[:2])[0] if len(payload) >= 2 else 1005
            sock.close()
            raise _DialRefused(code, payload[2:].decode('utf-8', 'replace'))
        if op == 1 and json.loads(payload).get('ok'):
            sock.settimeout(None)
            return sock, buf


def _pump_ws(client, ws, buf):
    """Bytes both ways between Chrome's socket and a dial WebSocket."""
    wlock = threading.Lock()

    def up():
        try:
            while True:
                data = client.recv(65536)
                if not data:
                    break
                with wlock: ws.sendall(ws_frame(data, 2, mask=True))
        except OSError:
            pass
        try:
            with wlock: ws.sendall(ws_frame(b'\x03\xe8', 8, mask=True))
        except OSError:
            pass
    t = threading.Thread(target=up, daemon=True)
    t.start()
    try:
        while True:
            op, payload, buf = ws_read(ws, buf)
            if op == 8:
                break
            if op == 9:
                with wlock: ws.sendall(ws_frame(payload, 10, mask=True)); continue
            if op == 2 and payload:
                client.sendall(payload)
    except (OSError, ConnectionError):
        pass
    for s in (client, ws):
        try: s.shutdown(socket.SHUT_RDWR)
        except OSError: pass


def _pump(a, b):
    def one(src, dst):
        try:
            while True:
                data = src.recv(65536)
                if not data:
                    break
                dst.sendall(data)
        except OSError:
            pass
        try: dst.shutdown(socket.SHUT_WR)
        except OSError: pass
    t = threading.Thread(target=one, args=(b, a), daemon=True)
    t.start()
    one(a, b)
    t.join(120)
    for s in (a, b):
        try: s.close()
        except OSError: pass


def _read_head(sock):
    buf = b''
    while b'\r\n\r\n' not in buf:
        chunk = sock.recv(65536)
        if not chunk or len(buf) > 65536:
            return None, b''
        buf += chunk
    head, rest = buf.split(b'\r\n\r\n', 1)
    return head, rest


def egress_client(client):
    """One connection from Chrome: CONNECT host:port, or a plain-HTTP request with an absolute URL."""
    upstream = None
    try:
        client.settimeout(30)
        head, rest = _read_head(client)
        if head is None:
            return
        lines = head.decode('latin-1').split('\r\n')
        method, target = (lines[0].split(' ') + ['', ''])[:2]
        if method == 'CONNECT':
            m = re.match(r'^\[?([^\]]+?)\]?:(\d+)$', target)
            if not m:
                return client.sendall(b'HTTP/1.1 400 Bad Request\r\n\r\n')
            host, port, first = m.group(1).lower(), int(m.group(2)), rest
        else:
            u = urlparse(target)
            if u.scheme != 'http' or not u.hostname:
                return client.sendall(b'HTTP/1.1 400 Bad Request\r\n\r\n')
            host, port = u.hostname.lower(), u.port or 80
            path = (u.path or '/') + (('?' + u.query) if u.query else '')
            # One request per connection: Chrome may send the next request on this socket to another host.
            kept = [l for l in lines[1:] if not re.match(r'^(proxy-connection|connection|keep-alive|proxy-authorization):', l, re.I)]
            request = lambda t: ('\r\n'.join([f'{method} {t} {lines[0].split(" ")[-1]}'] + kept + ['Connection: close']) + '\r\n\r\n').encode('latin-1') + rest
            first = request(path)
        client.settimeout(None)
        with EGRESS.lock:
            way = EGRESS.way()
            pinned = EGRESS.pinned
        if way == 'user':
            if port not in (80, 443):
                return client.sendall(b'HTTP/1.1 403 Forbidden\r\n\r\n')
            EGRESS.track(client, 'user')
            wait = EGRESS_PIN_WAIT_S if pinned else 5
            try:
                try:
                    ws, buf = _dial(host, port, wait)
                except _DialRefused as e:
                    if e.code != 4401 or not egress_fresh_token():
                        raise
                    ws, buf = _dial(host, port, wait)   # the token had expired: once more with the new one
            except _DialRefused as e:
                if e.code in (4403,) or (e.code in (4404, 4401) and not pinned):
                    if e.code == 4403:
                        EGRESS.update(mode='server')
                    way = 'default'   # turned off, or no device yet and never used: the default way, as Sandbank does
                else:
                    sys.stderr.write(f'bridge: egress {host}:{port} refused: {e}\n')
                    return client.sendall(b'HTTP/1.1 502 Bad Gateway\r\n\r\n')
            if way == 'user':
                with EGRESS.lock:
                    EGRESS.pinned = EGRESS.mode == 'user'
                if method == 'CONNECT':
                    client.sendall(b'HTTP/1.1 200 Connection established\r\n\r\n')
                if first:
                    ws.sendall(ws_frame(first, 2, mask=True))
                return _pump_ws(client, ws, buf)
        EGRESS.track(client, 'default')
        try:
            upstream = _default_upstream(host, port)
        except ConnectionError:
            if method == 'CONNECT' or not EGRESS_UPSTREAM.startswith('http://'):
                raise
            # Plain HTTP and an HTTP proxy that tunnels only to TLS ports (Claude's own proxy is the opposite: tunnels
            # only): send it the ordinary absolute-form request instead.
            pu = urlparse(EGRESS_UPSTREAM)
            upstream = socket.create_connection((pu.hostname, pu.port or 80), 20)
            upstream.settimeout(None)
            first = request(target)
        if method == 'CONNECT':
            client.sendall(b'HTTP/1.1 200 Connection established\r\n\r\n')
        if first:
            upstream.sendall(first)
        _pump(client, upstream)
    except Exception as e:
        if not isinstance(e, (ConnectionError, OSError)):
            sys.stderr.write(f'bridge: egress: {e!r}\n')
        try: client.sendall(b'HTTP/1.1 502 Bad Gateway\r\n\r\n')
        except OSError: pass
    finally:
        EGRESS.untrack(client)
        for s in (client, upstream):
            if s:
                try: s.close()
                except OSError: pass


# ---------- Where this browser goes online ----------
# The app shows each browser's country (its exit's flag). Only a request that leaves the way Chrome's pages leave shows
# it: through this bridge's proxy (127.0.0.1:6090) when there is an upstream (the Tailscale exit) or the person's own
# network is on, else the machine's own way out, the same one Chrome takes. The relay reads the country off that
# request (POST /relay/where, Bearer fleet key). On connect, when the way out switches, and every 10 minutes.
class Where:
    EVERY_S = 10 * 60

    def __init__(self):
        self.key = None
        self.wake = threading.Event()
        self.delay = 0

    def soon(self, delay=1):
        self.delay = delay
        self.wake.set()

    def report(self):
        proxied = bool(EGRESS_UPSTREAM) or EGRESS.mode == 'user'
        body = json.dumps({'name': RELAY_NAME}).encode()
        headers = {'content-type': 'application/json', 'user-agent': RELAY_UA, 'authorization': 'Bearer ' + self.key}
        if proxied:
            # A CONNECT through our own proxy by hand: urllib's ProxyHandler would go direct for a host in no_proxy.
            import http.client
            u = urlparse(RELAY)
            conn = (http.client.HTTPSConnection(EGRESS_LISTEN[0], EGRESS_LISTEN[1], timeout=30, context=_ssl_context())
                    if u.scheme == 'https' else http.client.HTTPConnection(EGRESS_LISTEN[0], EGRESS_LISTEN[1], timeout=30))
            conn.set_tunnel(u.hostname, u.port or (443 if u.scheme == 'https' else 80))
            try:
                conn.request('POST', '/relay/where', body=body, headers=headers)
                r = conn.getresponse()
                if r.status != 200:
                    raise ConnectionError(f'{r.status}')
                return json.loads(r.read() or b'{}').get('country')
            finally:
                conn.close()
        req = _Request(RELAY + '/relay/where', data=body, method='POST', headers=headers)
        with urlopen(req, timeout=30, context=_ssl_context()) as r:
            return json.loads(r.read() or b'{}').get('country')

    def run(self):
        while True:
            self.wake.wait(self.EVERY_S)
            self.wake.clear()
            time.sleep(self.delay)
            if not self.key:
                continue
            try:
                sys.stderr.write(f'bridge: egress: exit country {self.report()}\n')
            except Exception as e:
                sys.stderr.write(f'bridge: egress: where: {e!r}\n')


WHERE = Where()


def egress_main():
    srv = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    srv.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
    try:
        srv.bind(EGRESS_LISTEN)
    except OSError as e:
        return sys.stderr.write(f'bridge: egress proxy not started: {e}\n')
    srv.listen(256)
    threading.Thread(target=egress_watch, daemon=True).start()
    threading.Thread(target=egress_refresh, daemon=True).start()
    while True:
        client, _ = srv.accept()
        threading.Thread(target=egress_client, args=(client,), daemon=True).start()


class Server(socketserver.ThreadingMixIn, http.server.HTTPServer):
    daemon_threads = True


if __name__ == '__main__':
    threading.Thread(target=relay_main, daemon=True).start()
    threading.Thread(target=WHERE.run, daemon=True).start()
    threading.Thread(target=egress_main, daemon=True).start()
    Server(('127.0.0.2', 6083), Handler).serve_forever()
