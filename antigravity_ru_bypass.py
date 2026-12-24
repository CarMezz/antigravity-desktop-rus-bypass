#!/usr/bin/env python3
"""Antigravity + Gemini Desktop RU Bypass (Win/Mac/Linux): VPN-aware SmartDNS proxy + Go pclntab patcher."""

import argparse, concurrent.futures, hashlib, ipaddress, json, os, platform
import shutil, socket, ssl, struct, subprocess, sys, tempfile, threading, time
from pathlib import Path

VERSION = "1.2.0"
DOH_POOL_VERSION = 4
DAILY_URL = "https://daily-cloudcode-pa.googleapis.com"
DEFAULT_PORT = 18880

# Live SmartDNS pool v4 (supports DoH 443/8443 + automatic DoT 853 / UDP 53 fallback)
DOH_PROVIDERS = [
    {"name": "pereval.top", "host": "free.pereval.top", "path": "/dns-query",
     "ports": [443], "bootstrap": ["153.80.200.170"]},
    {"name": "magicdns.ru", "host": "dns.magicdns.ru", "path": "/dns-query",
     "ports": [443, 8443], "bootstrap": ["217.144.190.216", "109.120.187.249"]},
    {"name": "magicinfo.art", "host": "api.magicinfo.art", "path": "/dns-query",
     "ports": [8443], "bootstrap": ["217.144.190.216", "109.120.187.249"]},
    {"name": "dns-ai.ru", "host": "dns.dns-ai.ru", "path": "/dns-query",
     "ports": [443], "bootstrap": ["45.15.184.29", "46.29.165.153"]},
    {"name": "zapret.moe", "host": "dns.zapret.moe", "path": "/dns-query",
     "ports": [443], "bootstrap": ["83.217.211.149"]},
    {"name": "xrock.cc", "host": "dns.xrock.cc", "path": "/dns-query",
     "ports": [443], "bootstrap": ["179.254.158.232", "200.96.110.18"]},
    {"name": "weavevpn.com", "host": "dns.weavevpn.com", "path": "/dns-query",
     "ports": [443], "bootstrap": ["87.121.47.34"]},
    {"name": "eu.geohide.ru", "host": "eu.geohide.ru", "path": "/dns-query",
     "ports": [443], "bootstrap": ["217.60.245.219", "217.60.245.233"]},
]
_STOCK_DOH_HOSTS = {
    "dns.dns-ai.ru", "eu.geohide.ru", "free.pereval.top", "dns.magicdns.ru",
    "api.magicinfo.art", "dns.zapret.moe", "dns.xrock.cc", "dns.weavevpn.com",
}

# Combined suffix list: Antigravity + Gemini (web + desktop)
AI_SUFFIXES = (
    # --- Antigravity ---
    "antigravity-pa.googleapis.com", "antigravity.googleapis.com", "antigravity.google",
    "antigravity-unleash.goog", "cloudcode-pa.googleapis.com", "daily-cloudcode-pa.googleapis.com",
    "daily-cloudcode-pa.sandbox.googleapis.com", "cloudcode-pa.sandbox.googleapis.com",
    "autopush-cloudcode-pa.googleapis.com", "staging-cloudcode-pa.googleapis.com",
    "cloudaicompanion.googleapis.com", "cloudaicompanion.sandbox.googleapis.com",
    "aicode.googleapis.com", "aida.googleapis.com", "generativelanguage.googleapis.com",
    "aisandbox-pa.googleapis.com", "aiplatform.googleapis.com", "s-aiplatform.googleapis.com",
    "optimizationguide-pa.googleapis.com", "developerprofiles-pa.googleapis.com",
    "geller-pa.googleapis.com", "proactivebackend-pa.googleapis.com",
    "robinfrontend-pa.googleapis.com", "alkalimining-pa.googleapis.com",
    "webchannel-alkalimining-pa.googleapis.com", "content-push.googleapis.com",
    "gemini.google.com", "aistudio.google.com", "jules.google.com", "notebooklm.google.com",
    # --- Gemini (web + desktop) ---
    "gemini.google", "gemini.gstatic.com",
    "jnn-pa.googleapis.com", "waa-pa.clients6.google.com",
    "alkalicore-pa.clients6.google.com", "content-autofill.googleapis.com",
    "accounts.google.com", "www.googleapis.com", "apis.google.com",
    "ogs.google.com", "play.google.com", "lh5.googleusercontent.com",
    "fonts.googleapis.com", "ssl.gstatic.com", "www.gstatic.com", "www.google.com",
)

CORE_AI_SUFFIXES = (
    # --- Antigravity ---
    "antigravity-pa.googleapis.com", "antigravity.googleapis.com",
    "cloudcode-pa.googleapis.com", "daily-cloudcode-pa.googleapis.com",
    "autopush-cloudcode-pa.googleapis.com", "cloudaicompanion.googleapis.com",
    "aicode.googleapis.com", "generativelanguage.googleapis.com",
    "aiplatform.googleapis.com", "aisandbox-pa.googleapis.com",
    "alkalimining-pa.googleapis.com",
    # --- Gemini ---
    "gemini.google.com", "robinfrontend-pa.googleapis.com",
    "jnn-pa.googleapis.com", "geller-pa.googleapis.com",
    "proactivebackend-pa.googleapis.com", "aistudio.google.com",
)

# Known Russian / broken relays that must never win RTT selection
EXCLUDED_IPS = frozenset({
    "31.31.207.68",
    "152.228.98.30",
    "193.233.112.67",
    "193.233.112.68",
    "193.233.112.88",
    "159.194.200.33",
})

EXCLUDED_NETS = tuple(ipaddress.IPv4Network(c) for c in (
    "142.250.0.0/15", "172.217.0.0/16", "172.253.0.0/16", "108.177.0.0/17",
    "209.85.128.0/17", "192.178.0.0/15", "216.58.192.0/19", "64.233.160.0/19",
    "74.125.0.0/16", "216.239.32.0/19", "0.0.0.0/8", "10.0.0.0/8",
    "100.64.0.0/10", "127.0.0.0/8", "169.254.0.0/16", "172.16.0.0/12", "192.168.0.0/16",
))

# Antigravity language_server + GeminiConnector (best-effort patterns)
AUTH_SUFFIXES = (
    "(*PersonalAuthValidator).Validate",
    "(*EnterpriseAuthValidator).Validate",
    "(*ServerBackend).handleAuthResult",
    "(*ServerBackend).handleAuthResult.func1",
    "(*AuthValidator).Validate",
    "handleAuthResult",
)
PCLN_MAGICS = (b"\xf1\xff\xff\xff", b"\xf2\xff\xff\xff", b"\xf0\xff\xff\xff")
_TX_LOCK, _TX_ID = threading.Lock(), 0x1337


def data_dir() -> Path:
    s = platform.system()
    if s == "Windows":
        return Path(os.environ.get("LOCALAPPDATA") or Path.home() / "AppData/Local") / "AntigravityRuBypass"
    if s == "Darwin":
        return Path.home() / "Library/Application Support/AntigravityRuBypass"
    return Path(os.environ.get("XDG_CONFIG_HOME") or Path.home() / ".config") / "antigravity-ru-bypass"


def load_cfg() -> dict:
    cfg = {
        "mode": "auto",
        "force_daily": False,
        "port": DEFAULT_PORT,
        "doh_version": DOH_POOL_VERSION,
        "custom_paths": [],
        "doh": [dict(p) for p in DOH_PROVIDERS],
        "extra_domains": [],
    }
    p = data_dir() / "config.json"
    if p.is_file():
        try:
            u = json.loads(p.read_text("utf-8"))
            if isinstance(u, dict):
                old_ver = int(u.get("doh_version", 1) or 1)
                cfg.update(u)
                if old_ver < DOH_POOL_VERSION:
                    cur_doh = cfg.get("doh") or []
                    hosts = {d.get("host") for d in cur_doh if isinstance(d, dict)}
                    if not cur_doh or hosts.issubset(_STOCK_DOH_HOSTS):
                        cfg["doh"] = [dict(pr) for pr in DOH_PROVIDERS]
                    cfg["doh_version"] = DOH_POOL_VERSION
                    save_cfg(cfg)
        except Exception:
            pass
    else:
        save_cfg(cfg)
    if cfg.get("mode") not in ("auto", "vpn_only", "smartdns_only", "direct"):
        cfg["mode"] = "auto"
    return cfg


def save_cfg(cfg: dict) -> None:
    p = data_dir() / "config.json"
    p.parent.mkdir(parents=True, exist_ok=True)
    p.write_text(json.dumps(cfg, indent=2, ensure_ascii=False) + "\n", "utf-8")


def ssl_ctx() -> ssl.SSLContext:
    try:
        import certifi
        return ssl.create_default_context(cafile=certifi.where())
    except Exception:
        return ssl.create_default_context()


def _dial_tcp(host: str, port: int, timeout: float = 10.0) -> socket.socket:
    """IPv4-first TCP connect (avoids 10s hangs on broken IPv6 routes)."""
    last_err: OSError | None = None
    try:
        infos = socket.getaddrinfo(host, port, socket.AF_INET, socket.SOCK_STREAM)
    except OSError as e:
        infos, last_err = [], e
    for af, st, pr, _, sa in infos[:4]:
        s = socket.socket(af, st, pr)
        try:
            s.settimeout(timeout)
            s.connect(sa)
            return s
        except OSError as e:
            last_err = e
            s.close()
    try:
        return socket.create_connection((host, port), timeout=timeout)
    except OSError as e:
        raise last_err or e


def is_excluded_ip(ip: str) -> bool:
    if ip in EXCLUDED_IPS:
        return True
    try:
        a = ipaddress.IPv4Address(ip)
        return any(a in n for n in EXCLUDED_NETS)
    except ValueError:
        return True


def build_dns_a(host: str) -> bytes:
    global _TX_ID
    with _TX_LOCK:
        _TX_ID = (_TX_ID + 1) & 0xFFFF
        tx = _TX_ID
    q = bytearray()
    for lbl in host.strip(".").split("."):
        b = lbl.encode("ascii")
        q.append(len(b))
        q.extend(b)
    return struct.pack("!HHHHHH", tx, 0x0100, 1, 0, 0, 0) + bytes(q) + b"\x00\x00\x01\x00\x01"


def parse_dns_a(msg: bytes) -> list[str]:
    if not msg or len(msg) < 12:
        return []
    qd, an = struct.unpack_from("!HH", msg, 4)

    def skip(o: int) -> int:
        for _ in range(128):
            if o >= len(msg):
                return -1
            ln = msg[o]
            if ln == 0:
                return o + 1
            if (ln & 0xC0) == 0xC0:
                return o + 2 if o + 2 <= len(msg) else -1
            o += 1 + ln
        return -1

    off = 12
    for _ in range(qd):
        off = skip(off)
        if off < 0 or off + 4 > len(msg):
            return []
        off += 4
    ips = []
    for _ in range(an):
        off = skip(off)
        if off < 0 or off + 10 > len(msg):
            break
        rt, rc, _, rl = struct.unpack_from("!HHIH", msg, off)
        off += 10
        if off + rl > len(msg):
            break
        if rt == 1 and rc == 1 and rl == 4:
            ips.append(".".join(str(b) for b in msg[off:off + 4]))
        off += rl
    return ips


def send_doh_a(target: str, sni: str, path: str, query: bytes, port: int = 443, timeout: float = 2.0) -> list[str]:
    try:
        with _dial_tcp(target, port, timeout=timeout) as tcp:
            tcp.settimeout(timeout)
            with ssl_ctx().wrap_socket(tcp, server_hostname=sni) as tls:
                host_hdr = sni if port == 443 else f"{sni}:{port}"
                req = (
                    f"POST {path} HTTP/1.1\r\nHost: {host_hdr}\r\nContent-Type: application/dns-message\r\n"
                    f"Accept: application/dns-message\r\nContent-Length: {len(query)}\r\nConnection: close\r\n\r\n"
                ).encode() + query
                tls.sendall(req)
                buf = bytearray()
                while len(buf) < 65536:
                    ch = tls.recv(4096)
                    if not ch:
                        break
                    buf.extend(ch)
                sep = buf.find(b"\r\n\r\n")
                if sep < 0:
                    return []
                head = bytes(buf[:sep]).decode("latin1", "replace").split("\r\n")
                if not head or " 200" not in head[0]:
                    return []
                body = bytes(buf[sep + 4:])
                if any("chunked" in h.lower() for h in head[1:] if h.lower().startswith("transfer-encoding:")):
                    out, pos = bytearray(), 0
                    while pos < len(body):
                        eol = body.find(b"\r\n", pos)
                        if eol < 0:
                            break
                        sz = int(body[pos:eol].split(b";", 1)[0].strip() or b"0", 16)
                        if sz <= 0:
                            break
                        pos = eol + 2
                        out.extend(body[pos:pos + sz])
                        pos += sz + 2
                    body = bytes(out)
                return parse_dns_a(body)
    except Exception:
        return []


def send_dot_a(target: str, sni: str, query: bytes, port: int = 853, timeout: float = 2.0) -> list[str]:
    try:
        with _dial_tcp(target, port, timeout=timeout) as tcp:
            tcp.settimeout(timeout)
            with ssl_ctx().wrap_socket(tcp, server_hostname=sni) as tls:
                tls.sendall(struct.pack("!H", len(query)) + query)
                hdr = bytearray()
                while len(hdr) < 2:
                    ch = tls.recv(2 - len(hdr))
                    if not ch:
                        return []
                    hdr.extend(ch)
                ln = struct.unpack("!H", hdr)[0]
                if ln < 12 or ln > 65535:
                    return []
                body = bytearray()
                while len(body) < ln:
                    ch = tls.recv(ln - len(body))
                    if not ch:
                        break
                    body.extend(ch)
                return parse_dns_a(bytes(body))
    except Exception:
        return []


def send_udp_dns_a(target: str, query: bytes, port: int = 53, timeout: float = 1.5) -> list[str]:
    try:
        with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as s:
            s.settimeout(timeout)
            s.sendto(query, (target, port))
            data, _ = s.recvfrom(4096)
            return parse_dns_a(data)
    except Exception:
        return []


def query_provider_a(pr: dict, query: bytes) -> list[str]:
    host = pr["host"]
    path = pr.get("path", "/dns-query")
    ports = pr.get("ports") or [443]
    bootstraps = pr.get("bootstrap") or []
    for port in ports:
        for bs in bootstraps:
            r = send_doh_a(bs, host, path, query, port=port, timeout=1.8)
            if r:
                return r
    for bs in bootstraps[:1]:
        r = send_dot_a(bs, host, query, timeout=1.8)
        if r:
            return r
    for port in ports[:1]:
        r = send_doh_a(host, host, path, query, port=port, timeout=1.8)
        if r:
            return r
    for bs in bootstraps[:1]:
        r = send_udp_dns_a(bs, query, timeout=1.5)
        if r:
            return r
    return []


def probe_head(host: str, ip: str, timeout: float = 2.8) -> float | None:
    t0 = time.monotonic()
    try:
        with _dial_tcp(ip, 443, timeout=timeout) as tcp:
            tcp.settimeout(timeout)
            with ssl_ctx().wrap_socket(tcp, server_hostname=host) as tls:
                tls.sendall(f"HEAD / HTTP/1.1\r\nHost: {host}\r\nUser-Agent: curl/8.0\r\nConnection: close\r\n\r\n".encode())
                raw = tls.recv(1024).decode("latin1", "replace")
                lines = raw.split("\r\n")
                first = lines[0].split(" ") if lines else []
                if len(first) < 2 or not first[0].startswith("HTTP/") or not first[1].isdigit():
                    return None
                code = int(first[1])
                if code in (403, 429) or code >= 500 or code < 100:
                    return None
                if 300 <= code < 400:
                    for h in lines[1:]:
                        hl = h.lower()
                        if hl.startswith("location:") and ("/sorry" in hl or "unsupported" in hl):
                            return None
                return (time.monotonic() - t0) * 1000.0
    except Exception:
        pass
    return None


def detect_vpn() -> bool:
    s = platform.system()
    cf = getattr(subprocess, "CREATE_NO_WINDOW", 0)
    try:
        if s == "Windows":
            out = subprocess.check_output(
                ["ipconfig"], text=True, encoding="oem", errors="replace",
                timeout=3, creationflags=cf, stderr=subprocess.DEVNULL
            ).lower()
            keys = (
                "wireguard", "wintun", "tap-windows", "openvpn", "amnezia",
                "sing-box", "singbox", "clash", "v2ray", "nekoray", "xray",
                "tun ", "ppp", "vpn",
            )
            ignore = ("radmin", "hamachi", "zerotier", "virtualbox", "vmware", "hyper-v", "vethernet", "wsl", "tailscale")
            for b in out.split("\n\n"):
                if any(ig in b for ig in ignore):
                    continue
                if any(k in b for k in keys) and ("ipv4" in b or "ip address" in b):
                    return True
            return False
        if s == "Linux":
            nd = Path("/sys/class/net")
            return nd.is_dir() and any(
                p.name.lower().startswith(("tun", "wg", "ppp", "amnezia", "singbox", "xray"))
                and (p / "operstate").read_text(errors="ignore").strip().lower() in ("up", "unknown")
                for p in nd.iterdir()
            )
        if s == "Darwin":
            if "(Connected)" in subprocess.check_output(["scutil", "--nc", "list"], text=True, timeout=3, stderr=subprocess.DEVNULL):
                return True
            rt = subprocess.check_output(["netstat", "-rn", "-f", "inet"], text=True, timeout=3, stderr=subprocess.DEVNULL)
            return any(l.startswith("default") and "utun" in l for l in rt.splitlines())
    except Exception:
        pass
    return False


class ConnectProxy:
    def __init__(self, cfg: dict):
        self.cfg = cfg
        self.suffixes = AI_SUFFIXES + tuple(d.strip().lower() for d in cfg.get("extra_domains", []) if d.strip())
        self.cache: dict[str, tuple[list[str], float, float]] = {}
        self.known_relays: set[str] = set()
        self.locks: dict[str, threading.Lock] = {}
        self.warn_ts: dict[str, float] = {}
        self.mlock = threading.Lock()
        self.vpn_state = (False, 0.0)
        self.pool = concurrent.futures.ThreadPoolExecutor(max_workers=24)
        self.srv: socket.socket | None = None
        self.port, self.running = -1, False

    def vpn_on(self) -> bool:
        v, ts = self.vpn_state
        if time.monotonic() - ts < 3.0:
            return v
        v = detect_vpn()
        self.vpn_state = (v, time.monotonic())
        return v

    def is_ai(self, host: str) -> bool:
        return any(host == s or host.endswith("." + s) or host.endswith("-" + s) for s in self.suffixes)

    def is_core_ai(self, host: str) -> bool:
        return any(host == s or host.endswith("." + s) or host.endswith("-" + s) for s in CORE_AI_SUFFIXES)

    def _warn_once(self, host: str, msg: str) -> None:
        now = time.monotonic()
        with self.mlock:
            if now - self.warn_ts.get(host, 0.0) < 30.0:
                return
            self.warn_ts[host] = now
        print(msg, flush=True)

    def start(self, port: int | None = None) -> int:
        p = int(self.cfg.get("port", DEFAULT_PORT) if port is None else port)
        s = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        s.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        try:
            s.bind(("127.0.0.1", p))
        except OSError:
            s.bind(("127.0.0.1", 0))
        s.listen(64)
        self.srv, self.port, self.running = s, s.getsockname()[1], True
        threading.Thread(target=self._accept, daemon=True).start()
        return self.port

    def stop(self) -> None:
        self.running = False
        if self.srv:
            try:
                self.srv.close()
            except OSError:
                pass
        self.pool.shutdown(wait=False)

    def _accept(self) -> None:
        while self.running and self.srv:
            try:
                c, _ = self.srv.accept()
                c.setsockopt(socket.IPPROTO_TCP, socket.TCP_NODELAY, 1)
                threading.Thread(target=self._handle, args=(c,), daemon=True).start()
            except OSError:
                if not self.running:
                    break

    def resolve_smart_all(self, host: str, force: bool = False) -> list[str]:
        now = time.monotonic()
        ent = self.cache.get(host)
        if not force and ent and now < ent[1]:
            return ent[0]
        with self.mlock:
            lk = self.locks.setdefault(host, threading.Lock())
        with lk:
            ent = self.cache.get(host)
            if not force and ent and time.monotonic() < ent[1]:
                return ent[0]
            ips = self._discover(host)
            if not ips:
                time.sleep(0.5)
                ips = self._discover(host)
            if ips:
                t = time.monotonic()
                self.cache[host] = (ips, t + 180.0, t + 600.0)
                with self.mlock:
                    self.known_relays.update(ips)
                return ips
            return ent[0] if (ent and time.monotonic() < ent[2]) else []

    def resolve_smart(self, host: str, force: bool = False) -> str | None:
        ips = self.resolve_smart_all(host, force)
        return ips[0] if ips else None

    def _discover(self, host: str) -> list[str]:
        q = build_dns_a(host)
        futs = [self.pool.submit(query_provider_a, pr, q) for pr in (self.cfg.get("doh") or DOH_PROVIDERS)]
        futs.append(self.pool.submit(lambda: [i[4][0] for i in socket.getaddrinfo(host, 443, socket.AF_INET, socket.SOCK_STREAM)]))
        done, _ = concurrent.futures.wait(futs, timeout=3.5)
        cands, seen = [], set()
        for f in done:
            try:
                for ip in f.result():
                    if ip not in seen and not is_excluded_ip(ip):
                        seen.add(ip)
                        cands.append(ip)
            except Exception:
                pass
        if not cands:
            with self.mlock:
                for ip in self.known_relays:
                    if ip not in seen and not is_excluded_ip(ip):
                        seen.add(ip)
                        cands.append(ip)
        if not cands:
            return []
        probes = {self.pool.submit(probe_head, host, ip): ip for ip in cands}
        pdone, _ = concurrent.futures.wait(probes.keys(), timeout=3.2)
        ranked: list[tuple[float, str]] = []
        for f in pdone:
            ip = probes[f]
            try:
                r = f.result()
                if r is not None:
                    ranked.append((r, ip))
            except Exception:
                pass
        ranked.sort(key=lambda x: x[0])
        return [ip for _, ip in ranked]

    def use_daily(self) -> bool:
        """Antigravity-specific daily fallback. No-op for Gemini traffic."""
        if self.cfg.get("force_daily"):
            return True
        if self.cfg.get("mode") == "direct":
            return False
        for h, want_fail in (("cloudcode-pa.googleapis.com", True), ("daily-cloudcode-pa.googleapis.com", False)):
            ip = None
            if self.cfg["mode"] == "vpn_only" or (self.cfg["mode"] == "auto" and self.vpn_on()):
                try:
                    ip = socket.getaddrinfo(h, 443, socket.AF_INET, socket.SOCK_STREAM)[0][4][0]
                except OSError:
                    pass
            ip = ip or self.resolve_smart(h)
            ok = bool(ip and probe_head(h, ip, 2.5) is not None)
            if want_fail and ok:
                return False
            if not want_fail:
                return ok
        return False

    def _connect(self, host: str, port: int) -> socket.socket:
        mode = self.cfg.get("mode", "auto")
        if port != 443 or not self.is_ai(host) or mode == "direct":
            return _dial_tcp(host, port, timeout=10.0)
        if mode == "vpn_only" or (mode == "auto" and self.vpn_on()):
            try:
                return _dial_tcp(host, port, timeout=8.0)
            except OSError:
                if mode == "vpn_only":
                    raise
        ips = self.resolve_smart_all(host)
        for ip in ips:
            try:
                return _dial_tcp(ip, port, timeout=8.0)
            except OSError:
                continue
        if ips:
            self.cache.pop(host, None)
            for ip in self.resolve_smart_all(host, True):
                try:
                    return _dial_tcp(ip, port, timeout=8.0)
                except OSError:
                    continue
        if self.is_core_ai(host):
            if mode == "smartdns_only":
                self._warn_once(host, f"[ERR] Нет рабочего SmartDNS-релея для {host} (smartdns_only — прямое соединение запрещено).")
                raise OSError(f"No SmartDNS relay for {host}")
            self._warn_once(host, f"[WARN] SmartDNS не нашёл рабочий релей для {host} — пробую напрямую (запусти [5] Проверить связь).")
        return _dial_tcp(host, port, timeout=10.0)

    def _handle(self, client: socket.socket) -> None:
        up: socket.socket | None = None
        host, port = "?", 443
        try:
            client.settimeout(15.0)
            buf = bytearray()
            while b"\r\n\r\n" not in buf and len(buf) < 16384:
                ch = client.recv(4096)
                if not ch:
                    return
                buf.extend(ch)
            sep = buf.find(b"\r\n\r\n")
            if sep < 0:
                return
            parts = bytes(buf[:sep]).split(b"\r\n", 1)[0].decode("latin1", "replace").split(" ")
            if len(parts) < 2 or parts[0].upper() != "CONNECT":
                client.sendall(b"HTTP/1.1 405 Method Not Allowed\r\nConnection: close\r\n\r\n")
                return
            tgt = parts[1]
            host, port = (
                (tgt.rsplit(":", 1)[0], int(tgt.rsplit(":", 1)[1]))
                if ":" in tgt and not tgt.startswith("[")
                else (tgt.strip("[]"), 443)
            )
            host = host.lower()
            up = self._connect(host, port)
            up.setsockopt(socket.IPPROTO_TCP, socket.TCP_NODELAY, 1)
            client.settimeout(None)
            up.settimeout(None)
            client.sendall(b"HTTP/1.1 200 Connection Established\r\n\r\n")
            rest = bytes(buf[sep + 4:])
            if rest:
                up.sendall(rest)

            def pipe(a: socket.socket, b: socket.socket) -> None:
                m = memoryview(bytearray(16384))
                try:
                    while (n := a.recv_into(m)):
                        b.sendall(m[:n])
                    b.shutdown(socket.SHUT_WR)
                except OSError:
                    pass

            t = threading.Thread(target=pipe, args=(client, up), daemon=True)
            t.start()
            pipe(up, client)
            t.join(timeout=2.0)
        except Exception as e:
            self._warn_once(f"502:{host}", f"[502] CONNECT {host}:{port} -> {type(e).__name__}: {e}")
            try:
                client.sendall(b"HTTP/1.1 502 Bad Gateway\r\nConnection: close\r\n\r\n")
            except OSError:
                pass
        finally:
            for s in (up, client):
                if s:
                    try:
                        s.close()
                    except OSError:
                        pass


# --- Go pclntab Binary Patcher (PE64 / ELF64 / Mach-O 64+Fat, ARM64 + x64) ---

def sha256_file(p: Path) -> str:
    h = hashlib.sha256()
    with p.open("rb") as f:
        for ch in iter(lambda: f.read(1 << 20), b""):
            h.update(ch)
    return h.hexdigest()


def _parse_slices(data: bytearray):
    if len(data) < 64:
        return []
    if data[:4] == b"\x7fELF" and data[4] == 2 and data[5] == 1:
        arch = {0xB7: "arm64", 0x3E: "x64"}.get(struct.unpack_from("<H", data, 18)[0])
        shoff = struct.unpack_from("<Q", data, 40)[0]
        shesz, shnum, shstrx = struct.unpack_from("<HHH", data, 58)
        if not arch or not shoff or shesz != 64 or not (0 < shnum <= 4096) or shstrx >= shnum:
            return []
        soff, ssz = struct.unpack_from("<QQ", data, shoff + shstrx * 64 + 24)
        shstr, secs = bytes(data[soff:soff + ssz]), {}
        for i in range(shnum):
            nm = struct.unpack_from("<I", data, shoff + i * 64)[0]
            va, fo, sz = struct.unpack_from("<QQQ", data, shoff + i * 64 + 16)
            e = shstr.find(b"\x00", nm)
            if e != -1:
                secs[shstr[nm:e].decode("latin1", "ignore")] = (va, fo, sz)
        return [("elf64", arch, 0, len(data), *secs[".text"], secs)] if ".text" in secs else []
    if data[:2] == b"MZ":
        pe = struct.unpack_from("<I", data, 0x3C)[0]
        if pe + 24 > len(data) or data[pe:pe + 4] != b"PE\x00\x00":
            return []
        mach, nsec = struct.unpack_from("<HH", data, pe + 4)
        arch = {0x8664: "x64", 0xAA64: "arm64"}.get(mach)
        opsz = struct.unpack_from("<H", data, pe + 20)[0]
        if not arch or opsz < 112 or struct.unpack_from("<H", data, pe + 24)[0] != 0x20B:
            return []
        ibase = struct.unpack_from("<Q", data, pe + 48)[0]
        secs = {}
        for i in range(nsec):
            o = pe + 24 + opsz + i * 40
            if o + 40 > len(data):
                break
            nm = bytes(data[o:o + 8]).split(b"\x00", 1)[0].decode("latin1", "ignore")
            vs, va, rs, rp = struct.unpack_from("<IIII", data, o + 8)
            secs[nm] = (ibase + va, rp, rs or vs)
        return [("pe64", arch, 0, len(data), *secs[".text"], secs)] if ".text" in secs else []

    def macho(base: int, end: int):
        if base + 32 > end or end > len(data) or struct.unpack_from("<I", data, base)[0] != 0xFEEDFACF:
            return None
        arch = {0x0100000C: "arm64", 0x01000007: "x64"}.get(struct.unpack_from("<I", data, base + 4)[0])
        if not arch:
            return None
        ncmds, pos, secs = struct.unpack_from("<I", data, base + 16)[0], base + 32, {}
        for _ in range(ncmds):
            if pos + 8 > end:
                break
            cmd, csz = struct.unpack_from("<II", data, pos)
            if csz < 8 or pos + csz > end:
                break
            if cmd == 0x19 and csz >= 72:
                ns, sp = struct.unpack_from("<I", data, pos + 64)[0], pos + 72
                for _ in range(ns):
                    if sp + 80 > pos + csz:
                        break
                    sn = bytes(data[sp:sp + 16]).split(b"\x00", 1)[0].decode("latin1", "ignore")
                    va, sz, fo = struct.unpack_from("<QQI", data, sp + 32)
                    secs[sn] = (va, base + fo, sz)
                    sp += 80
            pos += csz
        return ("macho64", arch, base, end, *secs["__text"], secs) if "__text" in secs else None

    if struct.unpack_from(">I", data, 0)[0] == 0xCAFEBABE:
        nfat = min(struct.unpack_from(">I", data, 4)[0], 8)
        out = []
        for i in range(nfat):
            off, sz = struct.unpack_from(">II", data, 16 + i * 20)
            if (s := macho(off, off + sz)) is not None:
                out.append(s)
        return out
    s = macho(0, len(data))
    return [s] if s else []


def _find_pcln(data: bytearray, base: int, end: int, min_lc: int):
    for mg in PCLN_MAGICS:
        pos = base
        while (pos := data.find(mg, pos, end)) >= 0:
            if pos + 72 <= end:
                f = struct.unpack_from("<IBBBBQQQQQQQQ", data, pos)
                ft, pt = pos + f[8], pos + f[12]
                if f[3] == min_lc and f[4] == 8 and 1 <= f[5] <= 1_200_000 and base <= ft < end and base <= pt < end and pt + f[5] * 8 <= end:
                    return (pos, ft, pt, f[5], f[7])
            pos += 4
    return None


def _text_base(data: bytearray, fmt: str, arch: str, t_va: int, t_fo: int, t_sz: int, secs: dict, pcln) -> int:
    pbase, _, _, _, ts = pcln
    if t_va <= ts < t_va + t_sz:
        return t_fo + (ts - t_va)
    if fmt == "elf64" and ".rela.dyn" in secs:
        rtype = 1027 if arch == "arm64" else 8
        pva = next((va + (pbase - fo) for va, fo, sz in secs.values() if va and fo <= pbase < fo + sz), None)
        if pva is not None:
            _, rfo, rsz = secs[".rela.dyn"]
            mod = next(
                (ro for pos in range(rfo, rfo + rsz, 24)
                 for ro, ri, ra in (struct.unpack_from("<QQq", data, pos),)
                 if (ri & 0xFFFFFFFF) == rtype and ra == pva),
                None,
            )
            if mod is not None:
                cands = [
                    (ro, ra) for pos in range(rfo, rfo + rsz, 24)
                    for ro, ri, ra in (struct.unpack_from("<QQq", data, pos),)
                    if (ri & 0xFFFFFFFF) == rtype and mod < ro <= mod + 0x100 and t_va <= ra < t_va + t_sz
                ]
                if cands:
                    return t_fo + (min(cands)[1] - t_va)
    return t_fo


def _is_auth_func(nm: str) -> bool:
    return any(nm.endswith(s) for s in AUTH_SUFFIXES) or "(*ServerBackend).handleAuthResult.func" in nm


def _scan_body(body: bytes, arch: str):
    raw, pat = [], []
    if arch == "arm64":
        for o in range(0, len(body) - 7, 4):
            w0, w1 = struct.unpack_from("<II", body, o)
            r = w0 & 0x1F
            if r < 29 and (
                (w1 & 0x7E00001F) == (0x34000000 | r)
                or (w1 & 0x7EF8001F) == (0x36000000 | r)
            ):
                if (w0 & 0xFFFFFC00) == 0x39402000:
                    raw.append((o, struct.pack("<I", 0x52800020 | r)))
                elif (w0 & 0xFFFFFFE0) == 0x52800020:
                    pat.append(o)
        return raw, pat

    def is_j(p: int) -> bool:
        return (p + 2 <= len(body) and body[p] in (0x74, 0x75)) or (
            p + 6 <= len(body) and body[p] == 0x0F and body[p + 1] in (0x84, 0x85)
        )

    i, n = 0, len(body)
    while i < n - 4:
        if body[i] == 0x80 and 0x78 <= body[i + 1] <= 0x7F and body[i + 1] != 0x7C and body[i + 2] == 8 and body[i + 3] == 0 and is_j(i + 4):
            raw.append((i, b"\x48\x85\xe4\x90"))
            i += 4
            continue
        if i + 5 < n and body[i] == 0x41 and body[i + 1] == 0x80 and 0x78 <= body[i + 2] <= 0x7F and body[i + 2] != 0x7C and body[i + 3] == 8 and body[i + 4] == 0 and is_j(i + 5):
            raw.append((i, b"\x48\x85\xe4\x90\x90"))
            i += 5
            continue
        if body[i:i + 4] == b"\x48\x85\xe4\x90" and (is_j(i + 4) or (i + 5 < n and body[i + 4] == 0x90 and is_j(i + 5))):
            pat.append(i)
            i += 4
            continue
        if i + 6 < n and body[i] == 0x0F and body[i + 1] == 0xB6 and body[i + 3] == 8:
            m = body[i + 2]
            mod, dst, src = (m >> 6) & 3, (m >> 3) & 7, m & 7
            tm = 0xC0 | (dst << 3) | dst
            if mod == 1 and dst != 4 and src != 4 and body[i + 4] in (0x84, 0x85) and body[i + 5] == tm and is_j(i + 6):
                raw.append((i, bytes((0x31, tm, 0xFF, 0xC0 | dst))))
                i += 4
                continue
        if i + 7 < n and body[i] == 0x41 and body[i + 1] == 0x0F and body[i + 2] == 0xB6 and body[i + 4] == 8:
            m = body[i + 3]
            mod, dst, src = (m >> 6) & 3, (m >> 3) & 7, m & 7
            tm = 0xC0 | (dst << 3) | dst
            if mod == 1 and dst != 4 and src != 4 and body[i + 5] in (0x84, 0x85) and body[i + 6] == tm and is_j(i + 7):
                raw.append((i, bytes((0x31, tm, 0xFF, 0xC0 | dst, 0x90))))
                i += 5
                continue
        if i + 6 < n and body[i] == 0x31 and body[i + 2] == 0xFF and (body[i + 3] & 0xF8) == 0xC0:
            dst = body[i + 3] & 7
            tm = 0xC0 | (dst << 3) | dst
            if body[i + 1] == tm:
                if body[i + 4] in (0x84, 0x85) and body[i + 5] == tm and is_j(i + 6):
                    pat.append(i)
                    i += 4
                    continue
                if i + 7 < n and body[i + 4] == 0x90 and body[i + 5] in (0x84, 0x85) and body[i + 6] == tm and is_j(i + 7):
                    pat.append(i)
                    i += 5
                    continue
        i += 1
    return raw, pat


def patch_binary(path: Path, dry_run: bool = False) -> str:
    data = bytearray(path.read_bytes())
    orig_sha = hashlib.sha256(data).hexdigest()
    edits, pat_n, funcs = [], 0, []
    for fmt, arch, base, end, t_va, t_fo, t_sz, secs in _parse_slices(data):
        pcln = _find_pcln(data, base, end, 4 if arch == "arm64" else 1)
        if not pcln:
            continue
        _, ft, pt, nfunc, _ = pcln
        tbase = _text_base(data, fmt, arch, t_va, t_fo, t_sz, secs, pcln)
        has_mm, hits = False, []
        for i in range(nfunc):
            eoff, foff = struct.unpack_from("<II", data, pt + i * 8)
            if pt + foff + 8 > end:
                continue
            noff = struct.unpack_from("<Ii", data, pt + foff)[1]
            if noff < 0 or ft + noff >= end:
                continue
            ne = data.find(b"\x00", ft + noff, end)
            if ne < 0:
                continue
            nm = data[ft + noff:ne].decode("latin1", "ignore")
            if nm == "runtime.memmove":
                has_mm = True
            elif _is_auth_func(nm):
                sz = (struct.unpack_from("<II", data, pt + (i + 1) * 8)[0] - eoff) if i + 1 < nfunc else 0
                if 0 < sz <= 65536:
                    hits.append((nm, eoff, sz))
        if not has_mm:
            continue
        for nm, eoff, sz in hits:
            st = tbase + eoff
            if st + sz > end:
                continue
            r, p = _scan_body(bytes(data[st:st + sz]), arch)
            if r or p:
                funcs.append(nm)
            for rel, repl in r:
                edits.append((st + rel, repl))
            pat_n += len(p)

    if not edits and pat_n > 0:
        return f"already patched ({pat_n} site(s))"
    if not edits:
        return "no matching auth sites (skipped safely)"
    if dry_run:
        return f"dry-run: {len(edits)} site(s) in {len(funcs)} func(s)"

    st_file = data_dir() / "patch-state.json"
    state = json.loads(st_file.read_text("utf-8")) if st_file.is_file() else {}
    key = str(path.resolve())
    prev = state.get(key)
    if not prev or (orig_sha != prev.get("patched_sha256") and orig_sha != prev.get("orig_sha256")):
        bdir = data_dir() / "backups"
        bdir.mkdir(parents=True, exist_ok=True)
        bpath = bdir / f"{orig_sha[:16]}_{path.name}.bak"
        if not bpath.is_file():
            shutil.copy2(path, bpath)
        state[key] = {"backup": str(bpath), "orig_sha256": orig_sha}

    for off, repl in edits:
        data[off:off + len(repl)] = repl
    new_sha = hashlib.sha256(data).hexdigest()
    tmp = Path(tempfile.mktemp(dir=str(path.parent), prefix=".ag_tmp_"))
    try:
        tmp.write_bytes(data)
        shutil.copymode(path, tmp)
        os.replace(tmp, path)
    finally:
        if tmp.exists():
            tmp.unlink(missing_ok=True)

    if platform.system() == "Darwin":
        subprocess.run(["codesign", "--force", "--sign", "-", str(path)], stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
        subprocess.run(["xattr", "-dr", "com.apple.quarantine", str(path)], stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)

    state[key]["patched_sha256"] = new_sha
    st_file.parent.mkdir(parents=True, exist_ok=True)
    st_file.write_text(json.dumps(state, indent=2) + "\n", "utf-8")
    return f"patched {len(edits)} site(s) in {len(funcs)} func(s)"


def rollback_all() -> None:
    st_file = data_dir() / "patch-state.json"
    if not st_file.is_file():
        print("Нет записей о патчах для отката.")
        return
    state = json.loads(st_file.read_text("utf-8"))
    remaining = {}
    for target_str, info in state.items():
        tgt, bak = Path(target_str), Path(info["backup"])
        if not tgt.is_file() or not bak.is_file():
            print(f"[SKIP] Не найден файл/бэкап: {tgt}")
            continue
        if sha256_file(tgt) == info["orig_sha256"]:
            print(f"[OK] Уже оригинальный: {tgt.name}")
            continue
        if sha256_file(bak) != info["orig_sha256"]:
            print(f"[ERR] Повреждён бэкап {bak}; файл не тронут.")
            remaining[target_str] = info
            continue
        shutil.copy2(bak, tgt)
        if platform.system() == "Darwin":
            subprocess.run(["codesign", "--force", "--sign", "-", str(tgt)], stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
        print(f"[RESTORED] {tgt}")
    if remaining:
        st_file.write_text(json.dumps(remaining, indent=2) + "\n", "utf-8")
    else:
        st_file.unlink(missing_ok=True)


# --- Discovery & Launcher (Windows / macOS / Linux) ---

_BAD_EXTS = (".log", ".txt", ".json", ".js", ".mjs", ".cjs", ".map", ".md", ".yml", ".yaml",
             ".toml", ".lock", ".pid", ".sock", ".sig", ".sha256", ".bak", ".tmp", ".dll", ".so", ".dylib", ".pdb")
_SKIP_DIRS = {"node_modules", ".git", "Cache", "Code Cache", "GPUCache", "CachedData", "DawnCache", "Crashpad"}


def _is_valid_patch_target(p: Path) -> bool:
    if not p.is_file():
        return False
    n = p.name.lower()
    if any(bad in n for bad in ("desktop-rtc", "helper", "launcher")) or n.endswith(_BAD_EXTS):
        return False
    return (
        n.startswith("language_server")
        or n in ("agy", "agy.exe")
        or n in ("geminiconnector", "geminiconnector.exe", "gemini_connector.exe")
    )


def _running_target_procs() -> list[str]:
    s = platform.system()
    cf = getattr(subprocess, "CREATE_NO_WINDOW", 0)
    names = ("antigravity", "language_server", "geminiconnector", "gemini")
    found: list[str] = []
    try:
        if s == "Windows":
            out = subprocess.check_output(["tasklist", "/FO", "CSV", "/NH"], text=True, encoding="oem", errors="replace", timeout=3, creationflags=cf)
            for line in out.splitlines():
                nm = line.split(",", 1)[0].strip('"')
                low = nm.lower()
                if any(k in low for k in names) and "bypass" not in low and nm not in found:
                    found.append(nm)
        else:
            out = subprocess.check_output(["ps", "-A", "-o", "comm="], text=True, errors="replace", timeout=3)
            for line in out.splitlines():
                nm = Path(line.strip()).name
                low = nm.lower()
                if any(k in low for k in names) and "bypass" not in low and nm not in found:
                    found.append(nm)
    except Exception:
        pass
    return found


def discover_targets(cfg: dict) -> tuple[list[Path], list[Path]]:
    s = platform.system()
    home = Path.home()
    roots: list[Path] = [Path(x) for x in cfg.get("custom_paths", []) if x]
    if s == "Windows":
        la = Path(os.environ.get("LOCALAPPDATA", ""))
        ad = Path(os.environ.get("APPDATA", ""))
        pf = Path(os.environ.get("ProgramFiles", r"C:\Program Files"))
        roots += [
            # Antigravity
            la / "Programs/Antigravity", la / "Programs/Antigravity IDE", la / "Antigravity",
            pf / "Antigravity", pf / "Antigravity IDE", ad / "Antigravity",
            home / ".antigravity", home / ".antigravity-ide", home / ".antigravity-server", home / ".gemini",
            # Gemini Desktop
            la / "Google/Gemini", la / "Programs/Google/Gemini", ad / "Google/Gemini",
            pf / "Google/Gemini",
        ]
    elif s == "Darwin":
        roots += [
            Path("/Applications/Antigravity.app"), Path("/Applications/Antigravity IDE.app"),
            home / "Applications/Antigravity.app", home / "Applications/Antigravity IDE.app",
            home / ".antigravity", home / ".antigravity-ide", home / ".antigravity-server", home / ".gemini",
            Path("/Applications/Gemini.app"), home / "Applications/Gemini.app",
        ]
    else:
        roots += [
            Path("/opt/Antigravity"), Path("/opt/antigravity"), Path("/usr/share/antigravity"),
            Path("/usr/lib/antigravity"), home / ".local/share/antigravity",
            home / ".antigravity", home / ".antigravity-ide", home / ".antigravity-server", home / ".gemini",
            Path("/opt/google/gemini"), Path("/usr/share/google/gemini"),
            home / ".local/share/google/gemini",
        ]

    for ext_root in (home / ".vscode/extensions", home / ".cursor/extensions", home / ".windsurf/extensions"):
        if ext_root.is_dir():
            for child in ext_root.iterdir():
                if child.is_dir() and "antigravity" in child.name.lower():
                    roots.append(child)

    apps, patchables = [], []
    seen_p: set[Path] = set()
    for r in roots:
        if not r.exists():
            continue
        if r.is_file():
            if _is_valid_patch_target(r) and r.resolve() not in seen_p:
                seen_p.add(r.resolve())
                patchables.append(r)
            continue
        if s == "Darwin" and r.suffix == ".app":
            macos_dir = r / "Contents/MacOS"
            if macos_dir.is_dir():
                want = r.stem.lower()
                for b in sorted(macos_dir.iterdir()):
                    if b.is_file() and os.access(b, os.X_OK) and b.name.lower() == want:
                        if b not in apps:
                            apps.append(b)
                        break
        for root_d, dirs, files in os.walk(r):
            depth = len(Path(root_d).relative_to(r).parts)
            dirs[:] = [d for d in dirs if d not in _SKIP_DIRS] if depth < 6 else []
            for fn in files:
                fp = Path(root_d) / fn
                low = fn.lower()
                if s == "Windows" and low in ("antigravity.exe", "antigravity ide.exe", "gemini.exe") and fp not in apps:
                    apps.append(fp)
                elif s == "Linux" and low in ("antigravity", "antigravity-ide", "gemini") and os.access(fp, os.X_OK) and fp not in apps:
                    apps.append(fp)
                if _is_valid_patch_target(fp) and fp.resolve() not in seen_p:
                    seen_p.add(fp.resolve())
                    patchables.append(fp)

    for cmd in ("agy", "antigravity"):
        w = shutil.which(cmd)
        if w:
            wp = Path(w).resolve()
            if _is_valid_patch_target(wp) and wp not in seen_p:
                seen_p.add(wp)
                patchables.append(wp)
    return apps, patchables


def _launch_apps(apps: list[Path], proxy_url: str, daily: bool) -> None:
    if not apps:
        return
    groups: dict[str, Path] = {}
    for a in apps:
        n = a.name.lower()
        kind = "gemini" if "gemini" in n else ("antigravity" if "antigravity" in n else "other")
        groups.setdefault(kind, a)
    for kind, app in groups.items():
        env = os.environ.copy()
        env.update({
            "HTTPS_PROXY": proxy_url, "https_proxy": proxy_url,
            "HTTP_PROXY": proxy_url, "http_proxy": proxy_url,
            "NO_PROXY": "localhost,127.0.0.1,::1", "no_proxy": "localhost,127.0.0.1,::1",
        })
        if daily and kind == "antigravity":
            env["CLOUD_CODE_URL"] = DAILY_URL
        cmd = [
            str(app),
            f"--proxy-server={proxy_url}",
            "--proxy-bypass-list=localhost;127.0.0.1;[::1]",
        ]
        print(f"[LAUNCH] {app}")
        try:
            subprocess.Popen(cmd, env=env)
        except OSError as e:
            print(f"[WARN] Не удалось запустить {app}: {e}")


def run_diag(cfg: dict) -> None:
    vpn = detect_vpn()
    print(f"OS: {platform.system()} {platform.machine()} | Mode: {cfg['mode']} | VPN: {'ON' if vpn else 'OFF'}")
    print("\nПроверка SmartDNS-провайдеров (gemini.google.com):")
    q = build_dns_a("gemini.google.com")
    for pr in (cfg.get("doh") or DOH_PROVIDERS):
        ips = query_provider_a(pr, q)
        good = [ip for ip in ips if not is_excluded_ip(ip)]
        if good:
            print(f"  [OK]   {pr['name']:16s} -> {', '.join(good)}")
        elif ips:
            print(f"  [SKIP] {pr['name']:16s} -> отфильтровано (Google/RU IP: {', '.join(ips)})")
        else:
            print(f"  [FAIL] {pr['name']:16s} -> нет ответа")

    print("\nПроверка маршрутов SmartDNS (HTTPS HEAD):")
    p = ConnectProxy(cfg)
    for host in (
        # Antigravity
        "cloudcode-pa.googleapis.com",
        "daily-cloudcode-pa.googleapis.com",
        "antigravity-pa.googleapis.com",
        # Gemini
        "gemini.google.com",
        "generativelanguage.googleapis.com",
        "robinfrontend-pa.googleapis.com",
        "jnn-pa.googleapis.com",
    ):
        ip = p.resolve_smart(host)
        rtt = probe_head(host, ip) if ip else None
        st = f"OK -> {ip} ({rtt:.0f} ms)" if (ip and rtt is not None) else "FAIL"
        print(f"  {host:38s}: {st}")

    procs = _running_target_procs()
    if procs:
        print(f"\n[WARN] Сейчас запущены процессы: {', '.join(procs)} (закрой Antigravity/Gemini перед запуском!)")

    apps, bins = discover_targets(cfg)
    print(f"\nНайдено приложений: {len(apps)}, бинарников для патча: {len(bins)}")
    for a in apps:
        print(f"  [app] {a}")
    for b in bins:
        try:
            st = patch_binary(b, dry_run=True)
        except Exception as e:
            st = f"err: {e}"
        print(f"  [bin] {b} [{st}]")


def run_proxy_and_launch(cfg: dict, do_patch: bool, launch_app: bool) -> None:
    procs = _running_target_procs()
    if procs and (do_patch or launch_app):
        print(f"[WARN] Обнаружены запущенные процессы: {', '.join(procs)}")
        print("       Полностью закрой Antigravity/Gemini (и трей/Диспетчер задач), иначе прокси/патч могут не примениться!\n")

    apps, bins = discover_targets(cfg)
    if do_patch:
        if not bins:
            print("[INFO] Бинарники language_server/agy/GeminiConnector не найдены автоматически (запуск только с прокси).")
        for b in bins:
            try:
                print(f"[PATCH] {b.name}: {patch_binary(b)}")
            except PermissionError:
                print(f"[WARN] Нет прав на запись {b} (закрой приложение или запусти от админа/sudo).")
            except Exception as e:
                print(f"[WARN] {b.name}: {e}")

    proxy = ConnectProxy(cfg)
    port = proxy.start()
    proxy_url = f"http://127.0.0.1:{port}"

    # Pre-warm SmartDNS relays for both Antigravity and Gemini
    if cfg.get("mode") in ("auto", "smartdns_only") and not (cfg.get("mode") == "auto" and proxy.vpn_on()):
        print("[INFO] Подбираю быстрый SmartDNS-релей...")
        for h in ("cloudcode-pa.googleapis.com", "daily-cloudcode-pa.googleapis.com",
                  "gemini.google.com", "robinfrontend-pa.googleapis.com"):
            ip = proxy.resolve_smart(h)
            print(f"[SMARTDNS] {h}: {ip or 'FAIL'}")

    daily = proxy.use_daily()
    print(f"\n[OK] Прокси запущен: {proxy_url} | Режим: {cfg['mode']} | VPN: {'ON' if proxy.vpn_on() else 'OFF'}")
    if daily:
        print(f"[INFO] Основной cloudcode-pa недоступен -> переключено на {DAILY_URL} (только для Antigravity)")

    print("Для терминала / CLI / браузера:")
    if platform.system() == "Windows":
        print(f"  set HTTPS_PROXY={proxy_url}")
        if daily:
            print(f"  set CLOUD_CODE_URL={DAILY_URL}")
    else:
        print(f"  export HTTPS_PROXY={proxy_url}" + (f" CLOUD_CODE_URL={DAILY_URL}" if daily else ""))

    if launch_app:
        if apps:
            _launch_apps(apps, proxy_url, daily)
        else:
            print("[INFO] Ни Antigravity, ни Gemini Desktop не найдены в стандартных папках — прокси работает в этом окне.")
            print("       Для веб-версии Gemini: настрой прокси в браузере вручную (или расширением-переключателем).")

    print("\nНе закрывай это окно, пока пользуешься Antigravity/Gemini (Ctrl+C для выхода)...")
    try:
        while True:
            time.sleep(1)
    except KeyboardInterrupt:
        proxy.stop()


def selftest() -> int:
    assert is_excluded_ip("142.250.74.14") and is_excluded_ip("172.217.16.14") and is_excluded_ip("127.0.0.1")
    assert is_excluded_ip("31.31.207.68") and is_excluded_ip("193.233.112.67")
    assert not is_excluded_ip("153.80.200.170")
    q = build_dns_a("cloudcode-pa.googleapis.com")
    fake_resp = (
        q[:2] + struct.pack("!HHHHH", 0x8180, 1, 1, 0, 0) + q[12:]
        + b"\xc0\x0c\x00\x01\x00\x01\x00\x00\x00\x3c\x00\x04\x99\x50\xc8\xaa"
    )
    assert parse_dns_a(fake_resp) == ["153.80.200.170"]

    x64_sample = bytearray(b"\x48\x85\xc9\x0f\x84\x10\x00\x00\x00\x80\x79\x08\x00\x0f\x85\x20\x00\x00\x00")
    raw, pat = _scan_body(bytes(x64_sample), "x64")
    assert len(raw) == 1 and raw[0][0] == 9 and not pat
    x64_sample[9:13] = raw[0][1]
    raw2, pat2 = _scan_body(bytes(x64_sample), "x64")
    assert not raw2 and pat2 == [9]

    arm_sample = bytearray(struct.pack("<II", 0x39402102, 0x34000042))
    raw, pat = _scan_body(bytes(arm_sample), "arm64")
    assert len(raw) == 1 and raw[0][0] == 0 and not pat
    arm_sample[0:4] = raw[0][1]
    raw2, pat2 = _scan_body(bytes(arm_sample), "arm64")
    assert not raw2 and pat2 == [0]

    p = ConnectProxy({"mode": "direct", "port": 0, "doh": [], "extra_domains": []})
    # Antigravity
    assert p.is_ai("us-central1-aiplatform.googleapis.com")
    assert p.is_ai("content-push.googleapis.com")
    # Gemini
    assert p.is_ai("gemini.google.com")
    assert p.is_ai("robinfrontend-pa.googleapis.com")
    assert p.is_ai("jnn-pa.googleapis.com")
    assert p.is_ai("accounts.google.com")
    assert p.is_core_ai("gemini.google.com")
    assert p.is_core_ai("robinfrontend-pa.googleapis.com")
    assert not p.is_core_ai("accounts.google.com")
    port = p.start(0)
    try:
        with socket.create_connection(("127.0.0.1", port), timeout=3) as s:
            s.sendall(b"GET / HTTP/1.1\r\nHost: x\r\n\r\n")
            assert b"405" in s.recv(128)
    finally:
        p.stop()
    print(f"PASS selftest v{VERSION} ({platform.system()} {platform.machine()})")
    return 0


def menu(cfg: dict) -> int:
    while True:
        print(f"\n=== Antigravity + Gemini RU Bypass v{VERSION} ===")
        print(f"Режим: {cfg['mode']} | VPN: {'ON' if detect_vpn() else 'OFF'} | Конфиг: {data_dir() / 'config.json'}")
        print("[1] Запустить Antigravity/Gemini с обходом (патч + прокси + запуск)")
        print("[2] Только прокси + запуск (без патча файлов)")
        print("[3] Только патч (Antigravity language_server / GeminiConnector)")
        print("[4] Откатить патч (вернуть оригинальные файлы)")
        print("[5] Проверить связь (SmartDNS / DoH / бинарники)")
        print("[6] Сменить режим (auto -> vpn_only -> smartdns_only -> direct)")
        print("[0] Выход")
        ch = input("\nВыбор [0-6]: ").strip()
        if ch == "1":
            run_proxy_and_launch(cfg, do_patch=True, launch_app=True)
        elif ch == "2":
            run_proxy_and_launch(cfg, do_patch=False, launch_app=True)
        elif ch == "3":
            _, bins = discover_targets(cfg)
            if not bins:
                print("Бинарники не найдены. Добавь путь в config.json -> custom_paths.")
            for b in bins:
                try:
                    print(f"  {b}: {patch_binary(b)}")
                except Exception as e:
                    print(f"  {b}: [ERR] {e}")
        elif ch == "4":
            rollback_all()
        elif ch == "5":
            run_diag(cfg)
        elif ch == "6":
            modes = ["auto", "vpn_only", "smartdns_only", "direct"]
            cfg["mode"] = modes[(modes.index(cfg["mode"]) + 1) % len(modes)]
            save_cfg(cfg)
            print(f"Новый режим: {cfg['mode']}")
        elif ch == "0":
            return 0


def main() -> int:
    ap = argparse.ArgumentParser(description="Antigravity + Gemini Desktop RU Bypass")
    ap.add_argument("cmd", nargs="?", choices=["run", "proxy", "patch", "rollback", "diag"])
    ap.add_argument("--version", action="store_true")
    ap.add_argument("--selftest", action="store_true")
    ap.add_argument("--dry-run", action="store_true")
    args = ap.parse_args()
    if args.version:
        print(f"antigravity-gemini-ru-bypass v{VERSION}")
        return 0
    if args.selftest:
        return selftest()
    cfg = load_cfg()
    if args.cmd == "run":
        run_proxy_and_launch(cfg, True, True)
        return 0
    if args.cmd == "proxy":
        run_proxy_and_launch(cfg, False, False)
        return 0
    if args.cmd == "patch":
        for b in discover_targets(cfg)[1]:
            print(f"{b}: {patch_binary(b, args.dry_run)}")
        return 0
    if args.cmd == "rollback":
        rollback_all()
        return 0
    if args.cmd == "diag":
        run_diag(cfg)
        return 0
    return menu(cfg)


if __name__ == "__main__":
    sys.exit(main())
