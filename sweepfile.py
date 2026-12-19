#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""
idrac9_sweep.py - iDRAC9-only subnet/file sweeper with CVE mapping and alerting

Pairs with idrac9_chain.py. Finds iDRAC9 controllers, extracts firmware,
maps applicable CVEs (3705/3706/3707/21538/24422/25943/23855), scores risk,
and alerts only on iDRAC9.

Targets come from -n and/or -f files, one per line:
    10.0.0.14
    10.0.0.15:8443
    10.0.0.16:80
    [fd00::10]:443
    10.1.0.0/24
    # comment

No pip. Python 3.8+.

usage:
  python3 idrac9_sweep.py -f ips.txt
  python3 idrac9_sweep.py -f ips.txt -f more.txt --deep --only-vuln -o hits.json
  python3 idrac9_sweep.py -n 10.0.0.0/24 --watch 900 --webhook https://discord.com/api/webhooks/...
"""

import argparse, csv, hashlib, json, os, random, re, socket, ssl, sys
import threading, time, urllib.request, urllib.error
from concurrent.futures import ThreadPoolExecutor, as_completed
from datetime import datetime, timezone

VERSION = "1.2.0"
UA = f"Mozilla/5.0 (idrac9_sweep/{VERSION})"

# ---------------------------------------------------------------------------
# CVE table - same set as the exploit script, with triage metadata
# ---------------------------------------------------------------------------

CVES = {
    "CVE-2019-3705": {"cvss": 8.1, "unauth": True,  "kind": "web stack overflow (DoS/RCE oracle)"},
    "CVE-2019-3706": {"cvss": 8.6, "unauth": True,  "kind": "web interface auth bypass"},
    "CVE-2019-3707": {"cvss": 8.6, "unauth": True,  "kind": "WS-MAN auth bypass"},
    "CVE-2021-21538": {"cvss": 9.6, "unauth": True,  "kind": "virtual console auth bypass"},
    "CVE-2022-24422": {"cvss": 9.6, "unauth": True,  "kind": "VNC console auth bypass"},
    "CVE-2024-25943": {"cvss": 7.6, "unauth": True,  "kind": "IPMI session hijack"},
    "CVE-2026-23855": {"cvss": 7.2, "unauth": False, "kind": "OS command injection (needs admin)"},
}

# fixed-in versions, from Dell DSA-2019-028 / 2021-082 / 2022-068 / 2024-099 / 2026-392
RANGES = {
    "CVE-2019-3705": {"lt": "3.30.30.30"},
    "CVE-2019-3706": {"lt": "3.24.24.24"},
    "CVE-2019-3707": {"lt": "3.30.30.30"},
    "CVE-2021-21538": {"gte": "4.40.00.00", "lt": "4.40.10.00"},
    "CVE-2022-24422": {"gte": "5.00.00.00", "lt": "5.10.10.00"},
    "CVE-2024-25943": {"lt": "7.10.50.00"},
    "CVE-2026-23855": {"lt": "7.30.10.50"},
}

PORTS = [443, 8443, 80, 8080, 5900, 5901]
FW_RE = re.compile(r"\b(\d{1,2}\.\d{2}\.\d{2}\.\d{2,3})\b")

# ---------------------------------------------------------------------------
# logging
# ---------------------------------------------------------------------------

class C:
    R = "\033[0m"; B = "\033[1m"; DIM = "\033[2m"
    RED = "\033[31m"; GRN = "\033[32m"; YEL = "\033[33m"
    BLU = "\033[36m"; MAG = "\033[35m"; WHT = "\033[37m"

class Log:
    color = True; verbose = False; quiet = False
    _lock = threading.Lock()
    _prog = {"done": 0, "total": 0}

    @classmethod
    def _p(cls, tag, col, msg):
        with cls._lock:
            if cls.quiet and tag in ("DBG", "INFO"): return
            if not cls.quiet and cls._prog["total"]:
                sys.stdout.write("\r" + " " * 82 + "\r")
            ts = datetime.now().strftime("%H:%M:%S")
            t = f"{col}{tag:5}{C.R}" if cls.color else f"{tag:5}"
            print(f"{C.DIM if cls.color else ''}{ts}{C.R if cls.color else ''} {t} {msg}", flush=True)

    @classmethod
    def info(cls, m): cls._p("INFO", C.BLU, m)
    @classmethod
    def ok(cls, m):   cls._p("OK", C.GRN, m)
    @classmethod
    def warn(cls, m): cls._p("WARN", C.YEL, m)
    @classmethod
    def err(cls, m):  cls._p("ERR", C.RED, m)
    @classmethod
    def dbg(cls, m):
        if cls.verbose: cls._p("DBG", C.DIM, m)

    @classmethod
    def alert(cls, host, port, fw, hits, score):
        top = max(hits, key=lambda c: CVES[c]["cvss"])
        line = (f"{C.B if cls.color else ''}[ALERT]{C.R if cls.color else ''} "
                f"{host}:{port} iDRAC9 fw={fw or '?'} score={score:.1f} "
                f"cves={','.join(hits)}  -> {top} {CVES[top]['kind']}")
        cls._p("ALERT", C.MAG, line)

    @classmethod
    def tick(cls, host=""):
        with cls._lock:
            cls._prog["done"] += 1
            if cls._prog["total"]:
                pct = cls._prog["done"] * 100 // max(1, cls._prog["total"])
                bar = "#" * (pct // 4) + "." * (25 - pct // 4)
                sys.stdout.write(f"\r{C.DIM if cls.color else ''}[{bar}] "
                                 f"{cls._prog['done']}/{cls._prog['total']} "
                                 f"{pct:3d}%  {host[:26]:<26}{C.R if cls.color else ''}")
                sys.stdout.flush()

# ---------------------------------------------------------------------------
# helpers
# ---------------------------------------------------------------------------

def vt(v):
    p = re.findall(r"\d+", v or "")
    return tuple(int(x) for x in (p + ["0"] * 4)[:4]) if p else ()

def vlt(a, b):
    ta, tb = vt(a), vt(b)
    return bool(ta and tb and ta < tb)

def applies(cve, fw):
    r = RANGES[cve]
    if "lt" in r and not vlt(fw, r["lt"]): return False
    if "gte" in r and vlt(fw, r["gte"]): return False
    return True

def url_host(h):
    return f"[{h}]" if ":" in h else h

def chain_cmd(host, port, cve):
    p = f" -p {port}" if port and port != 443 else ""
    return f"python3 idrac9_chain.py -t {host}{p} -e {cve}"

def tcp(host, port, t=1.5):
    try:
        s = socket.create_connection((host, port), t); s.close(); return True
    except Exception:
        return False

def http(host, port, path="/", data=None, headers=None, t=6, method=None):
    scheme = "https" if port in (443, 8443) else "http"
    url = f"{scheme}://{url_host(host)}:{port}{path}"
    h = {"User-Agent": UA, "Accept": "*/*", "Connection": "close"}
    if headers: h.update(headers)
    ctx = ssl._create_unverified_context(); ctx.check_hostname = False
    try:
        ctx.set_ciphers("DEFAULT@SECLEVEL=0")
    except Exception: pass
    try: ctx.minimum_version = ssl.TLSVersion.TLSv1
    except Exception: pass
    req = urllib.request.Request(url, data=data.encode() if isinstance(data, str) else data,
                                 headers=h, method=method or ("POST" if data else "GET"))
    try:
        with urllib.request.urlopen(req, timeout=t, context=ctx) as r:
            return r.status, dict(r.headers), r.read(200_000)
    except urllib.error.HTTPError as e:
        try: b = e.read(200_000)
        except Exception: b = b""
        return e.code, dict(e.headers or {}), b
    except Exception:
        return 0, {}, b""

def cert_strings(host, port, t=4):
    """Pull the DER cert and return printable runs - iDRAC certs say iDRAC/Dell."""
    ctx = ssl._create_unverified_context(); ctx.check_hostname = False
    try:
        with socket.create_connection((host, port), t) as s:
            with ctx.wrap_socket(s) as ss:
                der = ss.getpeercert(binary_form=True) or b""
    except Exception:
        return ""
    return "".join(chr(b) if 32 <= b < 127 else "." for b in der)

# ---------------------------------------------------------------------------
# target parsing (files + inline, ip:port aware)
# ---------------------------------------------------------------------------

def parse_targets(items, files):
    """Accept ip, ip:port, host:port, [v6]:port, CIDR, and files of the same.
    Returns a de-duplicated list of (host, port|None)."""
    import ipaddress
    raw, out, seen = list(items or []), [], set()
    for f in (files or []):
        try:
            with open(f, "r", encoding="utf-8", errors="replace") as fh:
                for n, line in enumerate(fh, 1):
                    line = line.split("#", 1)[0].strip()
                    if not line: continue
                    if " " in line:
                        Log.warn(f"{f}:{n} whitespace in '{line}', using first token")
                        line = line.split()[0]
                    raw.append(line)
        except OSError as e:
            Log.err(f"cannot read {f}: {e}")

    for tok in raw:
        tok = tok.strip()
        if not tok: continue
        host, port = tok, None
        m = re.match(r"^\[([^\]]+)\](?::(\d+))?$", tok)
        if m:
            host, port = m.group(1), m.group(2)
        elif tok.count(":") == 1:
            h, _, p = tok.partition(":")
            if p.isdigit(): host, port = h, p
            else: Log.warn(f"bad target '{tok}' - port not numeric"); continue
        elif tok.count(":") > 1 and not tok.startswith("["):
            host = tok                                    # bare ipv6 literal
        if not host: continue
        try:
            net = ipaddress.ip_network(host, strict=False)
            if "/" in host and net.num_addresses > 2:
                for ip in net.hosts():
                    k = f"{ip}|{port}"
                    if k in seen: continue
                    seen.add(k); out.append((str(ip), int(port) if port else None))
                continue
        except ValueError:
            pass
        k = f"{host}|{port}"
        if k in seen: continue
        seen.add(k); out.append((host, int(port) if port else None))
    return out

# ---------------------------------------------------------------------------
# fingerprint
# ---------------------------------------------------------------------------

def fingerprint(host, args, ports=None):
    """Return a dict if this is an iDRAC9, else None."""
    fp = {"host": host, "gen": None, "fw": None, "ports": [], "model": None,
          "signals": [], "cert": "", "svc": []}

    for p in (ports or args.ports or PORTS):
        if tcp(host, p, args.timeout):
            fp["ports"].append(p)
    if not fp["ports"]:
        return None

    web = [p for p in fp["ports"] if p in (443, 8443, 80, 8080)]
    if not web:
        return None

    for port in web:
        st, hd, body = http(host, port, "/", t=args.timeout)
        txt = body.decode("utf-8", "replace")
        low = txt.lower()
        realm = hd.get("WWW-Authenticate", "").lower()
        server = hd.get("Server", "").lower()

        if "idrac" in realm: fp["signals"].append("digest-realm")
        if "idrac" in low: fp["signals"].append("body")
        if "restgui" in low: fp["signals"].append("restgui")
        if "idrac" in server: fp["signals"].append("server-header")
        if "idrac" in hd.get("Location", "").lower(): fp["signals"].append("redirect")

        if st == 0 and not fp["signals"]: continue

        for pat in (r"\biDRAC\s*([0-9])\b", r'"generation"\s*:\s*"?([0-9])',
                    r"gen(?:eration)?\s*[=:]\s*([0-9])"):
            m = re.search(pat, txt, re.I)
            if m: fp["gen"] = int(m.group(1)); break
        if fp["gen"] is None and re.search(r"\bidrac9\b", low):
            fp["gen"] = 9; fp["signals"].append("idrac9-string")

        m = FW_RE.search(txt)
        if m: fp["fw"] = m.group(1)
        for extra in ("/restgui/app.js", "/restgui/js/version.js",
                      "/session?username=&password=", "/redfish/v1"):
            if fp["fw"]: break
            _, _, b2 = http(host, port, extra, t=args.timeout)
            m = FW_RE.search(b2.decode("utf-8", "replace"))
            if m: fp["fw"] = m.group(1)

        m = re.search(r"<title>([^<]{0,120})</title>", txt, re.I)
        if m: fp["model"] = m.group(1).strip()

        if port in (443, 8443):
            fp["cert"] = cert_strings(host, port)
            cl = fp["cert"].lower()
            if "idrac" in cl: fp["signals"].append("tls-cn")
            if "dell" in cl: fp["signals"].append("tls-o=dell")
        fp["port"] = port
        if fp["signals"]: break

    if not fp["signals"]:
        return None

    if not fp["fw"] and args.user:
        fp["fw"] = auth_fw(host, fp.get("port", web[0]), args.user, args.pw, args.timeout)

    if fp["gen"] is None and fp["fw"]:
        t = vt(fp["fw"])
        maj = t[0] if t else 0
        if 3 <= maj <= 7: fp["gen"] = 9
        elif maj == 2: fp["gen"] = 8

    if fp["gen"] != 9:
        if args.loose and fp["gen"] is None: fp["gen"] = 9
        else: return None
    return fp

def auth_fw(host, port, user, pw, t):
    body = json.dumps({"UserName": user, "Password": pw, "SessionType": "ForwardOnly"})
    st, hd, _ = http(host, port, "/session", body,
                     {"Content-Type": "application/json"}, t)
    if st not in (200, 201): return None
    tok = hd.get("X-Auth-Token")
    if not tok: return None
    st, _, b = http(host, port, "/redfish/v1/Managers/iDRAC.Embedded.1",
                    headers={"X-Auth-Token": tok}, t=t)
    if st == 200:
        try:
            return json.loads(b.decode("utf-8", "replace")).get("FirmwareVersion")
        except Exception: return None
    return None

def deep_services(host, fp, args):
    """Only on hits: confirm console / IPMI exposure."""
    if udp_ipmi(host, args.timeout): fp["svc"].append("ipmi")
    for p in (5900, 5901, 5902):
        if tcp(host, p, 1.0): fp["svc"].append(f"vnc{p}"); break
    if tcp(host, 22, 1.0): fp["svc"].append("ssh")
    return fp

def udp_ipmi(host, t=1.5):
    msg = bytes([0x20, 0x00, 0xDC, 0x81, 0x01, 0x01, 0xFD])
    try:
        s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM); s.settimeout(t)
        s.sendto(b"\x06\x00\xff\x07" + b"\x00" * 9 + msg, (host, 623))
        d, _ = s.recvfrom(512); s.close()
        return d[:4] == b"\x06\x00\xff\x07"
    except Exception:
        return False

# ---------------------------------------------------------------------------
# classification
# ---------------------------------------------------------------------------

def classify(fp):
    fw = fp.get("fw")
    if not fw: return [], 0.0
    hits = [c for c in CVES if applies(c, fw)]
    score = sum(CVES[c]["cvss"] for c in hits) + 2 * sum(1 for c in hits if CVES[c]["unauth"])
    return hits, round(score, 1)

# ---------------------------------------------------------------------------
# alerting / state
# ---------------------------------------------------------------------------

class State:
    def __init__(self, path):
        self.path = path
        self.data = {}
        if path and os.path.exists(path):
            try:
                with open(path) as f: self.data = json.load(f)
            except Exception: self.data = {}
        self.lock = threading.Lock()

    def sig(self, host, port, fw, hits):
        return hashlib.sha256(
            f"{host}:{port}|{fw}|{','.join(sorted(hits))}".encode()).hexdigest()[:16]

    def is_new(self, host, port, fw, hits):
        s = self.sig(host, port, fw, hits)
        key = f"{host}:{port}"
        with self.lock:
            old = self.data.get(key)
            if old and old.get("sig") == s: return False
            self.data[key] = {"sig": s, "fw": fw, "hits": hits,
                              "ts": datetime.now(timezone.utc).isoformat()}
            return True

    def save(self):
        if not self.path: return
        with self.lock:
            try:
                with open(self.path, "w") as f: json.dump(self.data, f, indent=2)
            except Exception as e: Log.dbg(f"state save: {e!r}")

def notify(args, fp, hits, score):
    if args.no_alert: return
    Log.alert(fp["host"], fp.get("port", 443), fp.get("fw"), hits, score)
    top = max(hits, key=lambda c: CVES[c]["cvss"])
    Log.info(f"   next: {chain_cmd(fp['host'], fp.get('port'), top)}")
    if args.bell:
        sys.stdout.write("\a"); sys.stdout.flush()
    if args.webhook:
        msg = (f"**iDRAC9 {fp['host']}:{fp.get('port')}** fw `{fp.get('fw')}` score {score}\n"
               f"CVEs: {', '.join(hits)}\n"
               f"`{chain_cmd(fp['host'], fp.get('port'), top)}`")
        payload = {"content": msg} if "discord" in args.webhook else {"text": msg}
        try:
            req = urllib.request.Request(args.webhook, data=json.dumps(payload).encode(),
                                         headers={"Content-Type": "application/json"})
            urllib.request.urlopen(req, timeout=8).read()
        except Exception as e:
            Log.dbg(f"webhook: {e!r}")

# ---------------------------------------------------------------------------
# per-host worker
# ---------------------------------------------------------------------------

def worker(host, port, args, state, results, lock):
    try:
        fp = fingerprint(host, args, [port] if port else None)
        if not fp: return
        if args.deep: deep_services(host, fp, args)
        hits, score = classify(fp)
        fp["cves"] = hits
        fp["score"] = score
        fp["vulnerable"] = bool(hits) and max(CVES[c]["cvss"] for c in hits) >= args.min_cvss

        if not fp["fw"]:
            Log.warn(f"{host}:{fp.get('port')} iDRAC9, firmware unreadable - "
                     f"cannot map CVEs (supply --user/--pw)")
        with lock:
            results.append(fp)
        if fp["fw"] and hits and fp["vulnerable"]:
            if state.is_new(host, fp.get("port"), fp["fw"], hits):
                notify(args, fp, hits, score)
    except Exception as e:
        Log.dbg(f"{host}:{port}: {e!r}")
    finally:
        Log.tick(host)

# ---------------------------------------------------------------------------
# output
# ---------------------------------------------------------------------------

def render(results, args):
    rows = [r for r in results if r.get("cves") or not args.only_vuln]
    if args.only_vuln:
        rows = [r for r in rows if r.get("cves")]
    rows.sort(key=lambda r: (-r.get("score", 0), r["host"]))

    print()
    print((C.B if Log.color else "") + "=" * 104)
    print(f" RESULTS - {len(rows)} host(s)")
    print("=" * 104 + (C.R if Log.color else ""))
    if not rows:
        print(" no matching hosts")
        return
    print(f"{'HOST':<19}{'PORT':<7}{'GEN':<5}{'FIRMWARE':<14}{'SVC':<16}{'SCORE':<7}CVES")
    print("-" * 104)
    for r in rows:
        fw = r.get("fw") or "?"
        svc = ",".join(r.get("svc", []))[:15]
        cv = ",".join(r.get("cves", [])) or "none"
        col = C.RED if r.get("score", 0) >= 20 else (C.YEL if r.get("cves") else C.GRN)
        print(f"{(col if Log.color else '')}{r['host']:<19}{r.get('port', ''):<7}"
              f"{r.get('gen', '?'):<5}{fw:<14}{svc:<16}{r.get('score', 0):<7}"
              f"{cv}{C.R if Log.color else ''}")

    hist = {}
    for r in rows:
        for c in r.get("cves", []): hist[c] = hist.get(c, 0) + 1
    if hist:
        print("\n by CVE:")
        for c in sorted(hist, key=lambda x: -CVES[x]["cvss"]):
            print(f"   {c:<16}{CVES[c]['cvss']:<6}{hist[c]} host(s)   {CVES[c]['kind']}")

def export(results, args):
    if args.out:
        with open(args.out, "w") as f:
            json.dump({"tool": f"idrac9_sweep {VERSION}",
                       "ts": datetime.now(timezone.utc).isoformat(),
                       "targets": args.net, "files": args.file,
                       "hosts": results}, f, indent=2)
        Log.ok(f"json -> {args.out}")
    if args.csv:
        with open(args.csv, "w", newline="") as f:
            w = csv.writer(f)
            w.writerow(["host", "port", "generation", "firmware", "score", "cves", "services"])
            for r in results:
                w.writerow([r["host"], r.get("port", ""), r.get("gen"), r.get("fw", ""),
                            r.get("score", 0), ";".join(r.get("cves", [])),
                            ";".join(r.get("svc", []))])
        Log.ok(f"csv -> {args.csv}")

# ---------------------------------------------------------------------------
# main
# ---------------------------------------------------------------------------

def main():
    ap = argparse.ArgumentParser(
        prog="idrac9_sweep.py",
        description="iDRAC9-only sweeper with CVE mapping (pairs with idrac9_chain.py)",
        formatter_class=argparse.RawDescriptionHelpFormatter,
        epilog="""target file format (one per line, # comments allowed):
  10.0.0.14
  10.0.0.15:8443
  [fd00::10]:443
  10.1.0.0/24""")
    ap.add_argument("-n", "--net", action="append", default=[],
                    help="IP, host:port or CIDR - repeatable")
    ap.add_argument("-f", "--file", action="append", default=[],
                    help="target file, ip:port per line - repeatable")
    ap.add_argument("--ports", type=int, nargs="+", default=None,
                    help=f"default web ports for hosts without one (default {PORTS})")
    ap.add_argument("-w", "--workers", type=int, default=96)
    ap.add_argument("--timeout", type=float, default=4.0)
    ap.add_argument("--max-hosts", type=int, default=65536)
    ap.add_argument("--user", default=None, help="creds for authenticated firmware read")
    ap.add_argument("--pw", default=None)
    ap.add_argument("--deep", action="store_true", help="probe IPMI/VNC/SSH on hits")
    ap.add_argument("--loose", action="store_true", help="include unconfirmed generation")
    ap.add_argument("--only-vuln", action="store_true", help="hide clean hosts")
    ap.add_argument("--min-cvss", type=float, default=0.0, help="alert threshold")
    ap.add_argument("--watch", type=int, default=0, metavar="SEC",
                    help="re-sweep forever, alert only on new/changed hosts")
    ap.add_argument("--state", default="idrac9_sweep.state.json")
    ap.add_argument("--no-alert", action="store_true")
    ap.add_argument("--bell", action="store_true")
    ap.add_argument("--webhook", default=None, help="Discord or Slack URL")
    ap.add_argument("-o", "--out", default=None, help="JSON output")
    ap.add_argument("--csv", default=None, help="CSV output")
    ap.add_argument("--jitter", type=float, default=0.0)
    ap.add_argument("-v", "--verbose", action="store_true")
    ap.add_argument("-q", "--quiet", action="store_true")
    ap.add_argument("--no-color", action="store_true")
    a = ap.parse_args()

    Log.verbose, Log.quiet, Log.color = a.verbose, a.quiet, not a.no_color
    if a.user and not a.pw: a.pw = "calvin"
    if not a.net and not a.file:
        ap.error("give at least one -n or -f")

    targets = parse_targets(a.net, a.file)
    if not targets:
        Log.err("no valid targets parsed"); return
    if len(targets) > a.max_hosts:
        Log.warn(f"truncating {len(targets)} targets to {a.max_hosts}")
        targets = targets[:a.max_hosts]

    state = State(a.state)
    print((C.BLU if Log.color else "") + r"""
  _ _ _                             _
 (_) | |_ _ __ __ _  ___       ___  ___ __ _____ __
 | | | |_| | | (_| | (__      / __| \ V / -_) \ /  v%s  iDRAC9 only
 |_|_|\__|_|  \__,_|\___|     \___|  \_/\___/_\_\
""" % VERSION + (C.R if Log.color else ""))
    Log.info(f"{len(targets)} target(s) from {len(a.net)} inline / {len(a.file)} file(s), "
             f"{a.workers} workers")

    cycle = 0
    try:
        while True:
            cycle += 1
            results, lock = [], threading.Lock()
            Log._prog = {"done": 0, "total": len(targets)}
            t0 = time.time()
            with ThreadPoolExecutor(max_workers=a.workers) as pool:
                futs = []
                for h, p in targets:
                    futs.append(pool.submit(worker, h, p, a, state, results, lock))
                    if a.jitter: time.sleep(random.uniform(0, a.jitter))
                for _ in as_completed(futs): pass
            sys.stdout.write("\n")
            Log._prog["total"] = 0
            Log.ok(f"cycle {cycle} done in {time.time() - t0:.1f}s - "
                   f"{len(results)} iDRAC9, "
                   f"{sum(1 for r in results if r.get('cves'))} with mapped CVEs")
            render(results, a)
            export(results, a)
            state.save()
            if not a.watch: break
            Log.info(f"sleeping {a.watch}s")
            time.sleep(a.watch)
    except KeyboardInterrupt:
        Log.warn("interrupted")
        state.save()

if __name__ == "__main__":
    main()
