#!/usr/bin/env python3
"""
hashgate_name.py — Enhanced hash-based user enum scanner

Features:
  - multithreaded scanning
  - custom wordlists + built-in default
  - numeric ID ranges
  - multiple hash algorithms (md5/sha1/sha256/sha512)
  - auth cookie support
  - smart "not found" detection (status + body markers + response length)
  - JSON results output
  - optional proxy (Burp-friendly)

Usage:
  python hashgate_name.py "<base_url>" [--wordlist wl.txt] [--threads 20]
      [--algo md5] [--cookie "sess=abc"] [--range 0 1000]
      [--out results.json] [--proxy http://127.0.0.1:8080]
"""
import argparse
import hashlib
import json
import queue
import sys
import threading
import time
from pathlib import Path

import requests

try:
    from colorama import init, Fore, Style
    init(autoreset=True)
    G, R, Y, C, X = Fore.GREEN, Fore.RED, Fore.YELLOW, Fore.CYAN, Style.RESET_ALL
except ImportError:
    G = R = Y = C = X = ""

try:
    from tqdm import tqdm
    HAS_TQDM = True
except ImportError:
    HAS_TQDM = False
    class _NoBar:
        def __init__(self, total=0, **k): pass
        def update(self, n=1): pass
        def __enter__(self): return self
        def __exit__(self, *a): return False


DEFAULT_WORDS = [
    "admin", "Admin", "ADMIN", "administrator", "Administrator",
    "root", "Root", "superadmin", "SuperAdmin", "boss", "Boss",
    "manager", "Manager", "ceo", "CEO", "hr", "HR", "it", "IT",
    "support", "Support", "staff", "Staff", "employee", "Employee",
    "owner", "Owner", "director", "Director", "founder", "Founder",
    "sysadmin", "SysAdmin", "webmaster", "WebMaster", "test", "Test",
    "guest", "Guest", "user", "User", "null", "undefined", "0", "-1",
    "demo", "Demo", "dev", "Dev", "developer", "Developer",
    "ops", "Ops", "devops", "DevOps", "intern", "Intern",
    "guest1", "guest2", "admin1", "admin2", "user1", "user2",
    "no", "nouser", "nobody", "none", "empty", "default",
]


def hash_text(text: str, algo: str) -> str:
    return hashlib.new(algo, str(text).encode("utf-8")).hexdigest()


class Scanner:
    NOT_FOUND_MARKERS = (
        "user not found", "not found", "404", "does not exist",
        "no user", "invalid user", "unknown user",
    )

    def __init__(self, base_url, algo, cookie=None, timeout=5, proxy=None):
        self.base_url = base_url if base_url.endswith("/") else base_url + "/"
        self.algo = algo
        self.timeout = timeout
        self.headers = {"User-Agent": "Mozilla/5.0 (hashgate-enhanced/1.0)"}
        if cookie:
            self.headers["Cookie"] = cookie

        self.session = requests.Session()
        self.session.headers.update(self.headers)
        if proxy:
            self.session.proxies = {"http": proxy, "https": proxy}

        self.found = []
        self.lock = threading.Lock()
        self.baseline_len = None

    def check(self, candidate: str) -> bool:
        hashed = hash_text(candidate, self.algo)
        url = self.base_url + hashed
        try:
            r = self.session.get(url, timeout=self.timeout)
        except Exception:
            return False

        if r.status_code == 429:
            time.sleep(2)
            return False

        if r.status_code != 200:
            return False

        body = r.text.lower()
        if any(m in body for m in self.NOT_FOUND_MARKERS):
            return False

        # establish baseline on first successful-looking response
        if self.baseline_len is None:
            with self.lock:
                if self.baseline_len is None:
                    self.baseline_len = len(r.text)
            # trust first hit
            self._record(candidate, hashed, url, r)
            return True

        # subsequent: different response length => likely a real hit
        if abs(len(r.text) - self.baseline_len) > 20:
            self._record(candidate, hashed, url, r)
            return True

        return False

    def _record(self, candidate, hashed, url, resp):
        with self.lock:
            self.found.append({
                "id": candidate,
                "hash": hashed,
                "url": url,
                "status": resp.status_code,
                "length": len(resp.text),
                "snippet": resp.text[:300],
            })
        print(f"\n{G}[+] FOUND: '{candidate}' -> {hashed}{X}")
        print(f"    {url}")
        print(f"    status={resp.status_code} len={len(resp.text)}")


def worker(scanner, q, pbar):
    while True:
        try:
            item = q.get_nowait()
        except queue.Empty:
            return
        try:
            scanner.check(item)
        except Exception:
            pass
        finally:
            pbar.update(1)
            q.task_done()


def dedupe(items):
    seen = set()
    out = []
    for x in items:
        if x not in seen:
            seen.add(x)
            out.append(x)
    return out


def main():
    ap = argparse.ArgumentParser(
        description="Hash-based user enumeration scanner"
    )
    ap.add_argument("base_url", help="Base URL, e.g. http://host/profile/user/")
    ap.add_argument("--wordlist", help="Custom wordlist file (one per line)")
    ap.add_argument("--threads", type=int, default=20)
    ap.add_argument("--algo", default="md5",
                    choices=["md5", "sha1", "sha256", "sha512"])
    ap.add_argument("--cookie", help="Cookie header value for authenticated requests")
    ap.add_argument("--range", nargs=2, type=int, metavar=("START", "END"),
                    help="Numeric ID range (inclusive START, exclusive END)")
    ap.add_argument("--out", default="hashgate_results.json")
    ap.add_argument("--proxy", help="HTTP proxy (e.g. http://127.0.0.1:8080)")
    args = ap.parse_args()

    # Build candidate list
    candidates = []
    if args.wordlist:
        p = Path(args.wordlist)
        if not p.exists():
            print(f"{R}[-] Wordlist not found: {args.wordlist}{X}")
            sys.exit(1)
        candidates += [l.strip() for l in p.read_text(encoding="utf-8").splitlines() if l.strip()]
    else:
        candidates += DEFAULT_WORDS

    if args.range:
        s, e = args.range
        candidates += [str(i) for i in range(s, e)]

    candidates = dedupe(candidates)

    scanner = Scanner(args.base_url, args.algo, cookie=args.cookie, proxy=args.proxy)

    q = queue.Queue()
    for c in candidates:
        q.put(c)

    print(f"{C}[*] URL      : {scanner.base_url}{X}")
    print(f"{C}[*] Algo     : {args.algo}{X}")
    print(f"{C}[*] Threads  : {args.threads}{X}")
    print(f"{C}[*] Candidates: {len(candidates)}{X}")
    if args.cookie:
        print(f"{C}[*] Cookie   : {args.cookie[:40]}...{X}")

    pbar = tqdm(total=len(candidates), unit="id") if HAS_TQDM else _NoBar(total=len(candidates))

    threads = []
    with pbar:
        for _ in range(max(1, args.threads)):
            t = threading.Thread(target=worker, args=(scanner, q, pbar), daemon=True)
            t.start()
            threads.append(t)
        for t in threads:
            t.join()

    Path(args.out).write_text(
        json.dumps(scanner.found, indent=2, ensure_ascii=False), encoding="utf-8"
    )
    print(f"\n{G}[+] Done. {len(scanner.found)} hit(s) -> {args.out}{X}")
    if not scanner.found:
        print(f"{Y}[-] Kuch nahi mila. Wordlist bada karo ya --range try karo.{X}")


if __name__ == "__main__":
    main()