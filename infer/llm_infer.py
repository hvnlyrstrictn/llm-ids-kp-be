#!/usr/bin/env python3
# -*- coding: utf-8 -*-

import sys
import requests
import json
import re
import os
import ipaddress
from collections import Counter
from datetime import datetime

# ========= Utilities =========

LOGIN_PORT_MAP = {
    21: "ftp", 22: "ssh", 23: "telnet", 25: "smtp", 110: "pop3", 143: "imap",
    389: "ldap", 445: "smb", 3306: "mysql", 3389: "rdp",
}

# UDP “noisy” service ports yang umum siaran di LAN
NOISY_UDP_PORTS = {5355, 5353, 1900, 137, 138}  # LLMNR, mDNS, SSDP, NetBIOS

def parse_zeek_history(history: str):
    flags = []
    if 'S' in history: flags.append('SYN')
    if 'F' in history or 'f' in history: flags.append('FIN')
    if 'R' in history: flags.append('RST')
    if 'H' in history or 'h' in history: flags.append('SYN-ACK')
    if 'A' in history: flags.append('ACK')
    if 'D' in history or 'd' in history: flags.append('DATA')
    if 't' in history: flags.append('RETRANS')
    if 'T' in history: flags.append('TRUNCATED')
    return flags

def _strip_scope(ip: str) -> str:
    # IPv6 fe80::1%eth0 → fe80::1
    return ip.split('%')[0] if ip else ip

def is_broadcast_or_multicast(ip: str) -> bool:
    """True untuk dst/src broadcast/multicast, juga IPv6 link-local."""
    try:
        ip_clean = _strip_scope(ip)
        addr = ipaddress.ip_address(ip_clean)
        if addr.version == 4:
            if addr.is_multicast:  # 224.0.0.0/4
                return True
            if addr == ipaddress.IPv4Address("255.255.255.255"):
                return True
            return False
        else:
            # IPv6 multicast ff00::/8, atau link-local fe80::/10 (LLMNR/mDNS sering muncul di sini)
            return addr.is_multicast or addr.is_link_local
    except Exception:
        return False

def normalize_service(port_str: str, zeek_service: str) -> str:
    try:
        p = int(port_str)
    except Exception:
        p = None
    s = (zeek_service or "").lower().strip()
    if s and s != "-":
        return s
    if p in LOGIN_PORT_MAP:
        return LOGIN_PORT_MAP[p]
    if p is not None and 5900 <= p <= 5999:
        return "vnc"
    return "-"

def is_login_bruteforce_service(service: str, port_str: str) -> bool:
    s = (service or "-").lower()
    try:
        p = int(port_str)
    except Exception:
        p = -1
    if s in {"ftp","ssh","telnet","smtp","pop3","imap","ldap","smb","mysql","rdp"}:
        return True
    return (p in LOGIN_PORT_MAP)

# ========= Formatters (ke LLM) =========

def convert_connlog(filepath, max_lines=30):
    """
    Ringkas conn.log untuk LLM, sambil menyaring broadcast/multicast & noisy UDP,
    agar model tidak “over-react” ke siaran rutin LAN.
    """
    if not os.path.exists(filepath):
        return "(conn.log missing)"
    formatted = []
    with open(filepath, 'r', encoding='utf-8', errors='replace') as f:
        for line in f:
            if line.startswith('#'):
                continue
            if len(formatted) >= max_lines:
                break
            parts = line.rstrip('\n').split('\t')
            if len(parts) < 16:
                continue

            src_ip, src_port = parts[2], parts[3]
            dst_ip, dst_port = parts[4], parts[5]
            proto = (parts[6] or "").upper()
            svc = (parts[7] or "").lower()
            history = parts[15] if len(parts) > 15 else ""
            flags = parse_zeek_history(history) if history else []

            # Drop broadcast/multicast sumber/tujuan
            if is_broadcast_or_multicast(src_ip) or is_broadcast_or_multicast(dst_ip):
                continue
            # Drop noisy UDP (LLMNR/mDNS/SSDP/NBNS)
            try:
                if proto == "UDP" and int(dst_port) in NOISY_UDP_PORTS:
                    continue
            except Exception:
                pass

            formatted.append(f"{src_ip}:{src_port} -> {dst_ip}:{dst_port} | {proto} | [{', '.join(flags)}]")
    return "\n".join(formatted) if formatted else "(conn.log filtered: only broadcast/multicast/noisy UDP seen)"

def convert_noticelog(filepath, max_lines=30):
    if not filepath or not os.path.exists(filepath):
        return "(no notice.log present)"
    lines_out = []
    with open(filepath, 'r', encoding='utf-8', errors='replace') as f:
        for line in f:
            if line.startswith('#'):
                continue
            if len(lines_out) >= max_lines:
                break
            parts = line.rstrip('\n').split('\t')
            if len(parts) < 14:
                continue
            ts = parts[0]
            note_type = parts[10] if len(parts) > 10 else "-"
            message = parts[11] if len(parts) > 11 else "-"
            src_ip = parts[13] if len(parts) > 13 else "-"
            lines_out.append(f"[{note_type}] {src_ip} - {message} (at {ts})")
    return "\n".join(lines_out) if lines_out else "(notice.log empty)"

def convert_rfb_log(filepath, max_lines=20):
    if not filepath or not os.path.exists(filepath):
        return "(no rfb.log present)"
    with open(filepath, 'r', encoding='utf-8', errors='replace') as f:
        raw = [l.rstrip('\n') for l in f if l.strip()]
    fields = []
    for i, line in enumerate(raw):
        if line.startswith('#fields'):
            fields = line.split('\t')[1:]
            raw = [x for x in raw[i+1:] if not x.startswith('#')]
            break
    if not fields:
        return "(rfb.log has no header)"
    idx = {name: k for k, name in enumerate(fields)}
    def g(parts, name): 
        j = idx.get(name); 
        return parts[j] if j is not None and j < len(parts) else "-"
    out = []
    for line in raw[:max_lines]:
        parts = line.split('\t')
        src_h, src_p = g(parts,'id.orig_h'), g(parts,'id.orig_p')
        dst_h, dst_p = g(parts,'id.resp_h'), g(parts,'id.resp_p')
        authm = g(parts,'authentication_method')
        smaj, smin = g(parts,'server_major_version'), g(parts,'server_minor_version')
        cmaj, cmin = g(parts,'client_major_version'), g(parts,'client_minor_version')
        desktop, width, height = g(parts,'desktop_name'), g(parts,'width'), g(parts,'height')
        share = g(parts,'share_flag')
        ver = []
        if cmaj != "-" and cmin != "-": ver.append(f"client={cmaj}.{cmin}")
        if smaj != "-" and smin != "-": ver.append(f"server={smaj}.{smin}")
        ver_str = (" " + " ".join(ver)) if ver else ""
        share_str = "(shared" if share == 'T' else "(exclusive" if share == 'F' else "("
        out.append(f"VNC (RFB) {src_h}:{src_p} -> {dst_h}:{dst_p} auth={authm}{ver_str} "
                   f"{share_str} desktop={desktop or '-'} {width}x{height})")
    return "\n".join(out) if out else "(rfb.log empty)"

# ========= Notice helpers =========

def has_too_little_traffic_notice(notice_path: str) -> bool:
    """Return True jika ada CaptureLoss::Too_Little_Traffic."""
    if not notice_path or not os.path.exists(notice_path):
        return False
    with open(notice_path, "r", encoding="utf-8", errors="replace") as f:
        idx = {}
        for line in f:
            if line.startswith("#fields"):
                fields = line.rstrip("\n").split("\t")[1:]
                idx = {name: i for i, name in enumerate(fields)}
                break
        for line in f:
            if not line or line.startswith("#"): 
                continue
            parts = line.rstrip("\n").split("\t")
            note = parts[idx.get("note", -1)] if "note" in idx else ""
            if note == "CaptureLoss::Too_Little_Traffic":
                return True
    return False

def parse_notice_attacker_and_service(notice_path: str):
    """Return (attacker_ip, hinted_service) dari notice.log bila ada."""
    if not notice_path or not os.path.exists(notice_path):
        return None, None
    attacker_ip = None
    hinted_svc = None
    with open(notice_path, "r", encoding="utf-8", errors="replace") as f:
        idx = {}
        for line in f:
            if line.startswith("#fields"):
                header = line.rstrip("\n").split("\t")[1:]
                idx = {name: i for i, name in enumerate(header)}
                break
        for line in f:
            if not line or line.startswith("#"):
                continue
            parts = line.rstrip("\n").split("\t")
            def g(name, default="-"):
                j = idx.get(name)
                return parts[j] if (j is not None and j < len(parts)) else default
            note = g("note", "")
            msg  = g("msg", "")
            src  = g("src", "")
            if src and src != "-" and re.match(r"\d{1,3}(?:\.\d{1,3}){3}", src):
                attacker_ip = src
            m_note = re.search(r"^([A-Za-z0-9_]+)::", note)
            if m_note:
                hinted = m_note.group(1).lower()
                map_note = {
                    "ftp":"ftp", "ssh":"ssh", "rdp":"rdp", "smb":"smb", "telnet":"telnet",
                    "pop3":"pop3", "imap":"imap", "smtp":"smtp", "ldap":"ldap"
                }
                hinted_svc = map_note.get(hinted, hinted)
            if not attacker_ip:
                m = re.search(r"(\d{1,3}(?:\.\d{1,3}){3})\s+had\s+\d+\s+failed\s+logins", msg, re.I)
                if m:
                    attacker_ip = m.group(1)
            if attacker_ip and hinted_svc:
                break
    return attacker_ip, hinted_svc

def parse_vnc_from_notice(notice_path: str):
    events = []
    if not notice_path or not os.path.exists(notice_path):
        return events
    with open(notice_path, "r", encoding="utf-8", errors="replace") as f:
        idx = {}
        for line in f:
            if line.startswith("#fields"):
                fields = line.rstrip("\n").split("\t")[1:]
                idx = {name: i for i, name in enumerate(fields)}
                break
        for line in f:
            if not line or line.startswith("#"):
                continue
            parts = line.rstrip("\n").split("\t")
            def g(name, default="-"):
                j = idx.get(name)
                return parts[j] if (j is not None and j < len(parts)) else default
            note = g("note", "")
            if note != "VNC_Note":
                continue
            src = g("src", "-")
            dst = g("dst", "-")
            p = g("p", "-")
            msg = g("msg", "")
            svc = None
            m_svc = re.search(r'service=\{([^}]+)\}', msg)
            if m_svc:
                svc_raw = m_svc.group(1)
                svc = re.sub(r"(\\x0a|\s+)", "", svc_raw) or None
            m_flow = re.search(r"(\d{1,3}(?:\.\d{1,3}){3}):(\d+).+->\s+(\d{1,3}(?:\.\d{1,3}){3}):(\d+)", msg)
            src_ip = src_port = dst_ip = dst_port = None
            if m_flow:
                src_ip, src_port, dst_ip, dst_port = m_flow.groups()
            if not src or src == "-":
                src = src_ip or "-"
            if not dst or dst == "-":
                dst = dst_ip or "-"
            dst_port = (dst_port or p or "-")
            src_port = (src_port or "-")
            events.append({
                "src": src_ip or "-",
                "dst": dst_ip or "-",
                "src_port": src_port or "-",
                "dst_port": dst_port or "-",
                "service": (svc or "VNC")
            })
    return events

# ========= Conn analysis =========

def top_target_for_attacker(conn_path: str, attacker_ip: str, prefer_service: str|None):
    """
    Hitung target (dst ip:port) terbanyak untuk attacker di layanan login (TCP).
    Mengabaikan target broadcast/multicast.
    Returns: (dst_ip, dst_port, src_port, chosen_service) atau (None,None,None,None).
    """
    if not os.path.exists(conn_path) or not attacker_ip:
        return None, None, None, None

    counts = Counter()
    service_for_pair = {}
    src_port_for_pair = {}

    with open(conn_path, "r", encoding="utf-8", errors="replace") as f:
        idx = {}
        for line in f:
            if line.startswith("#fields"):
                fields = line.rstrip("\n").split("\t")[1:]
                idx = {name: i for i, name in enumerate(fields)}
                break
        for line in f:
            if not line or line.startswith("#"):
                continue
            p = line.rstrip("\n").split("\t")
            def g(name, default="-"):
                j = idx.get(name)
                return p[j] if (j is not None and j < len(p)) else default
            src_ip = g("id.orig_h")
            src_p  = g("id.orig_p")
            dst_ip = g("id.resp_h")
            dst_p  = g("id.resp_p")
            proto  = (g("proto") or "").lower()
            svc    = normalize_service(dst_p, g("service", "-") if "service" in idx else "-")

            if src_ip != attacker_ip:
                continue
            if proto != "tcp":
                continue
            if is_broadcast_or_multicast(dst_ip):
                continue
            if not is_login_bruteforce_service(svc, dst_p):
                continue

            key = (dst_ip, dst_p)
            counts[key] += 1
            if key not in service_for_pair or (service_for_pair[key] == "-" and svc != "-"):
                service_for_pair[key] = svc
            if key not in src_port_for_pair:
                src_port_for_pair[key] = src_p

    if not counts:
        return None, None, None, None

    if prefer_service:
        filtered = [(k, c) for k, c in counts.items() if (service_for_pair.get(k) == prefer_service)]
        if filtered:
            (dst_ip, dst_p), _ = max(filtered, key=lambda x: x[1])
            return dst_ip, dst_p, src_port_for_pair.get((dst_ip, dst_p), "-"), prefer_service

    (dst_ip, dst_p), _ = counts.most_common(1)[0]
    return dst_ip, dst_p, src_port_for_pair.get((dst_ip, dst_p), "-"), service_for_pair.get((dst_ip, dst_p), "-")

def classify_attack(notice_path: str, clean_output: str, hinted_service: str|None) -> str:
    # 1) dari notice terstruktur
    label = None
    if notice_path and os.path.exists(notice_path):
        with open(notice_path, "r", encoding="utf-8", errors="replace") as f:
            idx = {}
            for line in f:
                if line.startswith("#fields"):
                    fields = line.rstrip("\n").split("\t")[1:]
                    idx = {name: i for i, name in enumerate(fields)}
                    break
            for line in f:
                if not line or line.startswith("#"): continue
                parts = line.rstrip("\n").split("\t")
                note = parts[idx.get("note", -1)] if "note" in idx else ""
                msg  = parts[idx.get("msg", -1)]  if "msg"  in idx else ""
                n = (note or "").lower()
                m = (msg or "").lower()
                if ("bruteforce" in n) or ("password_guess" in n) or ("login" in m and "failed" in m):
                    label = "login brute force"; break
                if "port_scan" in n or "scan::" in n or "port scan" in m:
                    label = "port scan"; break
                if "dos" in n or "ddos" in n or "denial" in m:
                    label = "DDoS"; break
                if "sql" in n or "sql injection" in m:
                    label = "SQL injection"; break
                if any(x in n for x in ["malware","botnet","worm","trojan"]) or any(x in m for x in ["malware","botnet","worm","trojan"]):
                    label = "malware"; break
    # 2) fallback keyword di teks LLM
    if not label:
        t = (clean_output or "").lower()
        if re.search(r'\bssh\b', t) and re.search(r'brute|guess', t):
            label = "SSH brute force"
        elif re.search(r'brute[\s\-]?force|password\s*guess', t):
            label = "login brute force"
        elif re.search(r'\bport[\s\-]?scan|scanning\b', t):
            label = "port scan"
        elif re.search(r'\bddos|dos\b', t):
            label = "DDoS"
        elif re.search(r'\bsql\s*injection\b', t):
            label = "SQL injection"
        elif re.search(r'\bmalware|trojan|worm|botnet\b', t):
            label = "malware"
    # 3) jika masih unknown tapi servicenya login → anggap brute force-ish
    if not label and (hinted_service or "").lower() in {
        "ftp","ssh","telnet","smtp","pop3","imap","ldap","smb","mysql","rdp"
    }:
        label = "login brute force"
    return label or "suspicious activity"

def any_real_login_conn_for(ip: str, conn_path: str) -> bool:
    """Pastikan IP dari teks LLM punya bukti koneksi login-service nyata di conn.log (unicast, TCP)."""
    if not (ip and os.path.exists(conn_path)):
        return False
    with open(conn_path, "r", encoding="utf-8", errors="replace") as f:
        idx = {}
        for line in f:
            if line.startswith("#fields"):
                fields = line.rstrip("\n").split("\t")[1:]
                idx = {name: i for i, name in enumerate(fields)}
                break
        for line in f:
            if not line or line.startswith("#"): 
                continue
            p = line.rstrip("\n").split("\t")
            def g(name, default="-"):
                j = idx.get(name)
                return p[j] if (j is not None and j < len(p)) else default
            src_ip = g("id.orig_h")
            dst_ip = g("id.resp_h")
            dst_p  = g("id.resp_p")
            proto  = (g("proto") or "").lower()
            svc    = normalize_service(dst_p, g("service", "-") if "service" in idx else "-")
            if src_ip == ip and proto == "tcp" and not is_broadcast_or_multicast(dst_ip) and is_login_bruteforce_service(svc, dst_p):
                return True
    return False

# ========= Main =========

# --- Ambil argumen path
conn_path   = sys.argv[1] if len(sys.argv) > 1 else "conn.log"
notice_path = sys.argv[2] if len(sys.argv) > 2 and sys.argv[2] else None
rfb_path    = sys.argv[3] if len(sys.argv) > 3 and sys.argv[3] else None

# --- Build ringkasan untuk prompt
conn_summary   = convert_connlog(conn_path, max_lines=10)
notice_summary = convert_noticelog(notice_path, max_lines=10) if notice_path else "(no notice.log present)"
rfb_summary    = convert_rfb_log(rfb_path, max_lines=10)

has_rfb = bool(rfb_summary and not rfb_summary.startswith("(no rfb") and not rfb_summary.startswith("(rfb.log empty)"))

log_input = "=== conn.log ===\n" + conn_summary + \
            "\n\n=== notice.log ===\n" + notice_summary + \
            "\n\n=== rfb.log ===\n" + rfb_summary

sys.stdout.buffer.write(log_input.encode('utf-8', errors='replace'))
sys.stdout.buffer.write(b"\n")

# --- Early benign: window sepi + hanya broadcast/noisy UDP
if has_too_little_traffic_notice(notice_path or "") and \
   ("(conn.log filtered" in conn_summary or not conn_summary.strip()):
    final_output = "No malicious activity detected: low-activity window (only broadcast/multicast like LLMNR/mDNS/NetBIOS)."
    clean_output = ""
    vncs = []
else:
    # --- Panggil LLM
    template_path = os.path.join(os.path.dirname(__file__), '../prompts/prompt_template.txt')
    with open(template_path, 'r', encoding='utf-8') as f:
        template = f.read()
    final_prompt = template.replace('{LOG_CONTENT}', log_input)

    output = ''
    try:
        resp = requests.post(
            "http://localhost:11434/api/generate",
            json={"model": "deepseek-r1:1.5b", "prompt": final_prompt},
            stream=True,
            timeout=100
        )
        resp.raise_for_status()
        for line in resp.iter_lines():
            print(".", end="", flush=True) 
            if not line:
                continue
            try:
                data = json.loads(line.decode('utf-8'))
                if 'response' in data:
                    output += data['response']
            except Exception:
                pass
    except Exception as e:
        output = f"Error during LLM inference: {e}"

    sys.stdout.buffer.write(b"\n=== HASIL ===\n")
    sys.stdout.buffer.write(output.encode('utf-8', errors='replace'))
    sys.stdout.buffer.write(b"\n")
    clean_output = (output or "").strip()

    # --- VNC dari notice?
    vncs = parse_vnc_from_notice(notice_path or "")
    if vncs:
        lines = [
            f"Noteworthy remote access: VNC ({e.get('service','VNC')}) session from "
            f"{e['src']}:{e['src_port']} to {e['dst']}:{e['dst_port']} observed."
            for e in vncs
        ]
        final_output = "\n".join(lines)
    else:
        # 1) attacker + hinted service dari notice.log
        attacker_ip, hinted_service = parse_notice_attacker_and_service(notice_path or "")

        # 2) kalau tidak ada, coba ekstrak dari teks LLM TAPI harus divalidasi ke conn.log
        if not attacker_ip:
            m = re.search(r'(?:from|by|source(?:\s+IP)?|attacker(?:\s+IP)?)\D+(\d{1,3}(?:\.\d{1,3}){3})', clean_output, re.I)
            llm_ip = m.group(1) if m else None
            if llm_ip and any_real_login_conn_for(llm_ip, conn_path):
                attacker_ip = llm_ip  # valid
            else:
                attacker_ip = None    # buang halusinasi

        # 3) target favorit attacker (hanya unicast login-service, non-broadcast)
        dst_ip, dst_port, src_port, final_svc = top_target_for_attacker(conn_path, attacker_ip, hinted_service)

        # 4) label
        attack_label = classify_attack(notice_path or "", clean_output, hinted_service)

        if attacker_ip and dst_ip and dst_port:
            svc_suffix = f" ({final_svc})" if final_svc and final_svc != "-" else ""
            final_output = (
                f"Malicious activity detected: {attack_label} from "
                f"{attacker_ip}:{src_port} to {dst_ip}:{dst_port}{svc_suffix}."
            )
        elif attacker_ip:
            # attacker ada tapi tidak ada target login-service valid → jangan paksa malicious
            final_output = "No malicious activity detected."
        else:
            final_output = "No malicious activity detected."

# Jika benign tapi ada RFB, beri catatan "noteworthy"
if final_output.startswith("No malicious activity") and has_rfb:
    first = next((ln for ln in rfb_summary.splitlines() if ln and not ln.startswith('(')), "")
    m = re.search(r'RFB\)\s+(\d{1,3}(?:\.\d{1,3}){3}):(\d+)\s+->\s+(\d{1,3}(?:\.\d{1,3}){3}):(\d+)', first)
    auth_match = re.search(r'auth=([A-Za-z0-9 \-]+)', first)
    auth = auth_match.group(1).strip() if auth_match else "-"
    if m:
        s_ip, s_p, d_ip, d_p = m.groups()
        final_output = f"Noteworthy remote access: VNC ({auth}) session from {s_ip}:{s_p} to {d_ip}:{d_p} observed."
    else:
        final_output = "Noteworthy remote access: VNC (RFB) session observed."

# --- Emit & persist
sys.stdout.buffer.write(b"\n=== FINAL OUTPUT ===\n")
sys.stdout.buffer.write(final_output.encode('utf-8', errors='replace'))
sys.stdout.buffer.write(b"\n")

output_path = os.path.join(os.path.dirname(__file__), '../output/result.txt')
os.makedirs(os.path.dirname(output_path), exist_ok=True)
with open(output_path, 'w', encoding='utf-8') as f:
    f.write(final_output + "\n")

log_path = os.path.join(os.path.dirname(__file__), '../output/llm_infer.log')
timestamp = datetime.now().strftime('%Y-%m-%d %H:%M:%S')
with open(log_path, 'a', encoding='utf-8') as f:
    for line in final_output.splitlines():
        if line.strip():
            f.write(f"[{timestamp}] {line.strip()}\n")