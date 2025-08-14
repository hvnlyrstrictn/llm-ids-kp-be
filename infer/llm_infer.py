import sys
import requests
import json
import re
import os
from collections import Counter
from datetime import datetime

def parse_zeek_history(history):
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

def convert_connlog(filepath, max_lines=30):
    with open(filepath, 'r') as f:
        lines = [line.strip() for line in f if not line.startswith('#')][:max_lines]

    formatted = []
    for line in lines:
        parts = line.split('\t')
        if len(parts) < 16: 
            continue
        src_ip, src_port = parts[2], parts[3]
        dst_ip, dst_port = parts[4], parts[5]
        proto = parts[6].upper()
        history = parts[15] if len(parts) > 15 else ""
        flags = parse_zeek_history(history) if history else []
        formatted.append(f"{src_ip}:{src_port} -> {dst_ip}:{dst_port} | {proto} | [{', '.join(flags)}]")
    return "\n".join(formatted)

def convert_noticelog(filepath, max_lines=30):
    with open(filepath, 'r') as f:
        lines = [line.strip() for line in f if not line.startswith('#')][:max_lines]

    formatted = []
    for line in lines:
        parts = line.split('\t')
        if len(parts) < 12: 
            continue
        ts = parts[0]
        note_type = parts[10]
        message = parts[11]
        src_ip = parts[13]
        formatted.append(f"[{note_type}] {src_ip} - {message} (at {ts})")
    return "\n".join(formatted)

def convert_rfb_log(filepath, max_lines=20):
    if not filepath or not os.path.exists(filepath):
        return "(no rfb.log present)"
    with open(filepath, 'r', encoding='utf-8', errors='replace') as f:
        lines = [l.rstrip('\n') for l in f if l.strip()]

    # build field map from header
    fields = []
    for i, line in enumerate(lines):
        if line.startswith('#fields'):
            fields = line.split('\t')[1:]
            lines = [x for x in lines[i+1:] if not x.startswith('#')]
            break
    if not fields:
        return "(rfb.log has no header)"

    idx = {name: k for k, name in enumerate(fields)}
    out = []
    for line in lines[:max_lines]:
        parts = line.split('\t')
        def g(name): 
            j = idx.get(name)
            return parts[j] if j is not None and j < len(parts) else "-"
        # zeek standard names
        src_h, src_p = g('id.orig_h'), g('id.orig_p')
        dst_h, dst_p = g('id.resp_h'), g('id.resp_p')
        authm = g('authentication_method')
        smaj, smin = g('server_major_version'), g('server_minor_version')
        cmaj, cmin = g('client_major_version'), g('client_minor_version')
        desktop, width, height = g('desktop_name'), g('width'), g('height')
        share = g('share_flag')
        ver = []
        if cmaj != "-" and cmin != "-": ver.append(f"client={cmaj}.{cmin}")
        if smaj != "-" and smin != "-": ver.append(f"server={smaj}.{smin}")
        ver_str = (" " + " ".join(ver)) if ver else ""
        share_str = "(shared" if share == 'T' else "(exclusive" if share == 'F' else "("
        out.append(f"VNC (RFB) {src_h}:{src_p} -> {dst_h}:{dst_p} auth={authm}{ver_str} "
                   f"{share_str} desktop={desktop or '-'} {width}x{height})")
    return "\n".join(out) if out else "(rfb.log empty)"

# === Ambil path dari argumen ===
conn_path = sys.argv[1] if len(sys.argv) > 1 else "conn.log"
notice_path = sys.argv[2] if len(sys.argv) > 2 and sys.argv[2] else None
rfb_path = sys.argv[3] if len(sys.argv) > 3 and sys.argv[3] else None

# === Format log jadi prompt ===
conn_summary = convert_connlog(conn_path, max_lines=10)
if notice_path and os.path.exists(notice_path):
    notice_summary = convert_noticelog(notice_path, max_lines=10)
else:
    notice_summary = "(no notice.log present)" 
rfb_summary = convert_rfb_log(rfb_path, max_lines=10)
has_rfb = rfb_summary and not rfb_summary.startswith("(no rfb") and not rfb_summary.startswith("(rfb.log empty)")

log_input = "=== conn.log ===\n" + conn_summary + \
            "\n\n=== notice.log ===\n" + notice_summary + \
            "\n\n=== rfb.log ===\n" + rfb_summary

sys.stdout.buffer.write(log_input.encode('utf-8', errors='replace'))
sys.stdout.buffer.write(b"\n")

# === Prompt ke LLM ===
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

LOGIN_PORT_MAP = {
    21:  "ftp",
    22:  "ssh",
    23:  "telnet",
    25:  "smtp",
    110: "pop3",
    143: "imap",
    389: "ldap",
    445: "smb",
    3306:"mysql",
    3389:"rdp",
}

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

def parse_notice_attacker_and_service(notice_path: str) -> tuple[str|None, str|None]:
    """Return (attacker_ip, hinted_service) from Zeek notice.log, for many notices (not just FTP)."""
    if not notice_path or not os.path.exists(notice_path):
        return None, None

    attacker_ip = None
    hinted_svc = None

    with open(notice_path, "r", encoding="utf-8", errors="replace") as f:
        header = []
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

            # Prefer structured src as attacker if present
            if src and src != "-" and re.match(r"\d{1,3}(?:\.\d{1,3}){3}", src):
                attacker_ip = src

            # Guess service from 'note' prefix like "FTP::Bruteforcing", "SSH::Password_Guessing", etc.
            m_note = re.search(r"^([A-Za-z0-9_]+)::", note)
            if m_note:
                hinted = m_note.group(1).lower()
                map_note = {
                    "ftp":"ftp", "ssh":"ssh", "rdp":"rdp", "smb":"smb", "telnet":"telnet",
                    "pop3":"pop3", "imap":"imap", "smtp":"smtp", "ldap":"ldap"
                }
                hinted_svc = map_note.get(hinted, hinted)

            # Generic fallback: “… x.x.x.x had <n> failed logins …”
            if not attacker_ip:
                m = re.search(r"(\d{1,3}(?:\.\d{1,3}){3})\s+had\s+\d+\s+failed\s+logins", msg, re.I)
                if m:
                    attacker_ip = m.group(1)

            if attacker_ip and hinted_svc:
                break

    return attacker_ip, hinted_svc

def parse_vnc_from_notice(notice_path: str):
    """
    Return a dict if we see Zeek's VNC_Note in notice.log, else None.
    Example notice row:
      ...  note=VNC_Note  msg='VNC connection: 10.235.11.88:58481/tcp -> 10.235.93.32:5900/tcp service={\x0aDCE_RPC\x0a} hist=DadtAt'
    """
    events = []
    if not notice_path or not os.path.exists(notice_path):
        return events
    
    with open(notice_path, "r", encoding="utf-8", errors="replace") as f:
        header, idx = [], {}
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

def top_target_for_attacker(conn_path: str, attacker_ip: str, prefer_service: str|None):
    """
    Count dst ip:port for the attacker across login services (excludes VNC; handled as 'noteworthy').
    Returns (dst_ip, dst_port, chosen_service) or (None,None,None).
    """
    if not os.path.exists(conn_path) or not attacker_ip:
        return None, None, None

    counts = Counter()
    service_for_pair = {}
    src_port_for_pair = {}

    with open(conn_path, "r", encoding="utf-8", errors="replace") as f:
        fields = []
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

            src_ip = g("id.orig_h")
            src_p  = g("id.orig_p")
            dst_ip = g("id.resp_h")
            dst_p  = g("id.resp_p")
            proto  = (g("proto") or "").lower()
            svc    = normalize_service(dst_p, g("service"))

            if src_ip != attacker_ip:
                continue
            if proto != "tcp":
                continue
            if not is_login_bruteforce_service(svc, dst_p):
                continue

            key = (dst_ip, dst_p)
            counts[key] += 1
            if key not in service_for_pair or service_for_pair[key] == "-" and svc != "-":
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
    """
    Return a human label like:
      'login brute force', 'port scan', 'DDoS', 'SQL injection', 'malware'
    Falls back to 'suspicious activity' if unknown.
    """
    # 1) Prefer structured notice types
    label = None
    if notice_path and os.path.exists(notice_path):
        with open(notice_path, "r", encoding="utf-8", errors="replace") as f:
            fields, idx = [], {}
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
                msg  = parts[idx.get("msg", -1)]  if "msg"  in idx else ""

                n = (note or "").lower()
                m = (msg or "").lower()

                # Common Zeek notice families
                if ("bruteforce" in n) or ("password_guess" in n) or ("login" in m) and ("failed" in m):
                    label = "login brute force"
                    break
                if "port_scan" in n or "scan::" in n or "port scan" in m:
                    label = "port scan"
                    break
                if "dos" in n or "ddos" in n or "denial" in m:
                    label = "DDoS"
                    break
                if "sql" in n or "sql injection" in m:
                    label = "SQL injection"
                    break
                if "malware" in n or "botnet" in n or "worm" in n or "trojan" in n:
                    label = "malware"
                    break

    # 2) Fall back to keywords in LLM text
    if not label:
        text = (clean_output or "").lower()
        if re.search(r'\bssh\b', text) and re.search(r'brute|guess', text):
            label = "SSH brute force"
        elif re.search(r'brute[\s\-]?force|password\s*guess', text):
            label = "login brute force"
        elif re.search(r'\bport[\s\-]?scan|scanning\b', text):
            label = "port scan"
        elif re.search(r'\bddos|dos\b', text):
            label = "DDoS"
        elif re.search(r'\bsql\s*injection\b', text):
            label = "SQL injection"
        elif re.search(r'\bmalware|trojan|worm|botnet\b', text):
            label = "malware"

    # 3) If still unknown but service is a login service, call it brute force-ish
    if not label and (hinted_service or "").lower() in {
        "ftp","ssh","telnet","smtp","pop3","imap","ldap","smb","mysql","rdp"
    }:
        label = "login brute force"

    return label or "suspicious activity"

# === Post-processing ===
clean_output = output.strip()

vncs = parse_vnc_from_notice(notice_path or "")
if vncs:
    lines = [
        f"Noteworthy remote access: VNC ({e.get('service','VNC')}) session from "
        f"{e['src']}:{e['src_port']} to {e['dst']}:{e['dst_port']} observed."
        for e in vncs
    ]
    final_output = "\n".join(lines)
else:
    # 1) Prefer attacker + hinted service from notice.log
    attacker_ip, hinted_service = parse_notice_attacker_and_service(notice_path or "")

    # 2) If no attacker from notice, fall back to the LLM text
    if not attacker_ip:
        m = re.search(r'(?:from|by|source(?:\s+IP)?|attacker(?:\s+IP)?)\D+(\d{1,3}(?:\.\d{1,3}){3})', clean_output, re.I)
        attacker_ip = m.group(1) if m else None

    # 3) Pick the top target for that attacker among login services (not VNC)
    dst_ip, dst_port, src_port, final_svc = top_target_for_attacker(conn_path, attacker_ip, hinted_service)

    # 4) Build final line (keep VNC to your existing noteworthy code below)
    attack_label = classify_attack(notice_path or "", clean_output, hinted_service)

    if attacker_ip and dst_ip and dst_port:
        svc_suffix = f" ({final_svc})" if final_svc and final_svc != "-" else ""
        final_output = (
            f"Malicious activity detected: {attack_label} from "
            f"{attacker_ip}:{src_port} to {dst_ip}:{dst_port}{svc_suffix}."
        )
    elif attacker_ip:
        final_output = f"Malicious activity detected: {attack_label} from {attacker_ip} to our network."
    else:
        final_output = "No suspicious activity detected."

# If not malicious but we saw RFB, emit a noteworthy line
if final_output.startswith("No suspicious activity") and has_rfb:
    first = next((ln for ln in rfb_summary.splitlines() if ln and not ln.startswith('(')), "")
    m = re.search(r'RFB\)\s+(\d{1,3}(?:\.\d{1,3}){3}):(\d+)\s+->\s+(\d{1,3}(?:\.\d{1,3}){3}):(\d+)', first)
    auth_match = re.search(r'auth=([A-Za-z0-9 \-]+)', first)
    auth = auth_match.group(1).strip() if auth_match else "-"
    if m:
        s_ip, s_p, d_ip, d_p = m.groups()
        final_output = f"Noteworthy remote access: VNC ({auth}) session from {s_ip}:{s_p} to {d_ip}:{d_p} observed."
    else:
        final_output = "Noteworthy remote access: VNC (RFB) session observed."
        
sys.stdout.buffer.write(b"\n=== FINAL OUTPUT ===\n")
sys.stdout.buffer.write(final_output.encode('utf-8', errors='replace'))
sys.stdout.buffer.write(b"\n")

# === Save to file ===
output_path = os.path.join(os.path.dirname(__file__), '../output/result.txt')
with open(output_path, 'w', encoding='utf-8') as f:
    f.write(final_output + "\n")

# === Append to log file ===
log_path = os.path.join(os.path.dirname(__file__), '../output/llm_infer.log')
timestamp = datetime.now().strftime('%Y-%m-%d %H:%M:%S')
with open(log_path, 'a', encoding='utf-8') as f:
    f.write(f"[{timestamp}] {final_output}\n")