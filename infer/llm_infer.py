import sys
import requests
import json
import re
import os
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

# ✅ NEW: Ambil port dari conn.log untuk post-processing
def extract_ip_ports(filepath):
    ip_ports = {}
    with open(filepath, 'r') as f:
        for line in f:
            if line.startswith('#'):
                continue
            parts = line.strip().split('\t')
            if len(parts) < 6:
                continue
            src_ip, src_port = parts[2], parts[3]
            dst_ip, dst_port = parts[4], parts[5]
            ip_ports.setdefault(src_ip, src_port)
            ip_ports.setdefault(dst_ip, dst_port)
    return ip_ports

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
response = None
try:
    response = requests.post(
        "http://localhost:11434/api/generate",
        json={"model": "deepseek-r1:1.5b:", "prompt": final_prompt},
        stream=True,
        timeout=100
    )
    response.raise_for_status()
    for line in response.iter_lines():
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
    output = f"Error during LLM inference: {str(e)}"

output = ''
for line in response.iter_lines():
    print(".", end="", flush=True)
    if line:
        try:
            data = json.loads(line.decode('utf-8'))
            if 'response' in data:
                output += data['response']
        except Exception:
            pass

sys.stdout.buffer.write(b"\n=== HASIL ===\n")
sys.stdout.buffer.write(output.encode('utf-8', errors='replace'))
sys.stdout.buffer.write(b"\n")

# === Post-processing ===
clean_output = output.strip()
attacker = re.search(r'(?:from|by|source(?:\s+IP)?|attacker(?:\s+IP)?)[^\d]*(\d{1,3}(?:\.\d{1,3}){3})', clean_output)
victim = re.search(r'(?:to|target(?:ing)?|against|victim(?:\s+IP)?|destination(?:\s+IP)?)\s+(?:the\s+)?(?:IP\s+address\s+)?(\d{1,3}(?:\.\d{1,3}){3})', clean_output)
attack_type = re.search(r'(brute[\s\-]?force|bruteforcing|ftp scan|port[\s\-]?scan|ssh attack|dos|ddos|sql injection|malware)', clean_output.lower())

# ✅ NEW: Gunakan ip_ports untuk tambahkan port di final_output
ip_ports = extract_ip_ports(conn_path)
att_ip = attacker.group(1) if attacker else "-"
vic_ip = victim.group(1) if victim else "-"
att_port = ip_ports.get(att_ip, "-")
vic_port = ip_ports.get(vic_ip, "-")

if attacker and victim and attack_type:
    final_output = (
        f"Malicious activity detected: {attack_type.group(1).replace('-', ' ').lower()} "
        f"detected from {att_ip}:{att_port} to {vic_ip}:{vic_port}."
    )
elif attacker and attack_type:
    final_output = (
        f"Malicious activity detected: {attack_type.group(1).replace('-', ' ').lower()} "
        f"detected from {att_ip}:{att_port} to our network."
    )
else:
    final_output = "No suspicious activity detected."
# If not malicious but we saw RFB, emit a noteworthy line
if final_output.startswith("No suspicious activity") and has_rfb:
    first = next((ln for ln in rfb_summary.splitlines() if ln and not ln.startswith('(')), "")
    m = re.search(r'RFB\)\s+(\d{1,3}(?:\.\d{1,3}){3}):(\d+)\s+->\s+(\d{1,3}(?:\.\d{1,3}){3}):(\d+)', first)
    if m:
        s_ip, s_p, d_ip, d_p = m.groups()
        final_output = f"Noteworthy remote access: VNC session from {s_ip}:{s_p} to {d_ip}:{d_p} observed."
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