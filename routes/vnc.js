import fs from "fs";
import path from "path";
import { Router } from "express";

const router = Router();
const UPLOADS_DIR = path.resolve(process.cwd(), "uploads");

function parseRfbPort(text) {
    const lines = text.split(/\r?\n/);
    let header = null, idx = {};
    const out = [];

    for (const line of lines) {
        if (!line) continue;
        if (line.startsWith("#fields")) {
            header = line.split("\t").slice(1);
            idx = header.reduce((a, k, i) => ((a[k] = i), a), {});
            continue;
        }
        if (line.startsWith("#")) continue;
        if (!header) continue;

        const p = line.split("\t");
        const g = (k) => p[idx[k]] ?? "";


        const ts = Number(p[idx["ts"]] ?? Date.now() / 1000);
        out.push({
            ts,
            src: g("id.orig_h"),
            dst: g("id.resp_h"),
            src_port: g("id.orig_p"),
            dst_port: g("id.resp_p"),
            service: (g("service") || "VNC").replace("\\x2d", "-") || "VNC",
        });
    }
    return out;
}

function parseVNCFromNotice(text) {
    const lines = text.split(/\r?\n/);
    let idx = {};
    for (const line of lines) {
        if (line.startsWith("#fields")) {
            const header = line.split("\t").slice(1);
            idx = header.reduce((a, k, i) => ((a[k] = i), a), {});
            break;
        }
    }
    const events = [];
    for (const line of lines) {
        if (!line || line.startsWith("#")) continue;
        const p = line.split("\t");
        const note = p[idx["note"]] || "";
        if (note !== "VNC_Note") continue;

        const ts = Number(p[idx["ts"]] || 0);
        const msg = p[idx["msg"]] || "";
        const srcCol = p[idx["src"]] || p[idx["id.orig_h"]] || "-";
        const dstCol = p[idx["dst"]] || p[idx["id.resp_h"]] || "-";
        const dportCol = p[idx["p"]] || p[idx["id.resp_p"]] || "-";

        let src_ip, src_port, dst_ip, dst_port;
        const m = msg.match(
            /(\d{1,3}(?:\.\d{1,3}){3}):(\d+).*?->\s*(\d{1,3}(?:\.\d{1,3}){3}):(\d+)/
        );
        if (m) [, src_ip, src_port, dst_ip, dst_port] = m;

        events.push({
            ts,
            src: src_ip || srcCol,
            dst: dst_ip || dstCol,
            src_port: src_port || "-",
            dst_port: dst_port || dportCol || "-",
            service: "VNC",
        });
    }
    return events;
}

router.get("/vnc", (req, res) => {
    if (!fs.existsSync(UPLOADS_DIR)) return res.json([]);

    const folders = fs.readdirSync(UPLOADS_DIR);
    let events = [];

    for (const name of folders) {
        const dir = path.join(UPLOADS_DIR, name);
        if (!fs.existsSync(dir) || !fs.lstatSync(dir).isDirectory()) continue;
        if (!fs.existsSync(path.join(dir, ".done"))) continue;

        const rfbPortPath = path.join(dir, "rfb_port.log");
        const noticePath = path.join(dir, "notice.log");

        if (fs.existsSync(rfbPortPath)) {
            const text = fs.readFileSync(rfbPortPath, "utf-8");
            events.push(...parseRfbPort(text));
        } else if (fs.existsSync(noticePath)) {
            const text = fs.readFileSync(noticePath, "utf-8");
            events.push(...parseVNCFromNotice(text));
        }
    }

    events.sort((a, b) => b.ts - a.ts);

    const alerts = events.map((e, i) => ({
        id: `vnc-${i}`,
        time: new Date((e.ts || Date.now() / 1000) * 1000)
            .toISOString()
            .replace("T", " ")
            .slice(0, 19),
        attackType: `Remote Access (VNC ${e.service || "VNC"})`,
        protocol: "VNC",
        source: `${e.src}`,
        destination: `${e.dst}`,
        sourcePort: String(e.src_port || "-"),
        destPort: String(e.dst_port || "-"),
        status: "noteworthy",
        description: `Noteworthy remote access: VNC (${e.service || "VNC"}) session from ${e.src}:${e.src_port || "-"} to ${e.dst}:${e.dst_port || "-"} observed.`,
    }));

    res.json(alerts);
});

export default router;