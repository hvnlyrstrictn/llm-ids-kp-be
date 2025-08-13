const fs = require('fs');
const path = require('path');
const router = require('express').Router();

function parseZeekTSV(text) {
    const lines = text.trim().split(/\r?\n/).filter(l => !l.startswith('#'));
    if (lines.length === 0) return [];

    const cols = ['ts', 'uid', 'id.orig_h', 'id.orig_p', 'id.resp_h', 'id.resp_p', 'service', 'history'];
    return lines.map(l => {
        const parts = l.split('\t');
        const rec = {};
        cols.forEach((k, i) => rec[k] = parts[i] ?? '');
        rec.orig_p = Number(rec.orig_p);
        rec.resp_p = Number(rec.resp_p);
        rec.ts = Number(rec.ts);
        return rec;
    });
}

router.get('/alerts/vnc', (req, res) => {
    const file = path.join(process.cwd(), 'rfb_port.log');
    if (!fs.existsSync(file)) return res.json([]);
    const raw = fs.readFileSync(file, 'utf-8');
    const data = parseZeekTSV(raw);
    data.sort((a, b) => b.ts - a.ts);
    
    const alerts = data.map(d => ({
        id: d.uid,
        time: new Date(d.ts*1000).toISOString().replace('T',' ').slice(0,19),
        type: 'Remote Access (VNC)',
        src: d.orig_h,
        dst: d.resp_h,
        description: `Noteworthy remote access: VNC session from ${d.orig_h}:${d.orig_p} to ${d.resp_h}:${d.resp_p} (hist=${d.history||'-'}).`
    }));
    res.json(alerts);
});

module.exports = router;