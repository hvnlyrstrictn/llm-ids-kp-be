import express from 'express'
import cors from 'cors'
import { exec } from 'child_process'
import path from 'path'
import fs from 'fs'
import multer from 'multer'
import vncRoute from './routes/vnc.js'

const app = express();
const PORT = 3001;

/**
 * * Middleware to serve static files from the 'uploads' directory
 */
app.use(cors());
app.use(express.json());
app.use('/api', vncRoute);

const upload = multer({ dest: 'uploads/' });

/**
 * * Endpoint to handle LLM inference
 * * This endpoint expects two files: conn.log and notice.log.
 * * It uses multer to handle file uploads and saves them to the 'uploads' directory.
 */
app.post('/infer', upload.fields([{ name: 'conn' }, { name: 'notice' }, {name: 'rfb'}]), (req, res) => {
  console.log("Uploaded files:", req.files);

  const connFile = req.files['conn']?.[0]?.path
  const noticeFile = req.files['notice']?.[0]?.path || ''
  const rfbFile = req.files['rfb']?.[0]?.path || ''

  if (!connFile) {
    return res.status(400).json({ error: 'conn.log is required.' })
  }

  const command = `python infer/llm_infer.py "${connFile}" "${noticeFile}" "${rfbFile}"`

  /**
   * * Execute the inference script using the provided command.
   * * The script is expected to process the conn.log and notice.log files.
   */
  exec(command, { maxBuffer: 10 * 1024 * 1024, timeout: 120000 }, (error, stdout, stderr) => {
    try {
      fs.unlinkSync(connFile)
    } catch (error) {
      console.warn('Error deleting conn.log:', error)
    }
    try {
      fs.unlinkSync(noticeFile)
    } catch (error) {
      console.warn('Error deleting notice.log:', error)
    }
    try {
      fs.unlinkSync(rfbFile)
    } catch (error) {
      console.warn('Error deleting rfb.log:', error)
    }

    if (error) {
      console.error('Error:', stderr)
      return res.status(500).json({ error: stderr })
    }

    res.json({ result: stdout.trim() })
  })
})

const UPLOAD_DIR = path.join('uploads')
const LOG_DIR = path.join('output')
const LOG_PATH = path.join(LOG_DIR, 'llm_infer.log');

function ensureDir(p) {
  if (!fs.existsSync(p)) fs.mkdirSync(p, { recursive: true });
}
ensureDir(LOG_DIR);
ensureDir(UPLOAD_DIR);

const PROCESSING = new Set();
let SCANNING = false;

/**
 * * Periodically check the 'uploads' directory for new folders
 * * and run the inference script on conn.log and notice.log files.
 */
setInterval(() => {
  if (SCANNING) return;
  SCANNING = true;

  fs.readdir(UPLOAD_DIR, async (err, folders) => {
    if (err) {
      console.error('❌ Error reading upload directory:', err);
      SCANNING = false;
      return;
    }

    const tasks = folders.map((folder) => new Promise((resolve) => {
      if (folder.startsWith('.')) return resolve(); // Skip hidden folders
      const folderPath = path.join(UPLOAD_DIR, folder);
      const doneMarker = path.join(folderPath, '.done');
      const lockMarker = path.join(folderPath, '.processing');
      const connPath   = path.join(folderPath, 'conn.log');
      const noticePath = path.join(folderPath, 'notice.log');
      const rfbPath    = path.join(folderPath, 'rfb.log');

      try {
        if (!fs.existsSync(folderPath) || !fs.lstatSync(folderPath).isDirectory()) return resolve();
        if (fs.existsSync(doneMarker)) return resolve();
        if (!fs.existsSync(connPath)) return resolve();
        if (PROCESSING.has(folder)) return resolve();

        try {
          fs.writeFileSync(lockMarker, String(process.pid), { flag: 'wx' });
        } catch {
          return resolve();
        }
        PROCESSING.add(folder);
      } catch (error) {
        console.error('Lock/check error:', error);
        return resolve();
      }

      const noticeArg = fs.existsSync(noticePath) ? noticePath : '';
      const rfbArg = fs.existsSync(rfbPath) ? rfbPath : '';

      console.log(`🟡 Running inference for folder: ${folder}`);
      const command = `python infer/llm_infer.py "${connPath}" "${noticeArg}" "${rfbArg}"`;

      exec(command, { maxBuffer: 10 * 1024 * 1024, timeout: 120000 }, (error, stdout, stderr) => {
        try { fs.unlinkSync(lockMarker); } catch {}

        if (error) {
          console.error(`❌ Error processing ${folder}:`, stderr);
          PROCESSING.delete(folder);
          return resolve();
        }

        const match = stdout.match(/=== FINAL OUTPUT ===\s*([\s\S]*)/);
        const finalOutput = match ? match[1].trim() : "No output parsed.";
        const timestamp = new Date().toLocaleString('sv-SE', {timeZone: 'Asia/Jakarta'}).replace('T', ' ');

        try {
          const lines = finalOutput.split(/\r?\n/).map(s => s.trim()).filter(Boolean);
          for (const line of lines) {
            fs.appendFileSync(LOG_PATH, `[${timestamp}] ${line}\n`);
          }
          console.log(`✅ Inference completed for folder: ${folder} (${lines.length} line(s))`);
          fs.writeFileSync(doneMarker, '');
        } catch (error) {
          console.error(`❌ Error writing log for ${folder}:`, error);
        } finally {
          PROCESSING.delete(folder);
          resolve();
        }
      });
    }));

    await Promise.all(tasks);
    SCANNING = false;
  });
}, 5000);


app.get('/alerts', (req, res) => {
  if (!fs.existsSync(LOG_PATH)) return res.json([]);

  const lines = fs.readFileSync(LOG_PATH, 'utf-8').split('\n').filter(Boolean).reverse();

  const parsed = lines.map((line, idx) => {
    const match = line.match(/^\[(.*?)\]\s+(.*)$/);
    if (!match) return null;
    const time = match[1];
    const description = match[2];
    const isNoteworthyVNC = /^Noteworthy remote access:\s*VNC/i.test(description);
    const vncAuth = description.match(/VNC\s*\(([^)]+)\)/i)?.[1] || null;

    const isBenignPhrase = /No suspicious|No malicious|low-activity window/i.test(description);
    const isSuspiciousButVague = /suspicious activity/i.test(description);

    /**
     * * Parse the description to extract relevant fields.
     * * This includes attack type, source IP, destination IP,
     * * source port, destination port, protocol, and status.
     * * The parsing logic is based on common patterns found in the description.
     */
    const matchedType =
      description.match(/brute[\s\-]?force|bruteforcing|brute[\s\-]?forcing/i)?.[0] ||
      description.match(/ddos|hoic\s*ddos|loic\s*ddos/i)?.[0] ||
      description.match(/port[\s\-]?scan|scanning/i)?.[0] ||
      description.match(/sql\s*injection/i)?.[0] ||
      description.match(/malware|trojan|worm/i)?.[0] ||
      null;

    let attackType;
    if (isNoteworthyVNC) {
      attackType = "Remote Access" + (vncAuth ? ` (VNC ${vncAuth})` : " (VNC)");
    } else if (matchedType) {
      attackType = matchedType.split(" ").map(w => w.charAt(0).toUpperCase() + w.slice(1)).join(" ");
    } else if (isBenignPhrase || isSuspiciousButVague) {
      attackType = "Benign";
    } else {
      attackType = "Unknown";
    }

    const source = description.match(/from\s+(\d{1,3}(?:\.\d{1,3}){3})/)?.[1] || "-";
    const destination = description.match(/to\s+(\d{1,3}(?:\.\d{1,3}){3})/)?.[1] || "-";
    const status = isNoteworthyVNC ? "noteworthy" : ((isBenignPhrase || isSuspiciousButVague) ? "benign" : "malicious");

    let safeDescription = description;
    if (status === 'benign') {
      safeDescription = description
        .replace(/^Malicious activity detected:\s*/i, '')
        .replace(/^suspicious activity/i, 'Benign traffic');
      if (!safeDescription || /^\s*$/.test(safeDescription)) {
        safeDescription = 'Benign traffic (broadcast/multicast or low-activity window).';
      }
    }

  const sourcePort =
  description.match(/from\s+\d{1,3}(?:\.\d{1,3}){3}:(\d+)/)?.[1] ||
  description.match(/src\s+port\s+(\d+)/i)?.[1] ||
  description.match(/source\s+port\s+(\d+)/i)?.[1] ||
  "-";

  const destPort =
  description.match(/to\s+\d{1,3}(?:\.\d{1,3}){3}:(\d+)/)?.[1] ||
  description.match(/dst\s+port\s+(\d+)/i)?.[1] ||
  description.match(/destination\s+port\s+(\d+)/i)?.[1] ||
  "-";

  /**
   * * Extract protocol from the description.
   * * Common protocols include TCP, UDP, ICMP, HTTP, HTTPS, and VNC.
   * * If no protocol is found, default to "-".
   */

  const protocol = isNoteworthyVNC ? "VNC" : (description.match(/\b(TCP|UDP|ICMP|HTTP|HTTPS|VNC)\b/i)?.[1]?.toUpperCase() || "-");

    return {
      id: idx + 1,
      time,
      attackType,
      source,
      destination,
      sourcePort,
      destPort,
      protocol,
      description,
      status
    };
  }).filter(Boolean);

  res.json(parsed);
});

app.listen(PORT, () => {
  console.log(`✅ Backend listening at http://localhost:${PORT}`)
})