import express from 'express'
import cors from 'cors'
import { exec } from 'child_process'
import path from 'path'
import fs from 'fs'
import { fileURLToPath } from 'url'
import { createRequire } from 'module'

const require = createRequire(import.meta.url)
const multer = require('multer')

const app = express();
const PORT = 3001;

/**
 * * Middleware to serve static files from the 'uploads' directory
 */
app.use(cors());
app.use(express.json());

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
  exec(command, (error, stdout, stderr) => {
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
const LOG_PATH = path.join('output', 'llm_infer.log');

/**
 * * Periodically check the 'uploads' directory for new folders
 * * and run the inference script on conn.log and notice.log files.
 */
setInterval(() => {
  fs.readdir(UPLOAD_DIR, (err, folders) => {
    if (err) return console.error('❌ Error reading upload directory:', err)

    folders.forEach(folder => {
      const folderPath = path.join(UPLOAD_DIR, folder)
      const doneMarker = path.join(folderPath, '.done')
      const connPath = path.join(folderPath, 'conn.log')
      const noticePath = path.join(folderPath, 'notice.log')
      const rfbPath = path.join(folderPath, 'rfb.log')
      const rfbArg = fs.existsSync(rfbPath) ? rfbPath : ''

      /**
       * * Check if the folder exists, is a directory,
       * * and if the inference has not been done yet.
       */
      if (!fs.existsSync(folderPath) || !fs.lstatSync(folderPath).isDirectory()) return
      if (fs.existsSync(doneMarker)) return
      if (!fs.existsSync(connPath)) return

      const noticeArg = fs.existsSync(noticePath) ? noticePath : ''

      /**
       * * Log the folder being processed and run the inference script.
       * * The script is expected to take the conn.log and notice.log files as arguments.
       * * The inference script is expected to create a .done marker file
       * * in the folder once processing is complete.
       */
      console.log(`🟡 Running inference for folder: ${folder}`)

      const command = `python infer/llm_infer.py "${connPath}" "${noticeArg}" "${rfbArg}"`

      exec(command, (error, stdout, stderr) => {
        if (error) {
          console.error(`❌ Error processing folder ${folder}:`, stderr)
          return
        }

        /**
         * * Parse the output from the inference script.
         */
        const match = stdout.match(/=== FINAL OUTPUT ===\s*([\s\S]*)/);
        const finalOutput = match ? match[1].trim() : "No output parsed.";
        const timestamp = new Date().toLocaleString('sv-SE', { timeZone: 'Asia/Jakarta' }).replace('T', ' ');

        fs.appendFileSync(LOG_PATH, `[${timestamp}] ${finalOutput}\n`);
        console.log(`✅ Inference completed for folder: ${folder}`)
        fs.writeFileSync(doneMarker, '')
    })
  })
})
}, 5000) // Check every 5 secs

app.get('/alerts', (req, res) => {
  if (!fs.existsSync(LOG_PATH)) return res.json([]);

  const lines = fs.readFileSync(LOG_PATH, 'utf-8').split('\n').filter(Boolean).reverse();

  const parsed = lines.map((line, idx) => {
    const match = line.match(/^\[(.*?)\]\s+(.*)$/);
    if (!match) return null;
    const time = match[1];
    const description = match[2];

    /**
     * * Parse the description to extract relevant fields.
     * * This includes attack type, source IP, destination IP,
     * * source port, destination port, protocol, and status.
     * * The parsing logic is based on common patterns found in the description.
     */
    let attackType = /No suspicious|No malicious/i.test(description)
    ? "No malicious activity detected"
    : (
        description.match(/brute[\s\-]?force|bruteforcing|brute[\s\-]?forcing/i)?.[0] ||
        description.match(/ddos|hoic\s*ddos|loic\s*ddos/i)?.[0] ||
        description.match(/port[\s\-]?scan|scanning/i)?.[0] ||
        description.match(/sql\s*injection/i)?.[0] ||
        description.match(/malware|trojan|worm/i)?.[0] ||
        "Unknown"
      );

    attackType = attackType
    .split(" ")
    .map(w => w.charAt(0).toUpperCase() + w.slice(1))
    .join(" ");

    const source = description.match(/from\s+(\d{1,3}(?:\.\d{1,3}){3})/)?.[1] || "-";
    const destination = description.match(/to\s+(\d{1,3}(?:\.\d{1,3}){3})/)?.[1] || "-";
    const status = /No suspicious|No malicious/i.test(description) ? "benign" : "malicious";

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
   * * Common protocols include TCP, UDP, ICMP, HTTP, HTTPS.
   */
  const protocol = description.match(/\b(TCP|UDP|ICMP|HTTP|HTTPS)\b/i)?.[1]?.toUpperCase() || "-";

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