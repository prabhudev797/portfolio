// Local preview of the repo root: http://localhost:8080
// Other port, or reachable from outside this machine: PORT=8090 HOST=0.0.0.0 npm run serve
import fs from 'node:fs';
import http from 'node:http';
import path from 'node:path';
import { fileURLToPath } from 'node:url';

const root = path.resolve(path.dirname(fileURLToPath(import.meta.url)), '..');
const types = { '.html': 'text/html; charset=utf-8', '.css': 'text/css', '.js': 'text/javascript', '.json': 'application/json',
  '.xml': 'application/xml', '.webp': 'image/webp', '.png': 'image/png', '.jpg': 'image/jpeg', '.svg': 'image/svg+xml',
  '.ico': 'image/x-icon', '.webmanifest': 'application/manifest+json' };
const port = Number(process.env.PORT) || 8080;
http.createServer((req, res) => {
  let file;
  try { file = path.join(root, decodeURIComponent(req.url.split('?')[0])); } catch { res.writeHead(400).end(); return; }
  if (file !== root && !file.startsWith(root + path.sep)) { res.writeHead(403).end(); return; }
  // Never hand out git data, private drafts, original photos or the packages.
  if (/(^|\/)(\.[^/]+|node_modules)(\/|$)|^content\//i.test(path.relative(root, file).split(path.sep).join('/'))) { res.writeHead(403).end(); return; }
  if (fs.existsSync(file) && fs.statSync(file).isDirectory()) file = path.join(file, 'index.html');
  const found = fs.existsSync(file);
  if (!found) file = path.join(root, '404.html');
  res.writeHead(found ? 200 : 404, { 'Content-Type': types[path.extname(file)] || 'application/octet-stream' });
  fs.createReadStream(file).pipe(res);
}).listen(port, process.env.HOST || '127.0.0.1', () => console.log(`http://localhost:${port}`));
