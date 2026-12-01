// Read-only smart-HTTP Git server for local snapshots in ./git, served behind the proxy at /git/.
// Smart HTTP is needed because the agent clones shallowly. Usage: node git-http.cjs (port GIT_HTTP_PORT, default 9419).
const http = require('node:http')
const path = require('node:path')
const { spawn } = require('node:child_process')
const root = path.join(__dirname, 'git')
const port = Number(process.env.GIT_HTTP_PORT || 9419)
http.createServer((req, res) => {
  const url = new URL(req.url, 'http://local')
  // Clone and fetch only; pushes are refused.
  if (url.searchParams.get('service') === 'git-receive-pack' || url.pathname.endsWith('/git-receive-pack')) { res.writeHead(403).end('read-only'); return }
  const cgi = spawn('git', ['http-backend'], { env: {
    ...process.env, GIT_PROJECT_ROOT: root, GIT_HTTP_EXPORT_ALL: '1', PATH_INFO: decodeURIComponent(url.pathname),
    QUERY_STRING: url.search.slice(1), REQUEST_METHOD: req.method, CONTENT_TYPE: req.headers['content-type'] || '',
    CONTENT_LENGTH: req.headers['content-length'] || '', REMOTE_ADDR: req.socket.remoteAddress || '', HTTP_GIT_PROTOCOL: req.headers['git-protocol'] || '',
  } })
  req.pipe(cgi.stdin)
  let head = Buffer.alloc(0), sent = false
  cgi.stdout.on('data', chunk => {
    if (sent) { res.write(chunk); return }
    head = Buffer.concat([head, chunk]); const end = head.indexOf('\r\n\r\n'); if (end < 0) return
    const headers = {}; let status = 200
    for (const line of head.subarray(0, end).toString().split('\r\n')) { const i = line.indexOf(':'); const k = line.slice(0, i).trim(), v = line.slice(i + 1).trim(); if (/^status$/i.test(k)) status = parseInt(v); else headers[k] = v }
    res.writeHead(status, headers); res.write(head.subarray(end + 4)); sent = true
  })
  cgi.stderr.on('data', d => process.stderr.write(d))
  cgi.on('close', () => { if (!sent) res.writeHead(500); res.end() })
}).listen(port, '127.0.0.1', () => console.log(`git smart-HTTP on 127.0.0.1:${port} serving ${root}`))
