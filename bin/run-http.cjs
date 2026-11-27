const path = require('node:path');
const { spawn } = require('node:child_process');

const root = path.resolve(__dirname, '..');
const python = path.join(
  root,
  '.venv',
  process.platform === 'win32' ? 'Scripts/python.exe' : 'bin/python',
);
const host = process.env.MCP_HOST || '127.0.0.1';
const port = process.env.MCP_PORT || '8000';
const env = {
  ...process.env,
  MCP_AUTH_DISABLED: process.env.MCP_AUTH_DISABLED || 'true',
};

const child = spawn(
  python,
  ['-m', 'uvicorn', 'server.health:app', '--host', host, '--port', port],
  { cwd: root, env, stdio: 'inherit' },
);
child.once('error', (err) => {
  console.error(`Cannot start ${python}: ${err.message}. Set up .venv and install requirements.txt.`);
  process.exitCode = 1;
});
child.once('exit', (code) => {
  process.exitCode = code ?? 1;
});
for (const signal of ['SIGINT', 'SIGTERM']) {
  process.on(signal, () => child.kill(signal));
}
