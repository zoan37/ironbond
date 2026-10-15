#!/usr/bin/env node
// Development only: lets the extension's device tab talk to the simulator.
// Browsers can't open raw TCP, so this relays WebSocket <-> the simulator's TCP
// port. No dependencies (a minimal RFC 6455 server).
//
//   CLEARSIGN_SIM_PORT=7777 build/host/sim-window &
//   node tools/sim_ws_bridge.mjs [ws_port=7778] [sim_port=7777]
//   then in the extension's device tab: "Connect simulator (dev)"
//
// Only extension pages may connect (Origin chrome-extension://), so a web page
// can't reach the simulator through this bridge.
import { createHash } from 'node:crypto';
import http from 'node:http';
import net from 'node:net';

const WS_PORT = Number(process.argv[2] || 7778), SIM_PORT = Number(process.argv[3] || 7777);

function sendFrame(sock, opcode, payload) {
  const n = payload.length;
  const head = n < 126 ? Buffer.from([0x80 | opcode, n])
    : n < 65536 ? Buffer.from([0x80 | opcode, 126, n >> 8, n & 0xff])
      : Buffer.concat([Buffer.from([0x80 | opcode, 127]), (() => { const b = Buffer.alloc(8); b.writeBigUInt64BE(BigInt(n)); return b; })()]);
  sock.write(Buffer.concat([head, payload]));
}

export function startBridge(wsPort = WS_PORT, simPort = SIM_PORT) {
  const server = http.createServer((_req, res) => { res.writeHead(426); res.end(); });
  server.on('upgrade', (req, sock) => {
    if (!String(req.headers.origin || '').startsWith('chrome-extension://') || req.headers.upgrade?.toLowerCase() !== 'websocket') {
      sock.end('HTTP/1.1 403 Forbidden\r\n\r\n');
      return;
    }
    const accept = createHash('sha1').update(req.headers['sec-websocket-key'] + '258EAFA5-E914-47DA-95CA-C5AB0DC85B11').digest('base64');
    sock.write(`HTTP/1.1 101 Switching Protocols\r\nUpgrade: websocket\r\nConnection: Upgrade\r\nSec-WebSocket-Accept: ${accept}\r\n\r\n`);
    const sim = net.connect(simPort, '127.0.0.1');
    sim.on('data', (d) => sendFrame(sock, 2, d));
    sim.on('error', () => sock.destroy());
    sim.on('close', () => sock.destroy());
    let buf = Buffer.alloc(0);
    sock.on('data', (d) => {
      buf = Buffer.concat([buf, d]);
      for (;;) {
        if (buf.length < 2) return;
        const opcode = buf[0] & 0x0f, masked = buf[1] & 0x80;
        let len = buf[1] & 0x7f, off = 2;
        if (len === 126) { if (buf.length < 4) return; len = buf.readUInt16BE(2); off = 4; }
        else if (len === 127) { if (buf.length < 10) return; len = Number(buf.readBigUInt64BE(2)); off = 10; }
        if (!masked) { sock.destroy(); return; }  // clients must mask (RFC 6455)
        if (buf.length < off + 4 + len) return;
        const mask = buf.subarray(off, off + 4), data = Buffer.from(buf.subarray(off + 4, off + 4 + len));
        for (let i = 0; i < data.length; i++) data[i] ^= mask[i & 3];
        buf = buf.subarray(off + 4 + len);
        if (opcode === 2 || opcode === 0) sim.write(data);
        else if (opcode === 9) sendFrame(sock, 10, data);
        else if (opcode === 8) { sock.end(); sim.end(); return; }
      }
    });
    sock.on('close', () => sim.destroy());
    sock.on('error', () => sim.destroy());
  });
  return new Promise((resolve) => server.listen(wsPort, '127.0.0.1', () => resolve(server)));
}

if (import.meta.url === `file://${process.argv[1]}`) {
  await startBridge();
  console.log(`bridge: ws://127.0.0.1:${WS_PORT} -> simulator 127.0.0.1:${SIM_PORT} (extension pages only)`);
}
