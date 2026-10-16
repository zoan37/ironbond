// A local stand-in for the WalletConnect relay, for tests: topics, subscriptions,
// a mailbox for messages published before anyone subscribed, and the SDK's
// session-proposal shortcuts (wc_proposeSession / wc_approveSession), which the
// relay turns into ordinary messages on the pairing and session topics.
// The WebSocket server class is passed in (from the test oracle's node_modules),
// so the extension itself stays dependency-free.
export function startRelay(WebSocketServer, { onAuth } = {}) {
  const wss = new WebSocketServer({ port: 0, host: '127.0.0.1' });
  const subs = new Map();      // topic -> Map(ws -> subId)
  const mailbox = new Map();   // topic -> [{ message, tag, publishedAt, from, delivered: Set }]
  let nextId = 1;
  // Delivery is tracked per client (its did:key, from the login token), as the real
  // relay does: a client that reconnects doesn't get messages it already received.
  const deliver = (ws, topic, m) => {
    if (m.from === ws.client || m.delivered.has(ws.client)) return;
    m.delivered.add(ws.client);
    ws.send(JSON.stringify({ id: nextId++, jsonrpc: '2.0', method: 'irn_subscription',
      params: { id: subs.get(topic).get(ws), data: { topic, message: m.message, publishedAt: m.publishedAt, tag: m.tag } } }));
  };
  const publish = (from, topic, message, tag) => {
    const m = { message, tag, publishedAt: Date.now(), from: from.client, delivered: new Set() };
    if (!mailbox.has(topic)) mailbox.set(topic, []);
    mailbox.get(topic).push(m);
    for (const ws of subs.get(topic)?.keys() ?? []) deliver(ws, topic, m);
  };
  wss.on('connection', (ws, req) => {
    const q = new URL(req.url, 'ws://x').searchParams;
    try { ws.client = JSON.parse(Buffer.from(q.get('auth').split('.')[1], 'base64url')).iss; } catch { ws.client = ws; }
    onAuth?.(q);
    ws.on('message', (raw) => {
      const j = JSON.parse(raw);
      const ok = (result) => ws.send(JSON.stringify({ id: j.id, jsonrpc: '2.0', result }));
      const p = j.params ?? {};
      switch (j.method) {
        case 'irn_subscribe': {
          if (!subs.has(p.topic)) subs.set(p.topic, new Map());
          const id = `sub${nextId++}`;
          subs.get(p.topic).set(ws, id);
          ok(id);
          for (const m of mailbox.get(p.topic) ?? []) deliver(ws, p.topic, m);
          break;
        }
        case 'irn_batchSubscribe':
          ok(p.topics.map((topic) => {
            if (!subs.has(topic)) subs.set(topic, new Map());
            const id = `sub${nextId++}`;
            subs.get(topic).set(ws, id);
            setTimeout(() => { for (const m of mailbox.get(topic) ?? []) deliver(ws, topic, m); });
            return id;
          }));
          break;
        case 'irn_unsubscribe': subs.get(p.topic)?.delete(ws); ok(true); break;
        case 'irn_batchFetchMessages': ok({ messages: [], hasMore: false }); break;
        case 'irn_publish': publish(ws, p.topic, p.message, p.tag); ok(true); break;
        case 'wc_proposeSession':  // also subscribes the proposer to the pairing topic (the SDK sends no irn_subscribe)
          if (!subs.has(p.pairingTopic)) subs.set(p.pairingTopic, new Map());
          subs.get(p.pairingTopic).set(ws, `sub${nextId++}`);
          publish(ws, p.pairingTopic, p.sessionProposal, 1100);
          ok(true);
          break;
        case 'wc_approveSession':
          publish(ws, p.pairingTopic, p.sessionProposalResponse, 1101);
          publish(ws, p.sessionTopic, p.sessionSettlementRequest, 1102);
          ok(true);
          break;
        default:
          if (j.method) ok(true);  // acks for irn_subscription and anything else
      }
    });
    ws.on('close', () => { for (const m of subs.values()) m.delete(ws); });
  });
  return new Promise((resolve) => wss.on('listening', () => resolve({ url: `ws://127.0.0.1:${wss.address().port}`, close: () => wss.close() })));
}
