// Chain RPC: read-only calls dapps need, and filling in a transaction before the
// device sees it. The RPC is not trusted with anything: the device shows and
// checks every field it signs (chain, recipient, amount, fees).
//
// Public endpoints for development (VERIFY each before relying on it). They see
// your address and IP; a self-hosted node fixes that later.
export const RPC_URLS = {
  1: 'https://ethereum-rpc.publicnode.com',
  10: 'https://optimism-rpc.publicnode.com',
  999: 'https://rpc.hyperliquid.xyz/evm',
  8453: 'https://base-rpc.publicnode.com',
  42161: 'https://arbitrum-one-rpc.publicnode.com',
  11155111: 'https://ethereum-sepolia-rpc.publicnode.com',
};

// Methods passed straight to the chain RPC. Nothing here signs or sends.
export const READ_ONLY = new Set([
  'eth_blockNumber', 'eth_call', 'eth_estimateGas', 'eth_feeHistory', 'eth_gasPrice', 'eth_getBalance',
  'eth_getBlockByHash', 'eth_getBlockByNumber', 'eth_getCode', 'eth_getLogs', 'eth_getStorageAt',
  'eth_getTransactionByHash', 'eth_getTransactionCount', 'eth_getTransactionReceipt', 'eth_maxPriorityFeePerGas',
]);

export class RpcError extends Error {
  constructor(error) { super(error?.message || 'RPC error'); this.code = error?.code ?? -32603; this.data = error?.data; }
}

export function httpRpc(url, fetchFn = fetch) {
  let id = 0;
  return async (method, params = []) => {
    const reqId = ++id;
    const res = await fetchFn(url, {
      method: 'POST', headers: { 'content-type': 'application/json' },
      body: JSON.stringify({ jsonrpc: '2.0', id: reqId, method, params }),
    });
    if (res && res.ok === false)
      throw new RpcError({ code: -32603, message: `RPC HTTP error ${res.status ?? ''}`.trim() });
    let body;
    try { body = await res.json(); } catch {
      throw new RpcError({ code: -32700, message: 'RPC returned invalid JSON.' });
    }
    if (!body || typeof body !== 'object' || Array.isArray(body))
      throw new RpcError({ code: -32603, message: 'RPC returned malformed response.' });
    if (body.jsonrpc !== undefined && body.jsonrpc !== '2.0')
      throw new RpcError({ code: -32603, message: 'RPC returned invalid JSON-RPC version.' });
    if (body.id !== undefined && body.id !== reqId)
      throw new RpcError({ code: -32603, message: 'RPC returned mismatched request id.' });
    if (body.error) throw new RpcError(body.error);
    if (!Object.hasOwn(body, 'result'))
      throw new RpcError({ code: -32603, message: 'RPC response missing result.' });
    return body.result;
  };
}

const q = (x) => '0x' + BigInt(x).toString(16);

function parseQty(v, name, maxBits = 256) {
  const limit = 1n << BigInt(maxBits);
  let n;
  if (typeof v === 'bigint') {
    n = v;
  } else if (typeof v === 'number') {
    if (!Number.isSafeInteger(v) || v < 0) throw new RpcError({ code: -32602, message: `Invalid ${name}.` });
    n = BigInt(v);
  } else if (typeof v === 'string') {
    if (/^0x[0-9a-fA-F]+$/.test(v) && v.length <= 2 + 64) {
      n = BigInt(v);
    } else if (/^[0-9]+$/.test(v) && v.length <= 78) {
      n = BigInt(v);
    } else {
      throw new RpcError({ code: -32602, message: `Invalid ${name}.` });
    }
  } else {
    throw new RpcError({ code: -32602, message: `Invalid ${name}.` });
  }
  if (n < 0n || n >= limit)
    throw new RpcError({ code: -32602, message: `Invalid ${name}.` });
  return n;
}

// eth_sendTransaction params -> a complete EIP-1559 transaction, or throws.
// Fields the dapp gave are kept (the device shows them); missing ones come from the RPC.
export async function fillTx(rpc, tx, from, chainId) {
  if (!tx || typeof tx !== 'object' || Array.isArray(tx))
    throw new RpcError({ code: -32602, message: 'Missing transaction.' });
  if (typeof tx.from !== 'string' || tx.from.toLowerCase() !== from.toLowerCase())
    throw new RpcError({ code: 4100, message: 'Transaction is from a different account.' });
  if (tx.to === undefined || tx.to === null || tx.to === '')
    throw new RpcError({ code: 4200, message: 'Contract deployment is not supported.' });
  if (typeof tx.to !== 'string' || !/^0x[0-9a-fA-F]{40}$/.test(tx.to))
    throw new RpcError({ code: -32602, message: 'Malformed recipient address.' });
  if (tx.type !== undefined && parseQty(tx.type, 'type', 8) !== 2n)
    throw new RpcError({ code: 4200, message: 'Only EIP-1559 (type 2) transactions are supported.' });
  if (tx.authorizationList !== undefined)
    throw new RpcError({ code: 4200, message: 'EIP-7702 account delegation is refused by policy.' });
  if (tx.accessList !== undefined && (!Array.isArray(tx.accessList) || tx.accessList.length > 0))
    throw new RpcError({ code: 4200, message: 'Access lists are not supported.' });
  if (tx.chainId !== undefined && parseQty(tx.chainId, 'chainId', 64) !== BigInt(chainId))
    throw new RpcError({ code: 4901, message: 'Transaction is for a different chain.' });
  if (tx.maxFeePerBlobGas !== undefined || tx.blobVersionedHashes !== undefined || tx.blobs !== undefined)
    throw new RpcError({ code: 4200, message: 'EIP-4844 blob transactions are not supported.' });
  if (tx.data !== undefined && tx.input !== undefined) {
    if (typeof tx.data !== 'string' || typeof tx.input !== 'string' || tx.data.toLowerCase() !== tx.input.toLowerCase())
      throw new RpcError({ code: -32602, message: 'Conflicting data and input fields.' });
  }
  const data = tx.data ?? tx.input ?? '0x';
  if (typeof data !== 'string' || !/^0x([0-9a-fA-F]{2})*$/.test(data))
    throw new RpcError({ code: -32602, message: 'Malformed transaction data.' });
  const out = { chainId: BigInt(chainId), to: tx.to, value: tx.value !== undefined ? parseQty(tx.value, 'value', 256) : 0n, data };

  out.nonce = tx.nonce !== undefined
    ? parseQty(tx.nonce, 'nonce', 64)
    : parseQty(await rpc('eth_getTransactionCount', [from, 'pending']), 'nonce', 64);
  if (tx.gas !== undefined && tx.gasLimit !== undefined && parseQty(tx.gas, 'gas', 64) !== parseQty(tx.gasLimit, 'gasLimit', 64))
    throw new RpcError({ code: -32602, message: 'Conflicting gas and gasLimit fields.' });
  if (tx.gas !== undefined || tx.gasLimit !== undefined) {
    out.gas = parseQty(tx.gas ?? tx.gasLimit, 'gas', 64);
  } else {
    const est = parseQty(await rpc('eth_estimateGas', [{ from, to: tx.to, value: q(out.value), data }]), 'gas', 64);
    out.gas = est + est / 5n;  // 20% headroom; unused gas is not charged
    if (out.gas >= (1n << 64n)) throw new RpcError({ code: -32602, message: 'Invalid gas.' });
  }
  if (tx.gasPrice !== undefined)
    throw new RpcError({ code: 4200, message: 'Legacy gasPrice transactions are not supported; supply EIP-1559 fees or omit gasPrice.' });
  const hasMax = tx.maxFeePerGas !== undefined;
  const hasTip = tx.maxPriorityFeePerGas !== undefined;
  if (hasMax && hasTip) {
    out.maxFeePerGas = parseQty(tx.maxFeePerGas, 'maxFeePerGas', 256);
    out.maxPriorityFeePerGas = parseQty(tx.maxPriorityFeePerGas, 'maxPriorityFeePerGas', 256);
  } else {
    let tip = hasTip ? parseQty(tx.maxPriorityFeePerGas, 'maxPriorityFeePerGas', 256) : null;
    if (tip === null) {
      try { tip = parseQty(await rpc('eth_maxPriorityFeePerGas', []), 'maxPriorityFeePerGas', 256); } catch { tip = 10n ** 9n; }
    }
    let maxFee = hasMax ? parseQty(tx.maxFeePerGas, 'maxFeePerGas', 256) : null;
    if (maxFee === null) {
      const block = await rpc('eth_getBlockByNumber', ['latest', false]);
      const base = parseQty(block?.baseFeePerGas ?? '0x0', 'baseFeePerGas', 256);
      maxFee = 2n * base + tip;
      if (maxFee >= (1n << 256n)) throw new RpcError({ code: -32602, message: 'Invalid maxFeePerGas.' });
    }
    out.maxPriorityFeePerGas = tip;
    out.maxFeePerGas = maxFee;
  }
  if (out.maxPriorityFeePerGas > out.maxFeePerGas)
    throw new RpcError({ code: -32602, message: 'Priority fee is above the max fee.' });
  return out;
}
