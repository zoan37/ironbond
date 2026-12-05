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
    const res = await fetchFn(url, {
      method: 'POST', headers: { 'content-type': 'application/json' },
      body: JSON.stringify({ jsonrpc: '2.0', id: ++id, method, params }),
    });
    const body = await res.json();
    if (body.error) throw new RpcError(body.error);
    return body.result;
  };
}

const q = (x) => '0x' + BigInt(x).toString(16);

function parseQty(v, name) {
  if (typeof v === 'bigint') {
    if (v < 0n) throw new RpcError({ code: -32602, message: `Invalid ${name}.` });
    return v;
  }
  if (typeof v === 'number') {
    if (!Number.isSafeInteger(v) || v < 0) throw new RpcError({ code: -32602, message: `Invalid ${name}.` });
    return BigInt(v);
  }
  if (typeof v === 'string' && (/^0x[0-9a-fA-F]+$/.test(v) || /^[0-9]+$/.test(v)))
    return BigInt(v);
  throw new RpcError({ code: -32602, message: `Invalid ${name}.` });
}

// eth_sendTransaction params -> a complete EIP-1559 transaction, or throws.
// Fields the dapp gave are kept (the device shows them); missing ones come from the RPC.
export async function fillTx(rpc, tx, from, chainId) {
  if (!tx || typeof tx !== 'object') throw new RpcError({ code: -32602, message: 'Missing transaction.' });
  if (!tx.from || String(tx.from).toLowerCase() !== from.toLowerCase())
    throw new RpcError({ code: 4100, message: 'Transaction is from a different account.' });
  if (!tx.to) throw new RpcError({ code: 4200, message: 'Contract deployment is not supported.' });
  if (!/^0x[0-9a-fA-F]{40}$/.test(String(tx.to)))
    throw new RpcError({ code: -32602, message: 'Malformed recipient address.' });
  if (tx.accessList?.length) throw new RpcError({ code: 4200, message: 'Access lists are not supported.' });
  if (tx.chainId !== undefined && Number(parseQty(tx.chainId, 'chainId')) !== chainId)
    throw new RpcError({ code: 4901, message: 'Transaction is for a different chain.' });
  const data = tx.data ?? tx.input ?? '0x';
  if (typeof data !== 'string' || !/^0x([0-9a-fA-F]{2})*$/.test(data))
    throw new RpcError({ code: -32602, message: 'Malformed transaction data.' });
  const out = { chainId: BigInt(chainId), to: tx.to, value: tx.value !== undefined ? parseQty(tx.value, 'value') : 0n, data };

  out.nonce = tx.nonce !== undefined
    ? parseQty(tx.nonce, 'nonce')
    : parseQty(await rpc('eth_getTransactionCount', [from, 'pending']), 'nonce');
  if (tx.gas !== undefined || tx.gasLimit !== undefined) {
    out.gas = parseQty(tx.gas ?? tx.gasLimit, 'gas');
  } else {
    const est = parseQty(await rpc('eth_estimateGas', [{ from, to: tx.to, value: q(out.value), data }]), 'gas');
    out.gas = est + est / 5n;  // 20% headroom; unused gas is not charged
  }
  const hasMax = tx.maxFeePerGas !== undefined;
  const hasTip = tx.maxPriorityFeePerGas !== undefined;
  if (!hasMax && !hasTip && tx.gasPrice !== undefined)
    throw new RpcError({ code: 4200, message: 'Legacy gasPrice transactions are not supported; supply EIP-1559 fees or omit gasPrice.' });
  if (hasMax && hasTip) {
    out.maxFeePerGas = parseQty(tx.maxFeePerGas, 'maxFeePerGas');
    out.maxPriorityFeePerGas = parseQty(tx.maxPriorityFeePerGas, 'maxPriorityFeePerGas');
  } else {
    let tip = hasTip ? parseQty(tx.maxPriorityFeePerGas, 'maxPriorityFeePerGas') : null;
    if (tip === null) {
      try { tip = parseQty(await rpc('eth_maxPriorityFeePerGas', []), 'maxPriorityFeePerGas'); } catch { tip = 10n ** 9n; }
    }
    let maxFee = hasMax ? parseQty(tx.maxFeePerGas, 'maxFeePerGas') : null;
    if (maxFee === null) {
      const block = await rpc('eth_getBlockByNumber', ['latest', false]);
      const base = parseQty(block?.baseFeePerGas ?? '0x0', 'baseFeePerGas');
      maxFee = 2n * base + tip;
    }
    out.maxPriorityFeePerGas = tip;
    out.maxFeePerGas = maxFee;
  }
  if (out.maxPriorityFeePerGas > out.maxFeePerGas)
    throw new RpcError({ code: -32602, message: 'Priority fee is above the max fee.' });
  return out;
}
