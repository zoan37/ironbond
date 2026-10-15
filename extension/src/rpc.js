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

// eth_sendTransaction params -> a complete EIP-1559 transaction, or throws.
// Fields the dapp gave are kept (the device shows them); missing ones come from the RPC.
export async function fillTx(rpc, tx, from, chainId) {
  if (!tx || typeof tx !== 'object') throw new RpcError({ code: -32602, message: 'Missing transaction.' });
  if (!tx.from || String(tx.from).toLowerCase() !== from.toLowerCase())
    throw new RpcError({ code: 4100, message: 'Transaction is from a different account.' });
  if (!tx.to) throw new RpcError({ code: 4200, message: 'Contract deployment is not supported.' });
  if (tx.accessList?.length) throw new RpcError({ code: 4200, message: 'Access lists are not supported.' });
  if (tx.chainId !== undefined && Number(BigInt(tx.chainId)) !== chainId)
    throw new RpcError({ code: 4901, message: 'Transaction is for a different chain.' });
  const data = tx.data ?? tx.input ?? '0x';
  const out = { chainId: BigInt(chainId), to: tx.to, value: BigInt(tx.value ?? 0), data };

  out.nonce = BigInt(tx.nonce ?? await rpc('eth_getTransactionCount', [from, 'pending']));
  if (tx.gas ?? tx.gasLimit) out.gas = BigInt(tx.gas ?? tx.gasLimit);
  else {
    const est = BigInt(await rpc('eth_estimateGas', [{ from, to: tx.to, value: q(out.value), data }]));
    out.gas = est + est / 5n;  // 20% headroom; unused gas is not charged
  }
  if (tx.maxFeePerGas !== undefined && tx.maxPriorityFeePerGas !== undefined) {
    out.maxFeePerGas = BigInt(tx.maxFeePerGas);
    out.maxPriorityFeePerGas = BigInt(tx.maxPriorityFeePerGas);
  } else {
    // Legacy gasPrice from a dapp is replaced by EIP-1559 fees.
    const block = await rpc('eth_getBlockByNumber', ['latest', false]);
    const base = BigInt(block?.baseFeePerGas ?? 0);
    let tip;
    try { tip = BigInt(await rpc('eth_maxPriorityFeePerGas', [])); } catch { tip = 10n ** 9n; }
    out.maxPriorityFeePerGas = tip;
    out.maxFeePerGas = 2n * base + tip;
  }
  if (out.maxPriorityFeePerGas > out.maxFeePerGas)
    throw new RpcError({ code: -32602, message: 'Priority fee is above the max fee.' });
  return out;
}
