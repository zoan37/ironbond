# Fee guard: no accidental fortunes in fees

> **Status (2026-10-15): built** for Bitcoin, Dogecoin, every EVM chain, and Solana.
> Hyperliquid's signed actions carry no fee. Monero fees will use the same guard
> when spending is built (stage 2).

People have paid tens of BTC in a single transaction fee by mistake, usually a
wallet bug or a fee field typed in the wrong unit. The device checks every fee
itself, in the chain's smallest unit, using limits compiled into the firmware.
The host can't change them. Code: `firmware/wallet/feeguard.c`.

| Level | What happens |
|---|---|
| above **warn** | amber warning screen ("High network fee: …"), then hold to approve |
| above **danger** | red warning screen, 3-second hold |
| above **refuse** | the device will not sign at all: "Lower the fee and try again" |
| fee **> 10% of the amount sent** | warn |
| fee **> the amount sent** | danger |

The fee is always shown on the review screen as well. A fee warning never
replaces a stronger warning, such as an unlimited token approval or a lookalike
address.

## Limits

Rough targets: warn ≈ $20–50, danger ≈ $100–200, refuse ≈ $300–1000 at late-2026
prices.

| Chain | Fee checked | Warn | Danger | Refuse |
|---|---|---|---|---|
| Bitcoin | inputs − outputs | 0.0005 BTC, or > 300 sat/vB | 0.002 BTC, or > 1000 sat/vB | 0.01 BTC |
| Bitcoin testnet | same | same | same | never (worthless coins) |
| Dogecoin | inputs − outputs | 2 DOGE | 20 DOGE | 200 DOGE |
| Ethereum | max fee = gas limit × max fee per gas (the most it can cost) | 0.005 ETH | 0.02 ETH | 0.1 ETH |
| Arbitrum, Base, Optimism | same | 0.001 ETH | 0.005 ETH | 0.05 ETH |
| HyperEVM | same, in HYPE | 0.1 HYPE | 1 HYPE | 10 HYPE |
| Sepolia | same | 0.05 ETH | none | never |
| Solana | 5000 lamports/signature + max priority fee (compute limit × price) | 0.005 SOL | 0.05 SOL | 0.5 SOL |
| Hyperliquid (withdraw, send, agent) | no fee in what is signed (Hyperliquid charges its own fixed withdrawal fee) | | | |
| Monero (stage 2) | the fee the device itself puts in the transaction | planned: same guard | | |

Prices move, so these limits are a firmware setting to revisit occasionally. A
future option is an on-device setting, changeable only through the device's own
screen.

## Edge cases covered by tests

- **Solana overflow:** compute limit × price can overflow 64 bits. An absurd price
  would have wrapped around to a tiny "fee", so it is refused instead.
- **EVM overflow:** a max fee above 2⁶⁴ wei (~18 ETH) is refused before any
  arithmetic.
- **Plain sends:** EVM sends compare the fee to the value sent. Token transfers
  can't, because the amount is in another unit.
- **Vectors per chain** (refused / danger / fee-more-than-value), checked end to
  end through the simulator:
  - EVM: eth-account
  - Bitcoin and Dogecoin: embit
  - Solana: solders
