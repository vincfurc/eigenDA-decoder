# EigenDA Certificate Decoder

Decode and verify EigenDA certificates from Optimism-style alt-DA commitments.

## Install

```bash
npm install
```

## Usage

```bash
node decode_eigenda_cert.js <commitment_hex>
```

Or with default example:
```bash
npm start
```

## Features

- Parses V1, V2, V3 EigenDA certificates
- Decodes RLP-encoded certificate data
- Verifies certificates against EigenDACertVerifierRouter (V2/V3)
- Extracts blob headers, batch info, and attestations

## Environment

Set `ETH_RPC_URL` for custom RPC endpoint (defaults to llamarpc).

## References

- [EigenDA Proxy Schemas](https://github.com/Layr-Labs/eigenda/tree/master/api/proxy#rollup-commitment-schemas)
- [Hokulea Verifier](https://github.com/Layr-Labs/hokulea)
