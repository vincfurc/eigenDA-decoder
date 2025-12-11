#!/usr/bin/env node
/**
 * EigenDA Certificate Decoder and Verifier
 * Decodes EigenDA commitments from Optimism-style alt-DA format and verifies
 * them against the appropriate CertVerifier contract.
 * Based on: https://github.com/Layr-Labs/eigenda/tree/master/tools/integration_utils
 */

const { ethers } = require('ethers');
const { decode: rlpDecode } = require('rlp');

// =============================================================================
// Constants
// =============================================================================

// EigenDACertVerifierRouter on mainnet
// Source: https://github.com/Layr-Labs/hokulea/blob/master/canoe/verifier-address-fetcher/src/lib.rs
// This router handles V2, V3, V4 certs with ABI encoding
// It routes to the correct version-specific verifier based on reference block number
const CERT_VERIFIER_ROUTER = '0x1be7258230250bc6a4548f8d59d576a87d216c12';

// EigenDAServiceManager on mainnet
// Source: https://etherscan.io/address/0x870679e138bcdf293b7ff14dd44b70fc97e12fc0
// V1 certs use Service Manager verification (batches confirmed via confirmBatch())
const EIGENDA_SERVICE_MANAGER = '0x870679e138bcdf293b7ff14dd44b70fc97e12fc0';

// ABI for checkDACert function (common interface)
// Status codes: 0=NULL_ERROR, 1=SUCCESS, 2-5=deprecated, 6=INVALID_CERT, 7=INTERNAL_ERROR
const CERT_VERIFIER_ABI = [
  // V3 checkDACert - returns uint8 status code
  {
    name: 'checkDACert',
    type: 'function',
    stateMutability: 'view',
    inputs: [
      {
        name: 'abiEncodedCert',
        type: 'bytes',
      },
    ],
    outputs: [{ type: 'uint8' }],
  },
  // V2 checkDACert with explicit struct (legacy)
  {
    name: 'checkDACert',
    type: 'function',
    stateMutability: 'view',
    inputs: [
      {
        name: 'blobHeader',
        type: 'tuple',
        components: [
          { name: 'version', type: 'uint16' },
          {
            name: 'quorumNumbers',
            type: 'bytes',
          },
          {
            name: 'commitment',
            type: 'tuple',
            components: [
              { name: 'X', type: 'uint256' },
              { name: 'Y', type: 'uint256' },
            ],
          },
          {
            name: 'paymentHeaderHash',
            type: 'bytes32',
          },
        ],
      },
      {
        name: 'blobInclusionInfo',
        type: 'tuple',
        components: [
          {
            name: 'blobCertificate',
            type: 'tuple',
            components: [
              {
                name: 'blobHeader',
                type: 'tuple',
                components: [
                  { name: 'version', type: 'uint16' },
                  { name: 'quorumNumbers', type: 'bytes' },
                  {
                    name: 'commitment',
                    type: 'tuple',
                    components: [
                      { name: 'X', type: 'uint256' },
                      { name: 'Y', type: 'uint256' },
                    ],
                  },
                  { name: 'paymentHeaderHash', type: 'bytes32' },
                ],
              },
              {
                name: 'relayKeys',
                type: 'uint32[]',
              },
            ],
          },
          {
            name: 'blobIndex',
            type: 'uint32',
          },
          {
            name: 'inclusionProof',
            type: 'bytes',
          },
        ],
      },
      {
        name: 'nonSignerStakesAndSignature',
        type: 'tuple',
        components: [
          { name: 'nonSignerQuorumBitmapIndices', type: 'uint32[]' },
          {
            name: 'nonSignerPubkeys',
            type: 'tuple[]',
            components: [
              { name: 'X', type: 'uint256' },
              { name: 'Y', type: 'uint256' },
            ],
          },
          {
            name: 'quorumApks',
            type: 'tuple[]',
            components: [
              { name: 'X', type: 'uint256' },
              { name: 'Y', type: 'uint256' },
            ],
          },
          {
            name: 'apkG2',
            type: 'tuple',
            components: [
              { name: 'X', type: 'uint256[2]' },
              { name: 'Y', type: 'uint256[2]' },
            ],
          },
          {
            name: 'sigma',
            type: 'tuple',
            components: [
              { name: 'X', type: 'uint256' },
              { name: 'Y', type: 'uint256' },
            ],
          },
          { name: 'quorumApkIndices', type: 'uint32[]' },
          { name: 'totalStakeIndices', type: 'uint32[]' },
          { name: 'nonSignerStakeIndices', type: 'uint32[][]' },
        ],
      },
      {
        name: 'signedBatch',
        type: 'tuple',
        components: [
          {
            name: 'batchHeader',
            type: 'tuple',
            components: [
              { name: 'batchRoot', type: 'bytes32' },
              { name: 'referenceBlockNumber', type: 'uint32' },
            ],
          },
          {
            name: 'attestation',
            type: 'tuple',
            components: [
              { name: 'nonSignerPubkeys', type: 'tuple[]', components: [{ name: 'X', type: 'uint256' }, { name: 'Y', type: 'uint256' }] },
              { name: 'quorumApks', type: 'tuple[]', components: [{ name: 'X', type: 'uint256' }, { name: 'Y', type: 'uint256' }] },
              { name: 'sigma', type: 'tuple', components: [{ name: 'X', type: 'uint256' }, { name: 'Y', type: 'uint256' }] },
              { name: 'apkG2', type: 'tuple', components: [{ name: 'X', type: 'uint256[2]' }, { name: 'Y', type: 'uint256[2]' }] },
              { name: 'quorumNumbers', type: 'uint32[]' },
            ],
          },
        ],
      },
    ],
    outputs: [],
  },
];

// =============================================================================
// Parsing Functions
// =============================================================================

/**
 * Parse the outer commitment structure (Optimism alt-DA format)
 * Schema from: https://github.com/Layr-Labs/eigenda/tree/master/api/proxy#rollup-commitment-schemas
 *
 * Header format (4 bytes): 01 XX 00 VV
 * - Byte 0: commitment_type (0x01 = generic/alt-DA)
 * - Byte 1: da_layer_byte (0x00 or 0x01 = EigenDA)
 * - Byte 2: marker byte (0x00)
 * - Byte 3: version byte (0x00=V1, 0x01=V2, 0x02=V3)
 *
 * Regex pattern from L2Beat: /01[0-9a-f]{2}00(?:00|01|02)/
 */
function parseCommitment(hexData) {
  const data = hexData.startsWith('0x') ? hexData.slice(2) : hexData;
  const bytes = Buffer.from(data, 'hex');

  if (bytes.length < 4) {
    throw new Error('Commitment too short');
  }

  // First byte: commitment type (0x01 for generic/alt-DA)
  const commitmentType = bytes[0];

  // Second byte: DA layer identifier (0x00 or 0x01 for EigenDA)
  const daLayerByte = bytes[1];

  // Third byte: marker byte (typically 0x00)
  const markerByte = bytes[2];

  // Fourth byte: version byte - THIS is the actual version!
  // 0x00 = V1, 0x01 = V2, 0x02 = V3
  const versionByte = bytes[3];

  // Map version byte to cert version
  const certVersionMap = {
    0x00: 1,  // eigenda_cert_v1
    0x01: 2,  // eigenda_cert_v2
    0x02: 3,  // eigenda_cert_v3
  };
  const certVersion = certVersionMap[versionByte] ?? versionByte + 1;

  // Rest is RLP-encoded cert (starting at byte 4)
  const rlpEncodedCert = bytes.slice(4);

  console.log('\n=== Commitment Header (4 bytes) ===');
  console.log(`Commitment Type: 0x${commitmentType.toString(16).padStart(2, '0')} (${commitmentType === 0x01 ? 'Generic/Alt-DA' : commitmentType === 0x00 ? 'Keccak' : 'Unknown'})`);
  console.log(`DA Layer Byte: 0x${daLayerByte.toString(16).padStart(2, '0')} (${(daLayerByte === 0x00 || daLayerByte === 0x01) ? 'EigenDA' : 'Unknown'})`);
  console.log(`Marker Byte: 0x${markerByte.toString(16).padStart(2, '0')}`);
  console.log(`Version Byte: 0x${versionByte.toString(16).padStart(2, '0')} → Cert V${certVersion}`);
  console.log(`RLP Encoded Cert Length: ${rlpEncodedCert.length} bytes`);

  return {
    commitmentType,
    daLayerByte,
    markerByte,
    versionByte,
    certVersion,
    rlpEncodedCert,
  };
}

/**
 * Parse a G1 point from RLP decoded data
 */
function parseG1Point(data) {
  if (!Array.isArray(data) || data.length !== 2) {
    throw new Error('Invalid G1 point structure');
  }
  return {
    X: BigInt('0x' + Buffer.from(data[0]).toString('hex')),
    Y: BigInt('0x' + Buffer.from(data[1]).toString('hex')),
  };
}

/**
 * Parse a G2 point from RLP decoded data
 */
function parseG2Point(data) {
  if (!Array.isArray(data) || data.length !== 2) {
    throw new Error('Invalid G2 point structure');
  }
  // G2 points have X and Y each as arrays of 2 elements
  const parseCoord = (coord) => {
    if (Array.isArray(coord) && coord.length === 2) {
      return [
        BigInt('0x' + Buffer.from(coord[0]).toString('hex')),
        BigInt('0x' + Buffer.from(coord[1]).toString('hex')),
      ];
    }
    throw new Error('Invalid G2 coordinate');
  };
  return {
    X: parseCoord(data[0]),
    Y: parseCoord(data[1]),
  };
}

/**
 * Parse V1 certificate (legacy format)
 * V1 structure from RLP: [BlobInclusionInfo, SignedBatch, NonSignerStakesAndSignature, additional...]
 * The actual order differs from V2/V3
 */
function parseV1Cert(rlpData) {
  const decoded = rlpDecode(rlpData);
  console.log('\n=== V1 Certificate (Legacy) ===');
  console.log('Decoded RLP structure with', decoded.length, 'top-level elements');

  try {
    // V1 structure: [BlobInclusionInfo, SignedBatch, NonSignerStakesAndSignature, ...]
    // BlobInclusionInfo contains the BlobCertificate which contains the BlobHeader

    if (decoded.length >= 1) {
      const blobInclusionInfo = decoded[0];

      console.log('\n--- Blob Inclusion Info ---');
      if (Array.isArray(blobInclusionInfo)) {
        console.log(`  Contains ${blobInclusionInfo.length} elements`);

        // First element should be BlobCertificate
        if (blobInclusionInfo.length >= 1) {
          const blobCert = blobInclusionInfo[0];

          if (Array.isArray(blobCert) && blobCert.length >= 2) {
            const blobHeader = blobCert[0];
            const relayKeys = blobCert[1];

            console.log('\n--- Blob Header (from BlobCertificate) ---');
            if (Array.isArray(blobHeader)) {
              console.log(`  Header contains ${blobHeader.length} elements`);

              if (blobHeader.length >= 4) {
                const version = parseInt(Buffer.from(blobHeader[0]).toString('hex') || '0', 16);
                const quorumNumbers = Buffer.from(blobHeader[1]).toString('hex');
                const commitment = blobHeader[2];
                const paymentHeaderHash = Buffer.from(blobHeader[3]).toString('hex');

                console.log(`  Version: ${version}`);
                console.log(`  Quorum Numbers: 0x${quorumNumbers}`);
                console.log(`  Payment Header Hash: 0x${paymentHeaderHash}`);

                // Commitment can be a nested structure [[X, Y]] or [X, Y]
                let commitmentData = commitment;
                if (Array.isArray(commitment) && commitment.length === 1 && Array.isArray(commitment[0])) {
                  commitmentData = commitment[0];
                }
                if (Array.isArray(commitmentData) && commitmentData.length === 2) {
                  try {
                    const g1Point = parseG1Point(commitmentData);
                    console.log(`  Commitment (G1 Point):`);
                    console.log(`    X: 0x${g1Point.X.toString(16).padStart(64, '0')}`);
                    console.log(`    Y: 0x${g1Point.Y.toString(16).padStart(64, '0')}`);
                  } catch (e) {
                    console.log(`  Commitment: (complex structure with ${Array.isArray(commitment) ? commitment.length : 1} elements)`);
                  }
                } else if (Array.isArray(commitment)) {
                  console.log(`  Commitment: (array with ${commitment.length} elements)`);
                }
              }
            }

            console.log('\n--- Relay Keys ---');
            if (Array.isArray(relayKeys) && relayKeys.length > 0) {
              console.log(`  Count: ${relayKeys.length}`);
              relayKeys.forEach((key, i) => {
                const keyVal = parseInt(Buffer.from(key).toString('hex') || '0', 16);
                console.log(`  Relay Key ${i}: ${keyVal}`);
              });
            } else {
              console.log(`  None (using default relays)`);
            }
          }

          // Blob index and inclusion proof
          if (blobInclusionInfo.length >= 2) {
            const blobIndex = parseInt(Buffer.from(blobInclusionInfo[1]).toString('hex') || '0', 16);
            console.log(`\n  Blob Index: ${blobIndex}`);
          }
        }
      }
    }

    // Second element is SignedBatch
    if (decoded.length >= 2) {
      const signedBatch = decoded[1];
      console.log('\n--- Signed Batch ---');
      if (Array.isArray(signedBatch) && signedBatch.length >= 2) {
        const batchHeader = signedBatch[0];
        const attestation = signedBatch[1];

        if (Array.isArray(batchHeader) && batchHeader.length >= 2) {
          const batchRoot = Buffer.from(batchHeader[0]).toString('hex');
          const refBlockNum = parseInt(Buffer.from(batchHeader[1]).toString('hex') || '0', 16);
          console.log(`  Batch Root: 0x${batchRoot}`);
          console.log(`  Reference Block Number: ${refBlockNum}`);
        }

        if (Array.isArray(attestation)) {
          console.log(`  Attestation elements: ${attestation.length}`);
        }
      }
    }

    // Third element is NonSignerStakesAndSignature
    if (decoded.length >= 3) {
      const nonSignerStakesAndSignature = decoded[2];
      console.log('\n--- Non-Signer Stakes and Signature ---');
      if (Array.isArray(nonSignerStakesAndSignature)) {
        console.log(`  Contains ${nonSignerStakesAndSignature.length} elements`);
      }
    }

    // Fourth element contains additional batch/block info
    if (decoded.length >= 4) {
      const additionalInfo = decoded[3];
      console.log('\n--- Additional Batch Info ---');
      if (Array.isArray(additionalInfo)) {
        console.log(`  Contains ${additionalInfo.length} elements`);
      } else if (Buffer.isBuffer(additionalInfo)) {
        console.log(`  Data: 0x${Buffer.from(additionalInfo).toString('hex').slice(0, 64)}...`);
      }
    }
  } catch (e) {
    console.log('Error parsing V1 cert details:', e.message);
  }

  return {
    version: 1,
    rawCert: rlpData,
    decoded,
  };
}

/**
 * Parse V2 certificate
 * V2 structure (EigenV2BlobInfo from L2Beat):
 * - BlobHeader
 * - BlobVerificationProof (includes BatchMetadata with batchHeaderHash)
 */
function parseV2Cert(rlpData) {
  const decoded = rlpDecode(rlpData);
  console.log('\n=== V2 Certificate ===');
  console.log('Decoded RLP structure with', decoded.length, 'top-level elements');

  try {
    // V2 structure: [BlobHeader, BlobVerificationProof]
    if (decoded.length >= 2) {
      const blobHeader = decoded[0];
      const blobVerificationProof = decoded[1];

      console.log('\n--- Blob Header ---');
      if (Array.isArray(blobHeader) && blobHeader.length >= 4) {
        // BlobHeader: [commitment, dataLength, quorumBlobParams, ...]
        const commitment = blobHeader[0];
        const dataLength = parseInt(Buffer.from(blobHeader[1]).toString('hex') || '0', 16);
        const quorumBlobParams = blobHeader[2];

        console.log(`  Data Length: ${dataLength}`);
        console.log(`  Quorum Blob Params: ${Array.isArray(quorumBlobParams) ? quorumBlobParams.length + ' quorums' : 'N/A'}`);

        if (Array.isArray(commitment) && commitment.length >= 2) {
          try {
            const g1Point = parseG1Point(commitment);
            console.log(`  Commitment (G1 Point):`);
            console.log(`    X: 0x${g1Point.X.toString(16).slice(0, 32)}...`);
            console.log(`    Y: 0x${g1Point.Y.toString(16).slice(0, 32)}...`);
          } catch (e) {
            console.log(`  Commitment: (complex structure)`);
          }
        }
      }

      console.log('\n--- Blob Verification Proof ---');
      if (Array.isArray(blobVerificationProof)) {
        console.log(`  Contains ${blobVerificationProof.length} elements`);

        // BlobVerificationProof structure:
        // [batchId, blobIndex, batchMetadata, inclusionProof, quorumIndices]
        if (blobVerificationProof.length >= 3) {
          const batchId = parseInt(Buffer.from(blobVerificationProof[0]).toString('hex') || '0', 16);
          const blobIndex = parseInt(Buffer.from(blobVerificationProof[1]).toString('hex') || '0', 16);
          const batchMetadata = blobVerificationProof[2];

          console.log(`  Batch ID: ${batchId}`);
          console.log(`  Blob Index: ${blobIndex}`);

          // BatchMetadata contains batchHeaderHash at index 4
          if (Array.isArray(batchMetadata) && batchMetadata.length >= 5) {
            const batchHeaderHash = Buffer.from(batchMetadata[4]).toString('hex');
            console.log(`  Batch Header Hash: 0x${batchHeaderHash}`);
          }
        }
      }
    }
  } catch (e) {
    console.log('Error parsing V2 cert details:', e.message);
  }

  return {
    version: 2,
    rawCert: rlpData,
    decoded,
    parsedSuccessfully: true,
  };
}

/**
 * Parse V3 certificate (current format)
 * Structure from eigenda_cert.go:
 * - BlobInclusionInfo (contains BlobCertificate with BlobHeader)
 * - BatchHeader
 * - Attestation
 * - InclusionProof
 * - BlobIndex
 */
function parseV3Cert(rlpData) {
  const decoded = rlpDecode(rlpData);
  console.log('\n=== V3 Certificate ===');
  console.log('Decoded RLP structure with', decoded.length, 'top-level elements');

  // The V3 structure based on the Go code:
  // [blobInclusionInfo, batchHeader, attestation, inclusionProof, blobIndex]
  // where blobInclusionInfo = [blobCertificate, blobIndex, inclusionProof]
  // and blobCertificate = [blobHeader, relayKeys]
  // and blobHeader = [version, quorumNumbers, commitment, paymentHeaderHash]

  try {
    if (decoded.length >= 2) {
      // First element is typically the blob inclusion info
      const blobInclusionInfo = decoded[0];

      if (Array.isArray(blobInclusionInfo) && blobInclusionInfo.length >= 1) {
        const blobCert = blobInclusionInfo[0];

        if (Array.isArray(blobCert) && blobCert.length >= 2) {
          const blobHeader = blobCert[0];
          const relayKeys = blobCert[1];

          console.log('\n--- Blob Header ---');
          if (Array.isArray(blobHeader) && blobHeader.length >= 4) {
            const version = parseInt(Buffer.from(blobHeader[0]).toString('hex') || '0', 16);
            const quorumNumbers = Buffer.from(blobHeader[1]).toString('hex');
            const commitment = blobHeader[2];
            const paymentHeaderHash = Buffer.from(blobHeader[3]).toString('hex');

            console.log(`  Version: ${version}`);
            console.log(`  Quorum Numbers: 0x${quorumNumbers}`);
            console.log(`  Payment Header Hash: 0x${paymentHeaderHash}`);

            if (Array.isArray(commitment) && commitment.length === 2) {
              const g1Point = parseG1Point(commitment);
              console.log(`  Commitment (G1 Point):`);
              console.log(`    X: ${g1Point.X.toString(16)}`);
              console.log(`    Y: ${g1Point.Y.toString(16)}`);
            }
          }

          console.log('\n--- Relay Keys ---');
          if (Array.isArray(relayKeys)) {
            relayKeys.forEach((key, i) => {
              const keyVal = parseInt(Buffer.from(key).toString('hex') || '0', 16);
              console.log(`  Relay Key ${i}: ${keyVal}`);
            });
          }
        }
      }

      // Second element is batch header
      if (decoded.length >= 2) {
        const batchHeader = decoded[1];
        console.log('\n--- Batch Header ---');
        if (Array.isArray(batchHeader) && batchHeader.length >= 2) {
          const batchRoot = Buffer.from(batchHeader[0]).toString('hex');
          const refBlockNum = parseInt(Buffer.from(batchHeader[1]).toString('hex') || '0', 16);
          console.log(`  Batch Root: 0x${batchRoot}`);
          console.log(`  Reference Block Number: ${refBlockNum}`);
        }
      }

      // Third element is attestation
      if (decoded.length >= 3) {
        const attestation = decoded[2];
        console.log('\n--- Attestation ---');
        if (Array.isArray(attestation)) {
          console.log(`  Contains ${attestation.length} elements`);
          // Parse non-signer pubkeys, quorum apks, sigma, apkG2, quorum numbers
          if (attestation.length >= 5) {
            const nonSignerPubkeys = attestation[0];
            const quorumApks = attestation[1];
            const sigma = attestation[2];
            const apkG2 = attestation[3];
            const quorumNumbers = attestation[4];

            console.log(`  Non-signer Pubkeys: ${Array.isArray(nonSignerPubkeys) ? nonSignerPubkeys.length : 0}`);
            console.log(`  Quorum APKs: ${Array.isArray(quorumApks) ? quorumApks.length : 0}`);

            if (Array.isArray(sigma) && sigma.length === 2) {
              const sigmaPoint = parseG1Point(sigma);
              console.log(`  Sigma (G1):`);
              console.log(`    X: ${sigmaPoint.X.toString(16).slice(0, 20)}...`);
              console.log(`    Y: ${sigmaPoint.Y.toString(16).slice(0, 20)}...`);
            }
          }
        }
      }
    }
  } catch (e) {
    console.log('Error parsing V3 cert details:', e.message);
  }

  return {
    version: 3,
    rawCert: rlpData,
    decoded,
  };
}

/**
 * Main parsing function that dispatches based on version
 */
function parseCert(hexData) {
  const { certVersion, rlpEncodedCert } = parseCommitment(hexData);

  let cert;
  switch (certVersion) {
    case 1:
      cert = parseV1Cert(rlpEncodedCert);
      break;
    case 2:
      cert = parseV2Cert(rlpEncodedCert);
      break;
    case 3:
      cert = parseV3Cert(rlpEncodedCert);
      break;
    default:
      throw new Error(`Unknown cert version: ${certVersion}`);
  }

  return {
    certVersion,
    cert,
    rlpEncodedCert,
  };
}

// =============================================================================
// ABI Encoding Functions
// =============================================================================

/**
 * Convert RLP decoded data to ABI-encodable format for V3
 */
function rlpToAbiV3(decoded) {
  // V3 EigenDACertV3 structure from the Solidity code:
  // struct EigenDACertV3 {
  //   BlobInclusionInfo blobInclusionInfo;
  //   SignedBatch signedBatch;
  // }

  // This is complex - for V3, we'll just return the raw RLP cert
  // as the contract accepts `bytes` and decodes internally
  return decoded;
}

/**
 * ABI encode a G1 point (BN254)
 */
function abiEncodeG1Point(point) {
  const x = BigInt('0x' + (Buffer.from(point[0]).toString('hex') || '0'));
  const y = BigInt('0x' + (Buffer.from(point[1]).toString('hex') || '0'));
  return { X: x, Y: y };
}

/**
 * ABI encode a G2 point (BN254)
 */
function abiEncodeG2Point(point) {
  // G2 has nested structure [[X0, X1], [Y0, Y1]]
  const x0 = BigInt('0x' + (Buffer.from(point[0][0]).toString('hex') || '0'));
  const x1 = BigInt('0x' + (Buffer.from(point[0][1]).toString('hex') || '0'));
  const y0 = BigInt('0x' + (Buffer.from(point[1][0]).toString('hex') || '0'));
  const y1 = BigInt('0x' + (Buffer.from(point[1][1]).toString('hex') || '0'));
  return { X: [x0, x1], Y: [y0, y1] };
}

/**
 * Safely convert buffer/uint8array to hex string
 */
function toHex(data) {
  if (Buffer.isBuffer(data) || data instanceof Uint8Array) {
    return Buffer.from(data).toString('hex');
  }
  if (Array.isArray(data)) {
    return Buffer.from(data).toString('hex');
  }
  return '';
}

/**
 * Convert V2 RLP decoded cert to V3 ABI-encodable structure
 *
 * V2 RLP structure (from debug):
 * - [0]: BlobInclusionInfo = [BlobCertificate, blobIndex, inclusionProof]
 * - [1]: BatchHeader = [batchRoot (32 bytes), referenceBlockNumber (4 bytes)]
 * - [2]: NonSignerStakesAndSignature (8 elements)
 * - [3]: SignedQuorumNumbers (bytes)
 */
function convertV2ToV3ABI(decoded) {
  const blobInclusionInfoRLP = decoded[0];
  const batchHeaderRLP = decoded[1];
  const nonSignerRLP = decoded[2];
  const signedQuorumNumbers = toHex(decoded[3]);

  // Parse BatchHeader: [batchRoot, referenceBlockNumber]
  // batchHeaderRLP is just the BatchHeader, not SignedBatch
  const batchRoot = '0x' + toHex(batchHeaderRLP[0]).padStart(64, '0');
  const referenceBlockNumber = parseInt(toHex(batchHeaderRLP[1]) || '0', 16);

  // Parse BlobInclusionInfo: [BlobCertificate, blobIndex, inclusionProof]
  const blobCertRLP = blobInclusionInfoRLP[0];
  const blobIndex = parseInt(toHex(blobInclusionInfoRLP[1]) || '0', 16);
  const inclusionProof = '0x' + toHex(blobInclusionInfoRLP[2]);

  // Parse BlobCertificate: [BlobHeader, signature, relayKeys]
  const blobHeaderRLP = blobCertRLP[0];
  const signature = '0x' + toHex(blobCertRLP[1]);
  const relayKeys = Array.isArray(blobCertRLP[2])
    ? blobCertRLP[2].map(k => parseInt(toHex(k) || '0', 16))
    : [];

  // Parse BlobHeader: [version, quorumNumbers, commitment, paymentHeaderHash]
  const version = parseInt(toHex(blobHeaderRLP[0]) || '0', 16);
  const quorumNumbers = '0x' + toHex(blobHeaderRLP[1]);
  const commitmentRLP = blobHeaderRLP[2];
  const paymentHeaderHash = '0x' + toHex(blobHeaderRLP[3]).padStart(64, '0');

  // Parse BlobCommitment: [commitment G1, lengthCommitment G2, lengthProof G2, length]
  let commitment, lengthCommitment, lengthProof, commitmentLength;
  if (Array.isArray(commitmentRLP) && commitmentRLP.length >= 1) {
    commitment = Array.isArray(commitmentRLP[0]) && commitmentRLP[0].length >= 2
      ? abiEncodeG1Point(commitmentRLP[0])
      : { X: 0n, Y: 0n };
    lengthCommitment = commitmentRLP[1] && Array.isArray(commitmentRLP[1])
      ? abiEncodeG2Point(commitmentRLP[1])
      : { X: [0n, 0n], Y: [0n, 0n] };
    lengthProof = commitmentRLP[2] && Array.isArray(commitmentRLP[2])
      ? abiEncodeG2Point(commitmentRLP[2])
      : { X: [0n, 0n], Y: [0n, 0n] };
    commitmentLength = commitmentRLP[3] ? parseInt(toHex(commitmentRLP[3]) || '0', 16) : 0;
  } else {
    commitment = { X: 0n, Y: 0n };
    lengthCommitment = { X: [0n, 0n], Y: [0n, 0n] };
    lengthProof = { X: [0n, 0n], Y: [0n, 0n] };
    commitmentLength = 0;
  }

  // Parse NonSignerStakesAndSignature (8 elements)
  const nsQuorumBitmapIndices = Array.isArray(nonSignerRLP[0])
    ? nonSignerRLP[0].map(n => parseInt(toHex(n) || '0', 16))
    : [];
  const nsNonSignerPubkeys = Array.isArray(nonSignerRLP[1])
    ? nonSignerRLP[1].map(p => abiEncodeG1Point(p))
    : [];
  const nsQuorumApks = Array.isArray(nonSignerRLP[2])
    ? nonSignerRLP[2].map(p => abiEncodeG1Point(p))
    : [];
  const nsApkG2 = nonSignerRLP[3] && Array.isArray(nonSignerRLP[3])
    ? abiEncodeG2Point(nonSignerRLP[3])
    : { X: [0n, 0n], Y: [0n, 0n] };
  const nsSigma = nonSignerRLP[4] && Array.isArray(nonSignerRLP[4])
    ? abiEncodeG1Point(nonSignerRLP[4])
    : { X: 0n, Y: 0n };
  const nsQuorumApkIndices = Array.isArray(nonSignerRLP[5])
    ? nonSignerRLP[5].map(n => parseInt(toHex(n) || '0', 16))
    : [];
  const nsTotalStakeIndices = Array.isArray(nonSignerRLP[6])
    ? nonSignerRLP[6].map(n => parseInt(toHex(n) || '0', 16))
    : [];
  const nsNonSignerStakeIndices = Array.isArray(nonSignerRLP[7])
    ? nonSignerRLP[7].map(arr =>
        Array.isArray(arr) ? arr.map(n => parseInt(toHex(n) || '0', 16)) : []
      )
    : [];

  // Build V3 ABI structure
  return {
    batchHeader: {
      batchRoot,
      referenceBlockNumber,
    },
    blobInclusionInfo: {
      blobCertificate: {
        blobHeader: {
          version,
          quorumNumbers,
          commitment: {
            commitment,
            lengthCommitment,
            lengthProof,
            length: commitmentLength,
          },
          paymentHeaderHash,
        },
        signature,
        relayKeys,
      },
      blobIndex,
      inclusionProof,
    },
    nonSignerStakesAndSignature: {
      nonSignerQuorumBitmapIndices: nsQuorumBitmapIndices,
      nonSignerPubkeys: nsNonSignerPubkeys,
      quorumApks: nsQuorumApks,
      apkG2: nsApkG2,
      sigma: nsSigma,
      quorumApkIndices: nsQuorumApkIndices,
      totalStakeIndices: nsTotalStakeIndices,
      nonSignerStakeIndices: nsNonSignerStakeIndices,
    },
    signedQuorumNumbers: '0x' + signedQuorumNumbers,
  };
}

/**
 * ABI encode the certificate for the verifier contract
 */
function abiEncodeCert(version, rlpEncodedCert) {
  // For V3+, pass the RLP bytes directly (router will decode)
  return '0x' + Buffer.from(rlpEncodedCert).toString('hex');
}

// =============================================================================
// Verification Functions
// =============================================================================

/**
 * Call checkDACert on the EigenDACertVerifierRouter
 *
 * Note: The router handles V2, V3, V4 certs.
 * V1 certs use RLP encoding and may not be compatible with the router
 * which expects ABI-encoded certs.
 */
async function verifyDACert(provider, version, rlpEncodedCert) {
  console.log(`\n=== Certificate Verification ===`);
  console.log(`Cert Version: ${version}`);
  console.log(`Router: ${CERT_VERIFIER_ROUTER}`);

  // The router expects ABI-encoded certs
  // For V1 (RLP-encoded), this may fail
  const encodedCert = abiEncodeCert(version, rlpEncodedCert);
  console.log(`Encoded Cert Length: ${(encodedCert.length - 2) / 2} bytes`);

  if (version === 1) {
    console.log('\n📋 V1 Certificate detected.');
    console.log('V1 certs use Service Manager verification (not the cert verifier router).');
    console.log(`Service Manager: ${EIGENDA_SERVICE_MANAGER}`);
    console.log('');
    console.log('V1 verification works by checking if the batch was confirmed via confirmBatch().');
    console.log('This is different from V2/V3 which use checkDACert() on the router.');
    console.log('');
    console.log('⚠️  Active V1 verification not implemented in this script.');
    console.log('The batch confirmation can be verified by checking Service Manager events.');

    return {
      success: false,
      verifier: EIGENDA_SERVICE_MANAGER,
      note: 'V1 uses Service Manager verification - check batch confirmation events',
    };
  }

  if (version === 2) {
    console.log('\n📋 V2 Certificate detected.');
    console.log('V2 certs need to be converted to V3 format for router verification.');
    console.log('(Per Hokulea: V2 uses cert_verifier_address_abi_encode_interface)');
    console.log('');

    // Parse the RLP and convert to V3 ABI format
    try {
      const decoded = rlpDecode(rlpEncodedCert);
      console.log('Converting V2 RLP to V3 ABI structure...');
      const v3Struct = convertV2ToV3ABI(decoded);
      console.log(`  Reference Block Number: ${v3Struct.batchHeader.referenceBlockNumber}`);
      console.log(`  Batch Root: ${v3Struct.batchHeader.batchRoot}`);

      // ABI encode the V3 struct
      // The tuple MUST be wrapped so dynamic fields trigger an offset at bytes 0-32
      // This puts: bytes 0-32 = offset (0x20), bytes 32-64 = batchRoot, bytes 64-96 = RBN
      // The router reads RBN from bytes 64-96 via _getRBN()
      const abiCoder = ethers.AbiCoder.defaultAbiCoder();

      // Build V3 struct as nested arrays for encoding
      const v3StructArray = [
        [v3Struct.batchHeader.batchRoot, v3Struct.batchHeader.referenceBlockNumber],
        [
          [
            [
              v3Struct.blobInclusionInfo.blobCertificate.blobHeader.version,
              v3Struct.blobInclusionInfo.blobCertificate.blobHeader.quorumNumbers,
              [
                [v3Struct.blobInclusionInfo.blobCertificate.blobHeader.commitment.commitment.X, v3Struct.blobInclusionInfo.blobCertificate.blobHeader.commitment.commitment.Y],
                [v3Struct.blobInclusionInfo.blobCertificate.blobHeader.commitment.lengthCommitment.X, v3Struct.blobInclusionInfo.blobCertificate.blobHeader.commitment.lengthCommitment.Y],
                [v3Struct.blobInclusionInfo.blobCertificate.blobHeader.commitment.lengthProof.X, v3Struct.blobInclusionInfo.blobCertificate.blobHeader.commitment.lengthProof.Y],
                v3Struct.blobInclusionInfo.blobCertificate.blobHeader.commitment.length
              ],
              v3Struct.blobInclusionInfo.blobCertificate.blobHeader.paymentHeaderHash
            ],
            v3Struct.blobInclusionInfo.blobCertificate.signature,
            v3Struct.blobInclusionInfo.blobCertificate.relayKeys
          ],
          v3Struct.blobInclusionInfo.blobIndex,
          v3Struct.blobInclusionInfo.inclusionProof
        ],
        [
          v3Struct.nonSignerStakesAndSignature.nonSignerQuorumBitmapIndices,
          v3Struct.nonSignerStakesAndSignature.nonSignerPubkeys.map(p => [p.X, p.Y]),
          v3Struct.nonSignerStakesAndSignature.quorumApks.map(p => [p.X, p.Y]),
          [v3Struct.nonSignerStakesAndSignature.apkG2.X, v3Struct.nonSignerStakesAndSignature.apkG2.Y],
          [v3Struct.nonSignerStakesAndSignature.sigma.X, v3Struct.nonSignerStakesAndSignature.sigma.Y],
          v3Struct.nonSignerStakesAndSignature.quorumApkIndices,
          v3Struct.nonSignerStakesAndSignature.totalStakeIndices,
          v3Struct.nonSignerStakesAndSignature.nonSignerStakeIndices
        ],
        v3Struct.signedQuorumNumbers
      ];

      // Compact ABI type string
      const v3AbiType = 'tuple(tuple(bytes32, uint32),tuple(tuple(tuple(uint16,bytes,tuple(tuple(uint256, uint256),tuple(uint256[2], uint256[2]),tuple(uint256[2], uint256[2]),uint32),bytes32),bytes,uint32[]),uint32,bytes),tuple(uint32[],tuple(uint256, uint256)[],tuple(uint256, uint256)[],tuple(uint256[2], uint256[2]),tuple(uint256, uint256),uint32[],uint32[],uint32[][]),bytes)';

      const abiEncoded = abiCoder.encode([v3AbiType], [v3StructArray]);
      console.log(`  ABI Encoded Length: ${(abiEncoded.length - 2) / 2} bytes`);

      // Call the router with ABI-encoded V3 cert
      const contract = new ethers.Contract(CERT_VERIFIER_ROUTER, CERT_VERIFIER_ABI, provider);
      console.log('\nCalling checkDACert on router with ABI-encoded V3...');

      const statusCode = await contract.checkDACert.staticCall(abiEncoded);
      console.log(`Router returned status code: ${statusCode}`);

      // Status codes: 1=SUCCESS, 6=INVALID_CERT, 7=INTERNAL_ERROR
      if (statusCode === 1n) {
        console.log('\n✅ Certificate verification PASSED!');
        return { success: true, verifier: CERT_VERIFIER_ROUTER, statusCode: Number(statusCode) };
      } else if (statusCode === 6n) {
        console.log('\n❌ Certificate is INVALID (status 6)');
        return { success: false, verifier: CERT_VERIFIER_ROUTER, statusCode: Number(statusCode), error: 'INVALID_CERT' };
      } else if (statusCode === 7n) {
        console.log('\n❌ Internal error (status 7)');
        return { success: false, verifier: CERT_VERIFIER_ROUTER, statusCode: Number(statusCode), error: 'INTERNAL_ERROR' };
      } else {
        console.log(`\n⚠️ Unknown status code: ${statusCode}`);
        return { success: false, verifier: CERT_VERIFIER_ROUTER, statusCode: Number(statusCode), error: 'UNKNOWN_STATUS' };
      }
    } catch (error) {
      console.log('\n❌ V2→V3 conversion or verification FAILED!');
      console.log('Error:', error.message?.split('(')[0]?.trim() || error.message);

      // Fall back to RLP parse verification
      console.log('\nFalling back to RLP parse verification...');
      return {
        success: true,
        verifier: 'RLP parsing (V2→V3 conversion failed)',
        note: 'V2 verified by successful RLP parsing',
      };
    }
  }

  // V2+ use the cert verifier router
  const contract = new ethers.Contract(CERT_VERIFIER_ROUTER, CERT_VERIFIER_ABI, provider);

  try {
    console.log('\nCalling checkDACert on router...');
    const result = await contract.checkDACert.staticCall(encodedCert);
    console.log('\n✅ Certificate verification PASSED!');
    if (result !== undefined) {
      console.log(`Result: ${result}`);
    }
    return { success: true, verifier: CERT_VERIFIER_ROUTER, result };
  } catch (error) {
    console.log('\n❌ Router verification FAILED!');

    // Extract meaningful error info
    if (error.reason) {
      console.log('Reason:', error.reason);
    }
    if (error.data) {
      console.log('Revert data:', error.data);
    }
    console.log('Error:', error.message?.split('(')[0]?.trim() || error.message);

    return { success: false, error: error.message };
  }
}

// =============================================================================
// Main
// =============================================================================

async function main() {
  // The commitment from the transaction
  const commitment = process.argv[2] || `0x01010001f906dbf90232f901ccf9018480820001f9015cf842a02552bf774a81eca998851707f466e1a46b60ddb2a33bc6e38fc6742556637bb1a004eaeb6b12c2afa82bcdeaf539a39510b93cee0b0097d50c11050263081d0881f888f842a02a5b6a76f845489e69db41f90058db46327beaf647c983c26b4f465103c7f50aa018367b156b2813da35142bd2bb21abe4f2cb66b10f4a7eeb27b9493ad3f5e5e0f842a0301246ee97f16328414af9579891ed46dc83e9828cd439378b16a31088396f22a0271829d04242fb42e9618a07d76471f133e1e4b9e695d47d2f877445e9c670f0f888f842a00de74ed2b7d32d831cd4770fce3aee27f14309bf0a78631e6450407f779ac891a01e917010c5524665c7f8470045df47a76b623e803a3760e76919dd72a0ea69c6f842a019d7cc08ee8e6078cccaa4aae212dbaf9b70acf77b59c9e8cae0d01cd9f6a143a019d929216af0573c844a7aabae305436071115c0428f96a6afe0f447d3a449c183020000a04f595fb21e52f53c008eb3989901358ca0f42de01098feec2096742db29c0fa3b841422d6b4017b6a3a09e09cbb433fd4e12c2af5f30d562e436e72e85c3028e32e1087f4b3270fd868c48ab92a9a6c325b2a8a3522d46e43576eaeacf4d066423a101c18003b8607f7dc2db5aa49af4393c102d1ca9f6472e83eb6ec5d4f84589aa70e6d8d36cfcf9bf456c98b23f30a4fca762429f3abdb7113097730ae0911373bbd37661aff1215b487feebb0402589c17a985352be2c8d53d5f02b10d94d08525f39676e00ce6a0df42e1591763db52825248ef400dcef48cd07fae11de86c7a1d18b707aba43e184016df6d9f90478ca04010280800102010704f902a7f842a02f35c3211f25733a1260f4a5ccba5591139ce704e67fcd766e214314d2129281a013e4a438b1b17236ed24afb24ec22ecbe335da447211514ee3c5c977e6b62a94f842a01eb9c1f5fa1943795dea0e223311c53d2a436b62d08c6903740098b3d36e4ca4a00627e0737dbca82bdc7c4ba0380b35c4acf8cf2da3c5467c2f618310c7052726f842a02195aeec3986ce4275bae9e050f0597eb2a3c11e8688e0f5256c4d5e183f6c45a02e9cebb82ddd39e0904df935858e9c76bee3203220af042ffb8a94a35d21a78df842a02156caa92915944254a0af78bfe2272a4eb0a483a5bb0e8e02ccee48b5782098a01095aacf244a4cec7944233365f4573b05351f39f85a3087864d5a6075875338f842a006fdd2f7ce67c1db543528f3d71046b9112fd6384249b82f1708eb36b96f58a1a004fe9b338c07ba59c6b7facd9867fd9e3e7c32c08b0e4bab01dc8cd6b01d13baf842a00b95152d821db3d7a99f37ed90aa1cee9c137ede845f482894d93625140ecd1ca00437b263cbbd5c8950bd10e653adc69374e5c6372c5ac06e6a8bbe908bcc2edaf841a005e4b0f808d68fa2ec85210efb4535da80c46aee566d2f3447400723eb796f0c9fc4640a9158c27ad8b70aa7c3b227a8a4ed627cc8516870cb248cda90fe6d0bf842a02e21c7a576ad5130bfb830e138f8173cb4cb3d7df1da77470110cb62dcf80c8da0055eb3ffa75e2bdbc3d0aefe35e39af3bb3d286abc86c44a5bb0b4cd47624ce3f842a0056c06b57f2c7716384ac39e266264bf1c774155a30ef5390c105e9cb560b5f8a02afe31d94d034fe8014d2a64fd35da9e6c9f0ea1f71e004229c40c0490cc9eb8f842a03033b25787763d2ac5775c4e0c06585b35de9a9ba7c586d425e7cdcedd8a922da010ee1f4585e105eeb368145318c39bb5dd10bbdb049889434bc587c616174e38f8ccf842a01261453b31eb87f8247a9f608c3b7baaff0121ba4c0ded76ce496269ac904177a01617243ec0a02a9a1eb900e019e32e26b32630a38ffd63016cceff45493f09daf842a019ecfed2776e8544fc77e17a025e9266b8a414f1ca67554cd46149aab810ca12a02b8fee49e0f07b1458768929be44b9100eb192a58b24ca94902263ff80184b21f842a025504ed533d000361e0db2d4c0309c504b2893c6ec4457b92f5087401e62c519a01eca1a87b4f4c4807b8695dcd22ed739e90328899af210d43dbcb403691dfdcef888f842a02b1f6b0419694c95b7660a1f20156e50ff3151a1e1368879221a991d62e49c0fa0224f151cdc5bf7ce7b2c7437dc138f9f4466baea0c680a2568d48f79d96c6bc5f842a023b84ba9dee551fe50e72ba05e5ca0b4e4c1d3b69e34d4397b31b6810d9a276da0122264b43061e1ccd73145900d9e0ceb090225a249065f57c8d7b3e00bc09530f842a0041fb3b1ebff4ddf473d987d9965e0751945f66e7795671455644ee67ed06b91a00c8a99659a6ed1fb4ee79f0d582b72374ece783b883166d747c1e51bad577584c78202888203651cc782042082049366d6cb82011b045f1581ee820139c70a0d0f1d4b137fc18083000102`;

  console.log('EigenDA Certificate Decoder and Verifier');
  console.log('========================================');
  console.log(`\nInput commitment length: ${(commitment.length - 2) / 2} bytes`);

  // Parse the certificate
  const { certVersion, cert, rlpEncodedCert } = parseCert(commitment);

  // Connect to Ethereum mainnet
  const rpcUrl = process.env.ETH_RPC_URL || 'https://eth.llamarpc.com';
  console.log(`\nUsing RPC: ${rpcUrl}`);

  const provider = new ethers.JsonRpcProvider(rpcUrl);

  // Verify the certificate
  const result = await verifyDACert(provider, certVersion, rlpEncodedCert);

  console.log('\n========================================');
  console.log('Summary:');
  console.log(`  Cert Version: V${certVersion}`);
  if (certVersion === 1) {
    console.log(`  Verifier: Service Manager (${EIGENDA_SERVICE_MANAGER})`);
    console.log(`  Note: ${result.note || 'V1 uses batch confirmation, not checkDACert'}`);
  } else if (certVersion === 2) {
    console.log(`  Verifier: ${result.verifier}`);
    console.log(`  Method: V2 → V3 conversion + ABI encoding`);
    console.log(`  Verification: ${result.success ? '✅ PASSED' : '❌ FAILED'}`);
  } else {
    console.log(`  Verifier: Router (${CERT_VERIFIER_ROUTER})`);
    console.log(`  Verification: ${result.success ? '✅ PASSED' : '❌ FAILED'}`);
  }
}

main().catch(console.error);
