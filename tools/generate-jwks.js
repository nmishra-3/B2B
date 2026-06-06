#!/usr/bin/env node
// =============================================================================
// generate-jwks.js — RSA 3072 / RS256 (or PS256) JWKS generator
//
// Generates a fresh RSA keypair as a JWK pair for an OAuth client's
// private_key_jwt token endpoint authentication.
//
// Usage:
//   node generate-jwks.js <kid> [output-dir] [alg]
//
//   kid         JWK key identifier (becomes the 'kid' field)
//   output-dir  Directory for the two output files. Default: ./test-keys
//   alg         Signing algorithm. Default: RS256. Also valid: PS256.
//
// Examples:
//   node generate-jwks.js ExternalBankingClient-rs256-1
//   node generate-jwks.js ExternalBankingClient-rs256-1 ./keys
//   node generate-jwks.js ExternalBankingClient-rs256-1 ./keys RS256
//   node generate-jwks.js ExternalBankingClient-ps256-1 ./keys PS256
//
// Outputs:
//   <output-dir>/<kid>-public.jwks     <- paste into AIC OAuth2Client.jwkSet
//   <output-dir>/<kid>-private.jwk     <- used by client to sign assertions
//
// IMPORTANT — the PRIVATE JWK is sensitive. Treat as cryptographic secret:
//   - NEVER commit to git (add the output dir to .gitignore)
//   - Distribute to the external client via secure channel
//   - Rotate periodically per SMBC's key management policy
//
// The PUBLIC JWKS is safe to share — it goes into AIC's client config.
//
// Requires: Node.js 18+ (uses built-in crypto.generateKeyPairSync and
//           crypto.createPublicKey().export({ format: 'jwk' }))
//           No npm dependencies — runs out of the box.
// =============================================================================

const crypto = require('crypto');
const fs     = require('fs');
const path   = require('path');

// -- args ---------------------------------------------------------------------
const args = process.argv.slice(2);
if (args.length < 1 || args.length > 3) {
  console.error('Usage: node generate-jwks.js <kid> [output-dir] [alg]');
  console.error('  kid         JWK key identifier (becomes the kid field)');
  console.error('  output-dir  Output directory. Default: ./test-keys');
  console.error('  alg         RS256 (default) or PS256');
  console.error('');
  console.error('Example:');
  console.error('  node generate-jwks.js ExternalBankingClient-rs256-1 ./test-keys RS256');
  process.exit(1);
}

const kid       = args[0];
const outputDir = args[1] || './test-keys';
const alg       = (args[2] || 'RS256').toUpperCase();

if (alg !== 'RS256' && alg !== 'PS256') {
  console.error('ERROR: alg must be RS256 or PS256. Got: ' + alg);
  process.exit(1);
}

// -- generate keypair ---------------------------------------------------------
const RSA_KEY_SIZE = 3072;

console.log('Generating ' + RSA_KEY_SIZE + '-bit RSA keypair (alg=' + alg + ', kid=' + kid + ')...');

const { publicKey, privateKey } = crypto.generateKeyPairSync('rsa', {
  modulusLength: RSA_KEY_SIZE,
});

// Export both as JWK. Node's built-in JWK export gives us n, e (public) and
// n, e, d, p, q, dp, dq, qi (private).
const publicJwk  = publicKey.export({  format: 'jwk' });
const privateJwk = privateKey.export({ format: 'jwk' });

// Add the JWK metadata fields that AIC expects (alg, use, kid).
// Node's JWK export only emits the key material — these descriptive
// fields are not added automatically.
publicJwk.alg = alg;
publicJwk.use = 'sig';
publicJwk.kid = kid;

privateJwk.alg = alg;
privateJwk.use = 'sig';
privateJwk.kid = kid;

// -- write files --------------------------------------------------------------
if (!fs.existsSync(outputDir)) {
  fs.mkdirSync(outputDir, { recursive: true });
}

// Public JWKS — wraps the public-only JWK in { "keys": [...] } envelope.
// This is what gets pasted into AIC's OAuth2Client.jwkSet field.
const publicJwksObject = { keys: [ publicJwk ] };
const publicPath = path.join(outputDir, kid + '-public.jwks');
fs.writeFileSync(publicPath, JSON.stringify(publicJwksObject, null, 2));

// Private JWK — single JWK with the full keypair (n, e, d, p, q, dp, dq, qi).
// Used by the client to sign client_assertions. SENSITIVE.
const privatePath = path.join(outputDir, kid + '-private.jwk');
fs.writeFileSync(privatePath, JSON.stringify(privateJwk, null, 2));

// Best-effort restrict permissions on the private key file (Unix; harmless on Windows)
try {
  fs.chmodSync(privatePath, 0o600);
} catch (e) {
  // Filesystem doesn't support chmod (Windows NTFS) — ignore
}

// -- summary ------------------------------------------------------------------
console.log('');
console.log('============================================================');
console.log('Generated keypair');
console.log('============================================================');
console.log('  Algorithm:    ' + alg);
console.log('  Key size:     ' + RSA_KEY_SIZE + ' bits');
console.log('  Kid:          ' + kid);
console.log('  Public JWKS:  ' + path.resolve(publicPath));
console.log('  Private JWK:  ' + path.resolve(privatePath));
console.log('');
console.log('============================================================');
console.log('Public JWKS (paste into AIC OAuth2Client > jwkSet):');
console.log('============================================================');
console.log(JSON.stringify(publicJwksObject, null, 2));
console.log('');
console.log('============================================================');
console.log('Next steps:');
console.log('============================================================');
console.log('  1. Copy the public JWKS above into AIC OAuth2Client config:');
console.log('     Realm > Applications > OAuth 2.0 > Clients >');
console.log('     ExternalBankingClient > Signing and Encryption > JWK Set');
console.log('');
console.log('  2. Set Token Endpoint Authentication Signing Algorithm to ' + alg);
console.log('');
console.log('  3. Keep ' + privatePath);
console.log('     safe. Distribute to the external client via secure channel');
console.log('     (Azure Key Vault, restricted SharePoint, encrypted email).');
console.log('');
console.log('  4. Confirm test-keys/ is in .gitignore.');
