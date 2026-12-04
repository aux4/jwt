import { ml_dsa87 } from "@noble/post-quantum/ml-dsa.js";
import { decomposeUnverifiedJwt, validateJwtFields } from "aws-jwt-verify/jwt";
import { decodeProtectedHeader, jwtVerify } from "jose";

export const PQ_ALG = "ML-DSA-87";

function matchingKey(keys, kid) {
  const matches = keys.filter(key => key.kid === kid && key.kty === "AKP" && key.alg === PQ_ALG &&
    (!key.use || key.use === "sig") && (!key.key_ops || key.key_ops.includes("verify")));
  if (matches.length > 1) throw new Error("Ambiguous signing key");
  return matches[0];
}

export function verifyPqJwt(token, trustedKey, { issuer, audience, requiredClaims = [] } = {}) {
  const { header, payload, headerB64, payloadB64, signatureB64 } = decomposeUnverifiedJwt(token);
  if (header.alg !== PQ_ALG || !header.kid || header.crit !== undefined || header.b64 !== undefined ||
      !matchingKey([trustedKey], header.kid)) throw new Error("Unexpected ML-DSA-87 header or key");
  const sig = Buffer.from(signatureB64, "base64url");
  if (sig.length !== 4627 || sig.toString("base64url") !== signatureB64 ||
      !ml_dsa87.verify(sig, Buffer.from(headerB64 + "." + payloadB64), Buffer.from(trustedKey.pub, "base64url"))) {
    throw new Error("Invalid ML-DSA-87 signature");
  }
  for (const claim of requiredClaims) {
    if (!Object.hasOwn(payload, claim)) throw new Error("Missing required claim: " + claim);
  }
  if (typeof payload.iat !== "number" || !Number.isFinite(payload.iat) ||
      typeof payload.exp !== "number" || payload.exp <= Date.now() / 1000) throw new Error("Invalid token lifetime");
  validateJwtFields(payload, { issuer: issuer ?? null, audience: audience ?? null });
  return { payload, protectedHeader: header };
}

export async function verifySsoJwt(token, remoteKeys, options = {}) {
  const header = decodeProtectedHeader(token);
  if (header.alg !== PQ_ALG) return jwtVerify(token, remoteKeys, options);
  if (!header.kid || (options.algorithms && !options.algorithms.includes(PQ_ALG))) throw new Error("Disallowed signing key or algorithm");
  if (!remoteKeys.fresh) await remoteKeys.reload();
  let key = matchingKey(remoteKeys.jwks().keys, header.kid);
  if (!key && !remoteKeys.coolingDown) {
    await remoteKeys.reload();
    key = matchingKey(remoteKeys.jwks().keys, header.kid);
  }
  if (!key) throw new Error("Unknown signing key");
  return verifyPqJwt(token, key, options);
}
