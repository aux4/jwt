import assert from "node:assert/strict";
import test from "node:test";
import { ml_dsa87 } from "@noble/post-quantum/ml-dsa.js";
import { verifyPqJwt } from "./verify.mjs";

test("verifies the signature, issuer and audience, and rejects modified claims", () => {
  const { publicKey, secretKey } = ml_dsa87.keygen();
  const jwk = { alg: "ML-DSA-87", kid: "test", kty: "AKP", pub: Buffer.from(publicKey).toString("base64url") };
  const encode = x => Buffer.from(JSON.stringify(x)).toString("base64url");
  const now = Math.floor(Date.now() / 1000);
  const header = encode({ alg: jwk.alg, kid: jwk.kid });
  const claims = { iss: "dev", aud: "client", sub: "test", exp: now + 60, iat: now };
  const input = header + "." + encode(claims);
  const sig = Buffer.from(ml_dsa87.sign(Buffer.from(input), secretKey)).toString("base64url");
  const token = input + "." + sig;
  assert.equal(verifyPqJwt(token, jwk, { issuer: "dev", audience: "client" }).payload.sub, "test");
  assert.throws(() => verifyPqJwt(token, jwk, { audience: "different" }));
  assert.throws(() => verifyPqJwt(header + "." + encode({ ...claims, sub: "other" }) + "." + sig, jwk));
});
