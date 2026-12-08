// RFC 9421 Appendix B.1 test keys and WebCrypto verify/sign callbacks.
const subtle = globalThis.crypto.subtle;

export const b64 = (s) => Uint8Array.from(atob(s), (c) => c.charCodeAt(0));
export const toB64 = (u) => btoa(String.fromCharCode(...u));
const der = (pem) => b64(pem.replace(/-----[^-]+-----|\s/g, ""));

const RSA_PSS_PUB = `MIIBIjANBgkqhkiG9w0BAQEFAAOCAQ8AMIIBCgKCAQEAr4tmm3r20Wd/PbqvP1s2
+QEtvpuRaV8Yq40gjUR8y2Rjxa6dpG2GXHbPfvMs8ct+Lh1GH45x28Rw3Ry53mm+
oAXjyQ86OnDkZ5N8lYbggD4O3w6M6pAvLkhk95AndTrifbIFPNU8PPMO7OyrFAHq
gDsznjPFmTOtCEcN2Z1FpWgchwuYLPL+Wokqltd11nqqzi+bJ9cvSKADYdUAAN5W
Utzdpiy6LbTgSxP7ociU4Tn0g5I6aDZJ7A8Lzo0KSyZYoA485mqcO0GVAdVw9lq4
aOT9v6d+nb4bnNkQVklLQ3fVAvJm+xdDOp9LCNCN48V2pnDOkFV6+U9nV5oyc6XI
2wIDAQAB`;
const P256_PUB = `MFkwEwYHKoZIzj0CAQYIKoZIzj0DAQcDQgAEqIVYZVLCrPZHGHjP17CTW0/+D9Lf
w0EkjqF7xB4FivAxzic30tMM4GF+hR6Dxh71Z50VGGdldkkDXZCnTNnoXQ==`;
const ED_PUB = `MCowBQYDK2VwAyEAJrQLj5P/89iXES9+vFgrIy29clF9CC/oPPsw3c5D0bs=`;
const ED_PRIV = `MC4CAQAwBQYDK2VwBCIEIJ+DYvh6SEqVTm50DFtMDoQikTmiCqirVv9mWG9qfSnF`;
const HMAC = `uzvJfB4u3N0Jy4T7NZ75MDVcr8zSTInedJtkgcu46YW4XByzNJjxBdtjUkdJPBtbmHhIDi6pcl8jsasjlTMtDQ==`;

const rsaPss = await subtle.importKey("spki", der(RSA_PSS_PUB), { name: "RSA-PSS", hash: "SHA-512" }, false, ["verify"]);
const p256 = await subtle.importKey("spki", der(P256_PUB), { name: "ECDSA", namedCurve: "P-256" }, false, ["verify"]);
const edPub = await subtle.importKey("spki", der(ED_PUB), "Ed25519", false, ["verify"]);
const edPriv = await subtle.importKey("pkcs8", der(ED_PRIV), "Ed25519", false, ["sign"]);
const hmac = await subtle.importKey("raw", b64(HMAC), { name: "HMAC", hash: "SHA-256" }, false, ["sign", "verify"]);

export const verifiers = {
  "rsa-pss-sha512": (d, s) => subtle.verify({ name: "RSA-PSS", saltLength: 64 }, rsaPss, s, d),
  "ecdsa-p256-sha256": (d, s) => subtle.verify({ name: "ECDSA", hash: "SHA-256" }, p256, s, d),
  ed25519: (d, s) => subtle.verify("Ed25519", edPub, s, d),
  "hmac-sha256": (d, s) => subtle.verify("HMAC", hmac, s, d),
};

export const signers = {
  ed25519: async (d) => new Uint8Array(await subtle.sign("Ed25519", edPriv, d)),
  "hmac-sha256": async (d) => new Uint8Array(await subtle.sign("HMAC", hmac, d)),
};
