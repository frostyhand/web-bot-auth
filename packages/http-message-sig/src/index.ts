export { Token } from "structured-headers";
import { createWebCryptoSigner, createWebCryptoVerifier } from "./webcrypto";

export const webcrypto = Object.freeze({
  signer: createWebCryptoSigner,
  verifier: createWebCryptoVerifier,
});

export * from "./fms";
export * from "./errors";
export * from "./types";
