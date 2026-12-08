// Adapters that drive both RFC 9421 engines through one neutral interface, so
// every test below runs the same input through http-message-sig (HMS, the
// engine inside cloudflare/web-bot-auth) and fetch-message-signatures (FMS).
//
// Neutral message shape:
//   { kind: "request", method, url, fields: [[name, value], ...], requestTarget? }
//   { kind: "response", status, fields: [[name, value], ...], request? }
// Neutral component: "name" or { name, params: [[k, v], ...] }
// Neutral parameters: ordered [[k, v], ...]
// HMS_PATH pins the current engine (main) even when the workspace package
// has been switched to the fetch-message-signatures layer.
const HMS = await import(process.env.HMS_PATH ?? "http-message-sig");
import * as FMS from "fetch-message-signatures";

export const ENGINES = ["hms", "fms"];

function hmsMessage(m) {
  if (m.kind === "request") {
    return {
      kind: "request",
      method: m.method,
      targetUri: m.url,
      ...(m.requestTarget ? { requestTarget: m.requestTarget } : {}),
      fields: m.fields.map(([name, value]) => ({ name, value })),
    };
  }
  return {
    kind: "response",
    status: m.status,
    fields: m.fields.map(([name, value]) => ({ name, value })),
    ...(m.request ? { request: hmsMessage(m.request) } : {}),
  };
}

function fmsHeaders(fields) {
  const out = Object.create(null);
  for (const [name, value] of fields) {
    const key = name.toLowerCase();
    (out[key] ??= []).push(value);
  }
  return out;
}

function fmsMessage(m) {
  if (m.kind === "request") {
    return { method: m.method, url: m.url, headers: fmsHeaders(m.fields) };
  }
  return { status: m.status, headers: fmsHeaders(m.fields) };
}

function hmsComponent(c) {
  if (typeof c === "string") return c;
  return HMS.component(c.name, Object.fromEntries(c.params ?? []));
}

function fmsComponent(c) {
  if (typeof c === "string") return c;
  return FMS.component(c.name, c.params ?? []);
}

function describe(error) {
  return {
    ok: false,
    code: error?.code ?? error?.name ?? "Error",
    message: String(error?.message ?? error),
  };
}

export async function sign(engine, m, { label, components, params, alg, signFn }) {
  try {
    if (engine === "hms") {
      const fields = await HMS.createSignature(hmsMessage(m), {
        label,
        components: components.map(hmsComponent),
        parameters: Object.fromEntries(params),
        signer: { algorithm: alg, sign: signFn },
      });
      return { ok: true, signatureInput: fields.signatureInput, signature: fields.signature };
    }
    const fields = await FMS.createSignature(fmsMessage(m), {
      label,
      components: components.map(fmsComponent),
      parameters: params,
      signer: () => ({ alg, sign: signFn }),
      ...(m.request ? { request: fmsMessage(m.request) } : {}),
      ...(m.structuredFields ? { structuredFields: m.structuredFields } : {}),
    });
    return {
      ok: true,
      signatureInput: fields.signatureInput,
      signature: fields.signatureField,
    };
  } catch (error) {
    return describe(error);
  }
}

export async function verify(
  engine,
  m,
  { label, alg, verifyFn, now, requiredComponents = [], requiredParameters = [] }
) {
  try {
    if (engine === "hms") {
      const out = await HMS.verifySignature(hmsMessage(m), {
        label,
        policy: {
          algorithms: [alg],
          requiredComponents: requiredComponents.map(hmsComponent),
          requiredParameters,
          now,
        },
        resolveVerifier: () => ({ algorithm: alg, verify: verifyFn }),
      });
      return { ok: true, label: out.label };
    }
    const out = await FMS.verify(fmsMessage(m), {
      label,
      verifier: () => ({ alg, verify: verifyFn }),
      policy: {
        algorithms: [alg],
        requiredComponents: requiredComponents.map(fmsComponent),
        requiredParameters,
        now,
      },
      ...(m.request ? { request: fmsMessage(m.request) } : {}),
      ...(m.structuredFields ? { structuredFields: m.structuredFields } : {}),
    });
    return { ok: true, label: out.label };
  } catch (error) {
    return describe(error);
  }
}

// Returns the signature base FMS builds; HMS has no public base builder, so
// callers compare HMS through deterministic Ed25519 signature bytes instead.
export function fmsBase(m, { components, params }) {
  try {
    return {
      ok: true,
      base: FMS.createSignatureBase(fmsMessage(m), {
        components: components.map(fmsComponent),
        parameters: params,
        ...(m.request ? { request: fmsMessage(m.request) } : {}),
        ...(m.structuredFields ? { structuredFields: m.structuredFields } : {}),
      }),
    };
  } catch (error) {
    return describe(error);
  }
}

export { HMS, FMS };
