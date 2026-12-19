// Evaluation for #207: the http-message-sig public API implemented on top of
// fetch-message-signatures. Exports match ./core so callers do not change.
import * as F from "fetch-message-signatures";
import { Token } from "structured-headers";
import { SignatureError, SignatureErrorCode } from "./errors";
import type {
  ComponentDescriptor,
  ComponentParameters,
  CreateSignatureOptions,
  CreateSignatureSyncOptions,
  RequestDescriptor,
  ResponseDescriptor,
  Rfc8941BareItem,
  SignatureComponent,
  SignatureFields,
  SignatureMessage,
  SignatureParameters,
  UntrustedSignatureCandidate,
  VerifiedSignature,
  Verifier,
  VerifySignatureOptions,
} from "./types";

type Code = (typeof SignatureErrorCode)[keyof typeof SignatureErrorCode];
const encoder = new TextEncoder();

function fail(code: Code, message: string, cause?: unknown): never {
  throw new SignatureError(code, message, cause);
}

// ---------------------------------------------------------------- values

function toFmsBare(value: Rfc8941BareItem): F.StructuredFieldBareItem {
  if (value instanceof Token) return F.token(value.toString());
  if (value instanceof ArrayBuffer) return new Uint8Array(value.slice(0));
  if (typeof value === "number" && !Number.isInteger(value)) {
    return F.decimal(value);
  }
  return value as F.StructuredFieldBareItem;
}

function fromFmsBare(value: F.StructuredFieldBareItem): Rfc8941BareItem {
  if (value instanceof Uint8Array) return Uint8Array.from(value).buffer;
  if (typeof value === "object" && value !== null) {
    if (value.type === "token") return new Token(value.value);
    // decimal, date and display-string carry a plain value.
    return value.value;
  }
  return value;
}

function toFmsParameters(
  parameters: Readonly<Record<string, Rfc8941BareItem | undefined>>
): [string, F.StructuredFieldBareItem][] {
  const out: [string, F.StructuredFieldBareItem][] = [];
  for (const [name, value] of Object.entries(parameters)) {
    if (value !== undefined) out.push([name, toFmsBare(value)]);
  }
  return out;
}

function fromFmsParameters(
  parameters: ReadonlyArray<readonly [string, F.StructuredFieldBareItem]>
): SignatureParameters {
  const out: Record<string, Rfc8941BareItem> = {};
  for (const [name, value] of parameters) out[name] = fromFmsBare(value);
  return Object.freeze(out);
}

// ------------------------------------------------------------ components

function fmsComponent(input: SignatureComponent): F.ComponentIdentifier {
  if (typeof input === "string") return F.component(input);
  return F.component(
    input.name,
    toFmsParameters(input.parameters) as [string, string | boolean][]
  );
}

function parameterEntries(
  parameters: F.ComponentParameters | undefined
): (readonly [string, string | boolean])[] {
  if (parameters === undefined) return [];
  return Array.isArray(parameters)
    ? [...(parameters as ReadonlyArray<F.ComponentParameter>)]
    : Object.entries(parameters as Record<string, string | boolean>);
}

function fromFmsComponent(
  value: F.ParameterizedComponent
): ComponentDescriptor {
  const parameters: Record<string, Rfc8941BareItem> = {};
  for (const [name, v] of parameterEntries(value.parameters))
    parameters[name] = v;
  return Object.freeze({
    name: value.name,
    parameters: Object.freeze(parameters),
  });
}

const DERIVED = new Set([
  "@method",
  "@target-uri",
  "@authority",
  "@scheme",
  "@request-target",
  "@path",
  "@query",
  "@query-param",
  "@status",
]);

export function component(
  name: string,
  parameters: ComponentParameters = {}
): ComponentDescriptor {
  // http-message-sig validates eagerly; fetch-message-signatures validates
  // when the component meets a message. Keep the eager errors.
  const lower = name.toLowerCase();
  if (lower.startsWith("@") && !DERIVED.has(lower)) {
    fail(
      SignatureErrorCode.UnsupportedFeature,
      `Unknown derived component ${lower}`
    );
  }
  if (lower.startsWith("@") && parameters.key !== undefined) {
    fail(
      SignatureErrorCode.InvalidComponent,
      `key is invalid on derived component ${lower}`
    );
  }
  return translate(() => {
    const value = F.component(
      name.toLowerCase(),
      toFmsParameters(parameters) as [string, string | boolean][]
    );
    return fromFmsComponent(
      typeof value === "string" ? { name: value, parameters: [] } : value
    );
  });
}

export function componentIdentity(input: SignatureComponent): string {
  return translate(() => {
    const value = fmsComponent(input);
    const name = typeof value === "string" ? value : value.name;
    const parameters =
      typeof value === "string" ? [] : parameterEntries(value.parameters);
    return F.serializeStructuredField(
      { type: "item", value: name, parameters },
      "item"
    );
  });
}

// -------------------------------------------------------------- messages

function isRequest(m: unknown): m is Request {
  return typeof Request !== "undefined" && m instanceof Request;
}
function isResponse(m: unknown): m is Response {
  return typeof Response !== "undefined" && m instanceof Response;
}

function headersRecord(fields: readonly { name: string; value: string }[]) {
  const out: Record<string, string[]> = Object.create(null);
  for (const { name, value } of fields)
    (out[name.toLowerCase()] ??= []).push(value);
  return out;
}

function fmsRequest(m: Request | RequestDescriptor): F.SignableRequest {
  if (isRequest(m)) {
    // Fetch never sends the fragment (RFC 9110, Section 7.1).
    const url = new URL(m.url);
    if (url.hash === "" && !m.url.includes("#")) return m;
    url.hash = "";
    return {
      method: m.method,
      url: url.href.replace(/#$/, ""),
      headers: m.headers,
    };
  }
  return {
    method: m.method,
    url: m.targetUri,
    headers: headersRecord(m.fields),
    ...(m.trailers ? { trailers: headersRecord(m.trailers) } : {}),
  };
}

function fmsMessage(m: SignatureMessage): {
  message: F.SignableRequest | F.SignableResponse;
  context: F.SignatureContext;
} {
  if (isRequest(m)) return { message: fmsRequest(m), context: {} };
  if (isResponse(m)) return { message: m, context: {} };
  if (m.kind === "request") return { message: fmsRequest(m), context: {} };
  const r = m as ResponseDescriptor;
  return {
    message: {
      status: r.status,
      headers: headersRecord(r.fields),
      ...(r.trailers ? { trailers: headersRecord(r.trailers) } : {}),
    },
    context: r.request ? { request: fmsRequest(r.request) } : {},
  };
}

// ---------------------------------------------------------------- errors

const RESOLVER = Symbol("resolver");

function causes(error: unknown): unknown[] {
  const out: unknown[] = [];
  for (
    let e = error;
    e !== undefined && out.length < 8;
    e = (e as { cause?: unknown })?.cause
  ) {
    out.push(e);
    if (typeof e !== "object" || e === null) break;
  }
  return out;
}

function codeFor(error: unknown): Code {
  const chain = causes(error);
  const text = chain.map((e) => String((e as Error)?.message ?? e)).join(" | ");
  if (chain.some((e) => (e as { [RESOLVER]?: true })?.[RESOLVER])) {
    return SignatureErrorCode.ResolverFailed;
  }
  if (/label" is required|explicit label/i.test(text))
    return SignatureErrorCode.LabelRequired;
  if (/identical labels|does not contain signature label/i.test(text))
    return SignatureErrorCode.LabelMismatch;
  if (/Duplicate Structured Field Dictionary key/i.test(text))
    return SignatureErrorCode.DuplicateLabel;
  if (/occurs more than once/i.test(text)) {
    return SignatureErrorCode.InvalidComponent;
  }
  if (/duplicate.*component|component.*(more than once|duplicate)/i.test(text))
    return SignatureErrorCode.DuplicateComponent;
  if (/does not match the "alg"|claimed algorithm/i.test(text))
    return SignatureErrorCode.AlgorithmMismatch;
  const code = (error as F.VerificationError)?.code;
  switch (code) {
    case "signature_missing":
      return SignatureErrorCode.MissingField;
    case "policy_rejected":
    case "signature_time_invalid":
    case "algorithm_unsupported":
      return SignatureErrorCode.PolicyViolation;
    case "unknown_key":
      return SignatureErrorCode.ResolverFailed;
    case "signature_mismatch":
    case "verification_failed":
      return SignatureErrorCode.VerificationFailed;
    case "signature_malformed":
      return /missing|not present|has no member|absent/i.test(text)
        ? SignatureErrorCode.MissingField
        : SignatureErrorCode.MalformedField;
  }
  if (/missing|not present|has no member|absent/i.test(text))
    return SignatureErrorCode.MissingField;
  if (
    /component|derived|@[a-z-]+/i.test(text) &&
    !/Structured Field/.test(text)
  ) {
    return SignatureErrorCode.InvalidComponent;
  }
  return SignatureErrorCode.MalformedField;
}

// http-message-sig's messages, for callers that match on them.
const MESSAGES: [RegExp, (m: RegExpExecArray) => string][] = [
  [
    /Signature parameter "(created|expires)" must be an Integer/,
    (m) => `${m[1]} must be an integer`,
  ],
  [
    /"req" cannot be used with a request/,
    () => "req requires a response with a related request",
  ],
  [/older than policy permits/, () => "Signature is too old"],
  [/was created in the future/, () => "Signature was created in the future"],
  [/signature has expired/, () => "Signature has expired"],
  [
    /Required signature parameter "([^"]+)" is missing/,
    (m) => `Required parameter ${m[1]} is absent`,
  ],
  [
    /Required component "([^"]+)" is not covered/,
    (m) => `Required component ${m[1]} is absent`,
  ],
  [
    /HTTP message signature verification failed/,
    () => "Signature verification failed",
  ],
  [
    /HTTP field "([^"]+)" contains a non-ASCII character/,
    (m) => `Field ${m[1]} is not ASCII field content`,
  ],
];

function messageFor(error: unknown): string {
  const own = String((error as Error)?.message ?? error);
  for (const [pattern, render] of MESSAGES) {
    const m = pattern.exec(own);
    if (m) return render(m);
  }
  const text = causes(error)
    .map((e) => String((e as Error)?.message ?? e))
    .join(" | ");
  for (const [pattern, render] of MESSAGES) {
    const m = pattern.exec(text);
    if (m) return render(m);
  }
  return own;
}

function rethrow(error: unknown): never {
  const chain = causes(error);
  const resolver = chain.find((e) => (e as { [RESOLVER]?: true })?.[RESOLVER]);
  if (resolver !== undefined) {
    throw new SignatureError(
      SignatureErrorCode.ResolverFailed,
      "Verifier resolution failed",
      (resolver as { cause?: unknown }).cause
    );
  }
  const own = chain.find((e) => e instanceof SignatureError);
  if (own !== undefined) throw own;
  throw new SignatureError(codeFor(error), messageFor(error), error);
}

function translate<T>(body: () => T): T {
  try {
    return body();
  } catch (error) {
    return rethrow(error);
  }
}

async function translateAsync<T>(body: () => Promise<T>): Promise<T> {
  try {
    return await body();
  } catch (error) {
    return rethrow(error);
  }
}

// --------------------------------------------------------------- signing

function assertAlgorithm(claimed: Rfc8941BareItem | undefined, actual: string) {
  if (claimed !== undefined && claimed !== actual) {
    fail(
      SignatureErrorCode.AlgorithmMismatch,
      `Claimed algorithm ${String(claimed)} does not match ${actual}`
    );
  }
}

const TARGET_COMPONENTS = new Set([
  "@target-uri",
  "@authority",
  "@scheme",
  "@path",
  "@query",
  "@query-param",
]);

function componentName(c: SignatureComponent): string {
  return (typeof c === "string" ? c : c.name).toLowerCase();
}

// http-message-sig refuses a descriptor fragment and @request-target on a
// Fetch Request; fetch-message-signatures strips the one and derives the other.
function assertCompatible(
  message: SignatureMessage,
  components: readonly SignatureComponent[]
): void {
  const names = components.map(componentName);
  const request =
    isRequest(message) || isResponse(message)
      ? undefined
      : message.kind === "request"
        ? message
        : undefined;
  if (request?.targetUri.includes("#")) {
    const name = names.find((n) => TARGET_COMPONENTS.has(n));
    if (name)
      fail(
        SignatureErrorCode.InvalidComponent,
        `${name} target URI cannot contain a fragment`
      );
  }
  if (
    names.includes("@request-target") &&
    (isRequest(message) || request?.requestTarget === undefined)
  ) {
    fail(
      SignatureErrorCode.UnsupportedFeature,
      "@request-target requires a descriptor requestTarget"
    );
  }
}

function signingInput(
  message: SignatureMessage,
  options: {
    label?: string;
    components: readonly SignatureComponent[];
    parameters: SignatureParameters;
  },
  algorithm: string
) {
  assertAlgorithm(options.parameters.alg, algorithm);
  assertCompatible(message, options.components);
  const { message: m, context } = fmsMessage(message);
  const components = options.components.map(fmsComponent);
  const parameters = toFmsParameters(options.parameters);
  return { m, context, components, parameters, label: options.label ?? "sig1" };
}

function toFields(fields: F.SignatureFields): SignatureFields {
  return Object.freeze({
    signature: fields.signatureField,
    signatureInput: fields.signatureInput,
  });
}

export async function createSignature(
  message: SignatureMessage,
  options: CreateSignatureOptions
): Promise<SignatureFields> {
  return translateAsync(async () => {
    const input = signingInput(message, options, options.signer.algorithm);
    const base = F.createSignatureBase(input.m, {
      components: input.components,
      parameters: input.parameters,
      ...input.context,
    });
    const signature = await options.signer.sign(encoder.encode(base));
    return toFields(
      F.createSignatureFields({
        signature,
        components: input.components,
        parameters: input.parameters,
        label: input.label,
      })
    );
  });
}

export function createSignatureSync(
  message: SignatureMessage,
  options: CreateSignatureSyncOptions
): SignatureFields {
  return translate(() => {
    const input = signingInput(message, options, options.signer.algorithm);
    const base = F.createSignatureBase(input.m, {
      components: input.components,
      parameters: input.parameters,
      ...input.context,
    });
    return toFields(
      F.createSignatureFields({
        signature: options.signer.sign(encoder.encode(base)),
        components: input.components,
        parameters: input.parameters,
        label: input.label,
      })
    );
  });
}

export function appendSignature(
  headers: Headers,
  fields: SignatureFields
): Headers {
  return translate(() => {
    const out = new Headers(headers);
    const existingInputs = out.get("signature-input");
    const existingValues = out.get("signature");
    if ((existingInputs === null) !== (existingValues === null)) {
      fail(
        SignatureErrorCode.LabelMismatch,
        "Existing signature label sets differ"
      );
    }
    const newInputs = F.parseStructuredField(
      fields.signatureInput,
      "dictionary"
    );
    const newValues = F.parseStructuredField(fields.signature, "dictionary");
    if (newInputs.length === 0 || newValues.length === 0) {
      fail(SignatureErrorCode.MalformedField, "New signature fields are empty");
    }
    const labels = (d: F.StructuredFieldDictionary) =>
      d
        .map(([k]) => k)
        .sort()
        .join(",");
    if (labels(newInputs) !== labels(newValues)) {
      fail(SignatureErrorCode.LabelMismatch, "New signature label sets differ");
    }
    const oldInputs =
      existingInputs === null
        ? []
        : F.parseStructuredField(existingInputs, "dictionary");
    const oldValues =
      existingValues === null
        ? []
        : F.parseStructuredField(existingValues, "dictionary");
    if (labels(oldInputs) !== labels(oldValues)) {
      fail(
        SignatureErrorCode.LabelMismatch,
        "Existing signature label sets differ"
      );
    }
    for (const [, member] of [...oldInputs, ...newInputs]) {
      if (member.type !== "inner-list") {
        fail(
          SignatureErrorCode.MalformedField,
          "Signature-Input members must be inner lists"
        );
      }
      for (const [name, value] of member.parameters) {
        if (
          (name === "created" || name === "expires") &&
          !Number.isInteger(value)
        ) {
          fail(SignatureErrorCode.MalformedField, `${name} must be an integer`);
        }
        if (
          ["nonce", "alg", "keyid", "tag"].includes(name) &&
          typeof value !== "string"
        ) {
          fail(SignatureErrorCode.MalformedField, `${name} must be a string`);
        }
      }
    }
    for (const [, member] of [...oldValues, ...newValues]) {
      if (
        member.type !== "item" ||
        !(member.value instanceof Uint8Array) ||
        member.parameters.length !== 0
      ) {
        fail(
          SignatureErrorCode.MalformedField,
          "Signature members must be unparameterized byte sequences"
        );
      }
    }
    for (const [label] of newInputs) {
      if (oldInputs.some(([k]) => k === label)) {
        fail(
          SignatureErrorCode.DuplicateLabel,
          `Duplicate signature label ${label}`
        );
      }
    }
    out.set(
      "signature-input",
      F.serializeStructuredField([...oldInputs, ...newInputs], "dictionary")
    );
    out.set(
      "signature",
      F.serializeStructuredField([...oldValues, ...newValues], "dictionary")
    );
    return out;
  });
}

// ---------------------------------------------------------- verification

export async function verifySignature<V extends Verifier>(
  message: SignatureMessage,
  options: VerifySignatureOptions<V>
): Promise<VerifiedSignature<V>> {
  const policy = options.policy;
  let resolved: V | undefined;
  const verified = await translateAsync(async () => {
    const { message: m, context } = fmsMessage(message);
    return F.verify(m, {
      ...context,
      label: options.label,
      policy: {
        algorithms: policy.algorithms,
        requiredComponents: policy.requiredComponents.map(fmsComponent),
        requiredParameters: policy.requiredParameters,
        ...(policy.maxAge !== undefined ? { maxAge: policy.maxAge } : {}),
        ...(policy.clockSkew !== undefined
          ? { clockSkew: policy.clockSkew }
          : {}),
        ...(policy.now !== undefined ? { now: policy.now } : {}),
      },
      verifier: async (signature, ctx) => {
        const parameters = fromFmsParameters(signature.parameters);
        const claimed = parameters.alg;
        if (
          claimed !== undefined &&
          !policy.algorithms.includes(claimed as string)
        ) {
          fail(
            SignatureErrorCode.PolicyViolation,
            `Algorithm ${String(claimed)} is not allowed`
          );
        }
        const candidate: UntrustedSignatureCandidate = Object.freeze({
          label: signature.label,
          algorithm: claimed as string | undefined,
          components: Object.freeze(signature.components.map(fromFmsComponent)),
          parameters,
          signature: Uint8Array.from(signature.signature),
        });
        const now = policy.now ?? Math.floor(Date.now() / 1000);
        try {
          resolved = await options.resolveVerifier(
            candidate,
            Object.freeze({ now })
          );
        } catch (error) {
          throw Object.assign(new Error("Verifier resolution failed"), {
            cause: error,
            [RESOLVER]: true,
          });
        }
        void ctx;
        const v = resolved;
        return {
          alg: v.algorithm,
          verify: (d: Uint8Array, s: Uint8Array) => v.verify(d, s),
        };
      },
    });
  });
  if (resolved === undefined) {
    return fail(
      SignatureErrorCode.ResolverFailed,
      "Verifier resolution failed"
    );
  }
  const out: VerifiedSignature<V> = Object.freeze({
    verifier: resolved,
    label: verified.label,
    algorithm: verified.algorithm,
    components: Object.freeze(verified.components.map(fromFmsComponent)),
    parameters: fromFmsParameters(verified.parameters),
    signature: Uint8Array.from(verified.signature),
  });
  if (policy.validate !== undefined && (await policy.validate(out)) === false) {
    return fail(
      SignatureErrorCode.PolicyViolation,
      "Signature rejected by policy"
    );
  }
  return out;
}
