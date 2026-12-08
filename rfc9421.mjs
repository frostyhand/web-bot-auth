// RFC 9421 Appendix B (and Section 2.4) published vectors through both engines.
// Each case is a published Signature-Input/Signature pair; "expect" is what the
// RFC says a verifier must conclude.
import { ENGINES, verify, sign } from "./engines.mjs";
import { verifiers, signers } from "./keys.mjs";

const CREATED = 1618884473;
const reqDigest =
  "sha-512=:WZDPaVn/7XgHaAy8pmojAkGWoRx2UFChF41A2svX+TaPm+AbwAgBWnrIiYllu7BNNyealdVLvRwEmTHWXvJwew==:";
const rfcRequest = (extra = []) => ({
  kind: "request",
  method: "POST",
  url: "https://example.com/foo?param=Value&Pet=dog",
  fields: [
    ["Host", "example.com"],
    ["Date", "Tue, 20 Apr 2021 02:07:55 GMT"],
    ["Content-Type", "application/json"],
    ["Content-Digest", reqDigest],
    ["Content-Length", "18"],
    ...extra,
  ],
});
const rfcResponse = (extra = []) => ({
  kind: "response",
  status: 200,
  fields: [
    ["Date", "Tue, 20 Apr 2021 02:07:56 GMT"],
    ["Content-Type", "application/json"],
    [
      "Content-Digest",
      "sha-512=:mEWXIS7MaLRuGgxOBdODa3xqM1XdEvxoYhvlCFJ41QJgJc4GTsPp29l5oGX69wWdXymyU0rjJuahq4l5aGgfLQ==:",
    ],
    ["Content-Length", "23"],
    ...extra,
  ],
});
const sig = (label, input, value) => [
  ["Signature-Input", `${label}=${input}`],
  ["Signature", `${label}=:${value}:`],
];

const B21 =
  "d2pmTvmbncD3xQm8E9ZV2828BjQWGgiwAaw5bAkgibUopemLJcWDy/lkbbHAve4cRAtx31Iq786U7it++wgGxbtRxf8Udx7zFZsckzXaJMkA7ChG52eSkFxykJeNqsrWH5S+oxNFlD4dzVuwe8DhTSja8xxbR/Z2cOGdCbzR72rgFWhzx2VjBqJzsPLMIQKhO4DGezXehhWwE56YCE+O6c0mKZsfxVrogUvA4HELjVKWmAvtl6UnCh8jYzuVG5WSb/QEVPnP5TmcAnLH1g+s++v6d4s8m0gCw1fV5/SITLq9mhho8K3+7EPYTU8IU1bLhdxO5Nyt8C8ssinQ98Xw9Q==";
const B22 =
  "LjbtqUbfmvjj5C5kr1Ugj4PmLYvx9wVjZvD9GsTT4F7GrcQEdJzgI9qHxICagShLRiLMlAJjtq6N4CDfKtjvuJyE5qH7KT8UCMkSowOB4+ECxCmT8rtAmj/0PIXxi0A0nxKyB09RNrCQibbUjsLS/2YyFYXEu4TRJQzRw1rLEuEfY17SARYhpTlaqwZVtR8NV7+4UKkjqpcAoFqWFQh62s7Cl+H2fjBSpqfZUJcsIk4N6wiKYd4je2U/lankenQ99PZfB4jY3I5rSV2DSBVkSFsURIjYErOs0tFTQosMTAoxk//0RoKUqiYY8Bh0aaUEb0rQl3/XaVe4bXTugEjHSw==";
const B23 =
  "bbN8oArOxYoyylQQUU6QYwrTuaxLwjAC9fbY2F6SVWvh0yBiMIRGOnMYwZ/5MR6fb0Kh1rIRASVxFkeGt683+qRpRRU5p2voTp768ZrCUb38K0fUxN0O0iC59DzYx8DFll5GmydPxSmme9v6ULbMFkl+V5B1TP/yPViV7KsLNmvKiLJH1pFkh/aYA2HXXZzNBXmIkoQoLd7YfW91kE9o/CCoC1xMy7JA1ipwvKvfrs65ldmlu9bpG6A9BmzhuzF8Eim5f8ui9eH8LZH896+QIF61ka39VBrohr9iyMUJpvRX2Zbhl5ZJzSRxpJyoEZAFL2FUo5fTIztsDZKEgM4cUA==";
const B24 =
  "wNmSUAhwb5LxtOtOpNa6W5xj067m5hFrj0XQ4fvpaCLx0NKocgPquLgyahnzDnDAUy5eCdlYUEkLIj+32oiasw==";
const B25 = "pxcQw6G3AjtMBQjwo8XzkZf/bws5LelbaMk5rGIGtE8=";
const B26 =
  "wqcAqbmYJ2ji2glfAMaRy4gruYYnx2nEFN2HN6jrnDnQCK1u02Gb04v9EDgwUPiu4A0w6vuQv5lIp5WPpBKRCw==";
const B3 =
  "xVMHVpawaAC/0SbHrKRs9i8I3eOs5RtTMGCWXm/9nvZzoHsIg6Mce9315T6xoklyy0yzhD9ah4JHRwMLOgmizw==";
const B4 =
  "ZT1kooQsEHpZ0I1IjCqtQppOmIqlJPeo7DHR3SoMn0s5JZ1eRGS0A+vyYP9t/LXlh5QMFFQ6cpLt2m0pmj3NDA==";
const REQRES =
  "dMT/A/76ehrdBTD/2Xx8QuKV6FoyzEP/I9hdzKN8LQJLNgzU4W767HK05rx1i8meNQQgQPgQp8wq2ive3tV5Ag==";
const CLIENT_CERT =
  ":MIIBqDCCAU6gAwIBAgIBBzAKBggqhkjOPQQDAjA6MRswGQYDVQQKDBJMZXQncyBBdXRoZW50aWNhdGUxGzAZBgNVBAMMEkxBIEludGVybWVkaWF0ZSBDQTAeFw0yMDAxMTQyMjU1MzNaFw0yMTAxMjMyMjU1MzNaMA0xCzAJBgNVBAMMAkJDMFkwEwYHKoZIzj0CAQYIKoZIzj0DAQcDQgAE8YnXXfaUgmnMtOXU/IncWalRhebrXmckC8vdgJ1p5Be5F/3YC8OthxM4+k1M6aEAEFcGzkJiNy6J84y7uzo9M6NyMHAwCQYDVR0TBAIwADAfBgNVHSMEGDAWgBRm3WjLa38lbEYCuiCPct0ZaSED2DAOBgNVHQ8BAf8EBAMCBsAwEwYDVR0lBAwwCgYIKwYBBQUHAwIwHQYDVR0RAQH/BBMwEYEPYmRjQGV4YW1wbGUuY29tMAoGCCqGSM49BAMCA0gAMEUCIBHda/r1vaL6G3VliL4/Di6YK0Q6bMjeSkC3dFCOOB8TAiEAx/kHSB4urmiZ0NX5r5XarmPk0wmuydBVoU4hBVZ1yhk=:";

const transform = (url, method, accept, extra = []) => ({
  kind: "request",
  method,
  url,
  fields: [
    ["Accept", accept],
    ...extra,
    ...sig(
      "transform",
      `("@method" "@path" "@authority" "accept");created=${CREATED};keyid="test-key-ed25519"`,
      B4
    ),
  ],
});
const T_URL = "https://example.org/demo?name1=Value1&Name2=value2";

const reqresInput =
  '("@status" "content-digest" "content-type" "@authority";req "@method";req "@path";req "content-digest";req);created=1618884479;keyid="test-key-ecc-p256"';
const reqresResponse = {
  kind: "response",
  status: 503,
  fields: [
    ["Date", "Tue, 20 Apr 2021 02:07:56 GMT"],
    ["Content-Type", "application/json"],
    ["Content-Length", "62"],
    [
      "Content-Digest",
      "sha-512=:0Y6iCBzGg5rZtoXS95Ijz03mslf6KAMCloESHObfwnHJDbkkWWQz6PhhU9kxsTbARtY2PTBOzq24uJFpHsMuAg==:",
    ],
    ...sig("reqres", reqresInput, REQRES),
  ],
  request: rfcRequest(),
};

export const CASES = [
  ["B.2.1 minimal (empty component list)", "sig-b21", "rsa-pss-sha512", true,
    rfcRequest(sig("sig-b21", `();created=${CREATED};keyid="test-key-rsa-pss";nonce="b3k2pp5k7z-50gnwp.yemd"`, B21))],
  ["B.2.2 selective (@query-param)", "sig-b22", "rsa-pss-sha512", true,
    rfcRequest(sig("sig-b22", `("@authority" "content-digest" "@query-param";name="Pet");created=${CREATED};keyid="test-key-rsa-pss";tag="header-example"`, B22))],
  ["B.2.3 full coverage", "sig-b23", "rsa-pss-sha512", true,
    rfcRequest(sig("sig-b23", `("date" "@method" "@path" "@query" "@authority" "content-type" "content-digest" "content-length");created=${CREATED};keyid="test-key-rsa-pss"`, B23))],
  ["B.2.4 response (@status)", "sig-b24", "ecdsa-p256-sha256", true,
    rfcResponse(sig("sig-b24", `("@status" "content-type" "content-digest" "content-length");created=${CREATED};keyid="test-key-ecc-p256"`, B24))],
  ["B.2.5 HMAC-SHA256", "sig-b25", "hmac-sha256", true,
    rfcRequest(sig("sig-b25", `("date" "@authority" "content-type");created=${CREATED};keyid="test-shared-secret"`, B25))],
  ["B.2.6 Ed25519", "sig-b26", "ed25519", true,
    rfcRequest(sig("sig-b26", `("date" "@method" "@path" "@authority" "content-type" "content-length");created=${CREATED};keyid="test-key-ed25519"`, B26))],
  ["B.3 TLS-terminating proxy (client-cert)", "ttrp", "ecdsa-p256-sha256", true, {
    kind: "request", method: "POST", url: "https://service.internal.example/foo?param=Value&Pet=dog",
    fields: [["Date", "Tue, 20 Apr 2021 02:07:55 GMT"], ["Content-Type", "application/json"], ["Content-Length", "18"], ["Client-Cert", CLIENT_CERT],
      ...sig("ttrp", `("@path" "@query" "@method" "@authority" "client-cert");created=${CREATED};keyid="test-key-ecc-p256"`, B3)] }],
  ["B.4 transform: original", "transform", "ed25519", true, transform(T_URL, "GET", "application/json, */*")],
  ["B.4 transform: uncovered query + headers added", "transform", "ed25519", true,
    transform(T_URL + "&param=added", "GET", "application/json, */*", [["Accept-Language", "en-US,en;q=0.5"]])],
  ["B.4 transform: method changed (must fail)", "transform", "ed25519", false, transform(T_URL, "POST", "application/json, */*")],
  ["B.4 transform: authority changed (must fail)", "transform", "ed25519", false,
    transform("https://example.com/demo?name1=Value1&Name2=value2", "GET", "application/json, */*")],
  ["B.4 transform: accept reordered (must fail)", "transform", "ed25519", false, transform(T_URL, "GET", "*/*, application/json")],
  ["2.4 response bound to request (;req)", "reqres", "ecdsa-p256-sha256", true, reqresResponse],
];

export async function run() {
  const rows = [];
  for (const [name, label, alg, expect, message] of CASES) {
    const row = { name, expect };
    for (const engine of ENGINES) {
      const r = await verify(engine, message, { label, alg, verifyFn: verifiers[alg], now: 1618884480 });
      row[engine] = r.ok === expect ? "pass" : `FAIL (${r.ok ? "accepted" : r.code + ": " + r.message})`;
    }
    rows.push(row);
  }
  // Byte-exact signing of the deterministic vectors.
  for (const [name, label, alg, comps, params, expectSig] of [
    ["B.2.5 HMAC sign (byte-exact)", "sig-b25", "hmac-sha256", ["date", "@authority", "content-type"],
      [["created", CREATED], ["keyid", "test-shared-secret"]], B25],
    ["B.2.6 Ed25519 sign (byte-exact)", "sig-b26", "ed25519", ["date", "@method", "@path", "@authority", "content-type", "content-length"],
      [["created", CREATED], ["keyid", "test-key-ed25519"]], B26],
  ]) {
    const row = { name, expect: true };
    for (const engine of ENGINES) {
      const r = await sign(engine, rfcRequest(), { label, components: comps, params, alg, signFn: signers[alg] });
      row[engine] = r.ok && r.signature === `${label}=:${expectSig}:` ? "pass" : `FAIL (${r.ok ? r.signature : r.code + ": " + r.message})`;
    }
    rows.push(row);
  }
  return rows;
}

if (import.meta.url === `file://${process.argv[1]}`) {
  for (const r of await run()) console.log(`${r.hms.padEnd(6).slice(0, 80)} | ${r.fms.padEnd(6).slice(0, 80)} | ${r.name}`);
}
