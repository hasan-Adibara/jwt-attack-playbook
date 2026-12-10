# JWT attack playbook: the token describes its own trust basis, and that is the whole bug class

Open the browser address bar, paste the token, and read it. That is the entire attacker onboarding: the token is handed over on every request, self-describing, base64-decodable without any tooling at all. JWT adoption sold the industry a standard and received a configuration surface. The token format is fine; the failure is that validation logic is assembled per-implementation, and every assembly point is an attack opportunity the attacker gets to probe for free. From twelve years of testing auth: most JWT vulnerabilities are not cryptographic discoveries, they are reading-comprehension failures -- the server validates the claims it understands and accepts identities it never checked. This playbook is organized around the attack surface the RFC 7519 spec creates, not around the payload list the tools advertise.

## The signature illusion

The model that organizes everything in this playbook is what I call the signature illusion: a valid signature proves issuance -- the token was minted by whoever holds the key -- and nothing else, while deployments routinely treat it as proof of authorization, identity correctness, freshness, and audience. The illusion is the root of nearly every JWT finding, because the four properties people think the signature carries are four separate code paths that each have to exist. Issued by the IdP: the signature, verified against the right key. Intended for this API: the `aud` check. Fresh and unexpired: `exp`/`nbf` validated as constraints, not read as metadata. Still trusted now: revocation state the token cannot carry. A deployment that implements one of the four and believes it has four is running on the illusion, and the tamper matrix later in this piece is just the illusion made testable, claim by claim. The model also explains why the bug class survives library maturity: libraries hardened the signature path (the `alg: none` era, the RS256-to-HS256 confusion) because that was the headline, but the other three properties are integration work no library can do, and integration is where the reading-comprehension failures live. My audit order falls straight out of the model: verify the signature path is sane (one afternoon), then spend the engagement on the other three -- audience, expiry behavior, revocation -- because that is where the signature illusion does its damage. A signed token that says `role: admin` and an audience nobody checked is the whole class in one sentence: the signature proved the attacker's token was issued, and nothing ever asked what it was issued for.

## Algorithm confusion is a trust-delegation bug wearing a crypto costume

The `alg` header in the JWS JOSE header is chosen by the attacker, not the server. The historic critical failures follow from that inversion: `alg: none`, where libraries accepted unsigned tokens when the algorithm was omitted; RS256-to-HS256 confusion, where a server using asymmetric signing also accepted HMAC, letting anyone forge a token signed with the *public key* as the HMAC secret; and header-parameter injections such as `jku` and `x5u` (key lookup redirected to an attacker-controlled URL) and `kid` (a key identifier concatenated into a SQL query or a filesystem path at lookup time). Modern libraries patched the headline cases years ago, which is why the method matters more than the payload list -- fetch the token, decode the header, enumerate what the server actually accepts by observing behavior:

```
# header decode is reconnaissance, not attack
curl -s https://target.tld/api/me -H "Authorization: Bearer eyJhbGciOi..." \
  | cut -d. -f1 | base64 -d 2>/dev/null; echo
```

```
{"alg":"RS256","kid":"key-2024-11","typ":"JWT"}
```

Three header fields are all attack surface: `alg` picks the verification code, `kid` selects the key (and possibly reaches a query or a path), and the only way to know how the server behaves on an unexpected `alg` is to send one. The idea underneath the bug class: algorithm confusion exists because the spec lets the token describe its own trust basis -- the verifier asks the attacker's artifact how to verify it. Any system where the signed thing influences the choice of verification logic is vulnerable in principle -- SAML, OAuth client registration, signed webhooks.

## Claim validation is where the real tokens break

A correctly signed token can still be a complete compromise. The recurring gaps: `exp` checked but `nbf` and `iat` ignored, so a long-revoked leaked token stays valid; signature verified but `iss` and `aud` never compared, letting a token minted by a different-but-co-trusting issuer or intended for another API audience replay against this one -- the exact confusion behind Argo CD's CVE-2023-22482; roles carried in claims but the authorization layer reading them without verifying the claim's issuer; and tokens accepted on endpoints the middleware does not cover, because one route in the framework's route table was registered outside the auth guard. The playbook drills a claim-by-claim audit: decode, list every claim, and for each claim ask one question: where is this checked, by which code, on which route?

```
{
  "sub": "4417", "name": "jdoe", "role": "user",
  "aud": "api-v2", "iss": "auth.internal", "jti": "9f2c...",
  "exp": 1765500000, "iat": 1765400000
}
```

Every field in that object is a test target: change `role`, re-sign nothing and watch for a signature-not-verified path; keep the signature and replay against `api-v1` and the internal host to test audience enforcement; extend `exp` and re-sign with a known key to test expiry validation versus expiry presence. What this really says: JWT moved authorization decisions into a data format, and teams then assumed the format enforced them. It does not -- it transports them. A `role: admin` claim is exactly as trustworthy as the code that reads it, and the attacker's cost is one decode.

## Quantitative reality: entropy, lifetimes, and brute-force honesty

The numbers decide which JWT attacks are real and which are conference folklore. Secret entropy: an HS256 secret like `jwt-secret-2024` has low-twenties bits of entropy at best -- 2^24 at one million guesses per second is 17 seconds -- while a generated 256-bit secret is unbreakable; the whole difference is one generation decision. RS256-to-HS256 confusion shifts the math: the HMAC secret there is the public key, so the forge works not because the key is weak but because it is public -- a trust bug, not a brute-force project. Lifetime arithmetic: the common `exp: 24h` token gives a stolen credential an 86,400-second window, and against detection that surfaces anomalies in days, that window is the incident's duration budget. Contrast the bounded design: 5-15 minute access tokens with rotating refresh tokens mean the replay window is shorter than one attacker work session, which is the only lifetime claim that actually constrains an adversary. Replay economics: every second of a stolen token's validity after detection is the responder's enemy, which is why revocation, not signing, is the hard half of JWT.

## Revocation and lifetime are the unsolved half of every deployment

Real deployments handle revocation in one of four ways -- short expiry plus refresh rotation, a server-side denylist keyed on `jti`, key rotation that invalidates everything, or nothing at all. The testable failures: refresh tokens that never rotate (reuse returns a fresh access token forever), logout that only deletes the client-side cookie while the token remains valid server-side, password change that leaves existing tokens untouched, and `exp` values set so long that the compromise window exceeds the incident-response window. The playbook includes the specific sequence: steal a token, log out, change the password, replay -- the token that still works names the control that does not exist. In every revocation audit, the decisive question is whether resource servers consult the denylist under load, because a list checked only at refresh is invisible on the access-token path where the stolen value spends. Compromise response becomes key rotation, which is a coordinated deploy across every service sharing the key; if no one has ever rehearsed that rotation, the org does not have revocation -- it has a theory. The test that proves it is one line against the resource server after a password change:

```
curl -s https://app.tld/api/me -H "Authorization: Bearer <old-token>"
# 200 after password change and logout = revocation is client-side theater
```

## The operator decision path through a token test

The tamper work has forks, and the tempting options are reliably wrong. Fork one: run the payload-list tool or read the token first? The tempting option is the tool -- thousands of tampered variants, automated, done in minutes. Wrong turn as an opener: the tool's variants are generic, its success detection is status-code-based, and the real bugs (audience confusion, middleware gaps) return 200 either way, while the two-minute header decode tells you which key resolution and claims exist. Read first, then automate the specific matrix the reading suggests. Fork two: a tampered token returns 401 on every endpoint -- move on? The tempting option is yes. Wrong turn: the 401s prove the guard works on those routes, which makes the untested routes -- legacy paths, internal hosts, mobile-app API endpoints -- the remaining hypothesis, and the middleware-gap finding lives exactly there. A matrix that passes on `api-v2` is a map of where to test `api-v1`. Fork three: the HS256 secret looks weak -- brute-force it? The tempting option is to run hashcat against the token, because the math above says weak secrets fall in seconds. Wrong turn on a production IdP without coordination: token-verification endpoints log repeated signature failures, and a brute force against the live verify path is a credential-attack pattern to every SOC watching. The right move is to take one captured token offline, crack it in the lab, and then -- only if it cracks -- demonstrate with a single forged request, which converts a noisy attack into a two-request proof. The unifying rule: JWT testing is a reading exercise wearing a brute-force costume, and every fork punishes the operator who reached for the costume first.

## The tamper matrix: two identities, then refuse to trust the library

The practical discipline is uniform across all the above. Establish a low-privilege account and, where possible, a second identity in a different tenant or role. Take the low-privilege token and run the full tamper matrix -- swap claims, change algorithms, alter audience and issuer, re-sign with attacker-known material, extend expiry, modify `kid` -- and replay every variant against every authenticated endpoint, including the mobile app's API host and any `/internal/` or `/api/v1/` legacy paths -- which of those do you think are missing the middleware? It is statistically the legacy ones. The finding is whatever returns 200 with different data. Nothing here requires exotic tooling; it requires refusing to accept "the library handles it" as an answer, because the library handles only what the integrator configured it to handle.

| Attack variant | tampered element | what it proves when it works | noise |
|---|---|---|---|
| alg: none | JOSE header | no signature enforcement path | low |
| RS256 -> HS256 | alg + re-sign | key-type confusion accepted | low |
| kid injection | header param | lookup reaches SQL/path | low |
| aud swap | claim | audience never checked | low |
| exp extension | claim | expiry not validated, only present | low |
| replay post-logout | unchanged token | no server-side revocation | none |

JWT testing is among the quietest disciplines in offensive work, and the ledger explains why it scales so well to production. The decode-and-read pass costs nothing. The tamper matrix is a handful of requests per endpoint per variant: a 6-variant matrix across 20 endpoints is 120 requests, indistinguishable from a user session with a caching bug. The aud/iss replay tests are single requests. The genuinely loud steps are two, and both are avoidable with design: an online secret brute force generates thousands of signature failures at the verify path (a credential-attack pattern to any SOC), and `kid`-injection testing that reaches a SQL query can trip WAF injection rules -- both belong in the lab-mirror tier. The revocation sequence (steal, logout, password change, replay) mutates real account state and must run on dedicated test credentials, never on an account whose state the client needs.

## Defender telemetry: what remains observable when token trust fails

The token is the attacker's exfiltration channel too, so detection must live around the exchange. What I build on: auth-server logs correlating `jti` issuance with `jti` appearance at resource servers -- a `jti` seen from two source hosts or two geographies is replay, full stop; acceptance of tokens with algorithm families outside the deployment's configured set (alert on any `alg` not in the allowlist, logged at the gateway before verification); resource-server logs of `aud` values -- a token whose audience names a different API than the one serving it is audience enforcement being skipped, log the mismatch even when you accept; and refresh-token reuse telemetry -- reuse of a rotated refresh token should trigger family revocation and an alert. The honey element: a canary claim set -- a synthetic principal in the token database that no legitimate flow can authenticate as -- any successful request carrying its `sub` is a forged-token event with zero false positives.

One admission I owe every client: across engagements, the JWT bug that actually got data out was almost never the algorithm -- it was an audience that was never checked on a mobile-app API host, replaying a web token across two backends that trusted the same issuer but were never supposed to share identities. The crypto was flawless in every case. The reading comprehension was not.

## Failure modes and how they announce themselves

Failure one: every tampered variant returns 401 with no differential, and the tester logs "signature enforced." if the error strings differ between "invalid signature" and "invalid claim," the claim-level tests (aud, iss, exp) still have surface on routes outside the strict middleware. Right recovery: map which routes produce which 401 class, because the route-to-error mapping is the middleware coverage map. Failure two: the base64 decode produces garbage. JWT segments omit padding, and decode tools handle that differently -- a "non-decodable" token has ended more than one junior's JWT engagement prematurely.

## Mirrors and timing

Failure three: the forged token works in the lab mirror and fails in production -- different JWKS, different secret, a key rotated between capture and use. Right recovery: re-capture the production token, re-derive, and re-test; a signing key rotation between tests silently invalidates every recorded result. Failure four, the subtlest: the tampered token is rejected, but the rejection takes 40 ms longer than a valid-token request -- a pipeline that fails late -- and a signature validated only after the authorization lookup has already served a data-dependent delay is occasionally the finding itself. The habit that catches all four: never trust the first 401, and never trust the first 200 -- decode both, time both, and compare them against a captured legitimate request before writing a single conclusion.

A JWT is not an authentication system -- it is a signed claim sheet, and it is exactly as trustworthy as the single line of code that decides which claims to believe.

---

**Hasan Adibara** -- Pentest Team Lead (MTN Irancell), Red Team Operations, Web & Network Penetration Testing. PTES / OWASP / MITRE ATT&CK.
