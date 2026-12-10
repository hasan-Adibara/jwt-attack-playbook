# JWT attack playbook: the token describes its own trust basis, and that is the whole bug class

Open the browser address bar, paste the token, and read it. That is the entire attacker onboarding: the token is handed over on every request, self-describing, base64-decodable without any tooling at all. JWT adoption sold the industry a standard and received a configuration surface. The token format is fine; the failure is that validation logic is assembled per-implementation, and every assembly point is an attack opportunity the attacker gets to probe for free. From twelve years of testing auth: most JWT vulnerabilities are not cryptographic discoveries, they are reading-comprehension failures -- the server validates the claims it understands and accepts identities it never checked. This playbook is organized around the attack surface the RFC 7519 spec creates, not around the payload list the tools advertise.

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

Three header fields are visible and all three are attack surface: `alg` defines which verification code runs, `kid` selects the key (and possibly reaches a query or a path), and the absence of `jku`/`x5u` tells you key resolution is local -- but the only way to know how the server behaves on an unexpected `alg` is to send one. The idea underneath the bug class: algorithm confusion exists because the spec lets the token describe its own trust basis -- the verifier asks the attacker's artifact how to verify it. Any system with that shape is vulnerable in principle, JWT or not; when you test SAML, OAuth client registration, or signed webhooks, look for the same inversion: the signed thing influencing the choice of verification logic.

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

## Revocation and lifetime are the unsolved half of every deployment

Real deployments handle revocation in one of four ways -- short expiry plus refresh rotation, a server-side denylist keyed on `jti`, key rotation that invalidates everything, or nothing at all. The testable failures: refresh tokens that never rotate (reuse returns a fresh access token forever), logout that only deletes the client-side cookie while the token remains valid server-side, password change that leaves existing tokens untouched, and `exp` values set so long that the compromise window exceeds the incident-response window. The playbook includes the specific sequence: steal a token, log out, change the password, replay -- the token that still works names the control that does not exist. In every revocation audit I have run, the decisive question was never whether the denylist exists but whether the resource servers consult it under load, because a denylist checked only at token refresh is invisible to the access-token path where the stolen value actually spends. The consequence: the statelessness trade is an organizational decision made by someone who read a blog post about scale, then inherited by an incident responder who must kill sessions during a live compromise. Compromise response becomes key rotation, which is a coordinated deploy across every service sharing the key; if no one has ever rehearsed that rotation, the org does not have revocation -- it has a theory. The test that proves it is one line against the resource server after a password change:

```
curl -s https://app.tld/api/me -H "Authorization: Bearer <old-token>"
# 200 after password change and logout = revocation is client-side theater
```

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

## Defender telemetry: what remains observable when token trust fails

The token is the attacker's exfiltration channel too, so detection must live around the exchange. What I build on: auth-server logs correlating `jti` issuance with `jti` appearance at resource servers -- a `jti` seen from two source hosts or two geographies is replay, full stop; acceptance of tokens with algorithm families outside the deployment's configured set (alert on any `alg` not in the allowlist, logged at the gateway before verification); resource-server logs of `aud` values -- a token whose audience names a different API than the one serving it is audience enforcement being skipped, log the mismatch even when you accept; and refresh-token reuse telemetry -- reuse of a rotated refresh token should trigger family revocation and an alert, because reuse-after-rotation is the signature of token theft, not user error. The honey element: a canary claim set -- a synthetic principal in the token database that no legitimate flow can authenticate as -- any successful request carrying its `sub` is a forged-token event with zero false positives.

One admission I owe every client: across engagements, the JWT bug that actually got data out was almost never the algorithm -- it was an audience that was never checked on a mobile-app API host, replaying a web token across two backends that trusted the same issuer but were never supposed to share identities. The crypto was flawless in every case. The reading comprehension was not.

A JWT is not an authentication system -- it is a signed claim sheet, and it is exactly as trustworthy as the single line of code that decides which claims to believe.

---

**Hasan Adibara** -- Pentest Team Lead (MTN Irancell), Red Team Operations, Web & Network Penetration Testing. PTES / OWASP / MITRE ATT&CK.
