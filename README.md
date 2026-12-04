# JWT Attack Playbook

A systematic playbook for attacking JWT implementations â€” from signature to claims to lifecycle.

## Signature attacks
1. **alg: none** â€” still exists; send the header and see
2. **Key confusion (RS256â†’HS256)** â€” sign with the public key as HMAC secret; the library happily accepts it if config is loose
3. **kid injection** â€” path traversal or SQLi via the key ID parameter
4. **jku/jwk header injection** â€” pointing validation at attacker-controlled keys

## Claims-level attacks
- Claim trust confusion: role/permission claims accepted from user-writable sources
- Audience/issuer mismatch acceptance â€” the token from service A works on service B
- Expiry handling: missing exp, clock-skew abuse, and long-lived refresh without rotation

## Lifecycle attacks (where the real findings are)
- Logout that doesn't revoke: token valid after logout â€” test it, prove it
- Password change without token invalidation: ATO persistence after remediation actions
- Refresh token reuse: rotation absent or reuse not detected
- Storage-layer issues: localStorage vs httpOnly cookie â€” where the token is stealable from

## Method notes
Decode everything, diff claims across identities and roles, and test every lifecycle transition (login, logout, password change, email change, MFA change) with the old token. Lifecycle gaps are more common than signature failures â€” and more impactful.

## Evidence standards
Show the full token, the modified header, and the accepted response â€” plus the lifecycle timestamps that prove persistence.

