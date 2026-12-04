# JWT Attack Playbook

A systematic playbook for attacking JWT implementations, from signature to
claims to lifecycle, with the lifecycle layer as the one that actually decides
engagements. Most JWT testing stops at signature tricks; the findings that
matter most are lifecycle gaps, and this playbook is weighted accordingly.

## Signature attacks

alg: none still exists in the wild: send the header and see, and the check
costs one request. Key confusion (RS256 to HS256) is the classic: sign with
the public key as the HMAC secret, and the library accepts it if the
implementation keys off the header's alg claim, which loose configurations
still do. kid injection covers path traversal and SQLi through the key ID
parameter, because kid is interpolated into key lookup paths more often than
anyone wants to admit. jku and jwk header injection point validation at
attacker-controlled keys, and the check is whether the header is honored at
all, since honoring it is the finding. All four are cheap to test and the
playbook orders them by cost, because the cheap ones run first on every
engagement.

## Claims-level attacks

Claim trust confusion: role and permission claims accepted from user-writable
sources, tested by registering an account and observing which claims the token
carries and whether any of them are influenceable through profile data.
Audience and issuer mismatch acceptance: the token from service A working on
service B, tested by replaying tokens across the endpoints the estate exposes,
which is how multi-service architectures reveal their shared-trust
assumptions. Expiry handling: missing exp, clock-skew abuse, and long-lived
refresh without rotation, where the practical test is simple arithmetic on the
token's lifetime against the session policy the client believes they have.

## Lifecycle attacks, where the real findings are

Logout that does not revoke: the token valid after logout, tested and proven,
because a session that survives its own termination is the user-facing version
of the whole problem. Password change without token invalidation: account
takeover persistence after remediation actions, which is the finding that
turns a credential leak into a permanent compromise and the one I weight
highest. Refresh token reuse: rotation absent or reuse not detected, tested by
replaying the refresh and observing whether the old token still mints new
access. Storage-layer issues: localStorage versus httpOnly cookie, which
determines whether any XSS anywhere in the estate becomes session theft, and
the review checks the storage choice against the estate's XSS exposure rather
than in the abstract.

## Method notes

Decode everything, diff claims across identities and roles, and test every
lifecycle transition (login, logout, password change, email change, MFA
change) with the old token. The lifecycle matrix is the deliverable of the
method: one row per transition, one column per token type, and the gaps fall
out as cells that should say "invalidated" and say "accepted" instead.
Lifecycle gaps are more common than signature failures and more impactful,
because they persist past the remediation actions users are told will protect
them.

## Evidence standards

Evidence carries the full token, the modified header, and the accepted
response, plus the lifecycle timestamps that prove persistence, because a
lifecycle finding without timestamps is an allegation and with them is a
reproduction. Tokens in evidence are redacted to their claims structure where
the engagement's rules require it, and the redaction preserves the fields that
make the finding legible.

## Scope and authorization

Testing runs against applications you are authorized to assess, with token
forgery limited to your own test identities and no manipulation of other
users' sessions. Lifecycle testing touches real session state and belongs
inside the engagement's agreed scope, with any account state restoration
performed before the report ships.
