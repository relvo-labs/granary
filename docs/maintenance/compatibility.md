# Compatibility exceptions

Granary is an unofficial fork derived from MinIO. The following exceptions
apply to inherited S3 behavior.

## Proxy-injected SigV4 headers

Since issue #25, SigV4
requests carrying unsigned `x-amz-*` headers, such as CloudFront's injected
`X-Amz-Cf-Id`, are rejected with HTTP 400. Such deployments must strip the
header at the proxy or use a configuration that does not inject it. This
behavior is not relaxed by an allowlist.

## Proxied DeleteObjectTagging

Since [PR #51](https://github.com/relvo-labs/granary/pull/51), a
`DeleteObjectTagging` request proxied to replication targets first reads the
remote tags for authorization. The replication target credentials must also
have `s3:GetObjectTagging` permission, in addition to the permission needed
to delete tags.

With multiple targets, any target's tag-read error other than a missing
object/version (`NoSuchKey` or `NoSuchVersion`), including HTTP 403 or 5xx,
fails the whole delete before tags are removed. This is intentional
fail-closed behavior; previously, one successful proxied delete sufficed.
Review target credential policies and target availability when upgrading.
See [issue #54](https://github.com/relvo-labs/granary/issues/54) for the
compatibility follow-up.

## Forwarding headers require trusted proxies

Since [issue #108](https://github.com/relvo-labs/granary/issues/108)
(CVE-2026-55820, MinIO advisory MSA-2026-011), the client IP address is the
TCP peer unless that peer is listed in the `api` setting
`trusted_upstream_proxies` (`MINIO_API_TRUSTED_UPSTREAM_PROXIES`). Earlier
releases always trusted `X-Forwarded-For`, `X-Real-IP` and `Forwarded`, so any
client could choose the address used for `aws:SourceIp` policy conditions,
audit and trace records, bucket notifications and the per-IP LDAP
failed-login limit. The default now trusts no proxy.

When upgrading a deployment behind a reverse proxy or load balancer without
setting this value, all of these see the proxy's address instead of the
client's: `aws:SourceIp` allow conditions for client ranges stop matching
(requests are denied), deny conditions for client ranges stop matching,
audit records show the proxy, and all clients share the proxy's per-IP LDAP
counter (default 50 failures per window). Set the proxies' addresses before
or during the upgrade; see
[trusted upstream proxies](../config/README.md#trusted-upstream-proxies).
Also:

- With the SFTP or FTP server enabled, add `127.0.0.1` if `aws:SourceIp`
  conditions must apply to those clients' addresses.
- For requests proxied between Granary servers, add the servers' addresses
  if `aws:SourceIp` must see the original client there. Such requests now
  carry only the sending server's view of the client in `X-Forwarded-For`
  and `X-Real-IP`, not the client's forwarding chain, and no `Forwarded`.
- Proxies must append to or overwrite `X-Forwarded-For`, and overwrite or
  remove `X-Real-IP` and `Forwarded` unless they set them.
- Requests from a listed proxy whose deciding forwarding header cannot be
  parsed strictly (for example host names in `X-Forwarded-For` or
  `Forwarded`, unterminated quotes, several `X-Real-IP` headers) are
  rejected with HTTP 400. Obfuscated identifiers and `unknown` are accepted
  but are not reported as the client address.
- Listing the console's own address (`127.0.0.1` or the server address)
  also trusts the client address the embedded console forwards, which it
  takes unvalidated from the browser request's `X-Forwarded-For`.
- Requests proxied between Granary servers that include `Forwarded`,
  `X-Real-IP` or `X-Forwarded-For` in their SigV4 `SignedHeaders` fail
  signature verification on the receiving server, because the sending
  server removes or overwrites those headers. Common S3 clients do not sign
  them.
- Unlike MinIO AIStor's `trusted_upstream_proxies`, an empty value does not
  keep the old behavior; `-` is accepted and also trusts no proxy.

## PutObjectRetention requires its own permission

Since [issue #187](https://github.com/relvo-labs/granary/issues/187), every
`PutObjectRetention` request requires `s3:PutObjectRetention`, as on AWS.
Accounts that hold only `s3:BypassGovernanceRetention` can no longer change
retention.

Removing or shortening an active GOVERNANCE retention, or changing its mode,
requires the `x-amz-bypass-governance-retention: true` header,
`s3:BypassGovernanceRetention` and `s3:PutObjectRetention`. Extending a
GOVERNANCE retention requires only `s3:PutObjectRetention`; the header is then
ignored.

When upgrading, add `s3:PutObjectRetention` to policies of accounts that
change retention but hold only `s3:BypassGovernanceRetention`, and
`s3:BypassGovernanceRetention` to those that weaken GOVERNANCE retention but
hold only `s3:PutObjectRetention`. Deny statements and conditions on either
action now also apply to requests with the header. A request that removes the
retention has no `s3:object-lock-remaining-retention-days` value; it was
previously evaluated with a very large number of days.
