# s3verify

`s3verify` verifies Amazon S3 Signature Version 4 requests without depending on
an HTTP framework or process-global credential state. The verifier proves the
request identity and integrity; authorization decisions such as bucket ACLs
remain the caller's responsibility.

## Supported authentication

The library supports:

- `Authorization` header SigV4 using `AWS4-HMAC-SHA256`;
- query-string SigV4 (presigned URLs), with a maximum validity of seven days;
- fixed SHA-256 payloads and `UNSIGNED-PAYLOAD`;
- `STREAMING-AWS4-HMAC-SHA256-PAYLOAD`;
- `STREAMING-AWS4-HMAC-SHA256-PAYLOAD-TRAILER`;
- `STREAMING-UNSIGNED-PAYLOAD-TRAILER`;
- temporary credentials with `X-Amz-Security-Token`.

It intentionally does not implement SigV2, SigV4a, browser POST policies,
virtual-hosted bucket routing, URL generation, ACL evaluation, or credential
caching. Canonical host validation still works for any host; bucket routing is
outside this package.

## Usage

```go
verifier, err := s3verify.New(provider, s3verify.Options{
    Region:        "us-east-1", // or set AllowAnyRegion: true with Region: ""
    Service:       "s3",
    MaxClockSkew:  15 * time.Minute,
    MaxPresignTTL: 7 * 24 * time.Hour,
    Now:           time.Now,
})
if err != nil {
    return err
}

result, err := verifier.Verify(request.Context(), request)
if err != nil {
    return err
}
defer result.Body.Close()

// Only result.Body may be consumed after Verify.
if _, err := io.Copy(destination, result.Body); err != nil {
    return err
}
// A successful EOF above completes fixed-hash/chunk/trailer verification.
```

Set `AllowAnyRegion: true` (leaving `Region` empty) when an S3-compatible server
accepts any syntactically valid credential scope region (such as `auto` or `cn`)
and derives the SigV4 signing key from the request's declared region.
`Result.Region` reports the verified scope region.

`CredentialProvider` is called for every request. The library deliberately does
not retain secrets or derived signing keys:

```go
type CredentialProvider interface {
    LookupCredential(
        ctx context.Context,
        accessKeyID string,
    ) (s3verify.Credential, bool, error)
}
```

## Body and trailer contract

Verifying the seed signature is not sufficient for a signed upload. Callers
must read `Result.Body` until a successful `io.EOF` before publishing a mapping,
database record, or any equivalent visible side effect. A payload, chunk,
decoded-length, or trailer failure can be returned after earlier bytes have
already been delivered.

For trailer modes, `Result.Trailers` is populated only after the terminal chunk
and trailer have been fully verified. An early `Close` propagates to the
original request body and does not drain it in the background.

All streaming modes require a signed `Content-Encoding` header containing the
`aws-chunked` token and a signed `x-amz-decoded-content-length`. A caller must
store the decoded `Result.Body`, not the encoded request framing.

Presigned requests use `UNSIGNED-PAYLOAD`, so a presigned PUT does not bind its
body by SigV4 alone. Applications that need body integrity should require a
signed `Content-MD5` or `x-amz-checksum-*` header and verify that checksum while
consuming `Result.Body`.

## Errors

All request failures are returned as `*s3verify.VerifyError` with a stable
`ErrorCode`. Categories distinguish malformed authentication, unsupported
modes, unknown credentials, signature/time/payload/chunk/trailer failures, and
credential-provider failures. Error strings never echo authorization headers,
signatures, session tokens, secrets, or full request URLs.

Provider failures retain their cause through `errors.Unwrap`; callers must keep
that cause in trusted logs and return only a suitable generic server error to
clients.

## Development

The quality gate uses Go 1.25.12 and golangci-lint v2.11.4:

```bash
make install-golangci-lint
make check
make fuzz-smoke
```
