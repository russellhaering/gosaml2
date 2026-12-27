# Migrating from gosaml2 v0 to v2

This guide covers the breaking changes since gosaml2 v0.13 and how to update your code. There was no v1: Go requires a new import path from v2 on, which is what lets both versions be used in one program while you migrate.

## Before you start: check your IdP

Two identity provider settings that v0 accepted, or accepted with an opt-out, stop logins in v2:

- **Encrypted assertions need a signed response.** This applies to every cipher, and there is no opt-out. (v0.13 refuses only CBC, and has `AllowCBCInUnsignedResponses`.) AD FS and Microsoft Entra ID sign only the assertion by default. For AD FS, run `Set-AdfsRelyingPartyTrust -TargetName "<name>" -SamlResponseSignature MessageAndAssertion`. For Entra ID, set the signing option to "Sign SAML response and assertion".
- **`IDPEntityID` is required.** v0 skipped the issuer check if `IdentityProviderIssuer` was empty. Set it, or set `InsecureSkipIssuerValidation`.
- **SHA-1 signatures are rejected** unless `AllowSHA1` is set.

## Module Path

```
// v0
import "github.com/russellhaering/gosaml2"

// v2
import "github.com/russellhaering/gosaml2/v2"
```

Both versions can coexist in the same project during migration.

## Package Restructure

The SP logic moved from the root package into `sp/`, and a new `idp/` package was added:

```
// v0 - everything in the root package
sp := &saml2.SAMLServiceProvider{...}

// v2 - SP in sp/, shared types in root
import (
    saml2 "github.com/russellhaering/gosaml2/v2"
    "github.com/russellhaering/gosaml2/v2/sp"
    "github.com/russellhaering/gosaml2/v2/types"
)
s := &sp.ServiceProvider{...}
```

## Struct Rename: SAMLServiceProvider → sp.ServiceProvider

The main SP struct was renamed and its fields simplified:

| v0 Field | v2 Field | Notes |
|----------|----------|-------|
| `ServiceProviderIssuer` | `EntityID` | |
| `IdentityProviderIssuer` | `IDPEntityID` | |
| `IdentityProviderSSOURL` | `IDPSSOURL` | |
| `IdentityProviderSSOBinding` | `IDPSSOBinding` | |
| `IdentityProviderSLOURL` | `IDPSLOURL` | |
| `IdentityProviderSLOBinding` | `IDPSLOBinding` | |
| `AssertionConsumerServiceURL` | `ACSURL` | |
| `ServiceProviderSLOURL` | `SLOURL` | |
| `SPKeyStore` | `SPKeyStore` | Type changed to `*saml2.KeyStore` |
| `SPSigningKeyStore` | `SPSigningKeyStore` | Type changed to `*saml2.KeyStore` |
| `IDPCertificateStore` | `IDPCertificates` | Now `[]*x509.Certificate` directly |
| `SkipSignatureValidation` | `InsecureSkipSignatureValidation` | Renamed to discourage production use |
| `AudienceURI` | `AudienceURIs` | Now a `[]string` for multiple audiences |

## WarningInfo Removal

In v0, condition violations (expired assertions, audience mismatch) were returned as warnings in `WarningInfo`. Callers had to remember to check them.

In v2, these are hard errors. There is no `WarningInfo` struct.

```go
// v0 - easy to forget the warning check
info, err := sp.RetrieveAssertionInfo(encoded)
if err != nil {
    // handle error
}
if info.WarningInfo.NotInAudience {
    // easy to forget this!
}

// v2 - conditions are errors, no warnings to forget
info, err := sp.RetrieveAssertionInfo(ctx, encoded)
if err != nil {
    // audience mismatch, expiry, etc. are all errors now
}
```

`AudienceURIs` must be set. If it is empty, every response is rejected unless `InsecureSkipAudienceValidation` is set, and an assertion with no `AudienceRestriction` is always an audience mismatch.

The `OneTimeUse` and `ProxyRestriction` conditions are informational fields on `AssertionInfo` instead.

## Error Handling: Sentinel Errors + errors.Is()

v2 uses sentinel errors for programmatic error matching:

```go
import (
    "errors"
    saml2 "github.com/russellhaering/gosaml2/v2"
)

info, err := s.RetrieveAssertionInfo(ctx, encoded)
if errors.Is(err, saml2.ErrExpired) {
    // assertion expired
} else if errors.Is(err, saml2.ErrAudienceMismatch) {
    // wrong audience
} else if errors.Is(err, saml2.ErrReplay) {
    // InResponseTo not recognized
} else if err != nil {
    // other error
}
```

Available sentinel errors: `ErrExpired`, `ErrNotYetValid`, `ErrAudienceMismatch`, `ErrBadRecipient`, `ErrBadDestination`, `ErrBadIssuer`, `ErrBadSignature`, `ErrMissingSignature`, `ErrBadStatus`, `ErrReplay`, `ErrMissingAssertion`, `ErrMissingElement`, `ErrBadVersion`, `ErrMalformed`.

## context.Context on Public Methods

Methods that validate a message now take `context.Context` as the first parameter:

```go
// v0
info, err := sp.RetrieveAssertionInfo(encoded)

// v2
info, err := s.RetrieveAssertionInfo(ctx, encoded)
```

## RequestTracker for Replay Prevention

v2 adds an optional `RequestTracker` interface for `InResponseTo` validation. When set, the SP validates that each response corresponds to a request it previously sent:

```go
s := &sp.ServiceProvider{
    // ...
    RequestTracker: sp.NewMemoryRequestTracker(5 * time.Minute),
}
```

When `RequestTracker` is set and `AllowIDPInitiated` is false (the default), responses without `InResponseTo` are rejected.

The tracker has to be told about each request. `AuthRedirect` does this for you. If you build requests yourself, store the document's ID before sending it:

```go
doc, err := s.BuildAuthRequestDocumentNoSig()
if err != nil {
    return err
}
if err := s.RequestTracker.StoreRequest(ctx, doc.ID); err != nil {
    return err
}
url, err := s.BuildAuthURLRedirect(relayState, doc)
```

The in-memory tracker remembers up to 100,000 requests (`MaxEntries`) and then forgets the oldest, so a flood of logins can't exhaust memory. For single-instance deployments, use `sp.NewMemoryRequestTracker`. For multi-instance deployments, implement the `RequestTracker` interface against your session store (Redis, database, etc.).

## Security Defaults That Changed

| Behavior | v0 | v2 |
|----------|----|----|
| SHA-1 signatures | Accepted | Rejected (set `AllowSHA1: true` to allow) |
| Condition violations | Warnings | Hard errors |
| `SkipSignatureValidation` | Named simply | Renamed to `InsecureSkipSignatureValidation` |
| Assertion version check | Not checked | Must be "2.0" |
| Encrypted assertion in an unsigned response | Rejected for CBC | Rejected |
| Missing `AudienceRestriction` | Warning | Hard error |
| Responses with no `InResponseTo` (IdP-initiated) | Accepted | Rejected (set `AllowIDPInitiated` and `AssertionReplayCache`) |
| `LogoutRequest` without an `ID` or `NameID` | Accepted | Rejected |
| Replayed `LogoutRequest` | Accepted | Rejected if `AssertionReplayCache` is set |
| Logout message age | Not checked | At most 5 minutes (`MaxIssueInstantAge`) |
| Signed logout message without `Destination` | Accepted | Rejected (set `InsecureAllowMissingLogoutDestination`) |
| Comments, CDATA and DTDs in messages | Partly accepted | Rejected |

## Metadata Configuration

v2 provides helpers to configure SP or IdP from partner metadata:

```go
// SP: configure from IdP metadata
ed, err := saml2.ParseEntityDescriptor(idpMetadataXML)
if err != nil {
    log.Fatal(err)
}
if err := s.ConfigureFromMetadata(ed); err != nil {
    log.Fatal(err)
}

// IdP: configure SP from its metadata
ed, err := saml2.ParseEntityDescriptor(spMetadataXML)
if err != nil {
    log.Fatal(err)
}
spConfig, err := idp.ConfigureFromSPMetadata(ed)
if err != nil {
    log.Fatal(err)
}
```

## Clock Skew

`ClockSkew` applies to all time comparisons and now defaults to 60 seconds. In v0 it defaulted to zero:

```go
s := &sp.ServiceProvider{
    // ...
    ClockSkew: 30 * time.Second,
}
```

## Building Messages

Methods that returned an `*etree.Document` now return a `*saml2.Document`, which has the message's `ID` and its serialized `XML`. The methods that took an etree document or element to sign are gone. If you changed the XML between building and sending it, please open an issue describing what you need.

`BuildAuthURL` and `AuthRedirect` now sign the query string, as the HTTP-Redirect binding requires. v0 put the signature inside the XML, which many identity providers ignore or reject. `AuthRedirect` also uses the HTTP-POST binding if `IDPSSOBinding` says so. `BuildAuthURLFromDocument` is replaced by `BuildAuthURLRedirect`.

`types.EncryptedAssertion.Decrypt` is gone. Use `ValidateEncodedResponse`, which decrypts only after checking the response's signature.

## Receiving Redirect Messages

Use `ValidateLogoutRequestRedirect` and `ValidateLogoutResponseRedirect`, which take the `*http.Request`. They check the signature against the query string as it was sent, which some senders (.NET, for example) encode differently from Go, and they reject repeated parameters. The `ValidateEncoded...Redirect` methods, which take decoded values, remain.

## 3DES Removal

TripleDES (3DES-CBC) encryption is no longer supported. If your IdP uses 3DES, it must be configured to use AES instead.
