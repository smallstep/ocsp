# ocsp

Fork of [`golang.org/x/crypto/ocsp`](https://pkg.go.dev/golang.org/x/crypto/ocsp)
with extra extensions and signature algorithms.

This fork is in use and maintained. Smallstep's certificate authorities create
and parse OCSP responses with it, because they need the changes below and
`x/crypto/ocsp` does not have them.

Add it to your code running:

```console
go get go.step.sm/ocsp
```

## Changes

The changes added in this package are:

* Introduction of `Request.Extensions` with the parsed value of
  `requestExtensions`
  ([rfc6960#section-4.1.1](https://datatracker.ietf.org/doc/html/rfc6960#section-4.1.1))
  when parsing OCSP requests.
* Introduction of `Response.ResponseExtensions` with the parsed value of
  `responseExtensions`
  ([rfc6960#section-4.2.1](https://datatracker.ietf.org/doc/html/rfc6960#section-4.2.1))
  when parsing OCSP responses.
* Introduction of `Response.ResponseExtraExtensions`, which values will be
  populated in the `responseExtensions` field in the `CreateResponse` method.
* Support for RSA-PSS signatures (`x509.SHA256WithRSAPSS`,
  `x509.SHA384WithRSAPSS` and `x509.SHA512WithRSAPSS`) when creating and
  verifying OCSP responses.
* Support for Ed25519 signatures when creating and verifying OCSP responses.
* Support for ML-DSA signatures (ML-DSA-44, ML-DSA-65 and ML-DSA-87, FIPS 204)
  when creating and verifying OCSP responses. This needs Go 1.27 or later. With
  an older Go version the package builds without ML-DSA.
