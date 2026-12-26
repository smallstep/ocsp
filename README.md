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

## ML-DSA and FIPS 140-3

ML-DSA is not available in a program built with the FIPS 140-3 Go Cryptographic
Module v1.0.0. That is the module `GOFIPS140=v1.0.0` selects, and in Go 1.27
`GOFIPS140=certified` selects it too. It has no ML-DSA, so in such a program:

* No ML-DSA key can be created or loaded, so there is none to give
  `CreateResponse`. `mldsa.GenerateKey`, `mldsa.NewPrivateKey`,
  `mldsa.NewPublicKey`, `x509.ParsePKCS8PrivateKey` and
  `x509.ParsePKIXPublicKey` return an error, and an ML-DSA certificate parses
  with an unknown public key algorithm.
* `ParseResponse` fails on an ML-DSA signature if the response embeds the
  certificate of the responder, with or without an issuer. The error is
  `bad signature on embedded certificate: x509: cannot verify signature: algorithm unimplemented`.
* If the response has no embedded certificate, `ParseResponse` with an issuer
  fails with
  `bad OCSP signature: x509: cannot verify signature: algorithm unimplemented`.
  Without an issuer it still parses the response and reports its signature
  algorithm.

ML-DSA works without a frozen module and with module v1.26.0.
