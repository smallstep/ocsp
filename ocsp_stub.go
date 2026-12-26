//go:build !go1.27

package ocsp

import (
	"crypto/x509"
	"encoding/asn1"
	"errors"
)

// mldsaSignatureAlgorithmDetails is empty on Go toolchains older than 1.27,
// where the standard library does not define the ML-DSA signature algorithms.
// The signature of an OCSP response signed with ML-DSA cannot be verified, so
// ParseResponse fails if it is called with an issuer or if the response has an
// embedded certificate. Otherwise the response parses with an unknown signature
// algorithm.
var mldsaSignatureAlgorithmDetails []signatureAlgorithmDetail

// signingParamsForMLDSAPublicKey always fails on Go toolchains older than 1.27,
// where the standard library does not define the ML-DSA keys.
// signingParamsForPublicKey calls it for the keys that are not RSA, ECDSA or
// Ed25519 keys.
func signingParamsForMLDSAPublicKey(interface{}) (x509.PublicKeyAlgorithm, asn1.ObjectIdentifier, error) {
	return 0, nil, errors.New("x509: only RSA, ECDSA and Ed25519 keys supported")
}
