//go:build go1.27

package ocsp

import (
	"crypto"
	"crypto/mldsa"
	"crypto/x509"
	"encoding/asn1"
	"errors"
	"fmt"
)

// mldsaSignatureAlgorithmDetails are the ML-DSA signature algorithms, available
// only on Go 1.27 and later. They are appended to
// baseSignatureAlgorithmDetails.
var mldsaSignatureAlgorithmDetails = []signatureAlgorithmDetail{
	{x509.MLDSA44, oidSignatureMLDSA44, emptyRawValue, x509.MLDSA, crypto.Hash(0) /* no pre-hashing */, false},
	{x509.MLDSA65, oidSignatureMLDSA65, emptyRawValue, x509.MLDSA, crypto.Hash(0) /* no pre-hashing */, false},
	{x509.MLDSA87, oidSignatureMLDSA87, emptyRawValue, x509.MLDSA, crypto.Hash(0) /* no pre-hashing */, false},
}

// signingParamsForMLDSAPublicKey returns the public key algorithm and the OID
// of the signature algorithm for an ML-DSA public key. signingParamsForPublicKey
// calls it for the keys that are not RSA, ECDSA or Ed25519 keys, and it fails
// if pub is not an ML-DSA key either.
func signingParamsForMLDSAPublicKey(pub interface{}) (x509.PublicKeyAlgorithm, asn1.ObjectIdentifier, error) {
	key, ok := pub.(*mldsa.PublicKey)
	if !ok {
		return 0, nil, errors.New("x509: only RSA, ECDSA, Ed25519 and ML-DSA keys supported")
	}

	switch key.Parameters() {
	case mldsa.MLDSA44():
		return x509.MLDSA, oidSignatureMLDSA44, nil
	case mldsa.MLDSA65():
		return x509.MLDSA, oidSignatureMLDSA65, nil
	case mldsa.MLDSA87():
		return x509.MLDSA, oidSignatureMLDSA87, nil
	default:
		return 0, nil, fmt.Errorf("x509: unsupported ML-DSA parameters: %s", key.Parameters())
	}
}
