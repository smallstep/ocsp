//go:build !go1.27

package ocsp

import (
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/asn1"
	"testing"
)

func TestSigningParamsForPublicKeyErrorsStub(t *testing.T) {
	testSigningParamsForPublicKeyErrors(t, []signingParamsErrorTest{
		{"unsupported key", struct{}{}, 0, "x509: only RSA, ECDSA and Ed25519 keys supported"},
	})
}

// The ML-DSA signature algorithms are unknown on Go toolchains older than 1.27.
func TestGetSignatureAlgorithmFromAIMLDSAStub(t *testing.T) {
	for _, oid := range []asn1.ObjectIdentifier{oidSignatureMLDSA44, oidSignatureMLDSA65, oidSignatureMLDSA87} {
		ai := pkix.AlgorithmIdentifier{Algorithm: oid}
		if got := getSignatureAlgorithmFromAI(ai); got != x509.UnknownSignatureAlgorithm {
			t.Errorf("getSignatureAlgorithmFromAI with %v: got %v, want %v", oid, got, x509.UnknownSignatureAlgorithm)
		}
	}
}
