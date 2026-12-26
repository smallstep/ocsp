//go:build go1.27

package ocsp

import (
	"crypto"
	"crypto/ed25519"
	"crypto/fips140"
	"crypto/mldsa"
	"crypto/rand"
	"crypto/x509"
	"encoding/asn1"
	"math/big"
	"testing"
	"time"
)

// The OIDs are written out here, instead of using the constants of the package,
// so that the tests fail if a constant is wrong.
var mldsaTestCases = []struct {
	name               string
	params             mldsa.Parameters
	oid                asn1.ObjectIdentifier
	signatureAlgorithm x509.SignatureAlgorithm
}{
	{"x509.MLDSA44", mldsa.MLDSA44(), asn1.ObjectIdentifier{2, 16, 840, 1, 101, 3, 4, 3, 17}, x509.MLDSA44},
	{"x509.MLDSA65", mldsa.MLDSA65(), asn1.ObjectIdentifier{2, 16, 840, 1, 101, 3, 4, 3, 18}, x509.MLDSA65},
	{"x509.MLDSA87", mldsa.MLDSA87(), asn1.ObjectIdentifier{2, 16, 840, 1, 101, 3, 4, 3, 19}, x509.MLDSA87},
}

// mustMLDSAKey generates an ML-DSA key. It skips the test when the program is
// built with the FIPS 140-3 Go Cryptographic Module v1.0.0 (GOFIPS140=v1.0.0),
// which has no ML-DSA.
func mustMLDSAKey(t *testing.T, params mldsa.Parameters) *mldsa.PrivateKey {
	t.Helper()

	if fips140.Version() == "v1.0.0" {
		t.Skip("ML-DSA unavailable with Go Cryptographic Module v1.0.0")
	}

	key, err := mldsa.GenerateKey(params)
	if err != nil {
		t.Fatal(err)
	}
	return key
}

func TestOCSPResponseMLDSA(t *testing.T) {
	for _, tc := range mldsaTestCases {
		newKey := func(t *testing.T) crypto.Signer {
			t.Helper()
			return mustMLDSAKey(t, tc.params)
		}

		t.Run(tc.params.String()+" key+Zero value", func(t *testing.T) {
			testResponseRoundTrip(t, newKey, 0, tc.signatureAlgorithm)
		})
		t.Run(tc.params.String()+" key+"+tc.name, func(t *testing.T) {
			testResponseRoundTrip(t, newKey, tc.signatureAlgorithm, tc.signatureAlgorithm)
		})
	}
}

// An ML-DSA key can only sign with the signature algorithm of its parameter
// set. CreateResponse must not sign a response that names another one.
func TestOCSPResponseMLDSAParametersMismatch(t *testing.T) {
	key := mustMLDSAKey(t, mldsa.MLDSA65())
	issuer := mustCertificate(t, "Test Issuer", key.Public(), nil, key)

	thisUpdate := time.Now().Truncate(time.Second).UTC()
	template := Response{
		Status:             Good,
		SerialNumber:       big.NewInt(1234),
		ThisUpdate:         thisUpdate,
		NextUpdate:         thisUpdate.Add(time.Hour),
		SignatureAlgorithm: x509.MLDSA44,
	}

	_, err := CreateResponse(issuer, issuer, template, key)
	if err == nil {
		t.Fatal("CreateResponse didn't fail with x509.MLDSA44 and an ML-DSA-65 key")
	}
	if want := "x509: requested SignatureAlgorithm does not match ML-DSA parameters"; err.Error() != want {
		t.Errorf("err: got %q, want %q", err, want)
	}
}

func TestSigningParamsForPublicKeyErrorsMLDSA(t *testing.T) {
	rsaPublicKey := mustResponderPrivateKey(t).Public()

	ed25519PublicKey, _, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}

	mldsa44PublicKey := mustMLDSAKey(t, mldsa.MLDSA44()).Public()
	mldsa65PublicKey := mustMLDSAKey(t, mldsa.MLDSA65()).Public()
	mldsa87PublicKey := mustMLDSAKey(t, mldsa.MLDSA87()).Public()

	const (
		keyTypeMismatch    = "x509: requested SignatureAlgorithm does not match private key type"
		parametersMismatch = "x509: requested SignatureAlgorithm does not match ML-DSA parameters"
	)

	testSigningParamsForPublicKeyErrors(t, []signingParamsErrorTest{
		{"ML-DSA-44 key+x509.MLDSA65", mldsa44PublicKey, x509.MLDSA65, parametersMismatch},
		{"ML-DSA-44 key+x509.MLDSA87", mldsa44PublicKey, x509.MLDSA87, parametersMismatch},
		{"ML-DSA-65 key+x509.MLDSA44", mldsa65PublicKey, x509.MLDSA44, parametersMismatch},
		{"ML-DSA-65 key+x509.MLDSA87", mldsa65PublicKey, x509.MLDSA87, parametersMismatch},
		{"ML-DSA-87 key+x509.MLDSA44", mldsa87PublicKey, x509.MLDSA44, parametersMismatch},
		{"ML-DSA-87 key+x509.MLDSA65", mldsa87PublicKey, x509.MLDSA65, parametersMismatch},
		{"ML-DSA-65 key+x509.MD2WithRSA", mldsa65PublicKey, x509.MD2WithRSA, keyTypeMismatch},
		{"ML-DSA-65 key+x509.SHA256WithRSA", mldsa65PublicKey, x509.SHA256WithRSA, keyTypeMismatch},
		{"ML-DSA-65 key+x509.ECDSAWithSHA256", mldsa65PublicKey, x509.ECDSAWithSHA256, keyTypeMismatch},
		{"ML-DSA-65 key+x509.PureEd25519", mldsa65PublicKey, x509.PureEd25519, keyTypeMismatch},
		{"ML-DSA-65 key+unknown algorithm", mldsa65PublicKey, x509.SignatureAlgorithm(-1), "x509: unknown SignatureAlgorithm"},
		{"RSA key+x509.MLDSA65", rsaPublicKey, x509.MLDSA65, keyTypeMismatch},
		{"Ed25519 key+x509.MLDSA65", ed25519PublicKey, x509.MLDSA65, keyTypeMismatch},
		{"unsupported key", struct{}{}, 0, "x509: only RSA, ECDSA, Ed25519 and ML-DSA keys supported"},
	})
}

func TestGetSignatureAlgorithmFromAIMLDSA(t *testing.T) {
	for _, tc := range mldsaTestCases {
		t.Run(tc.name, func(t *testing.T) {
			testSignatureAlgorithmFromAI(t, tc.oid, tc.signatureAlgorithm)
		})
	}
}
