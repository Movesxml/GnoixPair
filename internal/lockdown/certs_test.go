package lockdown

import (
	"crypto/rand"
	"crypto/rsa"
	"crypto/x509"
	"encoding/pem"
	"testing"
)

func TestGeneratePairCertificates(t *testing.T) {
	devKey, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		t.Fatalf("generate mock device key failed: %v", err)
	}
	devPubDER, err := x509.MarshalPKIXPublicKey(&devKey.PublicKey)
	if err != nil {
		t.Fatalf("marshal device pubkey failed: %v", err)
	}
	devPubPEM := pem.EncodeToMemory(&pem.Block{Type: "PUBLIC KEY", Bytes: devPubDER})

	bundle, err := GeneratePairCertificates(devPubPEM)
	if err != nil {
		t.Fatalf("GeneratePairCertificates failed: %v", err)
	}

	parseCert := func(data []byte, name string) *x509.Certificate {
		block, _ := pem.Decode(data)
		if block == nil || block.Type != "CERTIFICATE" {
			t.Fatalf("%s PEM decode failed", name)
		}
		c, err := x509.ParseCertificate(block.Bytes)
		if err != nil {
			t.Fatalf("%s parse cert failed: %v", name, err)
		}
		return c
	}

	rootCert := parseCert(bundle.RootCertPEM, "Root")
	hostCert := parseCert(bundle.HostCertPEM, "Host")
	deviceCert := parseCert(bundle.DeviceCertPEM, "Device")

	if !rootCert.IsCA {
		t.Fatalf("Root cert must be CA")
	}
	if hostCert.IsCA || deviceCert.IsCA {
		t.Fatalf("Host and Device certs must not be CA")
	}

	roots := x509.NewCertPool()
	roots.AddCert(rootCert)
	if _, err := hostCert.Verify(x509.VerifyOptions{
		Roots:     roots,
		KeyUsages: []x509.ExtKeyUsage{x509.ExtKeyUsageClientAuth},
	}); err != nil {
		t.Fatalf("Host cert failed verification against Root CA: %v", err)
	}
	if _, err := deviceCert.Verify(x509.VerifyOptions{
		Roots:     roots,
		KeyUsages: []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
	}); err != nil {
		t.Fatalf("Device cert failed verification against Root CA: %v", err)
	}

	for name, keyPEM := range map[string][]byte{
		"RootKey": bundle.RootKeyPEM,
		"HostKey": bundle.HostKeyPEM,
	} {
		block, _ := pem.Decode(keyPEM)
		if block == nil || block.Type != "RSA PRIVATE KEY" {
			t.Fatalf("%s invalid PEM", name)
		}
		if _, err := x509.ParsePKCS1PrivateKey(block.Bytes); err != nil {
			t.Fatalf("%s PKCS#1 parse failed: %v", name, err)
		}
	}
}
