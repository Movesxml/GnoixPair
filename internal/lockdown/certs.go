package lockdown

import (
	"crypto/rand"
	"crypto/rsa"
	"crypto/sha1"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/pem"
	"errors"
	"fmt"
	"math/big"
	"time"
)

// CertBundle holds PEM-encoded Classic Lockdown pairing certificates and private keys.
type CertBundle struct {
	RootCertPEM   []byte
	RootKeyPEM    []byte
	HostCertPEM   []byte
	HostKeyPEM    []byte
	DeviceCertPEM []byte
}

func parseDevicePublicKey(pemBytes []byte) (*rsa.PublicKey, error) {
	block, _ := pem.Decode(pemBytes)
	if block == nil {
		return nil, errors.New("无法解码 DevicePublicKey PEM")
	}
	if key, err := x509.ParsePKCS1PublicKey(block.Bytes); err == nil {
		return key, nil
	}
	pub, err := x509.ParsePKIXPublicKey(block.Bytes)
	if err != nil {
		return nil, fmt.Errorf("解析 DevicePublicKey 失败：%w", err)
	}
	rsaPub, ok := pub.(*rsa.PublicKey)
	if !ok {
		return nil, fmt.Errorf("不支持的 DevicePublicKey 类型：%T", pub)
	}
	return rsaPub, nil
}

func subjectKeyID(pub *rsa.PublicKey) []byte {
	der := x509.MarshalPKCS1PublicKey(pub)
	sum := sha1.Sum(der)
	return sum[:]
}

func encodeCertPEM(der []byte) []byte {
	return pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der})
}

func encodeRSAPrivateKeyPEM(key *rsa.PrivateKey) []byte {
	return pem.EncodeToMemory(&pem.Block{
		Type:  "RSA PRIVATE KEY",
		Bytes: x509.MarshalPKCS1PrivateKey(key),
	})
}

// GeneratePairCertificates creates a fresh Root CA, Host certificate, and Device certificate
// signed by the Root CA, matching Apple's Classic Lockdown pairing requirements.
func GeneratePairCertificates(devicePublicKeyPEM []byte) (*CertBundle, error) {
	devicePub, err := parseDevicePublicKey(devicePublicKeyPEM)
	if err != nil {
		return nil, err
	}

	rootKey, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		return nil, fmt.Errorf("生成 Root 私钥失败：%w", err)
	}
	hostKey, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		return nil, fmt.Errorf("生成 Host 私钥失败：%w", err)
	}

	now := time.Now().UTC()
	notBefore := now.Add(-24 * time.Hour)
	notAfter := now.AddDate(10, 0, 0)

	rootSKI := subjectKeyID(&rootKey.PublicKey)
	rootTemplate := &x509.Certificate{
		SerialNumber:          big.NewInt(1),
		Subject:               pkix.Name{CommonName: "GnoixPair Root CA"},
		NotBefore:             notBefore,
		NotAfter:              notAfter,
		SignatureAlgorithm:    x509.SHA256WithRSA,
		KeyUsage:              x509.KeyUsageCertSign | x509.KeyUsageCRLSign | x509.KeyUsageDigitalSignature,
		BasicConstraintsValid: true,
		IsCA:                  true,
		SubjectKeyId:          rootSKI,
	}
	rootDER, err := x509.CreateCertificate(rand.Reader, rootTemplate, rootTemplate, &rootKey.PublicKey, rootKey)
	if err != nil {
		return nil, fmt.Errorf("签发 Root 证书失败：%w", err)
	}
	rootCert, err := x509.ParseCertificate(rootDER)
	if err != nil {
		return nil, err
	}

	hostTemplate := &x509.Certificate{
		SerialNumber:          big.NewInt(2),
		Subject:               pkix.Name{CommonName: "GnoixPair Host"},
		NotBefore:             notBefore,
		NotAfter:              notAfter,
		SignatureAlgorithm:    x509.SHA256WithRSA,
		KeyUsage:              x509.KeyUsageDigitalSignature | x509.KeyUsageKeyEncipherment,
		ExtKeyUsage:           []x509.ExtKeyUsage{x509.ExtKeyUsageClientAuth, x509.ExtKeyUsageServerAuth},
		BasicConstraintsValid: true,
		IsCA:                  false,
		SubjectKeyId:          subjectKeyID(&hostKey.PublicKey),
		AuthorityKeyId:        rootSKI,
	}
	hostDER, err := x509.CreateCertificate(rand.Reader, hostTemplate, rootCert, &hostKey.PublicKey, rootKey)
	if err != nil {
		return nil, fmt.Errorf("签发 Host 证书失败：%w", err)
	}

	deviceTemplate := &x509.Certificate{
		SerialNumber:          big.NewInt(3),
		Subject:               pkix.Name{CommonName: "iOS Device"},
		NotBefore:             notBefore,
		NotAfter:              notAfter,
		SignatureAlgorithm:    x509.SHA256WithRSA,
		KeyUsage:              x509.KeyUsageDigitalSignature | x509.KeyUsageKeyEncipherment,
		ExtKeyUsage:           []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth, x509.ExtKeyUsageClientAuth},
		BasicConstraintsValid: true,
		IsCA:                  false,
		SubjectKeyId:          subjectKeyID(devicePub),
		AuthorityKeyId:        rootSKI,
	}
	deviceDER, err := x509.CreateCertificate(rand.Reader, deviceTemplate, rootCert, devicePub, rootKey)
	if err != nil {
		return nil, fmt.Errorf("签发 Device 证书失败：%w", err)
	}

	return &CertBundle{
		RootCertPEM:   encodeCertPEM(rootDER),
		RootKeyPEM:    encodeRSAPrivateKeyPEM(rootKey),
		HostCertPEM:   encodeCertPEM(hostDER),
		HostKeyPEM:    encodeRSAPrivateKeyPEM(hostKey),
		DeviceCertPEM: encodeCertPEM(deviceDER),
	}, nil
}
