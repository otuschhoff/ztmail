package mail

import (
	"bytes"
	"crypto"
	"crypto/tls"
	"crypto/x509"
	"encoding/pem"
	"errors"
	"fmt"
	"io"
	"os"
	"reflect"
	"runtime"
	"slices"
	"time"
)

// PrepareAuthentication validates authentication/trust settings and copies
// mutable certificate metadata and trust input. The signing key stays borrowed
// and must remain immutable and concurrency-safe; validity is checked per operation.
func PrepareAuthentication(c Config) (Config, error) {
	if c.Auth == "" {
		c.Auth = AuthGSSAPI
	}
	switch c.Auth {
	case AuthGSSAPI:
		if c.ClientCertificate != nil {
			return Config{}, errors.New("GSSAPI cannot be combined with a TLS client certificate")
		}
	case AuthMTLS, AuthMTLSExternal:
		if c.ClientCertificate == nil {
			return Config{}, errors.New("mTLS requires a client certificate and private key")
		}
	default:
		return Config{}, errors.New("authentication method must be gssapi, mtls, or mtls-external")
	}
	var err error
	c.ServerTrust, c.preparedTrust, err = prepareServerTrust(c.ServerTrust, c.preparedTrust)
	if err != nil {
		return Config{}, err
	}
	if c.TLSMode == tlsOff && (c.Auth != AuthGSSAPI || c.ServerTrust.Mode != RootsSystem ||
		len(c.ServerTrust.Allow)+len(c.ServerTrust.Deny) > 0 || c.ServerTrust.ExpiredServerCertificateGrace > 0 ||
		c.ServerTrust.InsecureAllowUnverifiableIssuer) {
		return Config{}, errors.New("TLS authentication/trust options cannot be used with TLS off")
	}
	if c.ClientCertificate != nil {
		c.ClientCertificate, err = cloneClientCertificate(c.ClientCertificate)
		if err != nil {
			return Config{}, err
		}
	}
	return c, nil
}

func cloneClientCertificate(input *tls.Certificate) (*tls.Certificate, error) {
	if len(input.Certificate) == 0 || input.PrivateKey == nil {
		return nil, errors.New("client certificate requires a chain and private key")
	}
	signer, ok := input.PrivateKey.(crypto.Signer)
	if !ok {
		return nil, errors.New("client private key must support signing")
	}
	// Custom signers can have any nil-able underlying type, not only pointers.
	value := reflect.ValueOf(signer)
	switch value.Kind() {
	case reflect.Chan, reflect.Func, reflect.Interface, reflect.Map, reflect.Pointer, reflect.Slice:
		if value.IsNil() {
			return nil, errors.New("client private key must not be nil")
		}
	case reflect.Invalid, reflect.Bool, reflect.Int, reflect.Int8, reflect.Int16, reflect.Int32, reflect.Int64,
		reflect.Uint, reflect.Uint8, reflect.Uint16, reflect.Uint32, reflect.Uint64, reflect.Uintptr,
		reflect.Float32, reflect.Float64, reflect.Complex64, reflect.Complex128, reflect.Array,
		reflect.String, reflect.Struct, reflect.UnsafePointer:
		// Other kinds cannot contain a typed nil signer.
	}
	result := *input
	result.Certificate = make([][]byte, len(input.Certificate))
	for i, der := range input.Certificate {
		result.Certificate[i] = bytes.Clone(der)
		cert, err := x509.ParseCertificate(result.Certificate[i])
		if err != nil {
			return nil, fmt.Errorf("client certificate %d: %w", i+1, err)
		}
		if i == 0 {
			result.Leaf = cert
		}
	}
	public, err := x509.MarshalPKIXPublicKey(signer.Public())
	if err != nil {
		return nil, fmt.Errorf("client signing key: %w", err)
	}
	leafPublic, err := x509.MarshalPKIXPublicKey(result.Leaf.PublicKey)
	if err != nil {
		return nil, err //nolint:wrapcheck // Preserve the leaf public-key marshaler's existing error contract.
	}
	if !bytes.Equal(public, leafPublic) {
		return nil, errors.New("client certificate does not match private key")
	}
	result.OCSPStaple = bytes.Clone(input.OCSPStaple)
	result.SupportedSignatureAlgorithms = slices.Clone(input.SupportedSignatureAlgorithms)
	result.SignedCertificateTimestamps = make([][]byte, len(input.SignedCertificateTimestamps))
	for i, value := range input.SignedCertificateTimestamps {
		result.SignedCertificateTimestamps[i] = bytes.Clone(value)
	}
	return &result, nil
}

func validateClientCertificate(cert *tls.Certificate, now time.Time) error {
	if now.Before(cert.Leaf.NotBefore) || now.After(cert.Leaf.NotAfter) {
		return errors.New("client certificate is expired or not yet valid")
	}
	if len(cert.Leaf.ExtKeyUsage) > 0 && !slices.Contains(cert.Leaf.ExtKeyUsage, x509.ExtKeyUsageAny) &&
		!slices.Contains(cert.Leaf.ExtKeyUsage, x509.ExtKeyUsageClientAuth) {
		return errors.New("client certificate EKU excludes TLS client authentication")
	}
	if cert.Leaf.KeyUsage != 0 && cert.Leaf.KeyUsage&x509.KeyUsageDigitalSignature == 0 {
		return errors.New("client certificate key usage excludes TLS signatures")
	}
	return nil
}

const (
	maxClientCredentialBytes = 1 << 20 // 1 MiB cap for client cert/key PEM files
	maxServerCABundleBytes   = 8 << 20 // 8 MiB cap for server CA PEM bundles
)

func readBoundedReader(r io.Reader, limit int64, label string) ([]byte, error) {
	data, err := io.ReadAll(io.LimitReader(r, limit+1))
	if err != nil {
		return nil, err //nolint:wrapcheck // Callers wrap with file/credential context.
	}
	if int64(len(data)) > limit {
		clear(data)
		return nil, fmt.Errorf("%s exceeds %d-byte limit", label, limit)
	}
	return data, nil
}

func readBoundedFile(path string, limit int64, label string) ([]byte, error) {
	file, err := os.Open(path) //nolint:gosec // Caller-selected certificate or CA bundle path.
	if err != nil {
		return nil, err //nolint:wrapcheck // Callers wrap with file/credential context.
	}
	data, readErr := readBoundedReader(file, limit, label)
	if combinedErr := errors.Join(readErr, file.Close()); combinedErr != nil {
		clear(data)
		return nil, combinedErr
	}
	return data, nil
}

// LoadClientCertificate reads a PEM certificate chain and matching signing key.
// The key must be a regular file, with no group/world access on non-Windows systems.
func LoadClientCertificate(certPath, keyPath string) (*tls.Certificate, error) {
	certPEM, err := readBoundedFile(certPath, maxClientCredentialBytes, "client certificate")
	if err != nil {
		return nil, fmt.Errorf("read client certificate: %w", err)
	}
	keyFile, err := openClientKey(keyPath)
	if err != nil {
		return nil, fmt.Errorf("open client private key: %w", err)
	}
	stat, statErr := keyFile.Stat()
	var keyPEM []byte
	if statErr == nil {
		if !stat.Mode().IsRegular() || (runtime.GOOS != "windows" && stat.Mode().Perm()&0o077 != 0) {
			statErr = errors.New("client private key must be a regular owner-private file (no group/world access)")
		} else {
			keyPEM, statErr = readBoundedReader(keyFile, maxClientCredentialBytes, "client private key")
		}
	}
	if readErr := errors.Join(statErr, keyFile.Close()); readErr != nil {
		clear(keyPEM)
		return nil, fmt.Errorf("read client private key: %w", readErr)
	}
	defer clear(keyPEM)
	cert, err := tls.X509KeyPair(certPEM, keyPEM)
	if err != nil {
		return nil, fmt.Errorf("parse client certificate/private key: %w", err)
	}
	return cloneClientCertificate(&cert)
}

// LoadServerCAs returns owned DER bytes from a nonempty certificate-only PEM
// bundle, rejecting malformed entries and extraneous non-certificate content.
// Signing-CA suitability is checked later when preparing trust.
func LoadServerCAs(path string) ([][]byte, error) {
	data, err := readBoundedFile(path, maxServerCABundleBytes, "SMTP CA bundle")
	if err != nil {
		return nil, fmt.Errorf("read SMTP CA bundle: %w", err)
	}
	var result [][]byte
	for len(bytes.TrimSpace(data)) > 0 {
		data = bytes.TrimSpace(data)
		der, rest, decodeErr := decodeServerCA(data)
		if decodeErr != nil {
			return nil, decodeErr
		}
		result = append(result, bytes.Clone(der))
		data = rest
	}
	if len(result) == 0 {
		return nil, errors.New("SMTP CA bundle contains no certificates")
	}
	return result, nil
}

func decodeServerCA(data []byte) ([]byte, []byte, error) {
	const (
		pemCertBegin   = "-----BEGIN CERTIFICATE-----"
		pemCertEnd     = "-----END CERTIFICATE-----"
		pemBeginPrefix = "-----BEGIN"
		pemEndPrefix   = "-----END"
	)
	if !bytes.HasPrefix(data, []byte(pemCertBegin)) {
		return nil, nil, errors.New("SMTP CA bundle contains non-certificate or malformed PEM")
	}
	// pem.Decode skips malformed blocks, so give it exactly one framed entry.
	endIndex := bytes.Index(data[len(pemCertBegin):], []byte(pemCertEnd))
	if endIndex < 0 {
		return nil, nil, errors.New("SMTP CA bundle contains invalid certificate PEM")
	}
	endIndex += len(pemCertBegin)
	body := data[len(pemCertBegin):endIndex]
	if bytes.Contains(body, []byte(pemBeginPrefix)) || bytes.Contains(body, []byte(pemEndPrefix)) {
		return nil, nil, errors.New("SMTP CA bundle contains invalid certificate PEM")
	}
	blockEnd := endIndex + len(pemCertEnd)
	endRest := data[blockEnd:]
	var rest []byte
	if newline := bytes.IndexByte(endRest, '\n'); newline >= 0 {
		endRest, rest = endRest[:newline], endRest[newline+1:]
	}
	if len(bytes.TrimSpace(endRest)) != 0 {
		return nil, nil, errors.New("SMTP CA bundle contains invalid certificate PEM")
	}
	block, blockRest := pem.Decode(data[:blockEnd])
	if block == nil || block.Type != "CERTIFICATE" || len(block.Headers) != 0 ||
		len(bytes.TrimSpace(blockRest)) != 0 {
		return nil, nil, errors.New("SMTP CA bundle contains invalid certificate PEM")
	}
	if _, err := x509.ParseCertificate(block.Bytes); err != nil {
		return nil, nil, fmt.Errorf("SMTP CA certificate: %w", err)
	}
	return block.Bytes, rest, nil
}
