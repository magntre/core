package serverfiles

import (
	"bytes"
	"crypto/mldsa"
	"crypto/x509"
	"encoding/pem"
	"errors"
	"fmt"
	"io/fs"

	"github.com/magntre/core/internal/files"
)

const (
	anyForOthers     = 0o077
	writableByOthers = 0o022
)

func (l *loader) certificates(place, path string) []*x509.Certificate {
	blocks := l.blocks(place, path, "CERTIFICATE", writableByOthers)
	parsed := make([]*x509.Certificate, 0, len(blocks))
	for _, der := range blocks {
		certificate, err := x509.ParseCertificate(der)
		if err != nil {
			l.refuse(place, errors.New("holds a certificate that cannot be parsed"))
			return nil
		}
		parsed = append(parsed, certificate)
	}
	return parsed
}

func (l *loader) privateKey(place, path string) *mldsa.PrivateKey {
	der := l.block(place, path, "PRIVATE KEY", anyForOthers)
	if der == nil {
		return nil
	}
	parsed, err := x509.ParsePKCS8PrivateKey(der)
	key, ok := parsed.(*mldsa.PrivateKey)
	if err != nil || !ok || key.PublicKey().Parameters() != mldsa.MLDSA87() {
		l.refuse(place, errors.New("is not an ML-DSA-87 private key in PKCS#8 with the seed only"))
		return nil
	}
	return key
}

func (l *loader) publicKey(place, path string) *mldsa.PublicKey {
	der := l.block(place, path, "PUBLIC KEY", writableByOthers)
	if der == nil {
		return nil
	}
	parsed, err := x509.ParsePKIXPublicKey(der)
	key, ok := parsed.(*mldsa.PublicKey)
	if err != nil || !ok || key.Parameters() != mldsa.MLDSA87() {
		l.refuse(place, errors.New("is not an ML-DSA-87 public key"))
		return nil
	}
	return key
}

func (l *loader) block(place, path, kind string, refused fs.FileMode) []byte {
	blocks := l.blocks(place, path, kind, refused)
	if len(blocks) > 1 {
		l.refuse(place, fmt.Errorf("must hold one %s block", kind))
		return nil
	}
	if len(blocks) == 0 {
		return nil
	}
	return blocks[0]
}

func (l *loader) blocks(place, path, kind string, refused fs.FileMode) [][]byte {
	data, err := files.Read(path, refused)
	if err != nil {
		l.refuse(place, unread(err, refused))
		return nil
	}
	var found [][]byte
	wrong := false
	for rest := data; ; {
		block, after := pem.Decode(rest)
		if block == nil {
			break
		}
		wrong = wrong || block.Type != kind || len(block.Headers) > 0
		found = append(found, block.Bytes)
		rest = after
	}
	if wrong || len(found) == 0 || len(found) != bytes.Count(data, []byte("-----BEGIN ")) {
		l.refuse(place, fmt.Errorf("must hold PEM blocks of the type %s, each complete, and no other", kind))
		return nil
	}
	return found
}

func unread(err error, refused fs.FileMode) error {
	switch {
	case errors.Is(err, files.ErrNotRegular):
		return errors.New("is not a regular file")
	case errors.Is(err, files.ErrMode) && refused == anyForOthers:
		return errors.New("has permissions for its group or others")
	case errors.Is(err, files.ErrMode):
		return errors.New("can be written by its group or others")
	}
	if failed, found := errors.AsType[*fs.PathError](err); found {
		return fmt.Errorf("cannot be read: %w", failed.Err)
	}
	return errors.New("cannot be read")
}
