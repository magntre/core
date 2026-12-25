package serverfiles

import (
	"crypto/mldsa"
	"crypto/tls"
	"crypto/x509"
	"errors"
	"fmt"
	"slices"
	"time"

	"github.com/magntre/core/internal/certs"
	"github.com/magntre/core/internal/policy"
	"github.com/magntre/core/tlsprofile"
	"github.com/magntre/core/token"
)

type Expiry struct {
	Place string
	At    time.Time
}

type Loaded struct {
	TLS      *tls.Config
	Signer   *token.Signer
	KeySet   []byte
	KeyIDs   []string
	Expiries []Expiry
}

type loader struct {
	now      time.Time
	problems []error
	expiries []Expiry
}

func Load(server policy.Server, now time.Time) (*Loaded, error) {
	l := &loader{now: now}
	chain := l.certificates("server.certificate", server.Certificate)
	key := l.privateKey("server.key", server.Key)
	callers := l.certificates("server.callerCAs", server.CallerCAs)
	signingKey := l.privateKey("server.signingKey", server.SigningKey)
	l.serverChain(chain, key)
	pool := l.callerPool(callers)
	published := l.publishedKeys(server.PublishedKeys, signingKey, chain, callers)
	if len(l.problems) == 0 {
		l.apart(chain, pool)
	}
	if err := errors.Join(l.problems...); err != nil {
		return nil, err
	}
	return l.assemble(chain, key, pool, signingKey, published)
}

func (l *loader) assemble(chain []*x509.Certificate, key *mldsa.PrivateKey, pool *x509.CertPool, signingKey *mldsa.PrivateKey, published []*mldsa.PublicKey) (*Loaded, error) {
	encoded := make([][]byte, len(chain))
	for i, certificate := range chain {
		encoded[i] = certificate.Raw
	}
	config, err := tlsprofile.Server(tls.Certificate{Certificate: encoded, PrivateKey: key, Leaf: chain[0]}, pool)
	if err != nil {
		return nil, err
	}
	signer, err := token.NewSigner(signingKey)
	if err != nil {
		return nil, err
	}
	keySet, err := token.EncodeKeySet(published...)
	if err != nil {
		return nil, err
	}
	ids := make([]string, len(published))
	for i, public := range published {
		ids[i] = token.KeyID(public)
	}
	return &Loaded{TLS: config, Signer: signer, KeySet: keySet, KeyIDs: ids, Expiries: l.expiries}, nil
}

func (l *loader) refuse(place string, problem error) {
	l.problems = append(l.problems, fmt.Errorf("%s: %w", place, problem))
}

func (l *loader) serverChain(chain []*x509.Certificate, key *mldsa.PrivateKey) {
	if len(chain) == 0 {
		return
	}
	if err := certs.CheckServerChain(chain); err != nil {
		l.refuse("server.certificate", err)
	}
	for i, certificate := range chain {
		place := fmt.Sprintf("server.certificate[%d]", i)
		switch {
		case l.now.Before(certificate.NotBefore):
			l.refuse(place, fmt.Errorf("is not valid before %s", date(certificate.NotBefore)))
		case l.now.After(certificate.NotAfter):
			l.refuse(place, fmt.Errorf("expired at %s", date(certificate.NotAfter)))
		}
		l.expiries = append(l.expiries, Expiry{place, certificate.NotAfter})
	}
	if key != nil && !key.PublicKey().Equal(chain[0].PublicKey) {
		l.refuse("server.key", errors.New("is not the key of the server certificate"))
	}
}

func (l *loader) callerPool(authorities []*x509.Certificate) *x509.CertPool {
	pool := x509.NewCertPool()
	for i, authority := range authorities {
		place := fmt.Sprintf("server.callerCAs[%d]", i)
		if err := certs.CheckChain([]*x509.Certificate{authority}); err != nil {
			l.refuse(place, err)
		}
		if !authority.IsCA {
			l.refuse(place, errors.New("is not a CA certificate"))
		}
		l.expiries = append(l.expiries, Expiry{place, authority.NotAfter})
		pool.AddCert(authority)
	}
	return pool
}

func (l *loader) apart(chain []*x509.Certificate, callers *x509.CertPool) {
	intermediates := x509.NewCertPool()
	for _, certificate := range chain[1:] {
		intermediates.AddCert(certificate)
	}
	_, err := chain[0].Verify(x509.VerifyOptions{
		Roots:         callers,
		Intermediates: intermediates,
		CurrentTime:   l.now,
		KeyUsages:     []x509.ExtKeyUsage{x509.ExtKeyUsageAny},
	})
	if err == nil {
		l.refuse("server.certificate", errors.New("chains to a CA of caller certificates"))
	}
}

func (l *loader) publishedKeys(paths []string, signingKey *mldsa.PrivateKey, chain, callers []*x509.Certificate) []*mldsa.PublicKey {
	var published []*mldsa.PublicKey
	if signingKey != nil {
		l.ofNoCertificate("server.signingKey", signingKey.PublicKey(), "server.certificate", chain)
		l.ofNoCertificate("server.signingKey", signingKey.PublicKey(), "server.callerCAs", callers)
		published = append(published, signingKey.PublicKey())
	}
	for i, path := range paths {
		place := fmt.Sprintf("server.publishedKeys[%d]", i)
		public := l.publicKey(place, path)
		if public == nil {
			continue
		}
		if slices.ContainsFunc(published, func(other *mldsa.PublicKey) bool { return other.Equal(public) }) {
			l.refuse(place, errors.New("this key is published already"))
		}
		l.ofNoCertificate(place, public, "server.certificate", chain)
		l.ofNoCertificate(place, public, "server.callerCAs", callers)
		published = append(published, public)
	}
	return published
}

func (l *loader) ofNoCertificate(place string, public *mldsa.PublicKey, member string, certificates []*x509.Certificate) {
	for i, certificate := range certificates {
		if public.Equal(certificate.PublicKey) {
			l.refuse(place, fmt.Errorf("is also the key of %s[%d]", member, i))
		}
	}
}

func date(at time.Time) string {
	return at.UTC().Format(time.RFC3339)
}

func Certificate(server policy.Server) (*x509.Certificate, error) {
	l := &loader{}
	chain := l.certificates("server.certificate", server.Certificate)
	if err := errors.Join(l.problems...); err != nil {
		return nil, err
	}
	return chain[0], nil
}
