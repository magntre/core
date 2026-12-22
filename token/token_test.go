package token

import (
	"bytes"
	jsonv1 "encoding/json"
	"encoding/json/v2"
	"fmt"
	"log/slog"
	"strings"
	"testing"
)

type holder struct {
	token Token
}

func renderings(value any) []string {
	var rendered []string
	for _, verb := range []string{"%v", "%+v", "%#v", "%s", "%q", "%x", "%X", "%d", "%p", "%T"} {
		rendered = append(rendered, fmt.Sprintf(verb, value))
	}
	var text, structured bytes.Buffer
	slog.New(slog.NewTextHandler(&text, nil)).Info("message", "value", value)
	slog.New(slog.NewJSONHandler(&structured, nil)).Info("message", "value", value)
	first, firstErr := json.Marshal(value)
	second, secondErr := jsonv1.Marshal(value)
	return append(rendered, text.String(), structured.String(),
		string(first), fmt.Sprint(firstErr), string(second), fmt.Sprint(secondErr))
}

func assertHidden(t *testing.T, value any, secrets ...string) {
	t.Helper()
	for _, rendered := range renderings(value) {
		for _, secret := range secrets {
			if strings.Contains(rendered, secret) {
				t.Errorf("%T shows a secret: %.80s", value, rendered)
				return
			}
		}
	}
}

func TestTokenIsRedacted(t *testing.T) {
	token, _, err := newSigner(t, testKey()).Sign(signingClaims())
	if err != nil {
		t.Fatal(err)
	}
	var secrets []string
	for _, part := range strings.Split(token.Reveal(), ".") {
		secrets = append(secrets, part, fmt.Sprintf("%x", part), fmt.Sprintf("%X", part))
	}
	for _, value := range []any{token, &token, holder{token}, &holder{token}, []Token{token}} {
		assertHidden(t, value, secrets...)
	}
	if got := token.String(); got != "[redacted]" {
		t.Errorf("got %q", got)
	}
}

func TestEmptyTokenRevealsNothing(t *testing.T) {
	if got := (Token{}).Reveal(); got != "" {
		t.Errorf("got %q", got)
	}
}

func TestSignerDoesNotShowTheSeed(t *testing.T) {
	key := testKey()
	signer := newSigner(t, key)
	seed := key.Bytes()
	decimal := strings.Trim(fmt.Sprint(seed[:8]), "[]")
	hexadecimal := strings.Trim(fmt.Sprintf("%#v", seed[:8]), "[]byte{}")
	type service struct {
		signer *Signer
		value  Signer
	}
	for _, value := range []any{signer, *signer, service{signer, *signer}, &service{signer, *signer}} {
		assertHidden(t, value, decimal, hexadecimal, fmt.Sprintf("%x", seed))
	}
}
