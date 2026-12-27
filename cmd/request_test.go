package main

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/sha256"
	"errors"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"flux/internal/approve"
)

func TestRequestFailureDistinguishesDenialFromTransport(t *testing.T) {
	for err, want := range map[error]int{
		errWake:                               70,
		&approve.RemoteError{Code: "offline"}: 70,
		approve.ErrDenied:                     71,
		approve.ErrTimeout:                    72,
		approve.ErrBadSignature:               1,
		errors.New("offline"):                 1,
	} {
		if got := requestFailure(err); got != want {
			t.Fatalf("%v: got %d, want %d", err, got, want)
		}
	}
}

func TestRequestRejectsAmbiguousInput(t *testing.T) {
	const valid = `{"service":"deploy","source":"production"}`
	for _, input := range []string{
		valid + `{}`, valid + strings.Repeat(" ", 4096),
		`{"service":"a","service":"b","source":"c"}`,
		`{"service":"a","service":"b"}`,
		`{"Service":"a","source":"b"}`,
		`{"service":"a","source":"b","user":"other"}`,
		`{"service":"a","source":null}`,
		`{"service":"a","source":"b\n"}`,
		`{"service":"` + strings.Repeat("x", 257) + `","source":"b"}`,
	} {
		if _, _, err := requestFields(strings.NewReader(input)); err == nil {
			t.Errorf("accepted %q", input)
		}
	}
}

func TestRequestSignatureBindsFields(t *testing.T) {
	service, source, err := requestFields(strings.NewReader(`{"source":"production","service":"deploy"}`))
	if err != nil || service != "deploy" || source != "production" {
		t.Fatal(service, source, err)
	}
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	now := time.Now()
	r := approve.Request{User: "alice", Host: "desktop", Time: now.Unix(), Nonce: strings.Repeat("a", 64), Service: service, RHost: source}
	msg, err := r.Message()
	if err != nil {
		t.Fatal(err)
	}
	digest := sha256.Sum256(msg)
	sig, err := ecdsa.SignASN1(rand.Reader, key, digest[:])
	if err != nil {
		t.Fatal(err)
	}
	if err := approve.Verify(r, sig, &key.PublicKey, now, approvalLimit); err != nil {
		t.Fatal(err)
	}
	for _, change := range []func(*approve.Request){
		func(q *approve.Request) { q.Service = "delete" },
		func(q *approve.Request) { q.RHost = "staging" },
		func(q *approve.Request) { q.Nonce = strings.Repeat("b", 64) },
	} {
		other := r
		change(&other)
		if approve.Verify(other, sig, &key.PublicKey, now, approvalLimit) == nil {
			t.Fatal("signature accepted for a different request")
		}
	}
}

func TestReviewAlertDestination(t *testing.T) {
	const id = "abcde1234567"
	const prefix = "example://review/"
	srv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		b, _ := io.ReadAll(r.Body)
		if r.Header.Get("Click") != prefix+id || string(b) != "An access request is waiting for review." {
			t.Error("review notice exposed details or opened the wrong app")
		}
		io.WriteString(w, `{"event":"message","topic":"review"}`)
	}))
	defer srv.Close()
	p := ntfyConfig{TopicURL: srv.URL + "/review"}
	alert, err := reviewAlert(prefix+"\n", id)
	if err != nil {
		t.Fatal(err)
	}
	if err := p.publish(t.Context(), alert, srv.Client().Transport); err != nil {
		t.Fatal(err)
	}
	for _, bad := range []string{id + "?bad", strings.ToUpper(id), id[:11]} {
		if _, err := reviewAlert(prefix, bad); err == nil {
			t.Error("accepted unsafe review ID")
		}
	}
	if _, err := reviewAlert(prefix+"\n"+prefix, id); err == nil {
		t.Error("accepted multiline configuration")
	}
}
