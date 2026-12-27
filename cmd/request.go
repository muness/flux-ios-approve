package main

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"io"
	"os"
	"regexp"
	"strings"
	"syscall"
	"time"
	"unicode/utf8"

	"flux/internal/approve"
	"golang.org/x/sys/unix"
)

func requestUser(name string) (approve.User, error) {
	if os.Getuid() != 0 || os.Geteuid() != 0 {
		return approve.User{}, errors.New("must run as root")
	}
	local, err := approve.LookupUser(name)
	if err != nil || local.UID == 0 {
		return approve.User{}, errors.New("expected a non-root local account")
	}
	return local, nil
}

var errWake = errors.New("could not establish the enrolled phone connection")

// The caller must never infer approval or a user denial from transport errors.
func requestFailure(err error) int {
	var remote *approve.RemoteError
	switch {
	case errors.Is(err, errWake):
		return 70
	case errors.Is(err, approve.ErrDenied):
		return 71
	case errors.Is(err, approve.ErrTimeout):
		return 72
	case errors.As(err, &remote):
		switch remote.Code {
		case "offline", "not_paired", "not_found":
			return 70
		}
	}
	return 1
}

func request(name string, in io.Reader) error {
	local, err := requestUser(name)
	if err != nil {
		return err
	}
	service, source, err := requestFields(in)
	if err != nil {
		return err
	}
	ctx, cancel := context.WithTimeout(context.Background(), brokerLimit)
	defer cancel()
	return verifyPhone(ctx, local, "request", service, source)
}

func requestFields(in io.Reader) (string, string, error) {
	invalid := errors.New("expected one JSON object with nonempty service and source strings")
	b, err := io.ReadAll(io.LimitReader(in, 4097))
	if err != nil || len(b) > 4096 || !utf8.Valid(b) {
		return "", "", invalid
	}
	// Struct decoding silently folds case and replaces duplicate fields.
	d := json.NewDecoder(bytes.NewReader(b))
	if tok, err := d.Token(); err != nil || tok != json.Delim('{') {
		return "", "", invalid
	}
	var service, source string
	for range 2 {
		key, err := d.Token()
		if err != nil {
			return "", "", invalid
		}
		var value string
		if err := d.Decode(&value); err != nil || strings.TrimSpace(value) == "" {
			return "", "", invalid
		}
		switch key {
		case "service":
			service = value
		case "source":
			source = value
		default:
			return "", "", invalid
		}
	}
	if tok, err := d.Token(); err != nil || tok != json.Delim('}') || service == "" || source == "" {
		return "", "", invalid
	}
	if _, err := d.Token(); err != io.EOF {
		return "", "", invalid
	}
	return service, source, errors.Join(approve.CheckField("service", service), approve.CheckField("source", source))
}

var reviewID = regexp.MustCompile(`^[0-9a-f]{12}$`)
var reviewPrefix = regexp.MustCompile(`^[A-Za-z][A-Za-z0-9+.\-]*://[A-Za-z0-9._~-]+/([A-Za-z0-9._~-]+/)*$`)

func remind(name, id string) error {
	local, err := requestUser(name)
	if err != nil {
		return err
	}
	if !reviewID.MatchString(id) {
		return errors.New("invalid review ID")
	}
	ctx, cancel := context.WithTimeout(context.Background(), 7*time.Second)
	defer cancel()
	return asUser(ctx, local.Name, "notify-review", id)
}

func notifyReview(id string) error {
	if os.Getuid() == 0 || os.Getuid() != os.Geteuid() {
		return errors.New("review notifier requires an unprivileged user")
	}
	const path = "/etc/flux-ios-approve/review-prefix"
	fd, err := unix.Open(path, unix.O_RDONLY|unix.O_NOFOLLOW|unix.O_NONBLOCK|unix.O_CLOEXEC, 0)
	if err != nil {
		return err
	}
	f := os.NewFile(uintptr(fd), path)
	defer f.Close()
	st, err := f.Stat()
	if err != nil || !st.Mode().IsRegular() || st.Mode().Perm()&0o022 != 0 || st.Sys().(*syscall.Stat_t).Uid != 0 {
		return errors.New("review-prefix must be a regular file controlled by root")
	}
	b, err := io.ReadAll(io.LimitReader(f, 4097))
	if err != nil || len(b) > 4096 {
		return errors.New("cannot read review-prefix")
	}
	alert, err := reviewAlert(string(b), id)
	if err != nil {
		return err
	}
	return alert.notifyPhone(context.Background())
}

func reviewAlert(config, id string) (ntfyAlert, error) {
	prefix := strings.TrimSuffix(config, "\n")
	if !reviewPrefix.MatchString(prefix) || !reviewID.MatchString(id) {
		return ntfyAlert{}, errors.New("invalid review destination")
	}
	return ntfyAlert{title: "Review request", body: "An access request is waiting for review.", click: prefix + id}, nil
}
