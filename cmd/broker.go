package main

import (
	"context"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"net"
	"os"
	"os/exec"
	"os/signal"
	"os/user"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"syscall"
	"time"

	"flux/internal/approve"
	"flux/internal/ipc"
)

const (
	approvalLimit = 20 * time.Second
	wakeLimit     = waitTime + time.Second
	brokerLimit   = 53 * time.Second
	fluxHelper    = "/usr/lib/flux/flux-approve"
)

// Replies to the PAM module: the phone is being asked, then it approved. Closing
// without the first leaves the rest of the stack as it would be without us.
const (
	replyApproved = 0x01
	replyAsking   = 0x02
)

var errSudoPending = errors.New("sudo is already asking the phone")

type account struct {
	uid  uint32
	name string
}

func broker() {
	switch err := runBroker(); {
	case err == nil:
		fmt.Fprintln(os.Stderr, "flux-ios-approve: verified phone approval")
	case errors.Is(err, errSudoPending):
		// sudo's desktop dialog keeps its fingerprint and password.
	case errors.Is(err, context.Canceled):
		fmt.Fprintln(os.Stderr, "flux-ios-approve: authentication cancelled")
	default:
		fmt.Fprintln(os.Stderr, "flux-ios-approve: phone approval did not succeed:", err)
	}
}

func runBroker() error {
	if os.Getuid() != 0 || os.Geteuid() != 0 {
		return errors.New("the verifier must run as root")
	}
	conn, err := net.FileConn(os.Stdin)
	if err != nil {
		return err
	}
	defer conn.Close()
	if err := ipc.CheckPeer(conn, 0); err != nil {
		return err
	}
	ctx, stop := signal.NotifyContext(context.Background(), syscall.SIGTERM, syscall.SIGINT)
	defer stop()
	ctx, cancel := context.WithTimeout(ctx, brokerLimit)
	defer cancel()
	return serve(ctx, conn, authenticate)
}

// sudo's desktop dialog runs the Polkit PAM stack while Flux's own helper is
// running. With the phone connected that helper is already asking it, and a
// second request would race it for the same phone.
func sudoApproving(proc, name string) bool {
	exes, _ := filepath.Glob(filepath.Join(proc, "[0-9]*", "exe"))
	for _, exe := range exes {
		if target, err := os.Readlink(exe); err != nil || strings.TrimSuffix(target, " (deleted)") != fluxHelper {
			continue
		}
		env, err := os.ReadFile(filepath.Join(filepath.Dir(exe), "environ"))
		if err != nil {
			continue
		}
		vars := strings.Split(string(env), "\x00")
		if slices.Contains(vars, "PAM_SERVICE=sudo") && slices.Contains(vars, "PAM_USER="+name) {
			return true
		}
	}
	return false
}

// asUser runs this program with args as the requesting user.
func asUser(ctx context.Context, name string, args ...string) error {
	u, err := user.Lookup(name)
	if err != nil {
		return err
	}
	uid, uidErr := strconv.ParseUint(u.Uid, 10, 32)
	gid, gidErr := strconv.ParseUint(u.Gid, 10, 32)
	self, selfErr := os.Executable()
	if err := errors.Join(uidErr, gidErr, selfErr); err != nil {
		return err
	}
	cmd := exec.CommandContext(ctx, self, args...)
	cmd.Env = []string{"HOME=" + u.HomeDir, "USER=" + u.Username, "LOGNAME=" + u.Username, "PATH=/usr/bin"}
	cmd.Dir = "/"
	cmd.Stderr = os.Stderr
	cmd.SysProcAttr = &syscall.SysProcAttr{
		Credential: &syscall.Credential{Uid: uint32(uid), Gid: uint32(gid)},
		Pdeathsig:  syscall.SIGTERM,
	}
	return cmd.Run()
}

// phoneOnline reports whether fluxd has a link to the enrolled phone.
func phoneOnline(uid int, device string) bool {
	c, err := ipc.Dial(approve.SocketPath(uid))
	if err != nil {
		return false
	}
	defer c.Close()
	stop := time.AfterFunc(3*time.Second, func() { c.Close() })
	defer stop.Stop()
	var state snapshot
	if err := c.Call("state", nil, &state); err != nil {
		return false
	}
	online, err := state.online(device)
	return err == nil && online
}

// wake alerts the phone and waits for it. It is best effort: without a
// connected phone the approval below fails and PAM moves on.
func wake(ctx context.Context, name, mode string) error {
	ctx, cancel := context.WithTimeout(ctx, wakeLimit)
	defer cancel()
	return asUser(ctx, name, "notify", mode)
}

// The native PAM module authenticates the account against the desktop agent's
// original socket. The root-only connection carries that UID and exact PAM name.
func serve(ctx context.Context, conn net.Conn, check func(context.Context, account, func() error) error) error {
	defer conn.Close()
	ctx, cancel := context.WithCancel(ctx)
	defer cancel()
	stop := context.AfterFunc(ctx, func() { conn.Close() })
	defer stop()
	if err := conn.SetReadDeadline(time.Now().Add(2 * time.Second)); err != nil {
		return err
	}
	var header [5]byte
	if _, err := io.ReadFull(conn, header[:]); err != nil {
		return err
	}
	uid := binary.BigEndian.Uint32(header[:4])
	var name [32]byte
	n := int(header[4])
	if uid == 0 || n == 0 || n > len(name) {
		return errors.New("invalid phone approval account")
	}
	if _, err := io.ReadFull(conn, name[:n]); err != nil {
		return err
	}
	who := account{uid: uid, name: string(name[:n])}
	if !approve.ValidUser(who.name) {
		return errors.New("invalid phone approval account")
	}
	if err := conn.SetReadDeadline(time.Time{}); err != nil {
		return err
	}
	go func() {
		var extra [1]byte
		// EOF means the dialog went away; extra input is not part of the protocol.
		_, _ = conn.Read(extra[:])
		cancel()
	}()
	asking := func() error {
		_, err := conn.Write([]byte{replyAsking})
		return err
	}
	if err := check(ctx, who, asking); err != nil {
		return err
	}
	if err := ctx.Err(); err != nil {
		return err
	}
	_, err := conn.Write([]byte{replyApproved})
	return err
}

func authenticate(ctx context.Context, who account, asking func() error) error {
	local, err := approve.LookupUser(who.name)
	if err != nil || local.UID != int(who.uid) {
		return errors.New("the requesting account is not a Flux local user")
	}
	key, err := approve.ReadKey(approve.KeyPath(local.Name), 0)
	if err != nil {
		return errors.New("no enrolled phone for this account")
	}
	// A phone that was away when sudo began still gets this dialog's request.
	if sudoApproving("/proc", local.Name) && phoneOnline(local.UID, key.DeviceID) {
		return errSudoPending
	}
	if err := asking(); err != nil {
		return err
	}
	return verifyPhone(ctx, local, "polkit", "polkit-1", "")
}

func verifyPhone(ctx context.Context, local approve.User, mode, service, source string) error {
	if err := wake(ctx, local.Name, mode); err != nil {
		if ctx.Err() != nil {
			return ctx.Err()
		}
		if mode == "request" {
			// Don't submit a blind approval against an offline device.
			key, keyErr := approve.ReadKey(approve.KeyPath(local.Name), 0)
			if keyErr != nil || !phoneOnline(local.UID, key.DeviceID) {
				return errWake
			}
		}
	}
	host, err := os.Hostname()
	if err != nil {
		return err
	}
	return approve.Run(ctx, approve.Options{
		User:      local.Name,
		Service:   service,
		RHost:     source,
		Host:      host,
		KeyPath:   approve.KeyPath(local.Name),
		KeyOwner:  0,
		Socket:    approve.SocketPath(local.UID),
		PeerUID:   local.UID,
		CallerUID: local.UID,
		UserUID:   local.UID,
		RUser:     local.Name,
		MaxWait:   approvalLimit,
	})
}
