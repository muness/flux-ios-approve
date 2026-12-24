// The notifier wakes the enrolled iPhone; it cannot authenticate.
package main

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"os/user"
	"time"

	"flux/internal/approve"
	"flux/internal/ipc"
)

const waitTime = 30 * time.Second

var dialEvery = 3 * time.Second

func notify(mode string) error {
	var alert ntfyAlert
	switch mode {
	case "sudo":
		if u, err := user.Current(); err == nil && fingerEnrolled(context.Background(), u.Username) && atDesk(context.Background()) {
			return nil
		}
		alert = sudoAlert
	case "polkit":
		alert = polkitAlert
	default:
		return errors.New("usage: flux-ios-approve notify sudo|polkit")
	}
	return notifyAndWait(os.Stderr, alert)
}

func notifyAndWait(out io.Writer, alert ntfyAlert) error {
	if os.Getuid() == 0 || os.Geteuid() != os.Getuid() {
		return nil
	}
	u, err := user.Current()
	if err != nil || !approve.ValidUser(u.Username) {
		return errors.New("cannot find a local user for Flux approval")
	}
	key, err := approve.ReadKey(approve.KeyPath(u.Username), 0)
	if err != nil {
		return errors.New("cannot read the enrolled Flux approval device")
	}
	ctx, cancel := context.WithTimeout(context.Background(), waitTime)
	defer cancel()
	c, err := ipc.Dial(approve.SocketPath(os.Getuid()))
	if err != nil {
		return errors.New("cannot connect to fluxd")
	}
	defer c.Close()
	return waitForPhone(ctx, c, key.DeviceID, out, alert.notifyPhone)
}

type snapshot struct {
	Devices []struct {
		ID        string   `json:"id"`
		App       string   `json:"app"`
		Paired    bool     `json:"paired"`
		Online    bool     `json:"online"`
		Addresses []string `json:"addresses"`
	} `json:"devices"`
}

func (s snapshot) addresses(id string) []string {
	for _, d := range s.Devices {
		if d.ID == id {
			return d.Addresses
		}
	}
	return nil
}

// dialWhileWaiting asks fluxd to connect to the device's extra addresses.
// Discovery does not cross a VPN such as Tailscale, so fluxd would otherwise
// find a device there only at its next retry, up to minutes away.
func dialWhileWaiting(ctx context.Context, c *ipc.Client, addresses []string) {
	if len(addresses) == 0 {
		return
	}
	tick := time.NewTicker(dialEvery)
	defer tick.Stop()
	for {
		for _, address := range addresses {
			// Fails until Flux is open on the device; the next round retries.
			_ = c.Call("pair.address", map[string]string{"address": address}, nil)
		}
		select {
		case <-ctx.Done():
			return
		case <-tick.C:
		}
	}
}

func (s snapshot) online(id string) (bool, error) {
	for _, d := range s.Devices {
		// Stock fluxd learns the app name on the first link after startup.
		// The enrolled, paired device is still identifiable before that link.
		if d.ID == id && d.Paired && (d.App == "ios" || d.App == "" && !d.Online) {
			return d.Online, nil
		}
	}
	return false, errors.New("the enrolled Flux device is not a paired iPhone")
}

func waitForPhone(ctx context.Context, c *ipc.Client, id string, out io.Writer, notify func(context.Context) error) error {
	stop := context.AfterFunc(ctx, func() { c.Close() })
	defer stop()
	probe, cancel := context.WithTimeout(ctx, 3*time.Second)
	stopProbe := context.AfterFunc(probe, func() { c.Close() })
	var state snapshot
	err := c.Call("state", nil, &state)
	stopProbe()
	cancel()
	if err != nil {
		return errors.New("cannot read Flux device state")
	}
	if online, err := state.online(id); err != nil || online {
		return err
	}
	if err := notify(ctx); err != nil {
		return err
	}
	fmt.Fprintln(out, "Open Flux on your iPhone. Waiting for it to connect…")
	// subscribe sends a fresh snapshot, including a link that came up while
	// ntfy was handling the notification.
	if err := c.Call("subscribe", nil, nil); err != nil {
		return errors.New("cannot watch Flux device state")
	}
	dialing, stopDialing := context.WithCancel(ctx)
	defer stopDialing()
	go dialWhileWaiting(dialing, c, state.addresses(id))
	for {
		select {
		case <-ctx.Done():
			return errors.New("the iPhone did not connect in time")
		case ev, ok := <-c.Events():
			if !ok {
				if ctx.Err() != nil {
					return errors.New("the iPhone did not connect in time")
				}
				return errors.New("fluxd disconnected")
			}
			if ev.Event != "state" {
				continue
			}
			var state snapshot
			if err := json.Unmarshal(ev.Data, &state); err != nil {
				return errors.New("cannot read Flux device state")
			}
			if online, err := state.online(id); err != nil || online {
				return err
			}
		}
	}
}
