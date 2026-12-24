# flux-iphone-sidecar

Approve `sudo` and desktop (Polkit) prompts with Face ID on your iPhone, using
stock [Flux](https://github.com/bjarneo/flux) on the computer and the phone.
If the phone is not connected, an [ntfy](https://ntfy.sh) notification asks you
to open Flux.

## Install

Needs `omarchy-flux` 0.21.1 or later, a paired iPhone, and Flux approval set up
(`sudo flux-cli approve setup`).

    makepkg -si
    flux-iphone-sidecar setup   # once: prints your alert topic
    flux-iphone-sidecar test-alert

Installing turns on both sudo and Polkit. Removing the package
(`sudo pacman -R flux-iphone-sidecar`) takes its PAM lines out again.
`flux-iphone-sidecar status` shows what is on.

## What to expect

- **sudo**: with the phone disconnected, sudo alerts it and waits up to 30
  seconds before showing the desktop prompt.
- **Desktop prompts**: the phone is asked first, then fingerprint or password
  as before. A disconnected phone gets 30 seconds to connect, a connected one
  20 seconds to approve. A dialog that supports fprintd's password switch
  offers "Use password" to skip the wait; Esc cancels the prompt.
- **The phone does not show what a desktop prompt is for.** It says only
  `polkit-1`. Approve only when the dialog on the computer is one you expect.
- The alert only reminds you. Approval is a signature from the enrolled phone,
  checked by Flux's own code against `/etc/flux/approve/`.
- After `flux-cli approve disable` and `enable` or `setup`, run
  `sudo flux-iphone-sidecar enable` to put the alert back ahead of Flux.
