# flux-ios-approve

Approve `sudo` and desktop (Polkit) prompts with Face ID on your iPhone, using
stock [Flux](https://github.com/bjarneo/flux) on the computer and the phone.
If the phone is not connected, an [ntfy](https://ntfy.sh) notification asks you
to open Flux.

This is an unofficial add-on, not part of Flux. It has been used on Apple
Silicon (aarch64) with an iPhone and Face ID; x86_64, iPad and Touch ID are
untested.

## Install

Needs `omarchy-flux` 0.21.1 or later, a paired iPhone, and Flux approval set up
(`sudo flux-cli approve setup`).

On aarch64, download the package from the
[latest release](https://github.com/muness/flux-ios-approve/releases/latest)
and install it:

    sudo pacman -U ./flux-ios-approve-*-aarch64.pkg.tar.xz

Or build it (the only route on x86_64):

    git clone https://github.com/muness/flux-ios-approve
    cd flux-ios-approve
    makepkg -si

Then:

    flux-ios-approve setup   # once: prints your alert topic
    flux-ios-approve test-alert

Installing turns on both sudo and Polkit. Removing the package
(`sudo pacman -R flux-ios-approve`) takes its PAM lines out again.
`flux-ios-approve status` shows what is on.

## Away from home

With Tailscale on the computer and the phone, give Flux the phone's name there:

    flux-cli --device "iPhone" addresses add <tailscale-name>

While it waits, this add-on asks Flux to connect to that address every few
seconds. The same 30-second wait applies. This has not been tried away from
home yet.

## What to expect

A desktop prompt offers the phone, the fingerprint reader and the password:

- The phone and the reader are live at the same moment. Whichever answers first
  wins.
- "Use password" (or a failed or timed-out scan) opens the password field, and
  the phone can still approve while it is open.
- With the lid closed or no finger enrolled, the password field and the phone
  are offered together.
- A disconnected phone is alerted after 5 seconds without an answer, has 30
  seconds to connect and then 20 to approve.

"Use password" comes from a dialog that supports fprintd's password switch.

For sudo at the computer, Flux opens that same kind of desktop prompt, so the
three choices are the same. Over SSH there is no prompt: a disconnected phone
is alerted and sudo waits up to 30 seconds before asking for the password.

After changing the fingerprint setup, run `sudo flux-ios-approve enable` so the
rule matches the new stack.
- **The phone does not show what a desktop prompt is for.** It says only
  `polkit-1`. Approve only when the dialog on the computer is one you expect.
- The alert only reminds you. Approval is a signature from the enrolled phone,
  checked by Flux's own code against `/etc/flux/approve/`.
- After `flux-cli approve disable` and `enable` or `setup`, run
  `sudo flux-ios-approve enable` to put the alert back ahead of Flux.
