# flux-ios-approve

An unofficial add-on for [Flux](https://github.com/bjarneo/flux) that lets you
approve `sudo` and desktop (Polkit) prompts on Omarchy Linux from an iPhone,
using Face ID alongside your computer's fingerprint reader and password.

## What is Flux, and what does this add?

[Flux](https://bjarneo.github.io/flux/) ([GitHub](https://github.com/bjarneo/flux)
· [docs](https://github.com/bjarneo/flux/blob/master/docs/README.md)
· [iOS guide](https://github.com/bjarneo/flux/blob/master/docs/ios.md)
· [approvals guide](https://github.com/bjarneo/flux/blob/master/docs/approvals.md))
connects an Omarchy Linux desktop to an Android phone, iPhone, or Mac over your
local network or Tailscale for file transfer, clipboard sync, notifications,
media control, and phone-based `sudo` approval.

Stock Flux already approves `sudo` from an enrolled iPhone when the Flux app is
open and connected. On iPhone + Omarchy, two things are still missing:

- **iOS suspends background connections.** When your phone is locked or Flux is
  in the background, `sudo` times out because Flux runs no push server to wake
  the app.
- **Desktop prompts (Polkit / `pkexec`) do not work.** Polkit's authentication
  helper runs inside a sandbox with no network or home-directory access, so
  stock Flux refuses `polkit-1`.

`flux-ios-approve` closes both gaps without modifying Flux:

- Sends a wake alert through [ntfy.sh](https://ntfy.sh) when your enrolled phone
  is disconnected. Tapping the alert runs an iOS Shortcut that opens Flux so you
  can approve the request.
- Bridges Polkit to a root socket-activated broker that verifies the phone's
  signature using Flux's own approval code, while keeping fingerprint and
  password auth live on the same prompt.
- On Tailscale, asks Flux to reconnect to your phone's Tailscale address every
  few seconds while waiting.

```mermaid
flowchart LR
    Prompt["sudo / desktop prompt<br/>(Polkit)"] --> PAM["PAM<br/>(pam_flux_ios_approve)"]

    PAM --> Local["Fingerprint / Password<br/>(parallel; first wins)"]
    PAM --> Broker["flux-ios-approve broker<br/>(root socket service)"]

    Broker -.->|"if phone offline<br/>(wake reminder only)"| Ntfy["ntfy.sh"]
    Ntfy -.->|"tap → Open Flux<br/>iOS Shortcut"| Phone

    Broker <-->|"challenge & verify<br/>(stock Flux)"| Flux["fluxd"]
    Flux <-->|"Face ID signature<br/>(LAN or Tailscale)"| Phone["iPhone<br/>(stock Flux)"]
```

**Tested on:** one Apple Silicon (`aarch64`) laptop running Omarchy, Flux
0.21.1 and 0.22.0, and a Face ID iPhone.  
**Untested on:** `x86_64`, plain Arch, iPad, and Touch ID iPhones.

## Requirements

- Omarchy (Hyprland).
- An iPhone with a passcode, an Apple ID, and a USB cable.
- Direct access to both devices: you must pair, enroll, and approve prompts
  yourself.

## Install

Run each command as your regular user unless it starts with `sudo`.

### 1. Install Flux on the computer

```sh
yay -S omarchy-flux
flux-cli setup
```

Verify that `flux-cli doctor` reports no errors.

### 2. Install Flux and ntfy on the iPhone

**Flux for iPhone is not in the App Store.**

- From Linux, follow [SideStore's install guide](https://docs.sidestore.io/docs/installation/prerequisites)
  (uses `iloader` and a USB cable, and enables Developer Mode). Then download
  `flux-ios-*.ipa` from [Flux's releases](https://github.com/bjarneo/flux/releases)
  on your iPhone and install it from SideStore's **My Apps** tab with **+**.
- From a Mac, you can build and install it with Xcode instead (see
  [Flux's iOS guide](https://github.com/bjarneo/flux/blob/master/docs/ios.md)).

Install the same Flux version on both computer and phone. With a free Apple ID,
refresh the app in SideStore every 7 days.

Also install the free [ntfy app](https://apps.apple.com/app/ntfy/id1625396347).

### 3. Keep a root shell open

Steps 4 and 5 edit `/etc/pam.d/sudo` and `/etc/pam.d/polkit-1`. Open a second
terminal, start a root shell, and leave it open until step 7 succeeds:

```sh
sudo -i
```

Do not run anything else in that window unless something breaks. If `sudo` or
desktop prompts stop working, run `flux-cli approve disable` there (to undo
step 4) or `flux-ios-approve disable` (to undo step 5, once installed).

### 4. Pair and enroll the phone

If you use a fingerprint reader, set it up before Flux approval with
`omarchy-setup-security-fingerprint`, and confirm it works with
`fprintd-verify`.

Put the phone on the same network as the computer, open Flux on the phone, and
allow local network access when iOS asks. Then run:

```sh
flux-cli status          # find your phone's device name
flux-cli pair <name>
```

Accept on the phone only if both screens show the same 16-character key.
Confirm `flux-cli status` lists the phone as connected and paired, then enroll
it for approvals:

```sh
sudo flux-cli approve setup
```

Tap **Enroll** on the phone, confirm with Face ID, and enter the 16-character
key code from the phone in your terminal.

Verify with `sudo -k; sudo true` and approve **on the phone** without touching
the fingerprint reader or typing a password. `flux-cli approve status` will
still report `polkit-1 cannot ask the phone`; stock Flux does not handle Polkit,
and step 5 adds it.

### 5. Install `flux-ios-approve`

Install the prebuilt package (`aarch64` or `x86_64`) from the latest release:

```sh
arch=$(uname -m)
cd "$(mktemp -d)" &&
curl -fsSL https://api.github.com/repos/muness/flux-ios-approve/releases/latest |
  jq -r --arg a "$arch" '.assets[] | select(.name == "SHA256SUMS" or (.name | endswith("-\($a).pkg.tar.zst"))) | .browser_download_url' |
  xargs -n1 curl -fsSLO &&
sha256sum --ignore-missing -c SHA256SUMS &&
sudo pacman -U ./flux-ios-approve-*-"$arch".pkg.tar.zst
```

Or build from source:

```sh
sudo pacman -S --needed base-devel git
git clone https://github.com/muness/flux-ios-approve
cd flux-ios-approve
makepkg -si
```

Installing the package enables both `sudo` and Polkit automatically. Verify that
`flux-ios-approve status` prints `sudo:   enabled` and
`Polkit: enabled, socket listening`.

### 6. Set up wake alerts

Run this as your regular user, without `sudo`:

```sh
flux-ios-approve setup
```

It prints a private topic URL such as `https://ntfy.sh/flux-abc123…`. Treat
this URL as a secret: anyone who has it can read and send your alerts.

On your iPhone:

1. Open **ntfy**, add a subscription for the topic (the part after `ntfy.sh/`),
   and allow notifications.
2. Open **Shortcuts**, create a shortcut named `Open Flux` with one action:
   **Open App → Flux**. Tapping an alert runs this shortcut.

Verify with `flux-ios-approve test-alert`. You should see a "Flux test"
notification, and tapping it should open Flux.

### 7. Verify all three auth methods

`flux-ios-approve status` should print:

```text
sudo:   enabled
Polkit: enabled, socket listening
enrolled iPhone: true
alert topic:     true
```

1. Run `pkexec true` and approve **on the phone**. Because fingerprint and
   password also succeed, confirm the phone actually approved it:
   `journalctl -t flux-ios-approve -n 1` should say `verified phone approval`.
2. Run `pkexec true` and `sudo -k; sudo true` again using your fingerprint or
   password.
3. Close the root shell from step 3.

## Notes for coding agents

- **Human-only steps:** step 2 (iPhone), step 3 (root shell), pairing and
  enrolling, every command that prompts for authentication (`sudo`, `yay`,
  `makepkg -si`), and `flux-ios-approve setup`.
- **Do not run `flux-ios-approve setup`** or ask the user to paste its output;
  it contains the private ntfy topic URL.
- **Safe for an agent to run:** `flux-cli doctor`, `flux-cli status`,
  `flux-ios-approve status`, and `flux-ios-approve test-alert`.
- **Do not edit `/etc/pam.d` directly.** Use `flux-cli approve` and
  `flux-ios-approve`.
- If a check fails, stop, have the user run the `disable` commands from step 3,
  and report what failed.

## How prompts behave

On a desktop prompt, you can approve with your phone, your fingerprint reader,
or your password:

- Phone approval and the fingerprint reader run at the same time; whichever
  succeeds first wins.
- When the fingerprint scan fails or times out, or when you click **Use
  password**, the password field opens while the phone stays live.
- With the laptop lid closed or no fingerprint enrolled, you get the password
  field and the phone together.
- If the phone is disconnected, the add-on waits 5 seconds before sending an
  ntfy alert (so a quick fingerprint touch does not buzz your phone), then
  waits 30 seconds for the phone to connect and 20 seconds for approval.
- The desktop dialog still shows only Touch ID and password; the phone request
  runs in parallel without changing the dialog UI.

The **Use password** button requires a Polkit dialog and `fprintd` build that
support switching straight to a password (such as `omarchy-mac`). Stock Omarchy
does not ship that button; there, the password box appears after the
fingerprint scan times out. Only the setup with that button has been tested.

In a local terminal, `sudo` opens the same desktop prompt via Flux. Over SSH
there is no desktop prompt: a disconnected phone gets an alert, and `sudo`
waits up to 30 seconds before falling back to your password.

If a Polkit rule requires *both* a fingerprint and a password, this add-on
skips it.

## Away from home (Tailscale)

With Tailscale on both devices, register the phone's Tailscale name in Flux:

```sh
flux-cli --device "iPhone" addresses add <tailscale-name>
```

Check `flux-cli status` if your phone uses a different device name. While
waiting for approval, `flux-ios-approve` asks Flux to connect to that address
every few seconds within the same 30-second window. This path is untested away
from home.

## Optional: phone approval for system services

As root, run `flux-ios-approve request USER` for an enrolled local non-root
account. Send one JSON object on stdin and close the pipe:

```json
{"service":"Deploy release","source":"Production, version 42"}
```

Both strings are signed. Use nonempty text without control characters, at
most 256 UTF-8 bytes each and 4096 bytes total including JSON. Only exit
status zero means the phone approved. An offline phone gets a generic wake
alert. If the alert cannot be delivered, opening Flux manually during the
connection window still works. There's no desktop fallback. For `request`,
exit 70 indicates a phone connection problem, 71 an explicit denial and
72 a timeout. Other nonzero results are unconfirmed, not user denials.
Never resubmit a request automatically.

`flux-ios-approve review-alert USER ID` (also root only) sends a reminder,
not an approval. The ID must be 12 lowercase hexadecimal digits. Set
`/etc/flux-ios-approve/review-prefix` to a single app link prefix such as
`example://review/`. Make the directory and file root-owned, readable by
the account and writable only by root. The notifier runs as that account
and appends the ID to the prefix. Neither command accepts notification text.

On a headless host, enable `flux-headless@UID.service` with the account's
numeric UID instead of starting a desktop instance. Use an account with a
home under `/home`. The pinned Flux version limits discovery in `-headless`
mode to loopback. Pair by the phone's reachable address, verify the pairing
code, enroll and configure alerts as that account. To add a stable address
for reconnects, run `flux-cli --device iPhone addresses add ADDRESS`, using
the actual paired device name and its reachable LAN or VPN address.

## Troubleshooting

- **`status` says `sudo: not enabled`:** complete step 4, then run
  `sudo flux-ios-approve enable`.
- **`sudo` waits for a fingerprint before asking the phone:** you set up the
  fingerprint reader after Flux approval. Run `sudo flux-cli approve disable`,
  `sudo flux-cli approve enable`, then `sudo flux-ios-approve enable`.
- **Changed fingerprint enrollment or re-ran `flux-cli approve`:** run
  `sudo flux-ios-approve enable` to restore the PAM order.
- **No phone alert arrives:** alerts only fire when the phone is disconnected.
  Run `flux-ios-approve test-alert` and check the ntfy subscription.
- **Logs:** `journalctl -t flux-ios-approve`.

## Update and uninstall

- **Update:** repeat step 5.
- **Disable without removing:** `sudo flux-ios-approve disable`.
- **Uninstall:** `sudo pacman -R flux-ios-approve`.

Both disable and uninstall remove the PAM lines added by this package. Backups
of your previous PAM files live in `/var/lib/flux-ios-approve/`.

## Security

- **Polkit prompts show `polkit-1` on the phone, not the app or action.** Only
  approve when you expect the desktop dialog on screen.
- **The ntfy alert cannot approve anything.** It only reminds you to open Flux.
  Approval requires a cryptographic signature from your enrolled phone,
  verified by Flux's own code against `/etc/flux/approve/`.
