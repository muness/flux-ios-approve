# flux-ios-approve

Approve `sudo` and desktop (Polkit) prompts with Face ID on your iPhone, using
stock [Flux](https://github.com/bjarneo/flux) on the computer and the phone.
Each prompt takes the iPhone, the computer's fingerprint reader, or your
password. If the phone is not connected, an [ntfy](https://ntfy.sh)
notification asks you to open Flux.

This is an unofficial add-on, not part of Flux. It has been tried on one Apple
Silicon laptop (aarch64) running Omarchy, with Flux 0.21.1 and an iPhone with
Face ID. x86_64, plain Arch, iPad and iPhones with Touch ID are untested.

## What you need

- Omarchy (Hyprland).
- An iPhone with a passcode, an Apple ID, and a USB cable.
- Someone at the computer and the phone. Signing in, pairing and enrolling
  cannot be done for you.

## Install

Run every command as your own user in a terminal, unless it starts with `sudo`.

### 1. Keep a way back

These steps change how you sign in. Open a second terminal, run `sudo -i`, and
leave it open until step 7 passes. If signing in misbehaves, run this there:

    flux-ios-approve disable     # once step 5 has installed it
    flux-cli approve disable     # turns Flux approval off

### 2. Install Flux on the computer

    yay -S omarchy-flux
    flux-cli setup

Check: `flux-cli doctor` reports no problems.

### 3. Install Flux on the iPhone

**Flux for iPhone is not in the App Store.** From Linux, follow
[SideStore's install guide](https://docs.sidestore.io/docs/installation/prerequisites)
(it uses the iloader app and a USB cable, and ends with Developer Mode on). Then
download `flux-ios-*.ipa` from
[Flux's releases](https://github.com/bjarneo/flux/releases) on the iPhone and
install it from SideStore's **My Apps** with **+**. Xcode on a Mac works too
([Flux's iPhone guide](https://github.com/bjarneo/flux/blob/master/docs/ios.md)).
With a free Apple ID the app must be refreshed every 7 days.

Use the same Flux version on both. This add-on has been tried with 0.21.1;
0.22.0 does not change the approval code but has not been tried.

Also install the free [ntfy app](https://apps.apple.com/app/ntfy/id1625396347).

### 4. Pair, then turn on approval

If you want to use a fingerprint reader, set it up first, with
`omarchy-setup-security-fingerprint`, and check it with `fprintd-verify`.

With the phone on the same network as the computer and Flux open on it (allow
local network access when iOS asks):

    flux-cli status          # find your phone's name
    flux-cli pair <name>

Accept on the phone only if it shows the same 16-character key. `flux-cli status`
should now show the phone as connected and paired. Then:

    sudo flux-cli approve setup

Tap **Enroll** on the phone, confirm with Face ID, and type the 16-character key
code from the phone into the terminal.

Check: run `sudo -k; sudo true` and approve **on the phone**, without touching
the reader or typing a password. `flux-cli approve status` will also say that
`polkit-1 cannot ask the phone`. That is stock Flux; the next step covers it.

### 5. Install the add-on

On aarch64 (check with `uname -m`), from the latest release:

    cd "$(mktemp -d)" &&
    curl -fsSL https://api.github.com/repos/muness/flux-ios-approve/releases/latest |
      jq -r '.assets[].browser_download_url' | xargs -n1 curl -fsSLO &&
    sha256sum -c SHA256SUMS &&
    sudo pacman -U ./flux-ios-approve-*.pkg.tar.xz

On x86_64, or to build it yourself:

    sudo pacman -S --needed base-devel git
    git clone https://github.com/muness/flux-ios-approve
    cd flux-ios-approve
    makepkg -si

Installing turns on sudo and Polkit. Check: `flux-ios-approve status` shows
`sudo:   enabled` and `Polkit: enabled, socket listening`.

### 6. Set up phone alerts

Run this yourself, without `sudo`:

    flux-ios-approve setup

It prints a private topic address such as `https://ntfy.sh/flux-abc123…`.
Anyone who has it can read and send your alerts, so keep it to yourself. Then on
the iPhone:

1. In ntfy, add a subscription. The topic is the part after `ntfy.sh/`. Allow
   notifications.
2. In Shortcuts, make a shortcut with the single action **Open App → Flux** and
   name it exactly `Open Flux`. Tapping an alert runs it.

Check: `flux-ios-approve test-alert` shows a "Flux test" notification, and
tapping it opens Flux.

### 7. Check it works

`flux-ios-approve status` should print:

    sudo:   enabled
    Polkit: enabled, socket listening
    enrolled iPhone: true
    alert topic:     true

Run `pkexec true` and approve **on the phone**. A success by itself proves
nothing, since the reader and password also work;
`journalctl -t flux-ios-approve -n 1` should say `verified phone approval`.
Then try `pkexec true` and `sudo -k; sudo true` with your finger or password.
Close the `sudo -i` terminal.

## If a coding agent is installing this

- The person does these: the whole of step 1, the iPhone steps, pairing and
  enrolling, every command that asks for a password or approval (`sudo`, `yay`,
  `makepkg -si`), and `flux-ios-approve setup`.
- Do not run `flux-ios-approve setup` or ask to see its output: it contains the
  secret topic.
- You can run the other checks: `flux-cli doctor`, `flux-cli status`,
  `flux-ios-approve status` and `flux-ios-approve test-alert`.
- Change sign-in settings only with `flux-cli approve` and `flux-ios-approve`.
  Do not edit `/etc/pam.d` by hand.
- If a check fails, stop, have the person run the matching `disable` from step 1,
  and report what failed.

## What to expect

A desktop prompt offers the phone, the fingerprint reader and your password:

- The phone and the reader are live at the same moment. Whichever answers first
  wins.
- The password field opens when the scan fails or times out, or at once with
  "Use password". The phone can still approve while it is open.
- With the lid closed or no finger enrolled, the password field and the phone
  are offered together.
- A disconnected phone is alerted after 5 seconds without an answer, has 30
  seconds to connect and then 20 to approve.
- The dialog does not show the phone as a choice. The request is simply live on
  it.

**"Use password" needs extra support.** The button comes from fprintd's password
switch and a dialog that uses it, as on omarchy-mac. Stock Omarchy has neither:
there the password field appears when the scan gives up, as it does without this
add-on. Only the setup with the button has been tried.

For `sudo` at the computer, Flux opens the same kind of prompt, so the choices
are the same. Over SSH there is no prompt: a disconnected phone is alerted, and
sudo waits up to 30 seconds before asking for the password.

A prompt that *requires* a fingerprint as well as a password is left alone.

## Away from home

With Tailscale on the computer and the phone, give Flux the phone's name there:

    flux-cli --device "iPhone" addresses add <tailscale-name>

`flux-cli status` shows your phone's device name. While it waits, this add-on
asks Flux to connect to that address every few seconds. The same 30-second wait
applies. This has not been tried away from home yet.

## If something is wrong

- `status` says sudo is not enabled: finish step 4, then
  `sudo flux-ios-approve enable`.
- `sudo` waits for your finger and asks the phone only afterwards: the reader
  was set up after Flux approval. Run `sudo flux-cli approve disable`,
  `sudo flux-cli approve enable`, then `sudo flux-ios-approve enable`.
- You changed the fingerprint setup, or ran `flux-cli approve` again: run
  `sudo flux-ios-approve enable`.
- No alert: alerts are sent only while the phone is disconnected. Try
  `flux-ios-approve test-alert` and check the ntfy subscription.
- Logs: `journalctl -t flux-ios-approve`.

## Update and remove

To update, repeat step 5. To turn it off, run `sudo flux-ios-approve disable`;
to remove it, `sudo pacman -R flux-ios-approve`. Both take the PAM lines out.
The previous PAM files are kept in `/var/lib/flux-ios-approve/`.

## Security

- **The phone does not show what a desktop prompt is for.** It says only
  `polkit-1`. Approve only when the dialog on the computer is one you expect.
- The alert only reminds you. Approval is a signature from the enrolled phone,
  checked by Flux's own code against `/etc/flux/approve/`.
