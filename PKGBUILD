# Maintainer: Muness Castle
pkgname=flux-iphone-sidecar
pkgver=0.1.0
pkgrel=2
pkgdesc='Approve sudo and desktop prompts on your iPhone with stock Flux'
arch=('aarch64' 'x86_64')
license=('MIT')
depends=('omarchy-flux>=0.21.1' 'pam' 'polkit' 'systemd' 'systemd-libs' 'util-linux' 'coreutils' 'bash')
makedepends=('git' 'go')
checkdepends=('dbus')
options=('!debug')
install=$pkgname.install
# Built inside the Flux v0.21.1 module so phone signatures are verified by
# exactly the code the installed Flux uses.
source=('flux::git+https://github.com/bjarneo/flux.git#commit=5471ba757ece5fa7e862ae8a2d9072bd4e0ac978')
sha256sums=('SKIP')

prepare() {
  rm -rf flux/sidecar
  cp -r "$startdir/cmd" flux/sidecar
}

build() {
  cd flux
  CGO_ENABLED=0 go build -trimpath -o "$srcdir/$pkgname" ./sidecar
  local cflags=(-Wall -Wextra -Werror)
  cc $CPPFLAGS $CFLAGS "${cflags[@]}" -fPIC -shared "$startdir/pam/pam_flux_iphone.c" \
    -o "$srcdir/pam_flux_iphone.so" $LDFLAGS -Wl,-z,defs -lpam -lsystemd
  # The test supplies its own libpam stubs.
  cc $CPPFLAGS $CFLAGS "${cflags[@]}" "$startdir/pam/switch_test.c" -o "$srcdir/switch_test" $LDFLAGS -lsystemd
}

check() {
  (cd flux && go vet ./sidecar && go test ./sidecar)
  dbus-run-session -- sh -c 'DBUS_SYSTEM_BUS_ADDRESS=$DBUS_SESSION_BUS_ADDRESS "$1"' sh "$srcdir/switch_test"
}

package() {
  install -Dm755 $pkgname -t "$pkgdir/usr/bin"
  install -Dm755 "$startdir/pam/sudo-hook" -t "$pkgdir/usr/lib/$pkgname"
  install -Dm755 pam_flux_iphone.so -t "$pkgdir/usr/lib/security"
  install -Dm644 "$startdir/systemd/flux-iphone-approval.socket" "$startdir/systemd/flux-iphone-approval@.service" \
    -t "$pkgdir/usr/lib/systemd/system"
  install -Dm644 "$startdir/LICENSE" -t "$pkgdir/usr/share/licenses/$pkgname"
  install -Dm644 "$startdir/README.md" -t "$pkgdir/usr/share/doc/$pkgname"
}
