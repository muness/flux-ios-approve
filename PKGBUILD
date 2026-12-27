# Maintainer: Muness Castle
pkgname=flux-ios-approve
pkgver=0.1.5
pkgrel=1
pkgdesc='Approve sudo and desktop prompts on your iPhone with stock Flux'
arch=('aarch64' 'x86_64')
url='https://github.com/muness/flux-ios-approve'
license=('MIT')
depends=('omarchy-flux>=0.21.1' 'pam' 'polkit' 'systemd' 'util-linux' 'coreutils' 'bash')
makedepends=('git' 'go')
options=('!debug')
install=$pkgname.install
# Built inside the Flux v0.22.0 module so phone signatures are verified by
# exactly the code the installed Flux uses.
source=('flux::git+https://github.com/bjarneo/flux.git#commit=80c556d3b9244893f414ac9e9256edc2601183e7')
sha256sums=('SKIP')

prepare() {
  rm -rf flux/ios-approve
  cp -r "$startdir/cmd" flux/ios-approve
}

build() {
  cd flux
  CGO_ENABLED=0 go build -trimpath -o "$srcdir/$pkgname" ./ios-approve
  local cflags=(-Wall -Wextra -Werror)
  cc $CPPFLAGS $CFLAGS "${cflags[@]}" -fPIC -shared "$startdir/pam/pam_flux_ios_approve.c" \
    -o "$srcdir/pam_flux_ios_approve.so" $LDFLAGS -Wl,-z,defs -lpam
  # The test supplies its own libpam stubs.
  cc $CPPFLAGS $CFLAGS "${cflags[@]}" -fPIC -shared "$startdir/pam/fake_fprintd.c" \
    -o "$srcdir/pam_fprintd_fake.so" $LDFLAGS
  cc $CPPFLAGS $CFLAGS "${cflags[@]}" "$startdir/pam/approve_test.c" -o "$srcdir/approve_test" $LDFLAGS
}

check() {
  (cd flux && go vet ./ios-approve && go test ./ios-approve)
  "$srcdir/approve_test" "$srcdir/pam_fprintd_fake.so"
}

package() {
  install -Dm755 $pkgname -t "$pkgdir/usr/bin"
  install -Dm755 "$startdir/pam/sudo-hook" -t "$pkgdir/usr/lib/$pkgname"
  install -Dm755 pam_flux_ios_approve.so -t "$pkgdir/usr/lib/security"
  install -Dm644 "$startdir"/systemd/{flux-ios-approve.socket,flux-ios-approve@.service,flux-headless@.service} \
    -t "$pkgdir/usr/lib/systemd/system"
  install -Dm644 "$startdir/LICENSE" -t "$pkgdir/usr/share/licenses/$pkgname"
  install -Dm644 "$startdir/README.md" -t "$pkgdir/usr/share/doc/$pkgname"
}
