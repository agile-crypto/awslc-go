# Releasing awslc-go

awslc-go is a Go module with cgo code that links a static AWS-LC archive. The archive is not in the module:
each consumer builds it from the pinned source with the module's own script, once per flavour. This file
says how a consumer does that, and how a maintainer tags a release.

## Using awslc-go from another module

A consumer (for example citius-server) pins a tagged release and builds the archive in its own CI.

1. Require the release:

   ```sh
   go get github.com/agile-crypto/awslc-go@v0.1.0
   ```

2. Build the archive with the module's script, from where Go put the module. The script reads
   `AWSLC_VERSION` next to it, downloads that exact source, checks its sha256 and installs `libcrypto.a`
   with an `awslc-go.pc` pkg-config file into a prefix of its own. The last line it prints is the prefix.
   Run it through `sh`: files in the Go module cache are read-only and not executable.

   ```sh
   dir=$(go list -m -f '{{.Dir}}' github.com/agile-crypto/awslc-go)

   # Default flavour: AWS-LC v5.18.0, static, every symbol prefixed (awslc_5_18_0_), so it links next to
   # OpenSSL or ossl-go. Needs curl, sha256sum, cmake, ninja, a C/C++ compiler, perl, go, nm, objcopy.
   prefix=$(sh "$dir/scripts/build-awslc.sh" | tail -n 1)

   # FIPS flavour: the AWS-LC FIPS 4.0.0 module (certificate #5596), built exactly as its Security Policy
   # section 11.1 says, unprefixed. Needs curl, sha256sum, cmake, make, a C/C++ compiler, perl, go.
   fips_prefix=$(AWSLC_FLAVOUR=fips sh "$dir/scripts/build-awslc.sh" | tail -n 1)
   ```

   The default prefixes are `~/.cache/awslc-go/v5.18.0-default` and `~/.cache/awslc-go/fips-1276fc7d`
   (`$XDG_CACHE_HOME` replaces `~/.cache`); set `AWSLC_PREFIX` to choose another, new or empty, directory.
   A second run with the same pin reuses the archive. A CI job can cache the prefix keyed on the module
   version.

3. Build and test with that flavour's `awslc-go.pc` first on `PKG_CONFIG_PATH`, and with a `GOCACHE` of the
   flavour's own. Go's cgo cache keys an object on its include path, not on the headers in it, so two
   archives behind one cache can link the wrong objects.

   ```sh
   # Default flavour.
   PKG_CONFIG_PATH="$prefix/lib/pkgconfig${PKG_CONFIG_PATH:+:$PKG_CONFIG_PATH}" \
   GOCACHE="$HOME/.cache/awslc-go/gocache-default" \
     go build ./...

   # FIPS flavour: the FIPS archive, and the build tag awslc_fips.
   PKG_CONFIG_PATH="$fips_prefix/lib/pkgconfig" \
   GOCACHE="$HOME/.cache/awslc-go/gocache-fips" \
     go build -tags awslc_fips ./...
   ```

   A binary has one flavour. A FIPS binary links the unprefixed module, so it must not link ossl-go or any
   other libcrypto; the default flavour may.

`scripts/consumer-check.sh` follows these three steps in a module outside the checkout, in both flavours,
and the `consumer` CI job runs it on every pull request.

## Tagging a release

A person tags; agents never push tags. The first release is `v0.1.0`, once the hardening and release step of
awslc-go#9 is merged.

1. Check that the epic is merged into `main` and that every CI job on `main`'s head is green: the gate and
   fips jobs (both architectures), leakcheck (both flavours), asan, and consumer (both flavours).

2. Update `CHANGELOG.md` if the release adds anything since the last entry, by pull request.

3. Tag `main`'s head with an annotated tag and push it:

   ```sh
   git fetch origin
   git switch main
   git pull --ff-only origin main
   git tag -a v0.1.0 -m "awslc-go v0.1.0: AWS-LC v5.18.0 and AWS-LC FIPS 4.0.0"
   git push origin v0.1.0
   ```

4. Check that the Go proxy serves it:

   ```sh
   GOFLAGS=-mod=mod GOPROXY=https://proxy.golang.org go list -m github.com/agile-crypto/awslc-go@v0.1.0
   ```

5. Consumers bump their pin in their own pull request (`go get github.com/agile-crypto/awslc-go@v0.1.0`).

Before 1.0 a minor version may break the API; say so in `CHANGELOG.md`. A change of `AWSLC_VERSION` (the
AWS-LC release or the FIPS module) is at least a minor version, as consumers must rebuild the archive.
