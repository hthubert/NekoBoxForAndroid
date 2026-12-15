#!/usr/bin/env bash

source "buildScript/init/env.sh"
export CGO_ENABLED=1
export GO386=softfloat
# Android 15+ can run with 16 KB page sizes; NDK r25's linker defaults to 4 KB alignment.
export CGO_LDFLAGS="-Wl,-z,max-page-size=16384${CGO_LDFLAGS:+ $CGO_LDFLAGS}"
# gomobile builds generated modules, which do not inherit the toolchain line of libcore/go.mod
export GOTOOLCHAIN="$(sed -n 's/^toolchain //p' libcore/go.mod)"

cd libcore
rel=1 ./build.sh || exit 1
