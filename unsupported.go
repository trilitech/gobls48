// SPDX-License-Identifier: MIT
// Copyright 2026 Nomadic Labs

//go:build !(cgo && (linux || darwin) && (amd64 || arm64))

package gobls48

// gobls48 needs cgo, on linux or darwin, on amd64 or arm64: MIRACL Core is
// built for 64-bit limbs with __int128. This undefined name stops the build
// on any other target with a message that names the requirement.
var _ = gobls48_requires_cgo_on_linux_or_darwin_on_amd64_or_arm64
