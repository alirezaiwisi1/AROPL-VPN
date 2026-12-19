// Copyright (c) 2026 parsa222 and the PattNG contributors.
// Ported from patterniha/xray-core transport/internet/decoy (MPL-2.0),
// commit 5db20fafccfbe98c9209d330e64dbdefe3983c35.
// This file is distributed under the Mozilla Public License 2.0; see
// LICENSE-MPL-2.0 in this folder. Source: https://github.com/patterniha/xray-core
// Changes: this platform had no port in the source either; it returns no
// connection, so every caller sends its ClientHello unchanged.

//go:build !linux

package tlsdecoy

import (
	"errors"
	"net"
)

// available is false: this platform has no swap.
const available = false

// newDecoyConn returns no connection on a platform without the socket
// calls the swap needs (sendfile, splice, TCP_INFO on the raw socket).
func newDecoyConn(net.Conn, *decoyOption) (net.Conn, error) {
	return nil, errors.New("the decoy needs Linux or Android sockets")
}
