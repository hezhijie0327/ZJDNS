// Line registration wiring: the transport line packages self-register via
// init, and this blank import set is the one place that mounts them into
// the binary.  Adding a line = its package here.

package server

import (
	_ "zjdns/server/transport/dnscrypt"
	_ "zjdns/server/transport/odoh"
	_ "zjdns/server/transport/plain"
	_ "zjdns/server/transport/tlcp"
	_ "zjdns/server/transport/tls"
)
