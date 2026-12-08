package resolver_test

// The resolver's test binary constructs full transport.Stacks; the line
// packages register via init and this blank import set mounts them.

import (
	_ "zjdns/server/transport/dnscrypt"
	_ "zjdns/server/transport/odoh"
	_ "zjdns/server/transport/plain"
	_ "zjdns/server/transport/tlcp"
	_ "zjdns/server/transport/tls"
)
