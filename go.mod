module zjdns

go 1.27.5

require (
	codeberg.org/miekg/dns v0.6.158
	gitee.com/Trisia/gotlcp v1.6.3
	github.com/cloudflare/circl v1.6.6-0.20261216164134-db2e483979aa
	github.com/emmansun/gmsm v0.45.5
	github.com/klauspost/compress v1.21.1-0.20261216164753-fb451bf902c4
	github.com/pion/dtls/v4 v4.0.4-0.20261211013042-105142842912
	github.com/quic-go/quic-go v0.66.1-0.20261216012122-9e5983c62b13
	github.com/smallstep/pkcs7 v0.3.0
	gitlab.com/go-extension/tls v0.0.0-20261217194938-f4b313dc0b8f
	golang.org/x/crypto v0.62.0
	golang.org/x/net v0.65.0
	golang.org/x/sync v0.25.0
	golang.org/x/sys v0.51.0
)

require (
	github.com/RyuaNerin/go-krypto v1.3.0 // indirect
	github.com/blang/semver/v4 v4.0.0 // indirect
	github.com/cronokirby/saferith v0.33.1-0.20250226174546-1f11f94ce488 // indirect
	github.com/dgryski/go-camellia v0.0.0-20191119043421-69a8a13fb23d // indirect
	github.com/molecule-man/go-brrr v1.3.1 // indirect
	github.com/pion/logging v0.2.4 // indirect
	github.com/pion/transport/v5 v5.1.7 // indirect
	github.com/pmorjan/kmod v1.1.1 // indirect
	github.com/puzpuzpuz/xsync/v4 v4.5.2 // indirect
	github.com/quic-go/qpack v0.6.0 // indirect
	github.com/rogpeppe/go-internal v1.15.0 // indirect
	gitlab.com/CoiaPrant/lib v0.0.0-20261214211855-db6ef1bc11c8 // indirect
	gitlab.com/go-extension/aes-ccm v0.0.0-20261214163923-87d88c8ae07d // indirect
	gitlab.com/go-extension/ffdh v0.0.0-20251208192952-367b797915cb // indirect
	gitlab.com/go-extension/hash v0.0.0-20250912170447-263d1d8375e4 // indirect
	gitlab.com/go-extension/io v0.0.0-20260929105507-614496a44375 // indirect
	gitlab.com/go-extension/rand v0.0.0-20261128182600-756dfcfec01a // indirect
	gitlab.com/go-extension/utils v0.0.0-20251006173700-b62b19cda891 // indirect
	go.uber.org/mock v0.6.0 // indirect
	golang.org/x/text v0.45.0 // indirect
)

replace gitlab.com/go-extension/tls => ./.patched/etls

replace gitee.com/Trisia/gotlcp => ./.patched/gotlcp
