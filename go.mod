module zjdns

go 1.27.5

require (
	codeberg.org/miekg/dns v0.6.158
	gitee.com/Trisia/gotlcp v1.6.3
	github.com/cloudflare/circl v1.6.6-0.20261216164134-db2e483979aa
	github.com/emmansun/gmsm v0.45.7-0.20261223082100-f0ed865081ce
	github.com/klauspost/compress v1.21.1-0.20261222150103-16d07393b3b0
	github.com/pion/dtls/v4 v4.0.4
	github.com/quic-go/quic-go v0.67.1-0.20261222100030-500c021cc0ba
	github.com/tarantool/go-gostcrypto v0.2.0
	gitlab.com/go-extension/tls v0.0.0-20261223122854-ad32dd5c963b
	gitlab.com/go-extension/tlsfinger v0.0.0-20261220204114-6ba1e87f74bd
	golang.org/x/crypto v0.62.1-0.20261222204925-9fdfd382df7f
	golang.org/x/net v0.65.1-0.20261217202011-75aa760ea88c
	golang.org/x/sync v0.25.0
	golang.org/x/sys v0.51.1-0.20261222180422-cbc2f6131de5
)

require (
	github.com/RyuaNerin/go-krypto v1.3.0 // indirect
	github.com/blang/semver/v4 v4.0.0 // indirect
	github.com/dgryski/go-camellia v0.0.0-20191119043421-69a8a13fb23d // indirect
	github.com/ericlagergren/aegis v0.0.0-20250325060835-cd0defd64358 // indirect
	github.com/ericlagergren/subtle v0.0.0-20220507045147-890d697da010 // indirect
	github.com/molecule-man/go-brrr v1.3.1 // indirect
	github.com/pion/logging v0.2.4 // indirect
	github.com/pion/transport/v5 v5.1.7 // indirect
	github.com/puzpuzpuz/xsync/v4 v4.5.2 // indirect
	github.com/quic-go/qpack v0.6.0 // indirect
	gitlab.com/CoiaPrant/lib v0.0.0-20261223100101-a240cbf26310 // indirect
	gitlab.com/go-extension/hash v0.0.0-20250912170447-263d1d8375e4 // indirect
	gitlab.com/go-extension/io v0.0.0-20261221094658-c48bc7ddff94 // indirect
	gitlab.com/go-extension/rand v0.0.0-20261128182600-756dfcfec01a // indirect
	go.uber.org/mock v0.6.0 // indirect
	golang.org/x/text v0.45.0 // indirect
)

replace gitlab.com/go-extension/tls => ./.patched/etls

replace gitee.com/Trisia/gotlcp => ./.patched/gotlcp
