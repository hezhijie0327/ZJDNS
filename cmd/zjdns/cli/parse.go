package cli

import (
	"flag"
	"fmt"
	"os"
	"runtime"
	"zjdns/config"
)

// Build is the link-time identity of the binary: ProjectName is the brand
// (-X main.ProjectName) and Version the server's own version string.
type Build struct {
	ProjectName string
	Version     string
}

// ParseFlags parses command-line arguments and handles special commands.
// The build identity is applied to config before anything prints, so --help,
// --version and --generate-config on a rebranded binary carry the override
// instead of the compile-time default.  Returns the config file path (empty
// for default config), whether the caller should exit (true after running a
// special command), and the exit code to use: 0 for success (-h/--version
// and successful special commands), 1 for command failures (parse errors,
// probe/generate/dnsstamp failures), and 2 for flag-parse errors.  When
// exitAfter is false the exit code is ignored.
func ParseFlags(osArgs []string, build Build) (configFile string, exitAfter bool, exitCode int) {
	if build.ProjectName != "" {
		config.DefaultProjectName = build.ProjectName
	}
	if build.Version != "" {
		config.DefaultVersion = build.Version
	}

	// ── Flags ────────────────────────────────────────────────────────────
	var (
		// Server
		configFileFlag string
		showVersion    bool
		checkConfig    bool

		// Generate config
		generateConfig   bool
		dnscrypt         bool
		dnscryptProvider string
		dnscryptAddr     string

		// DNS stamp
		runDNSStamp    bool
		dnsStampDecode bool
		dnsStampEncode bool

		// DNS stamp encode
		stampProto     string
		stampAddr      string
		stampProvider  string
		stampPublicKey string
		stampPath      string
		stampProps     uint64

		// Probe
		runProbeFlag   bool
		probePipeline  bool
		probeConnReuse bool
		probeIdleTO    bool
		probeMQType    bool
		probeKeepalive bool
	)

	fs := flag.NewFlagSet(osArgs[0], flag.ContinueOnError)

	// Server
	fs.StringVar(&configFileFlag, "config", "", "Configuration file path (JSON format)")
	fs.BoolVar(&showVersion, "version", false, "Show version information and exit")
	fs.BoolVar(&checkConfig, "check", false, "Validate the configuration file and exit")

	// Generate config
	fs.BoolVar(&generateConfig, "generate-config", false, "Generate example configuration")
	fs.BoolVar(&dnscrypt, "dnscrypt", false, "Generate DNSCrypt configuration (with --generate-config)")
	fs.StringVar(&dnscryptProvider, "provider", "", "Provider name for DNSCrypt config")
	fs.StringVar(&dnscryptAddr, "addr", "127.0.0.1:8443", "Server address for DNSCrypt stamp")

	// DNS stamp
	fs.BoolVar(&runDNSStamp, "dnsstamp", false, "Decode or encode an sdns:// DNS stamp")
	fs.BoolVar(&dnsStampDecode, "decode", false, "Decode mode for --dnsstamp")
	fs.BoolVar(&dnsStampEncode, "encode", false, "Encode mode for --dnsstamp")

	// Probe
	fs.BoolVar(&runProbeFlag, "probe", false, "Probe upstream server capabilities")
	fs.BoolVar(&probePipeline, "pipeline", false, "Test RFC 7766 query pipelining (with --probe)")
	fs.BoolVar(&probeConnReuse, "conn-reuse", false, "Test RFC 1035 connection reuse (with --probe)")
	fs.BoolVar(&probeIdleTO, "idle-timeout", false, "Measure server idle timeout (with --probe)")
	fs.BoolVar(&probeKeepalive, "keepalive", false, "Probe RFC 7828 EDNS TCP keepalive support (requires --probe)")
	fs.BoolVar(&probeMQType, "mqtype", false, "Test RFC 10029 MQTYPE support (with --probe)")

	// DNS stamp encode
	fs.StringVar(&stampProto, "proto", "", "Stamp protocol: plain, dnscrypt, doh, dot, doq, odoh-target, dnscrypt-relay, odoh-relay")
	fs.StringVar(&stampAddr, "stamp-addr", "", "Server address for stamp encode (host:port)")
	fs.StringVar(&stampProvider, "provider-name", "", "Provider name (DNSCrypt) or TLS SNI (DoT/DoQ/DoH)")
	fs.StringVar(&stampPublicKey, "public-key", "", "DNSCrypt Ed25519 public key (hex, 64 chars)")
	fs.StringVar(&stampPath, "path", "/dns-query", "HTTP path for DoH/ODoH stamps")
	fs.Uint64Var(&stampProps, "props", 0, "Informal properties bitmask (1=DNSSEC, 2=NoLog, 4=NoFilter)")

	// ── Usage ────────────────────────────────────────────────────────────
	fs.Usage = func() {
		fmt.Fprintf(os.Stderr, "%s Server - High Performance DNS Server\n\n", config.DefaultProjectName)
		fmt.Fprintf(os.Stderr, "Version: %s (%s)\n\n", config.DefaultVersion, runtime.Version())
		fmt.Fprintf(os.Stderr, "Usage:\n")
		fmt.Fprintf(os.Stderr, "  %s --config <file>              # Start with config file\n", fs.Name())
		fmt.Fprintf(os.Stderr, "  %s                              # Start with default config\n", fs.Name())
		fmt.Fprintf(os.Stderr, "  %s --version                    # Show version information\n", fs.Name())
		fmt.Fprintf(os.Stderr, "  %s --check [--config <file>]   # Validate a configuration and exit\n", fs.Name())
		fmt.Fprintf(os.Stderr, "  %s --generate-config            # Generate example config\n", fs.Name())
		fmt.Fprintf(os.Stderr, "  %s --generate-config --dnscrypt --provider <name> [--addr <addr>]\n", fs.Name())
		fmt.Fprintf(os.Stderr, "  %s --dnsstamp --decode <stamp>  # Decode an sdns:// stamp to upstream JSON\n", fs.Name())
		fmt.Fprintf(os.Stderr, "  %s --dnsstamp --encode --proto <type> --stamp-addr <addr> [--provider-name <name>] [--public-key <hex>] [--path <path>] [--props <n>]\n", fs.Name())
		fmt.Fprintf(os.Stderr, "  %s --probe --pipeline    tcp://host:port  # Test RFC 7766 query pipelining\n", fs.Name())
		fmt.Fprintf(os.Stderr, "  %s --probe --conn-reuse  tcp://host:port  # Test RFC 1035 connection reuse\n", fs.Name())
		fmt.Fprintf(os.Stderr, "  %s --probe --idle-timeout tcp://host:port  # Measure server idle timeout\n", fs.Name())
		fmt.Fprintf(os.Stderr, "  %s --probe --mqtype      tcp://host:port  # Test RFC 10029 MQTYPE support (udp:// works too)\n", fs.Name())
		fmt.Fprintf(os.Stderr, "  %s --probe --keepalive   tcp://host:port  # Probe RFC 7828 EDNS TCP keepalive\n", fs.Name())
		fmt.Fprintf(os.Stderr, "\n")
	}

	// ── Help ─────────────────────────────────────────────────────────────
	for _, arg := range osArgs[1:] {
		if arg == "-h" || arg == "--help" {
			fs.Usage()
			return "", true, 0
		}
	}

	// ── Parse ────────────────────────────────────────────────────────────
	if err := fs.Parse(osArgs[1:]); err != nil {
		return "", true, 2
	}

	// ── Special-mode exclusivity ─────────────────────────────────────────
	// The dispatch below is a priority chain; conflicting modes must be
	// diagnosed instead of silently running only the first one. The probe
	// sub-modes are checked against the special modes too: --version
	// --pipeline would otherwise silently swallow the probe request.
	modes := 0
	for _, on := range []bool{showVersion, checkConfig, generateConfig, runDNSStamp, runProbeFlag} {
		if on {
			modes++
		}
	}
	if modes > 1 {
		fmt.Fprintln(os.Stderr, "error: --version, --check, --generate-config, --dnsstamp and --probe are mutually exclusive")
		return "", true, 1
	}
	probeModes := 0
	for _, on := range []bool{probePipeline, probeConnReuse, probeIdleTO, probeMQType, probeKeepalive} {
		if on {
			probeModes++
		}
	}
	if probeModes > 1 {
		fmt.Fprintln(os.Stderr, "error: --pipeline, --conn-reuse, --idle-timeout, --mqtype and --keepalive are mutually exclusive")
		return "", true, 1
	}
	if probeModes > 0 && !runProbeFlag {
		fmt.Fprintln(os.Stderr, "error: --pipeline, --conn-reuse, --idle-timeout, --mqtype and --keepalive require --probe")
		return "", true, 1
	}
	if runProbeFlag && probeModes == 0 {
		fmt.Fprintln(os.Stderr, "error: --probe requires one of --pipeline, --conn-reuse, --idle-timeout, --mqtype or --keepalive")
		return "", true, 1
	}
	// --dnsstamp sub-modes: --decode and --encode are mutually exclusive —
	// the dispatch below silently runs decode when both are set.
	if dnsStampDecode && dnsStampEncode {
		fmt.Fprintln(os.Stderr, "error: --decode and --encode are mutually exclusive")
		return "", true, 1
	}
	// Flags that only make sense under their parent mode are diagnosed
	// instead of silently ignored.
	if (dnsStampDecode || dnsStampEncode) && !runDNSStamp {
		fmt.Fprintln(os.Stderr, "error: --decode and --encode require --dnsstamp")
		return "", true, 1
	}
	if (dnscrypt || dnscryptProvider != "" || dnscryptAddr != "127.0.0.1:8443") && !generateConfig {
		fmt.Fprintln(os.Stderr, "error: --dnscrypt, --provider and --addr require --generate-config")
		return "", true, 1
	}

	// ── Dispatch ─────────────────────────────────────────────────────────
	// --version
	if showVersion {
		fmt.Printf("%s Server\nVersion: %s (%s)\n", config.DefaultProjectName, config.DefaultVersion, runtime.Version())
		return "", true, 0
	}

	// --check: the configuration is loaded and validated exactly as a real
	// start would, then the process exits without binding anything.
	if checkConfig {
		if err := runCheck(configFileFlag); err != nil {
			fmt.Fprintf(os.Stderr, "check: %v\n", err)
			return "", true, 1
		}
		return "", true, 0
	}

	// --generate-config
	if generateConfig {
		if dnscrypt {
			output, err := generateDNSCryptConfig(dnscryptProvider, dnscryptAddr)
			if err != nil {
				fmt.Fprintf(os.Stderr, "generate-config: %v\n", err)
				return "", true, 1
			}
			fmt.Println(output)
		} else {
			output, err := generateExampleConfig()
			if err != nil {
				fmt.Fprintf(os.Stderr, "generate-config: %v\n", err)
				return "", true, 1
			}
			fmt.Println(output)
		}
		return "", true, 0
	}

	// --probe
	if runProbeFlag {
		args := fs.Args()
		if len(args) < 1 {
			fmt.Fprintf(os.Stderr, "Usage: %s --probe --pipeline|--conn-reuse|--idle-timeout|--mqtype|--keepalive <tcp://host:port|tls://host:port|udp://host:port>\n", fs.Name())
			return "", true, 1
		}
		var probeType string
		switch {
		case probePipeline:
			probeType = "pipeline"
		case probeConnReuse:
			probeType = "conn-reuse"
		case probeIdleTO:
			probeType = "idle-timeout"
		case probeMQType:
			probeType = "mqtype"
		case probeKeepalive:
			probeType = "keepalive"
		default:
			fmt.Fprintf(os.Stderr, "Usage: %s --probe --pipeline|--conn-reuse|--idle-timeout|--mqtype|--keepalive <tcp://host:port|tls://host:port|udp://host:port>\n", fs.Name())
			return "", true, 1
		}
		if err := runProbe(probeType, args[0]); err != nil {
			fmt.Fprintf(os.Stderr, "probe: %v\n", err)
			return "", true, 1
		}
		return "", true, 0
	}

	// --dnsstamp
	if runDNSStamp {
		switch {
		case dnsStampDecode:
			args := fs.Args()
			if len(args) < 1 {
				fmt.Fprintf(os.Stderr, "Usage: %s --dnsstamp --decode <sdns://...>\n", fs.Name())
				return "", true, 1
			}
			if err := RunDNSStampDecode(args[0]); err != nil {
				fmt.Fprintf(os.Stderr, "dnsstamp decode: %v\n", err)
				return "", true, 1
			}
		case dnsStampEncode:
			if err := RunDNSStampEncode(stampProto, stampAddr, stampProvider, stampPublicKey, stampPath, stampProps); err != nil {
				fmt.Fprintf(os.Stderr, "dnsstamp encode: %v\n", err)
				return "", true, 1
			}
		default:
			fmt.Fprintf(os.Stderr, "Usage: %s --dnsstamp --decode <stamp> | --dnsstamp --encode [options]\n", fs.Name())
			return "", true, 1
		}
		return "", true, 0
	}

	// Default: start server
	return configFileFlag, false, 0
}
