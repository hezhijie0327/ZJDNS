package cli

import (
	"fmt"
	"zjdns/config"
)

// runCheck loads and validates the configuration exactly as startup does —
// strict parse, validation, stamp resolution, record enrichment — and exits
// without binding a port: the dry run a deploy or a config pipeline runs
// before a restart.
func runCheck(configFile string) error {
	cfg, err := config.LoadConfig(configFile)
	if err != nil {
		return err
	}
	source := "built-in defaults"
	if configFile != "" {
		source = configFile
	}
	fmt.Printf("configuration ok: %s (%d listeners, %d upstreams)\n", source, len(cfg.Server.Listeners), len(cfg.Upstream))
	return nil
}
