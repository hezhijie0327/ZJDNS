package main

import (
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"zjdns/cmd/zjdns/cli"
	"zjdns/config"
	"zjdns/internal/log"
	"zjdns/server"
)

// errLogged marks an error whose message was already emitted by run() with
// the component-appropriate prefix; main must not log it again.
var errLogged = errors.New("error already logged")

func main() {
	configFile, exitAfter, exitCode := cli.ParseFlags(os.Args, cli.Build{ProjectName: ProjectName, Version: productVersion()})
	if exitAfter {
		os.Exit(exitCode)
	}

	if err := run(configFile); err != nil {
		if !errors.Is(err, errLogged) {
			log.Errorf("SERVER: run failed: %v", err)
		}
		os.Exit(1)
	}
}

// run executes the server lifecycle. Errors returned here trigger a non-zero
// exit; defer statements in this function run normally (unlike in main with
// direct os.Exit calls — special commands exit via ParseFlags above).
func run(configFile string) error {
	if _, err := fmt.Print(banner(getVersion())); err != nil {
		fmt.Fprintf(os.Stderr, "warning: writing banner: %v\n", err)
	}

	cfg, err := config.LoadConfig(configFile)
	if err != nil {
		log.Errorf("CONFIG: config load failed: %v", err)
		return errLogged
	}

	if configFile != "" {
		server.SetRootFilesDir(filepath.Dir(configFile))
	}

	srv, err := server.New(cfg)
	if err != nil {
		log.Errorf("SERVER: server creation failed: %v", err)
		return errLogged
	}

	if err := srv.Start(); err != nil {
		log.Errorf("SERVER: server startup failed: %v", err)
		return errLogged
	}
	return nil
}
