package config

import (
	"fmt"
	"strings"
	"time"
)

// normalizeLatencyProbePort sets a default port when the configured port is ≤ 0.
// Must be called before validateProbePort.
func normalizeLatencyProbePort(port *int, defaultPort int) {
	if *port <= 0 {
		*port = defaultPort
	}
}

// validateProbePort validates that a latency probe port is ≤ MaxPortNumber;
// the lower bound is guaranteed by normalizeLatencyProbePort (≤0 → default),
// which must run first.
func validateProbePort(index int, protocol string, port int) error {
	if port > MaxPortNumber {
		return fmt.Errorf("latency_probe step %d: %s port must be between 1 and %d", index, protocol, MaxPortNumber)
	}
	return nil
}

func validateLatencyProbeStep(index int, step *LatencyProbeStep) error {
	protocol := strings.ToLower(strings.TrimSpace(step.Protocol))
	if protocol == "" {
		return fmt.Errorf("latency_probe step %d: protocol cannot be empty", index)
	}
	// Write the normalized protocol back: the probe engine switches on the
	// stored value, so an uppercase config entry would pass validation here
	// and then die at runtime with "unsupported probe protocol".
	step.Protocol = protocol
	switch protocol {
	case ProtoPing:
	case ProtoTCP:
		normalizeLatencyProbePort(&step.Port, DefaultProbePortHTTP)
		return validateProbePort(index, ProtoTCP, step.Port)
	case ProtoUDP, ProtoDNS, ProtoDNSTCP:
		normalizeLatencyProbePort(&step.Port, DefaultProbePortDNS)
		return validateProbePort(index, protocol, step.Port)
	case ProtoHTTP:
		normalizeLatencyProbePort(&step.Port, DefaultProbePortHTTP)
		return validateProbePort(index, ProtoHTTP, step.Port)
	case ProtoHTTPS:
		normalizeLatencyProbePort(&step.Port, DefaultProbePortHTTPS)
		return validateProbePort(index, ProtoHTTPS, step.Port)
	case ProtoHTTP3:
		normalizeLatencyProbePort(&step.Port, DefaultProbePortHTTPS)
		return validateProbePort(index, ProtoHTTP3, step.Port)
	default:
		return fmt.Errorf("latency_probe step %d: unsupported protocol %s", index, step.Protocol)
	}
	return nil
}

func validateLatencyProbeDefaults(steps []LatencyProbeStep) error {
	for i, step := range steps {
		if err := validateLatencyProbeStep(i, &steps[i]); err != nil {
			return err
		}
		if step.Timeout <= 0 {
			steps[i].Timeout = int(DefaultLatencyProbeTimeout / time.Millisecond)
		}
	}
	return nil
}
