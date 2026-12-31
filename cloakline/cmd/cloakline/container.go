package main

import (
	"strings"

	"cloakline/internal/config"
)

// applyEnvOverrides changes the two settings that differ inside a container,
// so the shipped config files keep their safe defaults everywhere else.
//
//   - CLOAKLINE_ADMIN_LISTEN replaces admin_listen. The admin listener has no
//     login of its own: set it to a non-loopback address only where something
//     else controls who can reach it, as the Caddy proxy does in deploy/.
//   - CLOAKLINE_INSPECT=off turns TLS inspection off. It works by redirecting
//     the hosts file of the machine the AI tools run on, which a container is
//     not. No value turns inspection on.
func applyEnvOverrides(ir *config.IR, getenv func(string) string) {
	if addr := getenv("CLOAKLINE_ADMIN_LISTEN"); addr != "" {
		ir.AdminListen = addr
	}
	if strings.EqualFold(getenv("CLOAKLINE_INSPECT"), "off") {
		ir.Inspect.Enabled = false
	}
}
