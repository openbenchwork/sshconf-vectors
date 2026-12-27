// CLI adapter for github.com/kevinburke/ssh_config (Go).
//
// Usage:
//
//	go-adapter --version
//	go-adapter --config /path/home/.ssh/config --host alpha --keys user,port
//
// Prints one JSON object:
//
//	{"ok": true, "library": "kevinburke-ssh_config", "version": "v1.6.0",
//	 "options": {"user": ["alice"]}, "unsupported": []}
//
// or {"ok": false, "library": ..., "version": ..., "error": "..."}.
package main

import (
	"encoding/json"
	"flag"
	"fmt"
	"os"
	"runtime/debug"
	"strings"

	ssh_config "github.com/kevinburke/ssh_config"
)

const modulePath = "github.com/kevinburke/ssh_config"

// Directives that OpenSSH accumulates across matching blocks. Everything else
// is first-value-wins.
var multiValueKeys = map[string]bool{
	"identityfile":    true,
	"localforward":    true,
	"remoteforward":   true,
	"sendenv":         true,
	"certificatefile": true,
}

type Response struct {
	OK          bool                `json:"ok"`
	Library     string              `json:"library"`
	Version     string              `json:"version"`
	Options     map[string][]string `json:"options,omitempty"`
	Unsupported []string            `json:"unsupported"`
	Error       string              `json:"error,omitempty"`
}

func depVersion() string {
	if info, ok := debug.ReadBuildInfo(); ok {
		for _, dep := range info.Deps {
			if dep.Path == modulePath && dep.Version != "" && dep.Version != "(devel)" {
				return dep.Version
			}
		}
	}
	return "v1.6.0"
}

func fail(version, msg string) Response {
	return Response{OK: false, Library: "kevinburke-ssh_config", Version: version, Error: msg, Unsupported: []string{}}
}

func run(configPath, host string, keys []string, version string) Response {
	// ConfigFinder makes ssh_config use only the given file (no /etc/ssh or
	// ~/.ssh fallback). Include directives inside it still resolve relative
	// to the user's home directory, like OpenSSH.
	settings := &ssh_config.UserSettings{}
	settings.ConfigFinder(func() string { return configPath })

	options := map[string][]string{}
	for _, rawKey := range keys {
		key := strings.ToLower(strings.TrimSpace(rawKey))
		if key == "" {
			continue
		}
		values, err := settings.GetAllStrict(host, key)
		if err != nil {
			return fail(version, err.Error())
		}
		cleaned := make([]string, 0, len(values))
		for _, v := range values {
			if v != "" {
				cleaned = append(cleaned, v)
			}
		}
		if len(cleaned) == 0 {
			continue
		}
		if !multiValueKeys[key] {
			cleaned = cleaned[:1]
		}
		options[key] = cleaned
	}
	return Response{
		OK:          true,
		Library:     "kevinburke-ssh_config",
		Version:     version,
		Options:     options,
		Unsupported: []string{},
	}
}

func main() {
	versionFlag := flag.Bool("version", false, "print adapter version and exit")
	configPath := flag.String("config", "", "path to ssh_config file")
	host := flag.String("host", "", "host alias to resolve")
	keysFlag := flag.String("keys", "", "comma separated option keys to extract")
	flag.Parse()

	version := depVersion()
	if *versionFlag {
		fmt.Printf("kevinburke-ssh_config %s %s\n", version, strings.TrimPrefix(runtimeVersion(), "go"))
		return
	}
	if *configPath == "" || *host == "" {
		fmt.Fprintln(os.Stderr, "--config and --host are required")
		os.Exit(2)
	}
	var keys []string
	for _, k := range strings.Split(*keysFlag, ",") {
		if strings.TrimSpace(k) != "" {
			keys = append(keys, k)
		}
	}
	resp := run(*configPath, *host, keys, version)
	enc := json.NewEncoder(os.Stdout)
	enc.SetEscapeHTML(false)
	if err := enc.Encode(resp); err != nil {
		fmt.Fprintln(os.Stderr, err)
		os.Exit(2)
	}
	if !resp.OK {
		os.Exit(1)
	}
}

func runtimeVersion() string {
	// debug.ReadBuildInfo().GoVersion looks like "go1.27.5".
	var out string
	if info, ok := debug.ReadBuildInfo(); ok {
		out = info.GoVersion
	}
	return out
}
