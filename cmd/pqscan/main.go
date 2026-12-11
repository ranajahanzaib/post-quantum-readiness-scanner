package main

import (
	"context"
	"encoding/json"
	"flag"
	"fmt"
	"os"
	"os/signal"
	"strings"
	"time"

	"github.com/ranajahanzaib/post-quantum-readiness-scanner/internal/analyzers"
	"github.com/ranajahanzaib/post-quantum-readiness-scanner/internal/models"
	"github.com/ranajahanzaib/post-quantum-readiness-scanner/internal/reporting"
	standardsregistry "github.com/ranajahanzaib/post-quantum-readiness-scanner/internal/standards"
	"github.com/ranajahanzaib/post-quantum-readiness-scanner/internal/tlsprobe"
)

const version = "0.1.0"

func main() {
	if len(os.Args) < 2 {
		usage()
		os.Exit(2)
	}
	switch os.Args[1] {
	case "standards":
		standards()
	case "version":
		fmt.Println(version)
	case "repo":
		repo(os.Args[2:])
	case "tls":
		probe(os.Args[2:])
	case "doctor":
		fmt.Printf("pqscan %s · Go AST repository analysis · verified Go TLS probing (negotiated group unavailable)\n", version)
	default:
		usage()
		os.Exit(2)
	}
}
func usage() {
	fmt.Fprintln(os.Stderr, `pqscan <doctor|repo|tls|standards|version>
  pqscan repo <directory> [--format json|csv|sarif|cbom]
  pqscan tls <authorized-hostname:port> [--provider go|openssl] [--group GROUP] [--ca-file PATH]
  pqscan standards`)
}
func repo(args []string) {
	fs := flag.NewFlagSet("repo", flag.ExitOnError)
	format := fs.String("format", "json", "output format: json, csv, sarif, cbom")
	positional, err := parseRepoArgs(args, fs, format)
	if err != nil || len(positional) != 1 {
		usage()
		os.Exit(2)
	}
	started := time.Now().UTC()
	ctx, cancel := signal.NotifyContext(context.Background(), os.Interrupt)
	defer cancel()
	f, n, w, err := (analyzers.GoAnalyzer{}).ScanContext(ctx, positional[0])
	if err != nil {
		fatal(err)
	}
	s := models.Scan{SchemaVersion: models.SchemaVersion, ScannerVersion: version, Target: positional[0], StartedAt: started, FinishedAt: time.Now().UTC(), FilesScanned: n, Findings: f, Warnings: w}
	if err := reporting.Write(os.Stdout, *format, s); err != nil {
		fatal(err)
	}
	if len(f) > 0 {
		os.Exit(1)
	}
}

func parseRepoArgs(args []string, fs *flag.FlagSet, format *string) ([]string, error) {
	filtered := make([]string, 0, len(args))
	for i := 0; i < len(args); i++ {
		if args[i] == "--format" || args[i] == "-format" {
			if i+1 >= len(args) {
				return nil, fmt.Errorf("missing format")
			}
			*format = args[i+1]
			i++
			continue
		}
		if strings.HasPrefix(args[i], "--format=") {
			*format = strings.TrimPrefix(args[i], "--format=")
			continue
		}
		filtered = append(filtered, args[i])
	}
	if err := fs.Parse(filtered); err != nil {
		return nil, err
	}
	return fs.Args(), nil
}

func standards() { _, _ = os.Stdout.Write(standardsregistry.Registry) }
func probe(args []string) {
	fs := flag.NewFlagSet("tls", flag.ExitOnError)
	provider := fs.String("provider", "go", "TLS provider: go or openssl")
	group := fs.String("group", "", "restrict OpenSSL to one named group")
	caFile := fs.String("ca-file", "", "optional CA bundle for private PKI validation")
	positional, err := parseTLSArgs(args, fs)
	if err != nil || len(positional) != 1 {
		usage()
		os.Exit(2)
	}
	var o models.TLSObservation
	switch *provider {
	case "go":
		if *group != "" || *caFile != "" {
			fatal(fmt.Errorf("--group and --ca-file require --provider openssl"))
		}
		o = tlsprobe.Probe(context.Background(), positional[0])
	case "openssl":
		o = tlsprobe.ProbeOpenSSL(context.Background(), positional[0], *group, *caFile)
	default:
		fatal(fmt.Errorf("provider must be go or openssl"))
	}
	write(o)
	if o.Error != "" {
		os.Exit(1)
	}
}
func parseTLSArgs(args []string, fs *flag.FlagSet) ([]string, error) {
	flags, positional := []string{}, []string{}
	values := map[string]bool{"--provider": true, "-provider": true, "--group": true, "-group": true, "--ca-file": true, "-ca-file": true}
	for i := 0; i < len(args); i++ {
		arg := args[i]
		matched := false
		for name := range values {
			if arg == name {
				if i+1 >= len(args) {
					return nil, fmt.Errorf("missing value for %s", name)
				}
				flags = append(flags, arg, args[i+1])
				i++
				matched = true
				break
			}
			if strings.HasPrefix(arg, name+"=") {
				flags = append(flags, arg)
				matched = true
				break
			}
		}
		if !matched {
			positional = append(positional, arg)
		}
	}
	ordered := append(flags, positional...)
	if err := fs.Parse(ordered); err != nil {
		return nil, err
	}
	return fs.Args(), nil
}

func write(v any) {
	e := json.NewEncoder(os.Stdout)
	e.SetIndent("", "  ")
	if err := e.Encode(v); err != nil {
		fatal(err)
	}
}
func fatal(err error) { fmt.Fprintln(os.Stderr, "pqscan:", err); os.Exit(2) }
