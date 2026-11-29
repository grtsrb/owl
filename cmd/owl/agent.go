//go:build !owlclient

package main

import (
	"context"
	"encoding/json"
	"flag"
	"log/slog"
	"os"
	"os/signal"
	"syscall"
	"time"

	"k8s.io/client-go/kubernetes"
	"k8s.io/client-go/rest"
	"k8s.io/client-go/tools/clientcmd"

	"owl/internal/agent"
)

func init() { commands["agent"] = runAgent }

func runAgent(args []string) error {
	fs := flag.NewFlagSet("agent", flag.ExitOnError)
	kubeconfig := fs.String("kubeconfig", "", "path to kubeconfig (default: in-cluster, then $KUBECONFIG / ~/.kube/config)")
	kubeContext := fs.String("context", "", "kubeconfig context to use (out-of-cluster only)")
	once := fs.Bool("once", false, "collect and push once, then exit")
	printOnly := fs.Bool("print", false, "collect once and print the snapshot as JSON instead of pushing")
	interval := fs.Duration("interval", envDuration("OWL_INTERVAL", 15*time.Minute), "collection interval")
	server := fs.String("server", os.Getenv("OWL_SERVER_URL"), "server base URL (env OWL_SERVER_URL)")
	docker := fs.Bool("docker", os.Getenv("OWL_AGENT_DOCKER") == "true",
		"report this Docker host instead of a Kubernetes cluster, through the socket proxy in DOCKER_HOST (env OWL_AGENT_DOCKER=true)")
	_ = fs.Parse(args)

	log := slog.New(slog.NewJSONHandler(os.Stderr, nil))
	var col agent.Source
	if *docker {
		base, err := agent.DockerBaseURL(os.Getenv("DOCKER_HOST"))
		if err != nil {
			return err
		}
		dpkgDir := os.Getenv("OWL_DPKG_DIR") // the host's /var/lib/dpkg, mounted read-only (milestone 17)
		if dpkgDir == "" {
			dpkgDir = agent.DefaultDpkgDir
		}
		col = &agent.DockerCollector{BaseURL: base, Version: version, HTTP: agent.NewDockerHTTPClient(),
			DpkgDir: dpkgDir, Log: log}
	} else {
		cfg, err := kubeConfig(*kubeconfig, *kubeContext)
		if err != nil {
			return err
		}
		cfg.UserAgent = "owl-agent/" + version
		cfg.QPS, cfg.Burst = 5, 10 // be gentle with the API server
		client, err := kubernetes.NewForConfig(cfg)
		if err != nil {
			return err
		}
		col = &agent.Collector{Client: client, Version: version}
	}

	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()

	if *printOnly {
		snap, err := col.Collect(ctx)
		if err != nil {
			return err
		}
		enc := json.NewEncoder(os.Stdout)
		enc.SetIndent("", "  ")
		return enc.Encode(snap)
	}

	a := &agent.Agent{
		Source:  col,
		Version: version,
		Log:     log,
		HTTP:    agent.NewHTTPClient(),
		Config: agent.Config{
			ServerURL: *server,
			Token:     os.Getenv("OWL_TOKEN"), // env only: never accept the token as a flag (shows in ps)
			Interval:  *interval,
			Timeout:   5 * time.Minute,

			AllowInsecureHTTP: os.Getenv("OWL_ALLOW_INSECURE_HTTP") == "true",
		},
	}
	if *once {
		return a.RunOnce(ctx)
	}
	return a.Run(ctx)
}

func kubeConfig(path, kubeContext string) (*rest.Config, error) {
	if path == "" && kubeContext == "" {
		if cfg, err := rest.InClusterConfig(); err == nil {
			return cfg, nil
		}
	}
	rules := clientcmd.NewDefaultClientConfigLoadingRules()
	if path != "" {
		rules.ExplicitPath = path
	}
	return clientcmd.NewNonInteractiveDeferredLoadingClientConfig(rules,
		&clientcmd.ConfigOverrides{CurrentContext: kubeContext}).ClientConfig()
}

func envDuration(key string, def time.Duration) time.Duration {
	if v := os.Getenv(key); v != "" {
		if d, err := time.ParseDuration(v); err == nil {
			return d
		}
	}
	return def
}

// agentUsage: the usage text for `owl agent` (the full and the agent builds, not the client).
const agentUsage = `
server-side commands:
  agent        collect workload inventory from a cluster and push it to the server
`
