package cli

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"net/url"
	"os"
	"slices"
	"strings"
	"time"
)

// The few changes the CLI makes (decided 2026-11-18): clusters for GitOps bootstrapping, backups,
// and users (users.go). Everything else stays in the web UI.

// agentSecretYAML is the agent's Secret, the same as the UI's (web/src/api.ts agentSecretYAML).
func agentSecretYAML(serverURL, token string) string {
	q := func(s string) string { b, _ := json.Marshal(s); return string(b) }
	if serverURL == "" {
		serverURL = "https://SET-SERVER-URL-IN-SETTINGS"
	}
	lines := []string{
		"# Agent token for Owl. Apply, then delete this file:",
		"#   kubectl apply -f <this file>",
		"apiVersion: v1",
		"kind: Secret",
		"metadata:",
		"  name: owl-agent",
		"  namespace: owl",
		"type: Opaque",
		"stringData:",
		"  OWL_SERVER_URL: " + q(serverURL),
		"  OWL_TOKEN: " + q(token),
	}
	if strings.HasPrefix(serverURL, "http://") {
		lines = append(lines, `  OWL_ALLOW_INSECURE_HTTP: "true" # plain HTTP: local development only`)
	}
	return strings.Join(lines, "\n") + "\n"
}

type tokenAnswer struct {
	Cluster clusterJSON `json:"cluster"`
	Token   string      `json:"token"`
}

// printSourceToken prints a new token for a cluster (printAgentToken) or a host: the token alone, the
// host's .env (-o env), JSON, or writes the .env to envFile.
func (a *App) printSourceToken(ctx context.Context, c *client, kind, out, envFile string, t tokenAnswer) error {
	if kind != "host" {
		if out == "env" {
			out = "text"
		}
		return a.printAgentToken(ctx, c, out, t)
	}
	if envFile == "" && out == "text" {
		fmt.Fprintf(a.Stderr, "host %s (%s, %s) — agent token, shown only once (put it in the host's .env as OWL_TOKEN, or use -o env / --env-file):\n",
			t.Cluster.Name, t.Cluster.Stage, t.Cluster.Tenant)
		_, err := fmt.Fprintln(a.Stdout, t.Token)
		return err
	}
	if out == "json" && envFile == "" {
		return a.printJSON(t)
	}
	var s struct {
		ServerURL string `json:"serverURL"`
	}
	if err := c.do(ctx, http.MethodGet, "/api/v1/settings", nil, &s); err != nil {
		return fmt.Errorf("the token was created but the server URL couldn't be read (%w) — the token is: %s", err, t.Token)
	}
	env := hostEnvFile(s.ServerURL, t.Token)
	if envFile == "" {
		_, err := fmt.Fprint(a.Stdout, env)
		return err
	}
	// O_EXCL: never over an existing file (checked before creating the token too; this closes the race).
	fh, err := os.OpenFile(envFile, os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0o600)
	if err != nil {
		return fmt.Errorf("the token was created but %s couldn't be written (%w) — the token is: %s", envFile, err, t.Token)
	}
	if _, err := fh.WriteString(env); err != nil {
		fh.Close()
		return fmt.Errorf("writing %s: %w — the token is: %s", envFile, err, t.Token)
	}
	if err := fh.Close(); err != nil {
		return err
	}
	fmt.Fprintf(a.Stderr, "host %s: wrote %s (mode 0600). Next, on the host, next to compose.yaml (%s/api/v1/agent/host-compose):\n"+
		"  set DOCKER_GID in it: stat -c %%g /var/run/docker.sock\n  docker compose up -d\n", t.Cluster.Name, envFile, strings.TrimRight(s.ServerURL, "/"))
	if out == "json" {
		return a.printJSON(t)
	}
	return nil
}

// hostEnvFile is the .env next to a Docker host's compose.yaml (same as the web UI's hostEnvFile).
func hostEnvFile(serverURL, token string) string {
	if serverURL == "" {
		serverURL = "https://SET-SERVER-URL-IN-SETTINGS"
	}
	lines := []string{
		"# Owl agent for a Docker host — keep this file private (it holds the token):",
		"#   chmod 600 .env && docker compose up -d",
		"OWL_SERVER_URL=" + serverURL,
		"OWL_TOKEN=" + token,
	}
	if strings.HasPrefix(serverURL, "http://") {
		lines = append(lines, "OWL_ALLOW_INSECURE_HTTP=true # plain HTTP: local development only")
	}
	lines = append(lines,
		"# The Docker socket's group, for socket-proxy: stat -c %g /var/run/docker.sock",
		"DOCKER_GID=",
		"# Rootless Docker: the socket is elsewhere, e.g. /run/user/1000/docker.sock",
		"# DOCKER_SOCKET=/var/run/docker.sock",
	)
	return strings.Join(lines, "\n") + "\n"
}

// printAgentToken prints a new agent token: as text (token alone on stdout, explanation on stderr,
// so `token=$(owl cluster add …)` works), as the agent Secret (-o secret, for `| kubectl apply -f -`),
// or JSON.
func (a *App) printAgentToken(ctx context.Context, c *client, out string, t tokenAnswer) error {
	switch out {
	case "json":
		return a.printJSON(t)
	case "secret":
		var s struct {
			ServerURL string `json:"serverURL"`
		}
		if err := c.do(ctx, http.MethodGet, "/api/v1/settings", nil, &s); err != nil {
			return fmt.Errorf("the token was created but the server URL couldn't be read (%w) — the token is: %s", err, t.Token)
		}
		_, err := fmt.Fprint(a.Stdout, agentSecretYAML(s.ServerURL, t.Token))
		return err
	}
	fmt.Fprintf(a.Stderr, "cluster %s (%s, %s) — agent token, shown only once (store it in the cluster's owl-agent Secret, or use -o secret):\n",
		t.Cluster.Name, t.Cluster.Stage, t.Cluster.Tenant)
	_, err := fmt.Fprintln(a.Stdout, t.Token)
	return err
}

func runClusterCmd(a *App, ctx context.Context, args []string) error {
	return runSourceCmd(a, ctx, args, "cluster")
}

// runHostCmd: `owl host add|rotate-token|delete` — the same API with kind host (milestone 16). The token
// goes into the host's .env: -o env prints it, --env-file writes it (0600, never over an existing file).
func runHostCmd(a *App, ctx context.Context, args []string) error {
	return runSourceCmd(a, ctx, args, "host")
}

func runSourceCmd(a *App, ctx context.Context, args []string, kind string) error {
	use := "cluster add <name> --stage <stage> --tenant <tenant> [-o text|secret|json]\n       owl cluster rotate-token <name> [-o text|secret|json]\n       owl cluster delete <name> [--yes]"
	outs := []string{"text", "secret", "json"}
	if kind == "host" {
		use = "host add <name> --stage <stage> --tenant <tenant> [-o text|env|json] [--env-file .env]\n       owl host rotate-token <name> [-o text|env|json] [--env-file .env]\n       owl host delete <name> [--yes]"
		outs = []string{"text", "env", "json"}
	}
	if len(args) == 0 {
		return a.usageErr("usage: owl %s", use)
	}
	sub := args[0]
	f := a.newFlags(kind+" "+sub, use, false)
	out := f.String("o", "text", "output: text (the token alone), secret (the agent's Secret YAML; clusters), env (the host's .env; hosts) or json")
	stage := f.String("stage", "", "a configured stage, e.g. staging, prelive, live")
	tenant := f.String("tenant", "", "the tenant using it, e.g. IT")
	yes := f.Bool("yes", false, "don't ask for confirmation")
	envFile := f.String("env-file", "", "hosts: write the .env (server URL + token) to this file, mode 0600 (refuses to overwrite)")
	legacyName := f.String("name", "", "")
	legacyDB := f.String("db", "", "")
	pos, err := f.parse(args[1:])
	if err != nil {
		return err
	}
	if *legacyDB != "" || *legacyName != "" || sub == "list" {
		return errors.New("`owl " + kind + " " + sub + "` now talks to the server API. The database-file command moved to `owl db cluster " + sub +
			" --name …`; for the list use `owl clusters`")
	}
	if !slices.Contains(outs, *out) {
		return a.usageErr("-o: %s", strings.Join(outs, ", "))
	}
	if *envFile != "" && kind != "host" {
		return a.usageErr("--env-file is for Docker hosts (owl host add)")
	}
	if len(pos) != 1 {
		return a.usageErr("usage: owl %s", use)
	}
	name := pos[0]
	c, err := a.client()
	if err != nil {
		return err
	}
	if *envFile != "" && (sub == "add" || sub == "rotate-token") {
		// Before creating anything: a token that can't be written is a token shown nowhere.
		if _, err := os.Lstat(*envFile); err == nil {
			return fmt.Errorf("%s already exists — remove it or pick another path (a rotated token goes into a new file; replace OWL_TOKEN in the old one)", *envFile)
		}
	}
	path := "/api/v1/clusters/" + url.PathEscape(name)
	switch sub {
	case "add":
		if *stage == "" || *tenant == "" {
			return a.usageErr("owl %s add %s --stage <stage> --tenant <tenant>", kind, name)
		}
		var t tokenAnswer
		body := map[string]string{"name": name, "stage": *stage, "tenant": *tenant}
		if kind == "host" {
			body["kind"] = "host"
		}
		if err := c.do(ctx, http.MethodPost, "/api/v1/clusters", body, &t); err != nil {
			return err
		}
		return a.printSourceToken(ctx, c, kind, *out, *envFile, t)
	case "rotate-token":
		var t tokenAnswer
		if err := c.do(ctx, http.MethodPost, path+"/rotate-token", nil, &t); err != nil {
			return err
		}
		if t.Cluster.Kind != "" && t.Cluster.Kind != kind {
			fmt.Fprintf(a.Stderr, "note: %s is a %s\n", name, t.Cluster.kind())
		}
		if t.Cluster.kind() == "host" {
			fmt.Fprintln(a.Stderr, "previous agent tokens revoked: the agent is refused until its .env has the new token (docker compose up -d --force-recreate owl-agent)")
		} else {
			fmt.Fprintln(a.Stderr, "previous agent tokens revoked: the agent is refused until its Secret has the new token")
		}
		return a.printSourceToken(ctx, c, t.Cluster.kind(), *out, *envFile, t)
	case "delete":
		var all []clusterJSON
		if err := c.do(ctx, http.MethodGet, "/api/v1/clusters", nil, &all); err != nil {
			return err
		}
		i := slices.IndexFunc(all, func(x clusterJSON) bool { return x.Name == name })
		if i < 0 {
			return fmt.Errorf("%s: not found", name)
		}
		if got := all[i].kind(); got != kind {
			return fmt.Errorf("%s is a %s, not a %s — use `owl %s delete %s`", name, got, kind, got, name)
		}
		if !*yes {
			ok, err := a.confirm(fmt.Sprintf("Delete %s %s with its inventory, history and agent tokens?", kind, name))
			if err != nil {
				return err
			}
			if !ok {
				return errors.New("not deleted")
			}
		}
		if err := c.do(ctx, http.MethodDelete, path, nil, nil); err != nil {
			return err
		}
		fmt.Fprintln(a.Stdout, "Deleted", name)
		return nil
	}
	return a.usageErr("usage: owl %s", use)
}

func runBackup(a *App, ctx context.Context, args []string) error {
	f := a.newFlags("backup now", "backup now [-o json]", true)
	pos, err := f.parse(args)
	if err != nil {
		return err
	}
	if len(pos) != 1 || pos[0] != "now" {
		return a.usageErr("usage: owl backup now   (restores are done in the web UI: Settings → Backups & restore)")
	}
	c, err := a.client()
	if err != nil {
		return err
	}
	var raw json.RawMessage
	// VACUUM INTO + gzip + upload run while we wait: allow a big database on a slow bucket.
	if err := c.doTimeout(ctx, 30*time.Minute, http.MethodPost, "/api/v1/backups", nil, &raw); err != nil {
		return err
	}
	if f.json() {
		_, err := fmt.Fprintln(a.Stdout, string(raw))
		return err
	}
	var b struct {
		Name     string `json:"name"`
		Size     int64  `json:"size"`
		Uploaded bool   `json:"uploaded"`
	}
	_ = json.Unmarshal(raw, &b)
	where := "kept on the server"
	if b.Uploaded {
		where = "uploaded to S3"
	}
	fmt.Fprintf(a.Stdout, "Backup %s (%.1f MB), %s\n", b.Name, float64(b.Size)/1e6, where)
	return nil
}
