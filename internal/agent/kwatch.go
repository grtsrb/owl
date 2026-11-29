package agent

import (
	"context"
	"errors"
	"fmt"
	"slices"
	"strings"
	"sync"
	"time"

	appsv1 "k8s.io/api/apps/v1"
	batchv1 "k8s.io/api/batch/v1"
	corev1 "k8s.io/api/core/v1"
	apierrors "k8s.io/apimachinery/pkg/api/errors"
	"k8s.io/apimachinery/pkg/api/meta"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/runtime"
	"k8s.io/apimachinery/pkg/watch"
	"k8s.io/client-go/tools/pager"
)

// Pushes on changes for Kubernetes clusters (milestone 16.1). The agent watches the workload objects and
// nodes — not pods or Jobs, which change all the time (CronJob runs, autoscaling, restarts) — and keeps a
// small fingerprint per object: only a change of a fingerprint signals a push.
//
//   - workloads: the template's images, scaled to 0 or not (3 → 5 by an autoscaler doesn't count), and for
//     Deployments, StatefulSets and DaemonSets whether the rollout is finished (so "rollout in progress"
//     clears right after it);
//   - ReplicaSets only when not owned by a Deployment (operators such as Argo Rollouts);
//   - nodes: kubelet, OS image and container runtime version (an RKE2/k3s or OS upgrade).
//
// Plain list + watch per resource, no informer cache (that would keep every object in memory): the
// fingerprints are all the agent keeps. After an interruption the agent lists again and compares the
// fingerprints, so a reconnect signals only if something really changed meanwhile.

// watchForbiddenRetry: how long the agent waits before trying again when the ClusterRole lacks `watch`
// (an agent.yaml from before 16.1): it pushes every interval meanwhile and says so once per try (one line
// for all resources).
var watchForbiddenRetry = time.Hour

type kresource struct {
	name  string
	list  func(ctx context.Context, o metav1.ListOptions) (runtime.Object, error)
	watch func(ctx context.Context, o metav1.ListOptions) (watch.Interface, error)
}

func (c *Collector) resources() []kresource {
	apps, batch, core := c.Client.AppsV1(), c.Client.BatchV1(), c.Client.CoreV1()
	return []kresource{
		{"deployments", func(ctx context.Context, o metav1.ListOptions) (runtime.Object, error) {
			return apps.Deployments("").List(ctx, o)
		},
			func(ctx context.Context, o metav1.ListOptions) (watch.Interface, error) {
				return apps.Deployments("").Watch(ctx, o)
			}},
		{"statefulsets", func(ctx context.Context, o metav1.ListOptions) (runtime.Object, error) {
			return apps.StatefulSets("").List(ctx, o)
		},
			func(ctx context.Context, o metav1.ListOptions) (watch.Interface, error) {
				return apps.StatefulSets("").Watch(ctx, o)
			}},
		{"daemonsets", func(ctx context.Context, o metav1.ListOptions) (runtime.Object, error) {
			return apps.DaemonSets("").List(ctx, o)
		},
			func(ctx context.Context, o metav1.ListOptions) (watch.Interface, error) {
				return apps.DaemonSets("").Watch(ctx, o)
			}},
		{"replicasets", func(ctx context.Context, o metav1.ListOptions) (runtime.Object, error) {
			return apps.ReplicaSets("").List(ctx, o)
		},
			func(ctx context.Context, o metav1.ListOptions) (watch.Interface, error) {
				return apps.ReplicaSets("").Watch(ctx, o)
			}},
		{"cronjobs", func(ctx context.Context, o metav1.ListOptions) (runtime.Object, error) {
			return batch.CronJobs("").List(ctx, o)
		},
			func(ctx context.Context, o metav1.ListOptions) (watch.Interface, error) {
				return batch.CronJobs("").Watch(ctx, o)
			}},
		{"nodes", func(ctx context.Context, o metav1.ListOptions) (runtime.Object, error) {
			return core.Nodes().List(ctx, o)
		},
			func(ctx context.Context, o metav1.ListOptions) (watch.Interface, error) {
				return core.Nodes().Watch(ctx, o)
			}},
	}
}

// fingerprint: the object's key and the part of it that matters for Owl ("" = not followed, e.g. a
// ReplicaSet owned by a Deployment).
func fingerprint(obj runtime.Object) (key, fp string) {
	acc, err := meta.Accessor(obj)
	if err != nil {
		return "", ""
	}
	key = acc.GetNamespace() + "/" + acc.GetName()
	scaled := func(r *int32) string {
		if r != nil && *r == 0 {
			return "zero"
		}
		return "up"
	}
	done := func(b bool) string {
		if b {
			return "done"
		}
		return "rolling"
	}
	switch o := obj.(type) {
	case *appsv1.Deployment:
		// Finished = no pod of an older template is left. Not availability (a crash-looping pod would flip it
		// on every restart) and not observedGeneration (scaling bumps the generation too: an autoscaler would
		// flip it twice per change). A new image signals by itself, before the controller has seen it.
		finished := o.Status.UpdatedReplicas >= o.Status.Replicas
		return key, images(o.Spec.Template.Spec) + "|" + scaled(o.Spec.Replicas) + "|" + done(finished)
	case *appsv1.StatefulSet:
		finished := o.Status.UpdateRevision == o.Status.CurrentRevision
		return key, images(o.Spec.Template.Spec) + "|" + scaled(o.Spec.Replicas) + "|" + done(finished)
	case *appsv1.DaemonSet:
		// Against the nodes that should run it (like kubectl rollout status): a node whose old pod is gone and
		// whose new one isn't created yet drops out of CurrentNumberScheduled.
		finished := o.Status.UpdatedNumberScheduled >= o.Status.DesiredNumberScheduled
		return key, images(o.Spec.Template.Spec) + "|" + done(finished)
	case *appsv1.ReplicaSet:
		if ref := controllerOf(o.OwnerReferences); ref != nil && ref.Kind == "Deployment" {
			return key, "" // the Deployment covers it; its ReplicaSets come and go with every rollout
		}
		return key, images(o.Spec.Template.Spec) + "|" + scaled(o.Spec.Replicas)
	case *batchv1.CronJob:
		suspended := o.Spec.Suspend != nil && *o.Spec.Suspend
		return key, images(o.Spec.JobTemplate.Spec.Template.Spec) + fmt.Sprintf("|suspended=%t", suspended)
	case *corev1.Node:
		ni := o.Status.NodeInfo
		return key, ni.KubeletVersion + "|" + ni.OSImage + "|" + ni.ContainerRuntimeVersion
	}
	return "", ""
}

func images(spec corev1.PodSpec) string {
	var out []string
	for _, c := range containersOf(spec) {
		out = append(out, c.Name+"="+c.Image)
	}
	slices.Sort(out)
	return strings.Join(out, ",")
}

// Watch follows the cluster's workloads and nodes and signals on changes that matter (see fingerprint).
// Live reports whether every watch is connected; the snapshot's Events says so to the server.
func (c *Collector) Watch(ctx context.Context, log func(msg string, args ...any)) <-chan struct{} {
	ch := make(chan struct{}, 1)
	signal := func() {
		select {
		case ch <- struct{}{}:
		default:
		}
	}
	rs := c.resources()
	c.liveMu.Lock()
	c.liveWant = len(rs)
	c.liveMu.Unlock()
	// One line per hourly try, not one per resource: all six are refused together.
	var mu sync.Mutex
	var lastSaid time.Time
	for _, r := range rs {
		go c.follow(ctx, r, signal, func(err error) {
			mu.Lock()
			defer mu.Unlock()
			if !lastSaid.IsZero() && time.Since(lastSaid) < watchForbiddenRetry/2 {
				return
			}
			lastSaid = time.Now()
			log("the agent may not watch the cluster (re-apply agent.yaml for pushes on changes): pushing every interval meanwhile",
				"resource", r.name, "err", err.Error())
		}, log)
	}
	return ch
}

// follow lists and watches one resource until ctx ends.
func (c *Collector) follow(ctx context.Context, r kresource, signal func(), forbidden func(error), log func(string, ...any)) {
	var known map[string]string // key -> fingerprint; nil before the first list
	backoff := time.Second
	for ctx.Err() == nil {
		start := time.Now()
		connected, err := c.followOnce(ctx, r, &known, signal)
		if ctx.Err() != nil {
			return
		}
		// Only a watch that stayed up a while counts as healthy: one that keeps ending right away (a proxy
		// dropping streams, resourceVersions that keep expiring) backs off instead of hammering the API server.
		if connected && time.Since(start) >= streamStable {
			backoff = time.Second
		}
		wait := backoff
		switch {
		case apierrors.IsForbidden(err):
			c.setLive(r.name, false)
			forbidden(err)
			wait = watchForbiddenRetry
		case errors.Is(err, errExpired):
			// Routine (the resourceVersion got too old): list again and compare — still following, so it
			// stays live. Right away after a healthy watch, with backoff when it keeps happening.
			if backoff == time.Second && connected && time.Since(start) >= streamStable {
				wait = 0
			} else {
				backoff = min(backoff*2, 5*time.Minute)
			}
		default:
			c.setLive(r.name, false)
			if err == nil {
				err = errors.New("watch ended")
			}
			log("watch interrupted, polling until it reconnects", "resource", r.name, "err", err.Error(), "retryIn", backoff.String())
			backoff = min(backoff*2, 5*time.Minute)
		}
		select {
		case <-ctx.Done():
			return
		case <-time.After(wait):
		}
	}
}

// errExpired: the watch's resourceVersion is too old (410 Gone): list again.
var errExpired = errors.New("watch expired")

// errClosedEarly: a watch ended without an error long before its timeout.
var errClosedEarly = errors.New("the watch closed early")

// followOnce lists the resource (comparing with what was known: a difference signals), then watches from
// the list's resourceVersion, re-watching after each planned refresh, until an error. connected = the
// watch was established at least once.
func (c *Collector) followOnce(ctx context.Context, r kresource, known *map[string]string, signal func()) (connected bool, err error) {
	p := pager.New(r.list)
	p.PageSize = 500
	list, _, err := p.List(ctx, metav1.ListOptions{})
	if err != nil {
		return false, err
	}
	lm, err := meta.ListAccessor(list)
	if err != nil {
		return false, err
	}
	items, err := meta.ExtractList(list)
	if err != nil {
		return false, err
	}
	now := map[string]string{}
	for _, o := range items {
		if k, fp := fingerprint(o); fp != "" {
			now[k] = fp
		}
	}
	if *known != nil && !mapsEqual(*known, now) {
		signal() // changed while nobody was watching
	}
	*known = now
	rv := lm.GetResourceVersion()

	refresh := int64(streamRefresh / time.Second)
	if c.refresh != 0 {
		refresh = max(int64(c.refresh/time.Second), 1)
	}
	for ctx.Err() == nil {
		opened := time.Now()
		w, err := r.watch(ctx, metav1.ListOptions{ResourceVersion: rv, TimeoutSeconds: &refresh, AllowWatchBookmarks: true})
		if err != nil {
			return connected, err
		}
		connected = true
		c.setLive(r.name, true)
		rv, err = drain(w, now, signal, rv)
		w.Stop()
		if err != nil {
			return connected, err
		}
		// The server ended the watch (TimeoutSeconds): watch again from where it left off, quietly. One that
		// ended long before that was cut (a proxy, a restarting API server): an error, so follow backs off.
		if ctx.Err() == nil && time.Since(opened) < time.Duration(refresh)*time.Second/2 {
			return connected, errClosedEarly
		}
	}
	return connected, nil
}

// drain applies a watch's events to the fingerprints and returns the last resourceVersion seen.
func drain(w watch.Interface, known map[string]string, signal func(), rv string) (string, error) {
	for ev := range w.ResultChan() {
		if ev.Type == watch.Error {
			if st, ok := ev.Object.(*metav1.Status); ok && (st.Code == 410 || st.Reason == metav1.StatusReasonExpired || st.Reason == metav1.StatusReasonGone) {
				return rv, errExpired
			}
			return rv, fmt.Errorf("watch error: %v", apierrors.FromObject(ev.Object))
		}
		if acc, err := meta.Accessor(ev.Object); err == nil && acc.GetResourceVersion() != "" {
			rv = acc.GetResourceVersion()
		}
		if ev.Type == watch.Bookmark {
			continue
		}
		key, fp := fingerprint(ev.Object)
		if key == "" {
			continue
		}
		old, had := known[key]
		switch {
		case ev.Type == watch.Deleted || fp == "":
			if had {
				delete(known, key)
				signal()
			}
		case !had || old != fp:
			known[key] = fp
			signal()
		}
	}
	return rv, nil
}

func mapsEqual(a, b map[string]string) bool {
	if len(a) != len(b) {
		return false
	}
	for k, v := range a {
		if w, ok := b[k]; !ok || w != v {
			return false
		}
	}
	return true
}

func (c *Collector) setLive(resource string, up bool) {
	c.liveMu.Lock()
	defer c.liveMu.Unlock()
	if c.liveSet == nil {
		c.liveSet = map[string]bool{}
	}
	if up {
		c.liveSet[resource] = true
	} else {
		delete(c.liveSet, resource)
	}
}

// Live: every watch is connected (the agent pushes right after changes).
func (c *Collector) Live() bool {
	c.liveMu.Lock()
	defer c.liveMu.Unlock()
	return c.liveWant > 0 && len(c.liveSet) == c.liveWant
}
