package agent

import (
	"context"
	"strings"
	"sync"
	"testing"
	"time"

	appsv1 "k8s.io/api/apps/v1"
	corev1 "k8s.io/api/core/v1"
	apierrors "k8s.io/apimachinery/pkg/api/errors"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/runtime"
	"k8s.io/apimachinery/pkg/runtime/schema"
	"k8s.io/apimachinery/pkg/types"
	"k8s.io/apimachinery/pkg/watch"
	"k8s.io/client-go/kubernetes/fake"
	k8stesting "k8s.io/client-go/testing"
)

func i32(v int32) *int32 { return &v }

func watchDeployment(image string, replicas int32) *appsv1.Deployment {
	return &appsv1.Deployment{
		ObjectMeta: metav1.ObjectMeta{Name: "web", Namespace: "shop", Generation: 1},
		Spec: appsv1.DeploymentSpec{Replicas: i32(replicas), Template: corev1.PodTemplateSpec{
			Spec: corev1.PodSpec{Containers: []corev1.Container{{Name: "web", Image: image}}}}},
		Status: appsv1.DeploymentStatus{ObservedGeneration: 1, Replicas: replicas, UpdatedReplicas: replicas},
	}
}

func watchNode(kubelet string) *corev1.Node {
	return &corev1.Node{ObjectMeta: metav1.ObjectMeta{Name: "n1"},
		Status: corev1.NodeStatus{NodeInfo: corev1.NodeSystemInfo{KubeletVersion: kubelet, OSImage: "Ubuntu 24.04"}}}
}

func waitLive(t *testing.T, c *Collector) {
	t.Helper()
	for i := 0; i < 200 && !c.Live(); i++ {
		time.Sleep(10 * time.Millisecond)
	}
	if !c.Live() {
		t.Fatal("watches never connected")
	}
}

// expectPush waits a little for a signal (want) or makes sure none comes (!want).
func expectPush(t *testing.T, ch <-chan struct{}, want bool, what string) {
	t.Helper()
	select {
	case <-ch:
		if !want {
			t.Errorf("%s: signalled a push, want none", what)
		}
	case <-time.After(300 * time.Millisecond):
		if want {
			t.Errorf("%s: no push signalled", what)
		}
	}
}

// Only changes that matter to Owl signal a push: images, scaled to/from 0, rollout finished, node versions —
// not autoscaling, a Deployment's ReplicaSets or node heartbeats.
func TestClusterWatch(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	cs := fake.NewClientset(watchDeployment("nginx:1.27.3", 3), watchNode("v1.33.6+rke2r1"),
		&corev1.Namespace{ObjectMeta: metav1.ObjectMeta{Name: "kube-system", UID: types.UID("ks-uid")}})
	c := &Collector{Client: cs, Version: "test"}
	ch := c.Watch(ctx, func(string, ...any) {})
	waitLive(t, c)
	apps := cs.AppsV1().Deployments("shop")
	update := func(d *appsv1.Deployment) {
		t.Helper()
		if _, err := apps.Update(ctx, d, metav1.UpdateOptions{}); err != nil {
			t.Fatal(err)
		}
	}

	// Scaling bumps the generation too: the controller sees it a moment later, and the new pods come up.
	scaling := watchDeployment("nginx:1.27.3", 5)
	scaling.Generation = 2
	update(scaling)
	scaling.Status.ObservedGeneration = 2
	update(scaling)
	scaling.Status.Replicas, scaling.Status.UpdatedReplicas = 5, 5
	update(scaling)
	expectPush(t, ch, false, "autoscaled 3 → 5")

	rs := &appsv1.ReplicaSet{ObjectMeta: metav1.ObjectMeta{Name: "web-abc", Namespace: "shop",
		OwnerReferences: []metav1.OwnerReference{{Kind: "Deployment", Name: "web", Controller: func() *bool { b := true; return &b }()}}},
		Spec: appsv1.ReplicaSetSpec{Template: corev1.PodTemplateSpec{Spec: corev1.PodSpec{Containers: []corev1.Container{{Name: "web", Image: "nginx:1.27.4"}}}}}}
	if _, err := cs.AppsV1().ReplicaSets("shop").Create(ctx, rs, metav1.CreateOptions{}); err != nil {
		t.Fatal(err)
	}
	expectPush(t, ch, false, "a Deployment's ReplicaSet")

	rolling := watchDeployment("nginx:1.27.4", 5)
	rolling.Generation, rolling.Status.Replicas, rolling.Status.UpdatedReplicas = 2, 6, 2
	update(rolling)
	expectPush(t, ch, true, "image changed (rollout starts)")

	done := watchDeployment("nginx:1.27.4", 5)
	done.Generation, done.Status.ObservedGeneration = 2, 2
	update(done)
	expectPush(t, ch, true, "rollout finished")

	zero := watchDeployment("nginx:1.27.4", 0)
	zero.Generation, zero.Status.ObservedGeneration = 2, 2
	update(zero)
	expectPush(t, ch, true, "scaled to 0")

	n := watchNode("v1.33.6+rke2r1")
	n.Status.Conditions = []corev1.NodeCondition{{Type: corev1.NodeReady, Status: corev1.ConditionTrue, LastHeartbeatTime: metav1.Now()}}
	if _, err := cs.CoreV1().Nodes().Update(ctx, n, metav1.UpdateOptions{}); err != nil {
		t.Fatal(err)
	}
	expectPush(t, ch, false, "node heartbeat")
	if _, err := cs.CoreV1().Nodes().Update(ctx, watchNode("v1.34.2+rke2r1"), metav1.UpdateOptions{}); err != nil {
		t.Fatal(err)
	}
	expectPush(t, ch, true, "node upgraded")

	if err := apps.Delete(ctx, "web", metav1.DeleteOptions{}); err != nil {
		t.Fatal(err)
	}
	expectPush(t, ch, true, "workload deleted")

	snap, err := c.Collect(ctx)
	if err != nil {
		t.Fatal(err)
	}
	if !snap.Events || snap.Cluster.ID != "ks-uid" {
		t.Errorf("snapshot: events %v, id %q; want true, ks-uid", snap.Events, snap.Cluster.ID)
	}
}

// A watch that expires (410) lists again and compares: a push only if something changed meanwhile.
func TestClusterWatchExpired(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	cs := fake.NewClientset(watchDeployment("nginx:1.27.3", 3))
	var mu sync.Mutex
	fakes := []*watch.FakeWatcher{watch.NewFake(), watch.NewFake()}
	calls := 0
	cs.PrependWatchReactor("deployments", func(k8stesting.Action) (bool, watch.Interface, error) {
		mu.Lock()
		defer mu.Unlock()
		if calls < len(fakes) {
			calls++
			return true, fakes[calls-1], nil
		}
		return false, nil, nil
	})
	c := &Collector{Client: cs, Version: "test"}
	ch := c.Watch(ctx, func(string, ...any) {})
	waitLive(t, c)
	expired := &metav1.Status{Code: 410, Reason: metav1.StatusReasonExpired}

	fakes[0].Error(expired)
	time.Sleep(50 * time.Millisecond)
	if !c.Live() {
		t.Error("a routine expiry isn't an outage: the cluster must stay live while the agent lists again")
	}
	expectPush(t, ch, false, "expired, nothing changed")
	for i := 0; i < 500; i++ { // the second watch is open (after the relist's backoff)
		mu.Lock()
		n := calls
		mu.Unlock()
		if n == 2 {
			break
		}
		time.Sleep(10 * time.Millisecond)
	}

	// A change the (custom) watch never delivers: only the list after the next expiry sees it.
	gvr := schema.GroupVersionResource{Group: "apps", Version: "v1", Resource: "deployments"}
	if err := cs.Tracker().Update(gvr, watchDeployment("nginx:1.27.4", 3), "shop"); err != nil {
		t.Fatal(err)
	}
	expectPush(t, ch, false, "change not delivered yet")
	fakes[1].Error(expired)
	select { // expiring again soon after: the relist comes after a backoff (2 s here)
	case <-ch:
	case <-time.After(4 * time.Second):
		t.Error("changed while the watch was gone: no push signalled")
	}
}

// An agent.yaml from before 16.1 has no `watch`: the agent says so once, pushes every interval (not live),
// and still reports — without the cluster ID when it may not read kube-system.
func TestClusterWatchForbidden(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	cs := fake.NewClientset(watchDeployment("nginx:1.27.3", 3))
	forbidden := func(k8stesting.Action) (bool, watch.Interface, error) {
		return true, nil, apierrors.NewForbidden(schema.GroupResource{Resource: "deployments"}, "", nil)
	}
	cs.PrependWatchReactor("*", forbidden)
	cs.PrependReactor("get", "namespaces", func(k8stesting.Action) (bool, runtime.Object, error) {
		return true, nil, apierrors.NewForbidden(schema.GroupResource{Resource: "namespaces"}, "kube-system", nil)
	})
	var mu sync.Mutex
	var logs []string
	c := &Collector{Client: cs, Version: "test"}
	ch := c.Watch(ctx, func(msg string, _ ...any) { mu.Lock(); logs = append(logs, msg); mu.Unlock() })
	expectPush(t, ch, false, "forbidden")
	if c.Live() {
		t.Error("live without watch permission")
	}
	mu.Lock()
	if len(logs) != 1 || !strings.Contains(logs[0], "re-apply agent.yaml") {
		t.Errorf("logs %q, want one line saying to re-apply agent.yaml", logs)
	}
	mu.Unlock()
	snap, err := c.Collect(ctx)
	if err != nil {
		t.Fatal(err)
	}
	if snap.Events || snap.Cluster.ID != "" {
		t.Errorf("events %v, id %q; want false, empty", snap.Events, snap.Cluster.ID)
	}
}

// A finished rollout's terminating pods aren't what runs: they'd keep "rollout in progress" up.
func TestTerminatingPodsSkipped(t *testing.T) {
	now := metav1.Now()
	d := watchDeployment("nginx:1.27.4", 1)
	pod := func(name, image string, deleting bool) *corev1.Pod {
		p := &corev1.Pod{ObjectMeta: metav1.ObjectMeta{Name: name, Namespace: "shop"},
			Spec:   corev1.PodSpec{Containers: []corev1.Container{{Name: "web", Image: image}}},
			Status: corev1.PodStatus{Phase: corev1.PodRunning, ContainerStatuses: []corev1.ContainerStatus{{Name: "web", Image: image, Ready: true}}}}
		if deleting {
			p.DeletionTimestamp, p.Finalizers = &now, []string{"test"}
		}
		return p
	}
	snap, err := (&Collector{Client: fake.NewClientset(d, pod("web-new", "nginx:1.27.4", false), pod("web-old", "nginx:1.27.3", true)), Version: "test"}).Collect(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	var images []string
	for _, w := range snap.Workloads {
		for _, r := range w.Running {
			images = append(images, r.Image)
		}
	}
	if strings.Join(images, ",") != "nginx:1.27.4" {
		t.Errorf("running %v, want only nginx:1.27.4", images)
	}
}

// A watch that ends right after opening (a proxy dropping streams) backs off instead of re-watching in a
// tight loop against the API server.
func TestClusterWatchClosedEarly(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	cs := fake.NewClientset()
	var mu sync.Mutex
	calls := 0
	cs.PrependWatchReactor("deployments", func(k8stesting.Action) (bool, watch.Interface, error) {
		mu.Lock()
		calls++
		mu.Unlock()
		w := watch.NewFake()
		w.Stop() // closed at once, no error
		return true, w, nil
	})
	c := &Collector{Client: cs, Version: "test"}
	c.Watch(ctx, func(string, ...any) {})
	time.Sleep(1500 * time.Millisecond)
	mu.Lock()
	defer mu.Unlock()
	if calls > 3 {
		t.Errorf("%d watch requests in 1.5 s: want a backoff (1 s, 2 s, …)", calls)
	}
}

// A DaemonSet is finished when every node that should run it has the new pod — not when the nodes that
// currently have a pod do (a node between its old and new pod drops out of the current count).
func TestDaemonSetFinished(t *testing.T) {
	ds := &appsv1.DaemonSet{ObjectMeta: metav1.ObjectMeta{Name: "agent", Namespace: "x"},
		Status: appsv1.DaemonSetStatus{DesiredNumberScheduled: 2, CurrentNumberScheduled: 1, UpdatedNumberScheduled: 1}}
	if _, fp := fingerprint(ds); !strings.HasSuffix(fp, "rolling") {
		t.Errorf("node2 between pods: %q, want rolling", fp)
	}
	ds.Status.CurrentNumberScheduled, ds.Status.UpdatedNumberScheduled = 2, 2
	if _, fp := fingerprint(ds); !strings.HasSuffix(fp, "done") {
		t.Errorf("all updated: %q, want done", fp)
	}
}
