package amqp_test

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"net/url"
	"os"
	"sync"
	"testing"
	"time"

	amqp091 "github.com/rabbitmq/amqp091-go"

	"bn/internal/amqp"
	"bn/internal/dbtest"
)

var (
	amqpURL string
	mgmtURL string
)

func TestMain(m *testing.M) {
	ctx := context.Background()
	aurl, murl, terminate, err := dbtest.StartRabbitMQMgmt(ctx)
	if err != nil {
		fmt.Fprintln(os.Stderr, "dbtest:", err)
		os.Exit(1)
	}
	amqpURL = aurl
	mgmtURL = murl
	code := m.Run()
	if err := terminate(ctx); err != nil {
		fmt.Fprintln(os.Stderr, "terminate:", err)
	}
	os.Exit(code)
}

func dial(t *testing.T) *amqp.Conn {
	t.Helper()
	c, err := amqp.Dial(amqpURL)
	if err != nil {
		t.Fatalf("Dial: %v", err)
	}
	t.Cleanup(func() { _ = c.Close() })
	return c
}

func dialNoConfirm(t *testing.T) *amqp.Conn {
	t.Helper()
	c, err := amqp.DialNoConfirm(amqpURL)
	if err != nil {
		t.Fatalf("DialNoConfirm: %v", err)
	}
	t.Cleanup(func() { _ = c.Close() })
	return c
}

func recv(t *testing.T, ch <-chan amqp.Delivery) amqp.Delivery {
	t.Helper()
	select {
	case d := <-ch:
		return d
	case <-time.After(5 * time.Second):
		t.Fatal("timed out waiting for delivery")
		return amqp.Delivery{}
	}
}

func TestPublishConsumeRoundTrip(t *testing.T) {
	c := dial(t)
	const q = "test.roundtrip"
	if err := c.DeclareQueue(q); err != nil {
		t.Fatalf("DeclareQueue: %v", err)
	}
	ctx := context.Background()
	want := []byte("hello-bundle")
	if err := c.Publish(ctx, q, want); err != nil {
		t.Fatalf("Publish: %v", err)
	}
	deliveries, err := c.Consume(q)
	if err != nil {
		t.Fatalf("Consume: %v", err)
	}
	d := recv(t, deliveries)
	if string(d.Body()) != string(want) {
		t.Fatalf("body = %q, want %q", d.Body(), want)
	}
	if err := d.Ack(); err != nil {
		t.Fatalf("Ack: %v", err)
	}
}

func TestConsumeShardsMergesAllShards(t *testing.T) {
	c := dial(t)
	shards := []string{"test.shard.0", "test.shard.1", "test.shard.2"}
	for _, q := range shards {
		if err := c.DeclareQueue(q); err != nil {
			t.Fatalf("DeclareQueue %s: %v", q, err)
		}
	}
	ctx := context.Background()
	for i, q := range shards {
		if err := c.Publish(ctx, q, []byte(fmt.Sprintf("msg-%d", i))); err != nil {
			t.Fatalf("Publish to %s: %v", q, err)
		}
	}
	merged, err := c.ConsumeShards(shards)
	if err != nil {
		t.Fatalf("ConsumeShards: %v", err)
	}
	got := map[string]bool{}
	for range shards {
		d := recv(t, merged)
		got[string(d.Body())] = true
		if err := d.Ack(); err != nil {
			t.Fatalf("Ack: %v", err)
		}
	}
	for i := range shards {
		if !got[fmt.Sprintf("msg-%d", i)] {
			t.Errorf("missing msg-%d from the merged shard stream; got %v", i, got)
		}
	}
	if _, err := c.ConsumeShards(nil); err == nil {
		t.Error("ConsumeShards(nil) must be a boundary error (a consumer must drain >=1 shard)")
	}
}

func pollDepth(t *testing.T, c *amqp.Conn, q string, want int) int {
	t.Helper()
	deadline := time.Now().Add(5 * time.Second)
	var got int
	for time.Now().Before(deadline) {
		n, err := c.QueueDepth(q)
		if err != nil {
			t.Fatalf("QueueDepth: %v", err)
		}
		got = n
		if got == want {
			return got
		}
		time.Sleep(25 * time.Millisecond)
	}
	return got
}

func TestQueueDepthReadyCount(t *testing.T) {
	c := dial(t)
	const q = "test.depth"
	if got, err := c.QueueDepth(q); err != nil || got != 0 {
		t.Fatalf("QueueDepth on fresh queue = %d, %v; want 0, nil", got, err)
	}

	ctx := context.Background()
	const n = 5
	for i := 0; i < n; i++ {
		if err := c.Publish(ctx, q, []byte("flood")); err != nil {
			t.Fatalf("Publish #%d: %v", i, err)
		}
	}
	if got := pollDepth(t, c, q, n); got != n {
		t.Fatalf("QueueDepth after %d publishes = %d, want %d", n, got, n)
	}

	deliveries, err := c.Consume(q)
	if err != nil {
		t.Fatalf("Consume: %v", err)
	}
	for i := 0; i < n; i++ {
		if err := recv(t, deliveries).Ack(); err != nil {
			t.Fatalf("Ack #%d: %v", i, err)
		}
	}
	if got := pollDepth(t, c, q, 0); got != 0 {
		t.Fatalf("QueueDepth after draining = %d, want 0", got)
	}
}

func TestConcurrentPublishExactlyOnce(t *testing.T) {
	c := dial(t)
	const q = "test.concurrent.publish"
	if err := c.DeclareQueue(q); err != nil {
		t.Fatalf("DeclareQueue: %v", err)
	}
	ctx := context.Background()

	const goroutines = 16
	const perGoroutine = 25
	const total = goroutines * perGoroutine

	var wg sync.WaitGroup
	errs := make(chan error, total)
	for g := 0; g < goroutines; g++ {
		wg.Add(1)
		go func(g int) {
			defer wg.Done()
			for i := 0; i < perGoroutine; i++ {
				body := []byte(fmt.Sprintf("g%02d-m%03d", g, i))
				if err := c.Publish(ctx, q, body); err != nil {
					errs <- fmt.Errorf("publish %s: %w", body, err)
				}
			}
		}(g)
	}
	wg.Wait()
	close(errs)
	for err := range errs {
		t.Fatalf("concurrent publish: %v", err)
	}

	deliveries, err := c.Consume(q)
	if err != nil {
		t.Fatalf("Consume: %v", err)
	}
	seen := make(map[string]int, total)
	for i := 0; i < total; i++ {
		d := recv(t, deliveries)
		seen[string(d.Body())]++
		if err := d.Ack(); err != nil {
			t.Fatalf("Ack: %v", err)
		}
	}
	if len(seen) != total {
		t.Fatalf("distinct bodies delivered = %d, want %d", len(seen), total)
	}
	for body, n := range seen {
		if n != 1 {
			t.Fatalf("body %q delivered %d times, want 1", body, n)
		}
	}
}

func TestPublishBatchDeliversAllInOrder(t *testing.T) {
	c := dial(t)
	const q = "test.publishbatch"
	if err := c.DeclareQueue(q); err != nil {
		t.Fatalf("DeclareQueue: %v", err)
	}
	ctx := context.Background()

	if err := c.PublishBatch(ctx, q, nil); err != nil {
		t.Fatalf("PublishBatch(empty): %v", err)
	}
	if got := pollDepth(t, c, q, 0); got != 0 {
		t.Fatalf("QueueDepth after empty batch = %d, want 0", got)
	}

	const n = 50
	bodies := make([][]byte, n)
	for i := range bodies {
		bodies[i] = []byte(fmt.Sprintf("batch-msg-%03d", i))
	}
	if err := c.PublishBatch(ctx, q, bodies); err != nil {
		t.Fatalf("PublishBatch: %v", err)
	}

	deliveries, err := c.Consume(q)
	if err != nil {
		t.Fatalf("Consume: %v", err)
	}
	for i := 0; i < n; i++ {
		d := recv(t, deliveries)
		if string(d.Body()) != string(bodies[i]) {
			t.Fatalf("delivery %d body = %q, want %q (send order preserved)", i, d.Body(), bodies[i])
		}
		if err := d.Ack(); err != nil {
			t.Fatalf("Ack %d: %v", i, err)
		}
	}
}

func TestPublishBatchReportNackedReturnsOverCapSubset(t *testing.T) {
	c := dial(t)
	const q = "test.publishbatch.reportnacked"
	ctx := context.Background()

	raw, err := amqp091.Dial(amqpURL)
	if err != nil {
		t.Fatalf("raw dial: %v", err)
	}
	defer func() { _ = raw.Close() }()
	rch, err := raw.Channel()
	if err != nil {
		t.Fatalf("raw channel: %v", err)
	}
	if _, err := rch.QueueDeclare(q, true, false, false, false, amqp091.Table{
		"x-max-length": int32(3),
		"x-overflow":   "reject-publish",
	}); err != nil {
		t.Fatalf("declare capped queue: %v", err)
	}
	t.Cleanup(func() { _, _ = rch.QueueDelete(q, false, false, false) })

	bodies := make([][]byte, 5)
	for i := range bodies {
		bodies[i] = []byte(fmt.Sprintf("cap-msg-%d", i))
	}
	nacked, err := c.PublishBatchReportNacked(ctx, q, bodies)
	if err != nil {
		t.Fatalf("PublishBatchReportNacked: %v", err)
	}
	if len(nacked) != 2 {
		t.Fatalf("nacked %d message(s), want 2 (5 published into a cap of 3)", len(nacked))
	}
	for i, want := range [][]byte{bodies[3], bodies[4]} {
		if string(nacked[i]) != string(want) {
			t.Fatalf("nacked[%d] = %q, want %q (the over-cap suffix, reported in order)", i, nacked[i], want)
		}
	}

	if err := c.PublishBatch(ctx, q, [][]byte{[]byte("overflow")}); !errors.Is(err, amqp.ErrNacked) {
		t.Fatalf("PublishBatch into a full queue = %v; want ErrNacked", err)
	}
}

func TestPublishBatchNoConfirmDeliversAllInOrder(t *testing.T) {
	c := dialNoConfirm(t)
	const q = "test.publishbatch.noconfirm"
	if err := c.DeclareQueue(q); err != nil {
		t.Fatalf("DeclareQueue: %v", err)
	}
	ctx := context.Background()

	if err := c.PublishBatch(ctx, q, nil); err != nil {
		t.Fatalf("PublishBatch(empty): %v", err)
	}

	const n = 50
	bodies := make([][]byte, n)
	for i := range bodies {
		bodies[i] = []byte(fmt.Sprintf("noconfirm-msg-%03d", i))
	}
	if err := c.PublishBatch(ctx, q, bodies); err != nil {
		t.Fatalf("PublishBatch: %v", err)
	}

	deliveries, err := c.Consume(q)
	if err != nil {
		t.Fatalf("Consume: %v", err)
	}
	for i := 0; i < n; i++ {
		d := recv(t, deliveries)
		if string(d.Body()) != string(bodies[i]) {
			t.Fatalf("delivery %d body = %q, want %q (send order preserved)", i, d.Body(), bodies[i])
		}
		if err := d.Ack(); err != nil {
			t.Fatalf("Ack %d: %v", i, err)
		}
	}
}

func TestPublishBatchNoConfirmSwallowsCapDrop(t *testing.T) {
	raw, err := amqp091.Dial(amqpURL)
	if err != nil {
		t.Fatalf("raw dial: %v", err)
	}
	defer raw.Close()
	rch, err := raw.Channel()
	if err != nil {
		t.Fatalf("raw channel: %v", err)
	}
	const q = "test.publishbatch.noconfirm.cap"
	if _, err := rch.QueueDeclare(q, true, false, false, false, amqp091.Table{
		"x-max-length": int32(2),
		"x-overflow":   "reject-publish",
	}); err != nil {
		t.Fatalf("declare capped queue: %v", err)
	}
	_ = rch.Close()

	c := dialNoConfirm(t)
	ctx := context.Background()
	bodies := [][]byte{[]byte("m1"), []byte("m2"), []byte("m3")}
	if err := c.PublishBatch(ctx, q, bodies); err != nil {
		t.Fatalf("no-confirm PublishBatch over a full reject-publish queue = %v; want nil (drop is invisible)", err)
	}
}

func TestPublishBatchSurfacesNack(t *testing.T) {
	raw, err := amqp091.Dial(amqpURL)
	if err != nil {
		t.Fatalf("raw dial: %v", err)
	}
	defer raw.Close()
	rch, err := raw.Channel()
	if err != nil {
		t.Fatalf("raw channel: %v", err)
	}
	const q = "test.publishbatch.nack"
	if _, err := rch.QueueDeclare(q, true, false, false, false, amqp091.Table{
		"x-max-length": int32(2),
		"x-overflow":   "reject-publish",
	}); err != nil {
		t.Fatalf("declare capped queue: %v", err)
	}
	_ = rch.Close()

	c := dial(t)
	ctx := context.Background()
	bodies := [][]byte{[]byte("m1"), []byte("m2"), []byte("m3")}
	err = c.PublishBatch(ctx, q, bodies)
	if err == nil {
		t.Fatal("PublishBatch to an over-capacity reject-publish queue = nil; want a broker-nack error")
	}
	if !errors.Is(err, amqp.ErrNacked) {
		t.Fatalf("PublishBatch nack error = %v; want errors.Is(..., amqp.ErrNacked)", err)
	}
}

func TestPublishSurfacesNack(t *testing.T) {
	raw, err := amqp091.Dial(amqpURL)
	if err != nil {
		t.Fatalf("raw dial: %v", err)
	}
	defer raw.Close()
	rch, err := raw.Channel()
	if err != nil {
		t.Fatalf("raw channel: %v", err)
	}
	const q = "test.publish.nack"
	if _, err := rch.QueueDeclare(q, true, false, false, false, amqp091.Table{
		"x-max-length": int32(1),
		"x-overflow":   "reject-publish",
	}); err != nil {
		t.Fatalf("declare capped queue: %v", err)
	}
	_ = rch.Close()

	c := dial(t)
	ctx := context.Background()
	if err := c.Publish(ctx, q, []byte("m1")); err != nil {
		t.Fatalf("first Publish (fills the queue) = %v; want nil", err)
	}
	err = c.Publish(ctx, q, []byte("m2"))
	if err == nil {
		t.Fatal("Publish over an over-capacity reject-publish queue = nil; want a broker-nack error")
	}
	if !errors.Is(err, amqp.ErrNacked) {
		t.Fatalf("Publish nack error = %v; want errors.Is(..., amqp.ErrNacked)", err)
	}
}

func TestNackRequeueRedelivers(t *testing.T) {
	c := dial(t)
	const q = "test.requeue"
	if err := c.DeclareQueue(q); err != nil {
		t.Fatalf("DeclareQueue: %v", err)
	}
	ctx := context.Background()
	if err := c.Publish(ctx, q, []byte("retry-me")); err != nil {
		t.Fatalf("Publish: %v", err)
	}
	deliveries, err := c.Consume(q)
	if err != nil {
		t.Fatalf("Consume: %v", err)
	}
	first := recv(t, deliveries)
	if err := first.Nack(true); err != nil {
		t.Fatalf("Nack: %v", err)
	}
	second := recv(t, deliveries)
	if string(second.Body()) != "retry-me" {
		t.Fatalf("redelivered body = %q, want %q", second.Body(), "retry-me")
	}
	if err := second.Ack(); err != nil {
		t.Fatalf("Ack: %v", err)
	}
}

func mgmtDo(t *testing.T, method, base, path string) *http.Response {
	t.Helper()
	req, err := http.NewRequest(method, base+path, nil)
	if err != nil {
		t.Fatalf("build %s %s: %v", method, path, err)
	}
	req.SetBasicAuth(dbtest.RabbitMQAdminUser, dbtest.RabbitMQAdminPass)
	resp, err := (&http.Client{Timeout: 5 * time.Second}).Do(req)
	if err != nil {
		t.Fatalf("%s %s: %v", method, path, err)
	}
	return resp
}

func killConnectionsAt(t *testing.T, mgmt string) {
	t.Helper()
	deadline := time.Now().Add(15 * time.Second)
	for {
		resp := mgmtDo(t, http.MethodGet, mgmt, "/api/connections")
		var conns []struct {
			Name string `json:"name"`
		}
		err := json.NewDecoder(resp.Body).Decode(&conns)
		resp.Body.Close()
		if err != nil {
			t.Fatalf("decode connections: %v", err)
		}
		if len(conns) > 0 {
			for _, cn := range conns {
				dresp := mgmtDo(t, http.MethodDelete, mgmt, "/api/connections/"+url.PathEscape(cn.Name))
				dresp.Body.Close()
			}
			return
		}
		if time.Now().After(deadline) {
			t.Fatal("no AMQP connections appeared in the management API to kill within 15s")
		}
		time.Sleep(250 * time.Millisecond)
	}
}

func killConnections(t *testing.T) { killConnectionsAt(t, mgmtURL) }

func waitReconnects(t *testing.T, c *amqp.Conn, want uint64) {
	t.Helper()
	deadline := time.Now().Add(15 * time.Second)
	for time.Now().Before(deadline) {
		if c.Reconnects() >= want {
			return
		}
		time.Sleep(20 * time.Millisecond)
	}
	t.Fatalf("Conn reconnect count = %d, want >= %d within 15s", c.Reconnects(), want)
}

func waitDisconnected(t *testing.T, c *amqp.Conn) {
	t.Helper()
	deadline := time.Now().Add(15 * time.Second)
	for time.Now().Before(deadline) {
		if !c.Connected() {
			return
		}
		time.Sleep(20 * time.Millisecond)
	}
	t.Fatal("Conn still reports connected 15s after the broker went away")
}

func TestReconnectPublisherRecovers(t *testing.T) {
	c := dial(t)
	const q = "test.reconnect.pub"
	if err := c.DeclareQueue(q); err != nil {
		t.Fatalf("DeclareQueue: %v", err)
	}
	ctx := context.Background()
	if err := c.Publish(ctx, q, []byte("before")); err != nil {
		t.Fatalf("Publish before kill: %v", err)
	}

	before := c.Reconnects()
	killConnections(t)
	waitReconnects(t, c, before+1)

	pctx, cancel := context.WithTimeout(ctx, 10*time.Second)
	defer cancel()
	if err := c.Publish(pctx, q, []byte("after")); err != nil {
		t.Fatalf("Publish after connection kill: %v", err)
	}

	deliveries, err := c.Consume(q)
	if err != nil {
		t.Fatalf("Consume: %v", err)
	}
	got := map[string]bool{}
	for i := 0; i < 2; i++ {
		d := recv(t, deliveries)
		got[string(d.Body())] = true
		if err := d.Ack(); err != nil {
			t.Fatalf("Ack: %v", err)
		}
	}
	if !got["before"] || !got["after"] {
		t.Fatalf("after reconnect, delivered set = %v; want both before and after", got)
	}
}

func TestReconnectConsumerResubscribes(t *testing.T) {
	c := dial(t)
	const q = "test.reconnect.consume"
	if err := c.DeclareQueue(q); err != nil {
		t.Fatalf("DeclareQueue: %v", err)
	}
	deliveries, err := c.Consume(q)
	if err != nil {
		t.Fatalf("Consume: %v", err)
	}
	ctx := context.Background()
	if err := c.Publish(ctx, q, []byte("m1")); err != nil {
		t.Fatalf("Publish m1: %v", err)
	}
	if d := recv(t, deliveries); string(d.Body()) != "m1" {
		t.Fatalf("first delivery = %q, want m1", d.Body())
	} else if err := d.Ack(); err != nil {
		t.Fatalf("Ack m1: %v", err)
	}

	before := c.Reconnects()
	killConnections(t)
	waitReconnects(t, c, before+1)

	pctx, cancel := context.WithTimeout(ctx, 10*time.Second)
	defer cancel()
	if err := c.Publish(pctx, q, []byte("m2")); err != nil {
		t.Fatalf("Publish m2 after kill: %v", err)
	}
	d := recv(t, deliveries)
	if string(d.Body()) != "m2" {
		t.Fatalf("post-reconnect delivery = %q, want m2", d.Body())
	}
	if err := d.Ack(); err != nil {
		t.Fatalf("Ack m2: %v", err)
	}
}

func TestReconnectConsumeShardsResubscribes(t *testing.T) {
	c := dial(t)
	shards := []string{"test.reconnect.shard.0", "test.reconnect.shard.1", "test.reconnect.shard.2"}
	for _, q := range shards {
		if err := c.DeclareQueue(q); err != nil {
			t.Fatalf("DeclareQueue %s: %v", q, err)
		}
	}
	merged, err := c.ConsumeShards(shards)
	if err != nil {
		t.Fatalf("ConsumeShards: %v", err)
	}

	before := c.Reconnects()
	killConnections(t)
	waitReconnects(t, c, before+1)

	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	if err := c.Publish(ctx, shards[2], []byte("shard2-after")); err != nil {
		t.Fatalf("Publish to shard after kill: %v", err)
	}
	d := recv(t, merged)
	if string(d.Body()) != "shard2-after" {
		t.Fatalf("post-reconnect shard delivery = %q, want shard2-after", d.Body())
	}
	if err := d.Ack(); err != nil {
		t.Fatalf("Ack: %v", err)
	}
}

func TestReconnectReappliesQos(t *testing.T) {
	c := dial(t)
	const q = "test.reconnect.qos"
	if err := c.DeclareQueue(q); err != nil {
		t.Fatalf("DeclareQueue: %v", err)
	}
	if err := c.Qos(1); err != nil {
		t.Fatalf("Qos: %v", err)
	}
	deliveries, err := c.Consume(q)
	if err != nil {
		t.Fatalf("Consume: %v", err)
	}

	before := c.Reconnects()
	killConnections(t)
	waitReconnects(t, c, before+1)

	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	if err := c.Publish(ctx, q, []byte("q1")); err != nil {
		t.Fatalf("Publish q1: %v", err)
	}
	if err := c.Publish(ctx, q, []byte("q2")); err != nil {
		t.Fatalf("Publish q2: %v", err)
	}

	first := recv(t, deliveries)
	if string(first.Body()) != "q1" {
		t.Fatalf("first delivery = %q, want q1", first.Body())
	}
	select {
	case d := <-deliveries:
		t.Fatalf("prefetch bound lost after reconnect: a 2nd delivery %q arrived while the 1st was unacked", d.Body())
	case <-time.After(1 * time.Second):
	}
	if err := first.Ack(); err != nil {
		t.Fatalf("Ack q1: %v", err)
	}
	second := recv(t, deliveries)
	if string(second.Body()) != "q2" {
		t.Fatalf("second delivery = %q, want q2", second.Body())
	}
	if err := second.Ack(); err != nil {
		t.Fatalf("Ack q2: %v", err)
	}
}

func TestReconnectPublishBoundedByCtxWhenBrokerDown(t *testing.T) {
	ctx := context.Background()
	aurl, _, terminate, err := dbtest.StartRabbitMQMgmt(ctx)
	if err != nil {
		t.Fatalf("StartRabbitMQMgmt: %v", err)
	}
	c, err := amqp.Dial(aurl)
	if err != nil {
		_ = terminate(ctx)
		t.Fatalf("Dial: %v", err)
	}
	defer c.Close()
	const q = "test.reconnect.down"
	if err := c.DeclareQueue(q); err != nil {
		t.Fatalf("DeclareQueue: %v", err)
	}

	if err := terminate(ctx); err != nil {
		t.Logf("terminate: %v", err)
	}
	waitDisconnected(t, c)

	pctx, cancel := context.WithTimeout(ctx, 500*time.Millisecond)
	defer cancel()
	start := time.Now()
	err = c.Publish(pctx, q, []byte("x"))
	if err == nil {
		t.Fatal("Publish to a down broker = nil; want a ctx deadline error")
	}
	if !errors.Is(err, context.DeadlineExceeded) {
		t.Fatalf("Publish err = %v; want context.DeadlineExceeded", err)
	}
	if elapsed := time.Since(start); elapsed > 3*time.Second {
		t.Fatalf("Publish blocked %v, far past its 500ms ctx — not ctx-bounded", elapsed)
	}
}

func TestReconnectQueueDepthFailsFastWhenDown(t *testing.T) {
	ctx := context.Background()
	aurl, _, terminate, err := dbtest.StartRabbitMQMgmt(ctx)
	if err != nil {
		t.Fatalf("StartRabbitMQMgmt: %v", err)
	}
	c, err := amqp.Dial(aurl)
	if err != nil {
		_ = terminate(ctx)
		t.Fatalf("Dial: %v", err)
	}
	defer c.Close()
	const q = "test.reconnect.depth"
	if err := c.DeclareQueue(q); err != nil {
		t.Fatalf("DeclareQueue: %v", err)
	}

	if err := terminate(ctx); err != nil {
		t.Logf("terminate: %v", err)
	}
	waitDisconnected(t, c)

	start := time.Now()
	_, err = c.QueueDepth(q)
	if err == nil {
		t.Fatal("QueueDepth while disconnected = nil; want ErrNotConnected")
	}
	if !errors.Is(err, amqp.ErrNotConnected) {
		t.Fatalf("QueueDepth err = %v; want amqp.ErrNotConnected", err)
	}
	if elapsed := time.Since(start); elapsed > 2*time.Second {
		t.Fatalf("QueueDepth blocked %v; want an immediate fail-fast", elapsed)
	}
}

func TestReconnectTerminalErrorSignalsFatal(t *testing.T) {
	ctx := context.Background()
	aurl, murl, terminate, err := dbtest.StartRabbitMQMgmt(ctx)
	if err != nil {
		t.Fatalf("StartRabbitMQMgmt: %v", err)
	}
	defer terminate(ctx)
	c, err := amqp.Dial(aurl)
	if err != nil {
		t.Fatalf("Dial: %v", err)
	}
	defer c.Close()
	const q = "test.reconnect.terminal"
	if err := c.DeclareQueue(q); err != nil {
		t.Fatalf("DeclareQueue: %v", err)
	}

	dresp := mgmtDo(t, http.MethodDelete, murl, "/api/vhosts/%2F")
	dresp.Body.Close()
	if dresp.StatusCode >= 300 {
		t.Fatalf("delete vhost: status %d", dresp.StatusCode)
	}

	select {
	case ferr := <-c.Fatal():
		if ferr == nil {
			t.Fatal("Fatal() delivered a nil error")
		}
	case <-time.After(20 * time.Second):
		t.Fatal("Conn did not signal Fatal() after the vhost was deleted (retrying a permanent error forever)")
	}

	pctx, cancel := context.WithTimeout(ctx, 5*time.Second)
	defer cancel()
	if err := c.Publish(pctx, q, []byte("x")); err == nil {
		t.Fatal("Publish after a terminal broker error = nil; want a loud error")
	}
}

func TestReconnectCloseIsCleanDuringReconnect(t *testing.T) {
	c, err := amqp.Dial(amqpURL)
	if err != nil {
		t.Fatalf("Dial: %v", err)
	}
	const q = "test.reconnect.close"
	if err := c.DeclareQueue(q); err != nil {
		t.Fatalf("DeclareQueue: %v", err)
	}
	deliveries, err := c.Consume(q)
	if err != nil {
		t.Fatalf("Consume: %v", err)
	}

	killConnections(t)
	if err := c.Close(); err != nil {
		t.Logf("Close: %v", err)
	}

	closed := false
	deadline := time.Now().Add(5 * time.Second)
	for !closed && time.Now().Before(deadline) {
		select {
		case _, ok := <-deliveries:
			if !ok {
				closed = true
			}
		case <-time.After(200 * time.Millisecond):
		}
	}
	if !closed {
		t.Fatal("deliveries channel was not closed by Close()")
	}

	if err := c.Publish(context.Background(), q, []byte("x")); err == nil {
		t.Fatal("Publish after Close = nil; want a closed error")
	}
	_ = c.Close()
}
