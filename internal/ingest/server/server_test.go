package server_test

import (
	"context"
	"fmt"
	"net"
	"os"
	"strings"
	"sync"
	"testing"
	"time"

	"google.golang.org/grpc"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/credentials/insecure"
	"google.golang.org/grpc/status"
	"google.golang.org/grpc/test/bufconn"
	"google.golang.org/protobuf/proto"

	"bn/internal/amqp"
	"bn/internal/cache"
	"bn/internal/curve"
	"bn/internal/dbtest"
	"bn/internal/ingest/server"
	"bn/internal/schedqueue"
	v1 "bn/schemas/gen/go/biased_nonces/v1"
)

const ingestQueue = "sig.ingest"

var amqpURL string

func TestMain(m *testing.M) {
	ctx := context.Background()
	url, terminate, err := dbtest.StartRabbitMQ(ctx)
	if err != nil {
		fmt.Fprintln(os.Stderr, "dbtest:", err)
		os.Exit(1)
	}
	amqpURL = url
	code := m.Run()
	if err := terminate(ctx); err != nil {
		fmt.Fprintln(os.Stderr, "terminate:", err)
	}
	os.Exit(code)
}

type harness struct {
	client     v1.IngestServiceClient
	deliveries <-chan amqp.Delivery
}

func newHarness(t *testing.T) *harness {
	t.Helper()
	pub, err := amqp.Dial(amqpURL)
	if err != nil {
		t.Fatalf("dial publisher: %v", err)
	}
	t.Cleanup(func() { _ = pub.Close() })
	if err := pub.DeclareQueue(ingestQueue); err != nil {
		t.Fatalf("declare queue: %v", err)
	}

	sources := cache.NewSources(func(context.Context) (map[string]bool, error) {
		return map[string]bool{"reg-src": false}, nil
	})
	if err := sources.Refresh(context.Background()); err != nil {
		t.Fatalf("refresh sources: %v", err)
	}

	srv := server.New(pub, ingestQueue, 1, sources, nil)
	client := serveInProcess(t, srv)

	consumer, err := amqp.Dial(amqpURL)
	if err != nil {
		t.Fatalf("dial consumer: %v", err)
	}
	t.Cleanup(func() { _ = consumer.Close() })
	deliveries, err := consumer.Consume(ingestQueue)
	if err != nil {
		t.Fatalf("consume: %v", err)
	}
	return &harness{client: client, deliveries: deliveries}
}

func serveInProcess(t *testing.T, srv v1.IngestServiceServer) v1.IngestServiceClient {
	t.Helper()
	lis := bufconn.Listen(1 << 20)
	gs := grpc.NewServer()
	v1.RegisterIngestServiceServer(gs, srv)
	go func() { _ = gs.Serve(lis) }()
	t.Cleanup(gs.Stop)

	conn, err := grpc.NewClient("passthrough:///bufnet",
		grpc.WithContextDialer(func(ctx context.Context, _ string) (net.Conn, error) {
			return lis.DialContext(ctx)
		}),
		grpc.WithTransportCredentials(insecure.NewCredentials()))
	if err != nil {
		t.Fatalf("grpc client: %v", err)
	}
	t.Cleanup(func() { _ = conn.Close() })
	return v1.NewIngestServiceClient(conn)
}

func regSrcSources(t *testing.T) *cache.Sources {
	t.Helper()
	sources := cache.NewSources(func(context.Context) (map[string]bool, error) {
		return map[string]bool{"reg-src": false}, nil
	})
	if err := sources.Refresh(context.Background()); err != nil {
		t.Fatalf("refresh sources: %v", err)
	}
	return sources
}

func validRequest(source string) *v1.SubmitRequest {
	c := curve.Secp256k1
	w := make([]byte, c.FieldBytes())
	w[len(w)-1] = 1
	return &v1.SubmitRequest{
		SubmissionId: "trace-1",
		Bundle: &v1.Bundle{
			Pubkey:     c.SEC1Compress(c.Generator()),
			Curve:      v1.Curve_CURVE_SECP256K1,
			Algo:       v1.Algo_ALGO_ECDSA,
			Source:     source,
			Signatures: []*v1.Signature{{MsgHash: w, R: w, S: w}},
		},
	}
}

func recvBundle(t *testing.T, ch <-chan amqp.Delivery) *v1.Bundle {
	t.Helper()
	select {
	case d := <-ch:
		var req v1.SubmitRequest
		if err := proto.Unmarshal(d.Body(), &req); err != nil {
			t.Fatalf("unmarshal published submission: %v", err)
		}
		_ = d.Ack()
		return req.Bundle
	case <-time.After(5 * time.Second):
		t.Fatal("timed out waiting for a published submission")
		return nil
	}
}

func TestSubmitBatchAcceptsAndPublishes(t *testing.T) {
	h := newHarness(t)
	resp, err := h.client.SubmitBatch(context.Background(), validRequest("reg-src"))
	if err != nil {
		t.Fatalf("SubmitBatch: %v", err)
	}
	if resp.AcceptedCount != 1 || resp.RejectedCount != 0 {
		t.Fatalf("accepted/rejected = %d/%d, want 1/0", resp.AcceptedCount, resp.RejectedCount)
	}
	got := recvBundle(t, h.deliveries)
	if string(got.Pubkey) != string(validRequest("reg-src").Bundle.Pubkey) {
		t.Fatalf("published pubkey mismatch")
	}
}

func TestSubmitBatchRejectsUnregisteredSource(t *testing.T) {
	h := newHarness(t)
	resp, err := h.client.SubmitBatch(context.Background(), validRequest("unknown-src"))
	if err != nil {
		t.Fatalf("SubmitBatch: %v", err)
	}
	if resp.AcceptedCount != 0 || resp.RejectedCount != 1 || resp.ErrorMessage == "" {
		t.Fatalf("got accepted=%d rejected=%d msg=%q, want 0/1/non-empty",
			resp.AcceptedCount, resp.RejectedCount, resp.ErrorMessage)
	}
	if _, err := h.client.SubmitBatch(context.Background(), validRequest("reg-src")); err != nil {
		t.Fatalf("second SubmitBatch: %v", err)
	}
	got := recvBundle(t, h.deliveries)
	if got.Source != "reg-src" {
		t.Fatalf("first delivered bundle has source %q, want reg-src (rejected one must not publish)", got.Source)
	}
}

type opsLog struct {
	mu  sync.Mutex
	ops []string
}

func (l *opsLog) add(op string) {
	l.mu.Lock()
	l.ops = append(l.ops, op)
	l.mu.Unlock()
}

func (l *opsLog) snapshot() []string {
	l.mu.Lock()
	defer l.mu.Unlock()
	return append([]string(nil), l.ops...)
}

type recordingConf struct {
	ops *opsLog
	id  int
	ok  bool
	err error
}

func (c recordingConf) WaitContext(context.Context) (bool, error) {
	c.ops.add(fmt.Sprintf("wait%d", c.id))
	return c.ok, c.err
}

type recordingPublisher struct {
	ops        *opsLog
	n          int
	failWaitAt int
	mu         sync.Mutex
	qs         []string
}

func newRecordingPublisher(ops *opsLog) *recordingPublisher {
	return &recordingPublisher{ops: ops, failWaitAt: -1}
}

func (p *recordingPublisher) Publish(context.Context, string, []byte) error {
	p.ops.add("batch-publish")
	return nil
}

func (p *recordingPublisher) PublishDeferred(_ context.Context, queue string, _ []byte) (amqp.Confirmation, error) {
	p.mu.Lock()
	p.qs = append(p.qs, queue)
	p.mu.Unlock()
	id := p.n
	p.n++
	p.ops.add(fmt.Sprintf("pub%d", id))
	return recordingConf{ops: p.ops, id: id, ok: id != p.failWaitAt}, nil
}

func (p *recordingPublisher) queues() []string {
	p.mu.Lock()
	defer p.mu.Unlock()
	return append([]string(nil), p.qs...)
}

func TestPublishesToPubkeyShard(t *testing.T) {
	const n = 4
	pub := newRecordingPublisher(&opsLog{})
	srv := server.New(pub, schedqueue.IngestBase, n, regSrcSources(t), nil)
	client := serveInProcess(t, srv)

	req := validRequest("reg-src")
	want := schedqueue.ShardQueue(schedqueue.IngestBase, schedqueue.ShardForPubkey(req.Bundle.Pubkey, n))

	stream, err := client.SubmitStream(context.Background())
	if err != nil {
		t.Fatalf("SubmitStream: %v", err)
	}
	for i := 0; i < 2; i++ {
		if err := stream.Send(req); err != nil {
			t.Fatalf("send %d: %v", i, err)
		}
	}
	if _, err := stream.CloseAndRecv(); err != nil {
		t.Fatalf("CloseAndRecv: %v", err)
	}

	got := pub.queues()
	if len(got) != 2 {
		t.Fatalf("published to %d queues, want 2: %v", len(got), got)
	}
	for i, q := range got {
		if q != want {
			t.Errorf("publish %d went to shard %q, want %q (ShardForPubkey affinity, not round-robin)", i, q, want)
		}
	}
}

func TestPublishesToBareQueueAtN1(t *testing.T) {
	pub := newRecordingPublisher(&opsLog{})
	srv := server.New(pub, schedqueue.IngestBase, 1, regSrcSources(t), nil)
	client := serveInProcess(t, srv)

	stream, err := client.SubmitStream(context.Background())
	if err != nil {
		t.Fatalf("SubmitStream: %v", err)
	}
	if err := stream.Send(validRequest("reg-src")); err != nil {
		t.Fatalf("send: %v", err)
	}
	if _, err := stream.CloseAndRecv(); err != nil {
		t.Fatalf("CloseAndRecv: %v", err)
	}
	got := pub.queues()
	if len(got) != 1 || got[0] != schedqueue.IngestBase {
		t.Fatalf("N=1 published to %v, want [%s]", got, schedqueue.IngestBase)
	}
}

func TestSubmitStreamBatchesConfirmsAfterAllPublishes(t *testing.T) {
	ops := &opsLog{}
	pub := newRecordingPublisher(ops)
	srv := server.New(pub, "q", 1, regSrcSources(t), nil)
	client := serveInProcess(t, srv)

	stream, err := client.SubmitStream(context.Background())
	if err != nil {
		t.Fatalf("SubmitStream: %v", err)
	}
	for i := 0; i < 3; i++ {
		if err := stream.Send(validRequest("reg-src")); err != nil {
			t.Fatalf("send %d: %v", i, err)
		}
	}
	resp, err := stream.CloseAndRecv()
	if err != nil {
		t.Fatalf("CloseAndRecv: %v", err)
	}
	if resp.AcceptedCount != 3 || resp.RejectedCount != 0 {
		t.Fatalf("accepted/rejected = %d/%d, want 3/0", resp.AcceptedCount, resp.RejectedCount)
	}

	got := ops.snapshot()
	lastPub, firstWait := -1, len(got)
	pubs, waits := 0, 0
	for i, op := range got {
		switch {
		case strings.HasPrefix(op, "pub"):
			lastPub = i
			pubs++
		case strings.HasPrefix(op, "wait"):
			if i < firstWait {
				firstWait = i
			}
			waits++
		}
	}
	if pubs != 3 || waits != 3 {
		t.Fatalf("op log has %d publishes and %d waits, want 3 and 3: %v", pubs, waits, got)
	}
	if lastPub >= firstWait {
		t.Fatalf("confirms are not batched — a wait precedes a publish (per-bundle serial confirm): %v", got)
	}
}

func TestSubmitStreamFailsLoudOnNackedConfirm(t *testing.T) {
	ops := &opsLog{}
	pub := newRecordingPublisher(ops)
	pub.failWaitAt = 1
	srv := server.New(pub, "q", 1, regSrcSources(t), nil)
	client := serveInProcess(t, srv)

	stream, err := client.SubmitStream(context.Background())
	if err != nil {
		t.Fatalf("SubmitStream: %v", err)
	}
	for i := 0; i < 3; i++ {
		if err := stream.Send(validRequest("reg-src")); err != nil {
			t.Fatalf("send %d: %v", i, err)
		}
	}
	_, err = stream.CloseAndRecv()
	if status.Code(err) != codes.Unavailable {
		t.Fatalf("CloseAndRecv error = %v (code %v), want Unavailable on a nacked confirm", err, status.Code(err))
	}
}

func TestSubmitStreamAggregates(t *testing.T) {
	h := newHarness(t)
	stream, err := h.client.SubmitStream(context.Background())
	if err != nil {
		t.Fatalf("SubmitStream: %v", err)
	}
	if err := stream.Send(validRequest("reg-src")); err != nil {
		t.Fatalf("send 1: %v", err)
	}
	if err := stream.Send(validRequest("unknown-src")); err != nil {
		t.Fatalf("send 2: %v", err)
	}
	if err := stream.Send(validRequest("reg-src")); err != nil {
		t.Fatalf("send 3: %v", err)
	}
	resp, err := stream.CloseAndRecv()
	if err != nil {
		t.Fatalf("CloseAndRecv: %v", err)
	}
	if resp.AcceptedCount != 2 || resp.RejectedCount != 1 {
		t.Fatalf("accepted/rejected = %d/%d, want 2/1", resp.AcceptedCount, resp.RejectedCount)
	}
}

func TestSubmitStreamAbortsOnAllRejected(t *testing.T) {
	h := newHarness(t)
	stream, err := h.client.SubmitStream(context.Background())
	if err != nil {
		t.Fatalf("SubmitStream: %v", err)
	}
	for i := 0; i < 100; i++ {
		if err := stream.Send(validRequest("unknown-src")); err != nil {
			break
		}
	}
	_, err = stream.CloseAndRecv()
	if status.Code(err) != codes.FailedPrecondition {
		t.Fatalf("CloseAndRecv error = %v (code %v), want code FailedPrecondition", err, status.Code(err))
	}
}

func TestSubmitStreamDoesNotAbortWithAccepts(t *testing.T) {
	h := newHarness(t)
	stream, err := h.client.SubmitStream(context.Background())
	if err != nil {
		t.Fatalf("SubmitStream: %v", err)
	}
	if err := stream.Send(validRequest("reg-src")); err != nil {
		t.Fatalf("send accept: %v", err)
	}
	for i := 0; i < 150; i++ {
		if err := stream.Send(validRequest("unknown-src")); err != nil {
			t.Fatalf("send reject %d: %v", i, err)
		}
	}
	resp, err := stream.CloseAndRecv()
	if err != nil {
		t.Fatalf("CloseAndRecv: %v (must not abort a partial-success stream)", err)
	}
	if resp.AcceptedCount != 1 || resp.RejectedCount != 150 {
		t.Fatalf("accepted/rejected = %d/%d, want 1/150", resp.AcceptedCount, resp.RejectedCount)
	}
	drainAccepted(t, h.deliveries, 1)
}

func TestSubmitStreamBoundsErrorMessage(t *testing.T) {
	h := newHarness(t)
	stream, err := h.client.SubmitStream(context.Background())
	if err != nil {
		t.Fatalf("SubmitStream: %v", err)
	}
	if err := stream.Send(validRequest("reg-src")); err != nil {
		t.Fatalf("send accept: %v", err)
	}
	for i := 0; i < 300; i++ {
		if err := stream.Send(validRequest("unknown-src")); err != nil {
			t.Fatalf("send reject %d: %v", i, err)
		}
	}
	resp, err := stream.CloseAndRecv()
	if err != nil {
		t.Fatalf("CloseAndRecv: %v", err)
	}
	const marker = "... (further rejects omitted)"
	if !strings.HasSuffix(resp.ErrorMessage, marker) {
		t.Fatalf("ErrorMessage does not end with the omitted-marker; got tail %q",
			lastN(resp.ErrorMessage, len(marker)+20))
	}
	if got := strings.Count(resp.ErrorMessage, marker); got != 1 {
		t.Fatalf("omitted-marker appears %d times, want exactly 1", got)
	}
	body := strings.TrimSuffix(resp.ErrorMessage, marker)
	body = strings.TrimSuffix(body, "; ")
	if got := len(strings.Split(body, "; ")); got > 100 {
		t.Fatalf("kept %d reject messages, want at most 100", got)
	}
	drainAccepted(t, h.deliveries, 1)
}

func drainAccepted(t *testing.T, ch <-chan amqp.Delivery, n int) {
	t.Helper()
	for i := 0; i < n; i++ {
		recvBundle(t, ch)
	}
}

func lastN(s string, n int) string {
	if len(s) <= n {
		return s
	}
	return s[len(s)-n:]
}
