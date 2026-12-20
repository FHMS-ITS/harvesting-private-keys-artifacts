package main

import (
	"bufio"
	"bytes"
	"context"
	"encoding/hex"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"net"
	"os"
	"os/signal"
	"sync"
	"syscall"

	"github.com/prometheus/client_golang/prometheus"
	"google.golang.org/grpc"
	"google.golang.org/protobuf/proto"

	"bn/internal/amqp"
	"bn/internal/cache"
	"bn/internal/ingest/server"
	"bn/internal/schedqueue"
	v1 "bn/schemas/gen/go/biased_nonces/v1"
)

const maxIngestMsgBytes = 64 << 20

type options struct {
	listen   string
	addrFile string
	sources  string
	out      string
	summary  string
}

func parseFlags(args []string, stderr io.Writer) (options, error) {
	fs := flag.NewFlagSet("ae-capture", flag.ContinueOnError)
	fs.SetOutput(stderr)
	var o options
	fs.StringVar(&o.listen, "listen", "", "listen address, e.g. 127.0.0.1:0 (required)")
	fs.StringVar(&o.addrFile, "addr-file", "", "write the bound host:port to this file (required)")
	fs.StringVar(&o.sources, "sources", "", "sources JSON as read by `bn seed-sources` (required)")
	fs.StringVar(&o.out, "out", "", "capture JSONL output path (required)")
	fs.StringVar(&o.summary, "summary", "", "summary JSON output path, written on shutdown (required)")
	if err := fs.Parse(args); err != nil {
		return options{}, err
	}
	if fs.NArg() != 0 {
		return options{}, fmt.Errorf("unexpected arguments: %v", fs.Args())
	}
	for name, v := range map[string]string{
		"--listen": o.listen, "--addr-file": o.addrFile, "--sources": o.sources,
		"--out": o.out, "--summary": o.summary,
	} {
		if v == "" {
			fs.Usage()
			return options{}, fmt.Errorf("%s is required", name)
		}
	}
	return o, nil
}

type sourceEntry struct {
	Name        string `json:"name"`
	Normalized  *bool  `json:"normalized"`
	Description string `json:"description"`
}

func loadSources(path string) (map[string]bool, error) {
	raw, err := os.ReadFile(path)
	if err != nil {
		return nil, fmt.Errorf("read sources %s: %w", path, err)
	}
	dec := json.NewDecoder(bytes.NewReader(raw))
	dec.DisallowUnknownFields()
	var entries []sourceEntry
	if err := dec.Decode(&entries); err != nil {
		return nil, fmt.Errorf("parse sources %s: %w", path, err)
	}
	if dec.More() {
		return nil, fmt.Errorf("parse sources %s: trailing data after the list", path)
	}
	if len(entries) == 0 {
		return nil, fmt.Errorf("sources %s: empty list", path)
	}
	m := make(map[string]bool, len(entries))
	for i, e := range entries {
		if e.Name == "" {
			return nil, fmt.Errorf("sources %s: entry %d has no name", path, i)
		}
		if e.Normalized == nil {
			return nil, fmt.Errorf("sources %s: entry %q has no normalized flag", path, e.Name)
		}
		if _, dup := m[e.Name]; dup {
			return nil, fmt.Errorf("sources %s: duplicate source %q", path, e.Name)
		}
		m[e.Name] = *e.Normalized
	}
	return m, nil
}

type captureSig struct {
	MsgHash        string            `json:"msg_hash"`
	R              string            `json:"r"`
	S              string            `json:"s"`
	EddsaNonceHash string            `json:"eddsa_nonce_hash"`
	Metadata       map[string]string `json:"metadata"`
}

type captureRecord struct {
	Source         string            `json:"source"`
	Curve          string            `json:"curve"`
	Algo           string            `json:"algo"`
	Pubkey         string            `json:"pubkey"`
	PubkeyMetadata map[string]string `json:"pubkey_metadata"`
	Signatures     []captureSig      `json:"signatures"`
}

func recordOf(b *v1.Bundle) captureRecord {
	sigs := make([]captureSig, len(b.Signatures))
	for i, s := range b.Signatures {
		md := s.Metadata
		if md == nil {
			md = map[string]string{}
		}
		sigs[i] = captureSig{
			MsgHash:        hex.EncodeToString(s.MsgHash),
			R:              hex.EncodeToString(s.R),
			S:              hex.EncodeToString(s.S),
			EddsaNonceHash: hex.EncodeToString(s.EddsaNonceHash),
			Metadata:       md,
		}
	}
	pmd := b.PubkeyMetadata
	if pmd == nil {
		pmd = map[string]string{}
	}
	return captureRecord{
		Source:         b.Source,
		Curve:          b.Curve.String(),
		Algo:           b.Algo.String(),
		Pubkey:         hex.EncodeToString(b.Pubkey),
		PubkeyMetadata: pmd,
		Signatures:     sigs,
	}
}

type capturePublisher struct {
	mu   sync.Mutex
	file *os.File
	buf  *bufio.Writer
}

type doneConfirmation struct{}

func (doneConfirmation) WaitContext(context.Context) (bool, error) { return true, nil }

func (p *capturePublisher) PublishDeferred(_ context.Context, _ string, body []byte) (amqp.Confirmation, error) {
	var req v1.SubmitRequest
	if err := proto.Unmarshal(body, &req); err != nil {
		return nil, fmt.Errorf("unmarshal published submission: %w", err)
	}
	line, err := json.Marshal(recordOf(req.Bundle))
	if err != nil {
		return nil, fmt.Errorf("encode capture record: %w", err)
	}
	p.mu.Lock()
	defer p.mu.Unlock()
	if _, err := p.buf.Write(append(line, '\n')); err != nil {
		return nil, fmt.Errorf("write capture record: %w", err)
	}
	return doneConfirmation{}, nil
}

func (p *capturePublisher) close() error {
	p.mu.Lock()
	defer p.mu.Unlock()
	if err := p.buf.Flush(); err != nil {
		return fmt.Errorf("flush capture: %w", err)
	}
	if err := p.file.Sync(); err != nil {
		return fmt.Errorf("sync capture: %w", err)
	}
	if err := p.file.Close(); err != nil {
		return fmt.Errorf("close capture: %w", err)
	}
	return nil
}

type summary struct {
	Accepted      uint64            `json:"accepted"`
	Rejected      uint64            `json:"rejected"`
	RejectReasons map[string]uint64 `json:"reject_reasons"`
	Requests      map[string]uint64 `json:"requests"`
}

type capture struct {
	gs  *grpc.Server
	pub *capturePublisher
	reg *prometheus.Registry
}

func newCapture(ctx context.Context, sourcesPath, outPath string) (*capture, error) {
	srcMap, err := loadSources(sourcesPath)
	if err != nil {
		return nil, err
	}
	sources := cache.NewSources(func(context.Context) (map[string]bool, error) { return srcMap, nil })
	if err := sources.Refresh(ctx); err != nil {
		return nil, fmt.Errorf("sources refresh: %w", err)
	}
	f, err := os.OpenFile(outPath, os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0o644)
	if err != nil {
		return nil, fmt.Errorf("create capture %s: %w", outPath, err)
	}
	pub := &capturePublisher{file: f, buf: bufio.NewWriter(f)}
	reg := prometheus.NewRegistry()
	m := server.NewMetrics(reg)
	gs := grpc.NewServer(
		grpc.MaxRecvMsgSize(maxIngestMsgBytes),
		grpc.UnaryInterceptor(m.UnaryInterceptor()),
		grpc.StreamInterceptor(m.StreamInterceptor()),
	)
	v1.RegisterIngestServiceServer(gs, server.New(pub, schedqueue.IngestBase, 1, sources, m))
	return &capture{gs: gs, pub: pub, reg: reg}, nil
}

func (c *capture) stop() (summary, error) {
	c.gs.GracefulStop()
	if err := c.pub.close(); err != nil {
		return summary{}, err
	}
	return gatherSummary(c.reg)
}

func gatherSummary(reg *prometheus.Registry) (summary, error) {
	families, err := reg.Gather()
	if err != nil {
		return summary{}, fmt.Errorf("gather metrics: %w", err)
	}
	s := summary{RejectReasons: map[string]uint64{}, Requests: map[string]uint64{}}
	sawRequests := false
	for _, f := range families {
		switch f.GetName() {
		case "bn_api_request_total":
			sawRequests = true
			for _, m := range f.GetMetric() {
				labels := map[string]string{}
				for _, l := range m.GetLabel() {
					labels[l.GetName()] = l.GetValue()
				}
				s.Requests[labels["method"]+"/"+labels["code"]] += uint64(m.GetCounter().GetValue())
			}
		case "bn_validator_reject_total":
			for _, m := range f.GetMetric() {
				for _, l := range m.GetLabel() {
					if l.GetName() == "reason" {
						n := uint64(m.GetCounter().GetValue())
						s.RejectReasons[l.GetValue()] += n
						s.Rejected += n
					}
				}
			}
		}
	}
	if !sawRequests {
		return summary{}, errors.New("metric bn_api_request_total absent: no RPC reached the server")
	}
	return s, nil
}

func countLines(path string) (uint64, error) {
	f, err := os.Open(path)
	if err != nil {
		return 0, fmt.Errorf("open capture %s: %w", path, err)
	}
	defer f.Close()
	sc := bufio.NewScanner(f)
	sc.Buffer(make([]byte, 1<<20), maxIngestMsgBytes*4)
	var n uint64
	for sc.Scan() {
		n++
	}
	if err := sc.Err(); err != nil {
		return 0, fmt.Errorf("scan capture %s: %w", path, err)
	}
	return n, nil
}

func writeJSON(path string, v any) error {
	b, err := json.MarshalIndent(v, "", " ")
	if err != nil {
		return fmt.Errorf("encode %s: %w", path, err)
	}
	if err := os.WriteFile(path, append(b, '\n'), 0o644); err != nil {
		return fmt.Errorf("write %s: %w", path, err)
	}
	return nil
}

func writeAddrFile(path, addr string) error {
	tmp := path + ".tmp"
	if err := os.WriteFile(tmp, []byte(addr), 0o644); err != nil {
		return fmt.Errorf("write addr file %s: %w", tmp, err)
	}
	if err := os.Rename(tmp, path); err != nil {
		return fmt.Errorf("rename addr file to %s: %w", path, err)
	}
	return nil
}

func run(args []string, stderr io.Writer) error {
	o, err := parseFlags(args, stderr)
	if err != nil {
		return flagError{err}
	}
	ctx, stop := signal.NotifyContext(context.Background(), syscall.SIGINT, syscall.SIGTERM)
	defer stop()
	c, err := newCapture(ctx, o.sources, o.out)
	if err != nil {
		return err
	}
	lis, err := net.Listen("tcp", o.listen)
	if err != nil {
		return fmt.Errorf("listen %s: %w", o.listen, err)
	}
	if err := writeAddrFile(o.addrFile, lis.Addr().String()); err != nil {
		return err
	}
	serveErr := make(chan error, 1)
	go func() { serveErr <- c.gs.Serve(lis) }()
	select {
	case <-ctx.Done():
	case err := <-serveErr:
		return fmt.Errorf("grpc serve: %w", err)
	}
	s, err := c.stop()
	if err != nil {
		return err
	}
	if err := <-serveErr; err != nil && !errors.Is(err, grpc.ErrServerStopped) {
		return fmt.Errorf("grpc serve: %w", err)
	}
	lines, err := countLines(o.out)
	if err != nil {
		return err
	}
	s.Accepted = lines
	return writeJSON(o.summary, s)
}

func main() {
	if err := run(os.Args[1:], os.Stderr); err != nil {
		fmt.Fprintln(os.Stderr, "ae-capture:", err)
		var fe flagError
		if errors.As(err, &fe) {
			os.Exit(2)
		}
		os.Exit(1)
	}
}

type flagError struct{ error }

func (e flagError) Unwrap() error { return e.error }
