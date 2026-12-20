package main

import (
	"context"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"net"
	"net/http"
	"os"
	"os/signal"
	"sync"
	"syscall"
	"time"
)

type commonOptions struct {
	listen   string
	addrFile string
	summary  string
}

func (o *commonOptions) register(fs *flag.FlagSet) {
	fs.StringVar(&o.listen, "listen", "", "listen address, e.g. 127.0.0.1:0 (required)")
	fs.StringVar(&o.addrFile, "addr-file", "", "write the bound host:port to this file (required)")
	fs.StringVar(&o.summary, "summary", "", "summary JSON output path, written on shutdown (required)")
}

func requireFlags(fs *flag.FlagSet, values map[string]string) error {
	if fs.NArg() != 0 {
		return fmt.Errorf("unexpected arguments: %v", fs.Args())
	}
	for name, v := range values {
		if v == "" {
			fs.Usage()
			return fmt.Errorf("%s is required", name)
		}
	}
	return nil
}

type counters struct {
	mu            sync.Mutex
	Requests      map[string]uint64 `json:"requests"`
	MissingTx     uint64            `json:"missing_tx"`
	UnknownMethod uint64            `json:"unknown_method"`
	UnknownBlock  uint64            `json:"unknown_block"`
	UnknownCode   uint64            `json:"unknown_code"`
}

func newCounters() *counters { return &counters{Requests: map[string]uint64{}} }

func (c *counters) request(name string) {
	c.mu.Lock()
	c.Requests[name]++
	c.mu.Unlock()
}

func (c *counters) add(field *uint64) {
	c.mu.Lock()
	*field++
	c.mu.Unlock()
}

func (c *counters) snapshot() ([]byte, error) {
	c.mu.Lock()
	defer c.mu.Unlock()
	b, err := json.MarshalIndent(c, "", " ")
	if err != nil {
		return nil, fmt.Errorf("encode summary: %w", err)
	}
	return append(b, '\n'), nil
}

type rpcError struct {
	Code    int    `json:"code"`
	Message string `json:"message"`
}

type rpcResponse struct {
	JSONRPC string          `json:"jsonrpc,omitempty"`
	Result  any             `json:"result"`
	Error   *rpcError       `json:"error"`
	ID      json.RawMessage `json:"id"`
}

type rpcRequest struct {
	JSONRPC string            `json:"jsonrpc"`
	Method  string            `json:"method"`
	Params  []json.RawMessage `json:"params"`
	ID      json.RawMessage   `json:"id"`
}

func writeJSONResponse(w http.ResponseWriter, status int, v any) {
	b, err := json.Marshal(v)
	if err != nil {
		http.Error(w, fmt.Sprintf("encode response: %v", err), http.StatusInternalServerError)
		return
	}
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(status)
	if _, err := w.Write(b); err != nil {
		fmt.Fprintf(os.Stderr, "ae-fakenode: write response: %v\n", err)
	}
}

func decodeRPC(r io.Reader) (reqs []rpcRequest, batch bool, err error) {
	raw, err := io.ReadAll(r)
	if err != nil {
		return nil, false, fmt.Errorf("read body: %w", err)
	}
	trimmed := trimLeft(raw)
	if len(trimmed) > 0 && trimmed[0] == '[' {
		if err := json.Unmarshal(raw, &reqs); err != nil {
			return nil, true, fmt.Errorf("decode batch: %w", err)
		}
		return reqs, true, nil
	}
	var one rpcRequest
	if err := json.Unmarshal(raw, &one); err != nil {
		return nil, false, fmt.Errorf("decode request: %w", err)
	}
	return []rpcRequest{one}, false, nil
}

func trimLeft(b []byte) []byte {
	for len(b) > 0 && (b[0] == ' ' || b[0] == '\n' || b[0] == '\r' || b[0] == '\t') {
		b = b[1:]
	}
	return b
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

func serve(o commonOptions, handler http.Handler, c *counters) error {
	ctx, stop := signal.NotifyContext(context.Background(), syscall.SIGINT, syscall.SIGTERM)
	defer stop()
	lis, err := net.Listen("tcp", o.listen)
	if err != nil {
		return fmt.Errorf("listen %s: %w", o.listen, err)
	}
	srv := &http.Server{Handler: handler, ReadHeaderTimeout: 10 * time.Second}
	if err := writeAddrFile(o.addrFile, lis.Addr().String()); err != nil {
		return err
	}
	serveErr := make(chan error, 1)
	go func() { serveErr <- srv.Serve(lis) }()
	select {
	case <-ctx.Done():
	case err := <-serveErr:
		return fmt.Errorf("http serve: %w", err)
	}
	shutCtx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	if err := srv.Shutdown(shutCtx); err != nil {
		return fmt.Errorf("http shutdown: %w", err)
	}
	if err := <-serveErr; err != nil && !errors.Is(err, http.ErrServerClosed) {
		return fmt.Errorf("http serve: %w", err)
	}
	b, err := c.snapshot()
	if err != nil {
		return err
	}
	if err := os.WriteFile(o.summary, b, 0o644); err != nil {
		return fmt.Errorf("write summary %s: %w", o.summary, err)
	}
	return nil
}

type flagError struct{ error }

func (e flagError) Unwrap() error { return e.error }

func run(args []string, stderr io.Writer) error {
	if len(args) == 0 {
		return flagError{errors.New("usage: ae-fakenode bitcoind|eth [flags]")}
	}
	switch args[0] {
	case "bitcoind":
		return runBitcoind(args[1:], stderr)
	case "eth":
		return runEth(args[1:], stderr)
	default:
		return flagError{fmt.Errorf("unknown mode %q (want bitcoind|eth)", args[0])}
	}
}

func main() {
	if err := run(os.Args[1:], os.Stderr); err != nil {
		fmt.Fprintln(os.Stderr, "ae-fakenode:", err)
		var fe flagError
		if errors.As(err, &fe) {
			os.Exit(2)
		}
		os.Exit(1)
	}
}
