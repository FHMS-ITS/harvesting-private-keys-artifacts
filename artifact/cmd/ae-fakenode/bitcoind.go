package main

import (
	"bufio"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"flag"
	"fmt"
	"io"
	"net/http"
	"os"
	"strings"
)

type bitcoindChain struct {
	hashes []string
	blocks map[string][]byte
}

func blockHash(raw []byte) (string, error) {
	if len(raw) < 80 {
		return "", fmt.Errorf("block shorter than its 80-byte header (%d bytes)", len(raw))
	}
	first := sha256.Sum256(raw[:80])
	h := sha256.Sum256(first[:])
	for i, j := 0, len(h)-1; i < j; i, j = i+1, j-1 {
		h[i], h[j] = h[j], h[i]
	}
	return hex.EncodeToString(h[:]), nil
}

func loadBitcoindChain(path string) (*bitcoindChain, error) {
	f, err := os.Open(path)
	if err != nil {
		return nil, fmt.Errorf("open blocks %s: %w", path, err)
	}
	defer f.Close()
	c := &bitcoindChain{blocks: map[string][]byte{}}
	sc := bufio.NewScanner(f)
	sc.Buffer(make([]byte, 1<<20), 64<<20)
	line := 0
	for sc.Scan() {
		line++
		raw, err := hex.DecodeString(strings.TrimSpace(sc.Text()))
		if err != nil {
			return nil, fmt.Errorf("%s:%d: %w", path, line, err)
		}
		h, err := blockHash(raw)
		if err != nil {
			return nil, fmt.Errorf("%s:%d: %w", path, line, err)
		}
		if _, dup := c.blocks[h]; dup {
			return nil, fmt.Errorf("%s:%d: duplicate block %s", path, line, h)
		}
		c.blocks[h] = raw
		c.hashes = append(c.hashes, h)
	}
	if err := sc.Err(); err != nil {
		return nil, fmt.Errorf("read blocks %s: %w", path, err)
	}
	if len(c.hashes) == 0 {
		return nil, fmt.Errorf("blocks %s: no blocks", path)
	}
	return c, nil
}

type bitcoindServer struct {
	chain *bitcoindChain
	c     *counters
}

func (s *bitcoindServer) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	switch {
	case r.Method == http.MethodPost && r.URL.Path == "/":
		s.serveRPC(w, r)
	case r.Method == http.MethodGet && strings.HasPrefix(r.URL.Path, "/rest/block/"):
		s.c.request("rest_block")
		h, ok := strings.CutSuffix(strings.TrimPrefix(r.URL.Path, "/rest/block/"), ".bin")
		raw, found := s.chain.blocks[h]
		if !ok || !found {
			s.c.add(&s.c.UnknownBlock)
			http.Error(w, "block not found", http.StatusNotFound)
			return
		}
		w.Header().Set("Content-Type", "application/octet-stream")
		if _, err := w.Write(raw); err != nil {
			fmt.Fprintf(os.Stderr, "ae-fakenode: write block: %v\n", err)
		}
	case r.Method == http.MethodGet && strings.HasPrefix(r.URL.Path, "/rest/tx/"):
		s.c.request("rest_tx")
		s.c.add(&s.c.MissingTx)
		http.Error(w, "transaction not served by ae-fakenode", http.StatusNotFound)
	default:
		s.c.request("other")
		s.c.add(&s.c.UnknownMethod)
		http.Error(w, "not served by ae-fakenode", http.StatusNotFound)
	}
}

func (s *bitcoindServer) serveRPC(w http.ResponseWriter, r *http.Request) {
	reqs, batch, err := decodeRPC(r.Body)
	if err != nil {
		s.c.request("malformed")
		s.c.add(&s.c.UnknownMethod)
		http.Error(w, err.Error(), http.StatusBadRequest)
		return
	}
	resps := make([]rpcResponse, len(reqs))
	failed := false
	for i, req := range reqs {
		resps[i] = s.call(req)
		failed = failed || resps[i].Error != nil
	}
	if batch {
		writeJSONResponse(w, http.StatusOK, resps)
		return
	}
	status := http.StatusOK
	if failed {
		status = http.StatusInternalServerError
	}
	writeJSONResponse(w, status, resps[0])
}

func (s *bitcoindServer) call(req rpcRequest) rpcResponse {
	s.c.request(req.Method)
	resp := rpcResponse{ID: req.ID}
	switch req.Method {
	case "getblockchaininfo":
		resp.Result = map[string]any{"chain": "regtest", "blocks": len(s.chain.hashes) - 1}
	case "getblockhash":
		var height int64
		if len(req.Params) != 1 || json.Unmarshal(req.Params[0], &height) != nil {
			s.c.add(&s.c.UnknownMethod)
			resp.Error = &rpcError{Code: -32602, Message: "getblockhash wants one integer height"}
			return resp
		}
		if height < 0 || height >= int64(len(s.chain.hashes)) {
			s.c.add(&s.c.UnknownBlock)
			resp.Error = &rpcError{Code: -8, Message: "Block height out of range"}
			return resp
		}
		resp.Result = s.chain.hashes[height]
	default:
		s.c.add(&s.c.UnknownMethod)
		resp.Error = &rpcError{Code: -32601, Message: "Method not found"}
	}
	return resp
}

func runBitcoind(args []string, stderr io.Writer) error {
	fs := flag.NewFlagSet("ae-fakenode bitcoind", flag.ContinueOnError)
	fs.SetOutput(stderr)
	var o commonOptions
	o.register(fs)
	blocks := fs.String("blocks", "", "file with one raw block (hex) per line, line index = height (required)")
	if err := fs.Parse(args); err != nil {
		return flagError{err}
	}
	if err := requireFlags(fs, map[string]string{
		"--blocks": *blocks, "--listen": o.listen, "--addr-file": o.addrFile, "--summary": o.summary,
	}); err != nil {
		return flagError{err}
	}
	chain, err := loadBitcoindChain(*blocks)
	if err != nil {
		return err
	}
	c := newCounters()
	return serve(o, &bitcoindServer{chain: chain, c: c}, c)
}
