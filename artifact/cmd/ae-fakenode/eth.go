package main

import (
	"bytes"
	"encoding/json"
	"flag"
	"fmt"
	"io"
	"net/http"
	"os"
	"strconv"
	"strings"
)

type ethData struct {
	ChainID int                        `json:"chain_id"`
	Tip     int                        `json:"tip"`
	Blocks  map[string]json.RawMessage `json:"blocks"`
	Code    map[string]string          `json:"code"`
}

type ethChain struct {
	tip    uint64
	full   []json.RawMessage
	hashes []json.RawMessage
	code   map[string]string
}

func loadEthChain(path string) (*ethChain, error) {
	raw, err := os.ReadFile(path)
	if err != nil {
		return nil, fmt.Errorf("read rpc data %s: %w", path, err)
	}
	dec := json.NewDecoder(bytes.NewReader(raw))
	dec.DisallowUnknownFields()
	var d ethData
	if err := dec.Decode(&d); err != nil {
		return nil, fmt.Errorf("parse rpc data %s: %w", path, err)
	}
	if d.Tip <= 0 || len(d.Blocks) != d.Tip+1 || d.Code == nil {
		return nil, fmt.Errorf("rpc data %s: want tip > 0, blocks 0..tip and a code map", path)
	}
	c := &ethChain{tip: uint64(d.Tip), code: d.Code}
	for h := 0; h <= d.Tip; h++ {
		blk, ok := d.Blocks[strconv.Itoa(h)]
		if !ok {
			return nil, fmt.Errorf("rpc data %s: block %d missing", path, h)
		}
		var fields map[string]json.RawMessage
		if err := json.Unmarshal(blk, &fields); err != nil {
			return nil, fmt.Errorf("rpc data %s: block %d: %w", path, h, err)
		}
		var number string
		if err := json.Unmarshal(fields["number"], &number); err != nil || number != "0x"+strconv.FormatInt(int64(h), 16) {
			return nil, fmt.Errorf("rpc data %s: block %d has number %s", path, h, fields["number"])
		}
		var txs []struct {
			Hash string `json:"hash"`
		}
		if err := json.Unmarshal(fields["transactions"], &txs); err != nil {
			return nil, fmt.Errorf("rpc data %s: block %d transactions: %w", path, h, err)
		}
		hashes := make([]string, len(txs))
		for i, t := range txs {
			if t.Hash == "" {
				return nil, fmt.Errorf("rpc data %s: block %d tx %d has no hash", path, h, i)
			}
			hashes[i] = t.Hash
		}
		hb, err := json.Marshal(hashes)
		if err != nil {
			return nil, fmt.Errorf("encode tx hashes: %w", err)
		}
		fields["transactions"] = hb
		short, err := json.Marshal(fields)
		if err != nil {
			return nil, fmt.Errorf("encode hash-only block: %w", err)
		}
		c.full = append(c.full, blk)
		c.hashes = append(c.hashes, short)
	}
	return c, nil
}

type ethServer struct {
	chain *ethChain
	c     *counters
}

func (s *ethServer) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost || r.URL.Path != "/" {
		s.c.request("other")
		s.c.add(&s.c.UnknownMethod)
		http.Error(w, "not served by ae-fakenode", http.StatusNotFound)
		return
	}
	reqs, batch, err := decodeRPC(r.Body)
	if err != nil {
		s.c.request("malformed")
		s.c.add(&s.c.UnknownMethod)
		http.Error(w, err.Error(), http.StatusBadRequest)
		return
	}
	resps := make([]rpcResponse, len(reqs))
	for i, req := range reqs {
		resps[i] = s.call(req)
		resps[i].JSONRPC = "2.0"
	}
	if batch {
		writeJSONResponse(w, http.StatusOK, resps)
		return
	}
	writeJSONResponse(w, http.StatusOK, resps[0])
}

func parseQuantity(raw json.RawMessage) (uint64, error) {
	var s string
	if err := json.Unmarshal(raw, &s); err != nil {
		return 0, fmt.Errorf("quantity must be a hex string: %w", err)
	}
	hexDigits, ok := strings.CutPrefix(s, "0x")
	if !ok || hexDigits == "" {
		return 0, fmt.Errorf("quantity %q is not 0x-prefixed hex", s)
	}
	n, err := strconv.ParseUint(hexDigits, 16, 64)
	if err != nil {
		return 0, fmt.Errorf("quantity %q: %w", s, err)
	}
	return n, nil
}

func (s *ethServer) call(req rpcRequest) rpcResponse {
	s.c.request(req.Method)
	resp := rpcResponse{ID: req.ID}
	bad := func(msg string) rpcResponse {
		s.c.add(&s.c.UnknownMethod)
		resp.Error = &rpcError{Code: -32602, Message: msg}
		return resp
	}
	switch req.Method {
	case "eth_blockNumber":
		if len(req.Params) != 0 {
			return bad("eth_blockNumber takes no parameters")
		}
		resp.Result = "0x" + strconv.FormatUint(s.chain.tip, 16)
	case "eth_getBlockByNumber":
		if len(req.Params) != 2 {
			return bad("eth_getBlockByNumber wants [number, fullTransactions]")
		}
		height, err := parseQuantity(req.Params[0])
		if err != nil {
			return bad(err.Error())
		}
		var full bool
		if err := json.Unmarshal(req.Params[1], &full); err != nil {
			return bad("fullTransactions must be a boolean")
		}
		if height > s.chain.tip {
			s.c.add(&s.c.UnknownBlock)
			resp.Result = nil
			return resp
		}
		if full {
			resp.Result = s.chain.full[height]
		} else {
			resp.Result = s.chain.hashes[height]
		}
	case "eth_getCode":
		if len(req.Params) != 2 {
			return bad("eth_getCode wants [address, block]")
		}
		var address string
		if err := json.Unmarshal(req.Params[0], &address); err != nil {
			return bad("address must be a string")
		}
		height, err := parseQuantity(req.Params[1])
		if err != nil {
			return bad(err.Error())
		}
		code, ok := s.chain.code[strings.ToLower(address)+"@0x"+strconv.FormatUint(height, 16)]
		if !ok {
			s.c.add(&s.c.UnknownCode)
			resp.Error = &rpcError{Code: -32000, Message: "code not in ae-fakenode data"}
			return resp
		}
		resp.Result = code
	default:
		s.c.add(&s.c.UnknownMethod)
		resp.Error = &rpcError{Code: -32601, Message: "Method not found"}
	}
	return resp
}

func runEth(args []string, stderr io.Writer) error {
	fs := flag.NewFlagSet("ae-fakenode eth", flag.ContinueOnError)
	fs.SetOutput(stderr)
	var o commonOptions
	o.register(fs)
	data := fs.String("rpc", "", "artifact/samples/e1/ethereum/rpc.json (required)")
	if err := fs.Parse(args); err != nil {
		return flagError{err}
	}
	if err := requireFlags(fs, map[string]string{
		"--rpc": *data, "--listen": o.listen, "--addr-file": o.addrFile, "--summary": o.summary,
	}); err != nil {
		return flagError{err}
	}
	chain, err := loadEthChain(*data)
	if err != nil {
		return err
	}
	c := newCounters()
	return serve(o, &ethServer{chain: chain, c: c}, c)
}
