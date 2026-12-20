package corpus

import (
	"bufio"
	"fmt"
	"os"
	"path/filepath"
	"strings"

	"google.golang.org/protobuf/encoding/protojson"

	v1 "bn/schemas/gen/go/biased_nonces/v1"
)

func LoadDir(dir string) ([]*v1.VerifyCase, error) {
	matches, err := filepath.Glob(filepath.Join(dir, "*.jsonl"))
	if err != nil {
		return nil, fmt.Errorf("glob %s: %w", dir, err)
	}
	if len(matches) == 0 {
		return nil, fmt.Errorf("no *.jsonl files in %s", dir)
	}
	var cases []*v1.VerifyCase
	for _, path := range matches {
		fileCases, err := LoadFile(path)
		if err != nil {
			return nil, err
		}
		cases = append(cases, fileCases...)
	}
	return cases, nil
}

func LoadFile(path string) ([]*v1.VerifyCase, error) {
	f, err := os.Open(path)
	if err != nil {
		return nil, fmt.Errorf("open %s: %w", path, err)
	}
	defer f.Close()

	scanner := bufio.NewScanner(f)
	scanner.Buffer(make([]byte, 0, 64*1024), 4*1024*1024)
	var cases []*v1.VerifyCase
	lineNo := 0
	um := protojson.UnmarshalOptions{DiscardUnknown: true}
	for scanner.Scan() {
		lineNo++
		line := strings.TrimSpace(scanner.Text())
		if line == "" {
			continue
		}
		var c v1.VerifyCase
		if err := um.Unmarshal([]byte(line), &c); err != nil {
			return nil, fmt.Errorf("%s line %d: %w", path, lineNo, err)
		}
		cases = append(cases, &c)
	}
	if err := scanner.Err(); err != nil {
		return nil, fmt.Errorf("scan %s: %w", path, err)
	}
	return cases, nil
}
