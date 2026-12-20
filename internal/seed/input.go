package seed

import (
	"bytes"
	"fmt"
	"os"
	"path/filepath"
)

func ReadParamsInput(path string) ([]byte, error) {
	info, err := os.Stat(path)
	if err != nil {
		return nil, fmt.Errorf("stat %s: %w", path, err)
	}
	if !info.IsDir() {
		return os.ReadFile(path)
	}

	matches, err := filepath.Glob(filepath.Join(path, "*.jsonl"))
	if err != nil {
		return nil, fmt.Errorf("glob %s: %w", path, err)
	}
	if len(matches) == 0 {
		return nil, fmt.Errorf("no *.jsonl files in directory %s", path)
	}
	var buf bytes.Buffer
	for _, f := range matches {
		b, err := os.ReadFile(f)
		if err != nil {
			return nil, fmt.Errorf("read %s: %w", f, err)
		}
		buf.Write(b)
		if len(b) > 0 && b[len(b)-1] != '\n' {
			buf.WriteByte('\n')
		}
	}
	return buf.Bytes(), nil
}
