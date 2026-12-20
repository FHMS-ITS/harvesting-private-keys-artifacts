package main

import (
	"bytes"
	"fmt"
	"os/exec"
	"path"
	"strconv"
	"strings"
)

type SignedCommit struct {
	Sha string
	Raw []byte
}

type rawObject struct {
	Oid     string
	Type    string
	Content []byte
}

func GetRepositoryPath(localWorkdir string, fullName string) string {
	targetFolder := strings.ReplaceAll(fullName, "/", "__")
	return path.Join(localWorkdir, targetFolder)
}

func CloneCommitsFromGithub(fullName string, localWorkdir string) (string, error) {
	remoteUrl := fmt.Sprintf("https://github.com/%s.git", fullName)
	localPath := GetRepositoryPath(localWorkdir, fullName)
	cmd := exec.Command("git", "clone", "--mirror", "--filter=tree:0", "--no-checkout", remoteUrl, localPath)
	cmd.Env = append(cmd.Environ(), "GIT_TERMINAL_PROMPT=0")
	out, err := cmd.CombinedOutput()
	return string(out), err
}

func ReadSignedCommitsRaw(repoPath string) ([]SignedCommit, int, error) {
	cmd := exec.Command("git", "cat-file", "--batch", "--batch-all-objects", "--filter=object:type=commit")
	cmd.Dir = repoPath
	out, err := cmd.Output()
	if err != nil {
		return nil, 0, fmt.Errorf("git cat-file in %s: %w", repoPath, err)
	}
	objects, err := parseCatFileBatch(out)
	if err != nil {
		return nil, 0, fmt.Errorf("parse cat-file batch for %s: %w", repoPath, err)
	}
	commitCount := 0
	signed := make([]SignedCommit, 0)
	for _, obj := range objects {
		if obj.Type != "commit" {
			continue
		}
		commitCount++
		if commitHasSignature(obj.Content) {
			signed = append(signed, SignedCommit{Sha: obj.Oid, Raw: obj.Content})
		}
	}
	return signed, commitCount, nil
}

func parseCatFileBatch(data []byte) ([]rawObject, error) {
	var objects []rawObject
	pos := 0
	for pos < len(data) {
		nl := bytes.IndexByte(data[pos:], '\n')
		if nl < 0 {
			return nil, fmt.Errorf("cat-file: header line at offset %d has no newline", pos)
		}
		header := string(data[pos : pos+nl])
		pos += nl + 1

		fields := strings.Fields(header)
		if len(fields) != 3 {
			return nil, fmt.Errorf("cat-file: malformed header %q", header)
		}
		size, err := strconv.Atoi(fields[2])
		if err != nil {
			return nil, fmt.Errorf("cat-file: bad size in header %q: %w", header, err)
		}
		if pos+size > len(data) {
			return nil, fmt.Errorf("cat-file: object %s truncated (need %d bytes, have %d)", fields[0], size, len(data)-pos)
		}
		content := data[pos : pos+size]
		pos += size
		if pos < len(data) {
			if data[pos] != '\n' {
				return nil, fmt.Errorf("cat-file: object %s not LF-terminated", fields[0])
			}
			pos++
		}
		objects = append(objects, rawObject{Oid: fields[0], Type: fields[1], Content: content})
	}
	return objects, nil
}

func commitHasSignature(raw []byte) bool {
	headerEnd := bytes.Index(raw, []byte("\n\n"))
	header := raw
	if headerEnd >= 0 {
		header = raw[:headerEnd]
	}
	for _, name := range [][]byte{[]byte("gpgsig "), []byte("gpgsig-sha256 ")} {
		if bytes.HasPrefix(header, name) {
			return true
		}
		if bytes.Contains(header, append([]byte("\n"), name...)) {
			return true
		}
	}
	return false
}
