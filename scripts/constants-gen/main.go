package main

import (
	"fmt"
	"os"
	"os/exec"

	"google.golang.org/protobuf/proto"
	"google.golang.org/protobuf/types/descriptorpb"
)

const (
	protoFile  = "biased_nonces/v1/types.proto"
	defaultOut = "docs/reference/constants.md"
)

var enumNames = []string{"Curve", "Algo", "KeyState", "BiasType", "Outcome"}

func main() {
	if err := run(os.Args[1:]); err != nil {
		fmt.Fprintf(os.Stderr, "constants-gen: %v\n", err)
		os.Exit(1)
	}
}

func run(args []string) error {
	out := defaultOut
	if len(args) > 0 {
		out = args[0]
	}
	fds, err := loadDescriptorSet()
	if err != nil {
		return err
	}
	enums, err := extract(fds, protoFile, enumNames)
	if err != nil {
		return err
	}
	if err := os.WriteFile(out, []byte(render(enums)), 0o644); err != nil {
		return fmt.Errorf("write %s: %w", out, err)
	}
	return nil
}

func loadDescriptorSet() (*descriptorpb.FileDescriptorSet, error) {
	cmd := exec.Command("buf", "build", "-o", "-")
	cmd.Stderr = os.Stderr
	raw, err := cmd.Output()
	if err != nil {
		return nil, fmt.Errorf("buf build: %w", err)
	}
	fds := &descriptorpb.FileDescriptorSet{}
	if err := proto.Unmarshal(raw, fds); err != nil {
		return nil, fmt.Errorf("decode FileDescriptorSet: %w", err)
	}
	return fds, nil
}

func extract(fds *descriptorpb.FileDescriptorSet, file string, names []string) ([]enumModel, error) {
	var fdp *descriptorpb.FileDescriptorProto
	for _, f := range fds.GetFile() {
		if f.GetName() == file {
			fdp = f
			break
		}
	}
	if fdp == nil {
		return nil, fmt.Errorf("proto file %q not in descriptor set", file)
	}

	byName := map[string]enumModel{}
	for _, en := range fdp.GetEnumType() {
		em := enumModel{Name: en.GetName()}
		for _, v := range en.GetValue() {
			em.Values = append(em.Values, valueModel{Name: v.GetName(), Number: v.GetNumber()})
		}
		byName[en.GetName()] = em
	}

	out := make([]enumModel, 0, len(names))
	for _, n := range names {
		em, ok := byName[n]
		if !ok {
			return nil, fmt.Errorf("enum %q not found in %s", n, file)
		}
		out = append(out, em)
	}
	return out, nil
}
