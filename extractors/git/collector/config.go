package main

import (
	"log"
	"os"
	"strconv"
)

func flagInt(name string, def int) int {
	v := os.Getenv(name)
	if v == "" {
		return def
	}
	n, err := strconv.Atoi(v)
	if err != nil {
		log.Fatalf("environment variable %s must be an integer, got %q: %v", name, v, err)
	}
	return n
}

func flagStr(name string, def string) string {
	if v := os.Getenv(name); v != "" {
		return v
	}
	return def
}

func flagBool(name string, def bool) bool {
	v := os.Getenv(name)
	if v == "" {
		return def
	}
	b, err := strconv.ParseBool(v)
	if err != nil {
		log.Fatalf("environment variable %s must be a boolean, got %q: %v", name, v, err)
	}
	return b
}
