package main

import (
	"encoding/json"
	"flag"
	"fmt"
	"os"

	"bn/internal/window"
)

const windowFixtureSchema = "bn.backfill.window-fixture/v1"

type windowCase struct {
	Mode       string `json:"mode"`
	Count      int    `json:"count"`
	N          int    `json:"n"`
	Stride     int    `json:"stride"`
	NumWindows int    `json:"num_windows"`
}

type windowFixture struct {
	Schema string       `json:"schema"`
	Cases  []windowCase `json:"cases"`
}

type modePlan struct {
	mode    window.Mode
	strides []int
}

var (
	modePlans = []modePlan{
		{window.None, []int{0}},
		{window.Slide, []int{0}},
		{window.Tile, []int{0}},
		{window.Step, []int{2, 3, 5, 7}},
	}
	countNPairs = [][2]int{
		{2, 2}, {3, 2}, {22, 22}, {23, 22}, {44, 22}, {45, 22},
		{100, 20}, {101, 20}, {128, 1}, {1000, 22}, {100000, 22},
	}

	overlapModes       = []window.Mode{window.Tile2, window.TileHalf}
	overlapCountNPairs = [][2]int{
		{2, 2}, {3, 2}, {5, 4}, {6, 4}, {22, 22}, {23, 22}, {44, 22}, {45, 22},
		{100, 20}, {101, 20}, {100, 21}, {101, 21}, {1000, 22}, {100000, 22},
	}
)

func main() {
	if err := run(); err != nil {
		fmt.Fprintln(os.Stderr, "window-fixture:", err)
		os.Exit(1)
	}
}

func run() error {
	out := flag.String("out", "", "Output fixture path (required)")
	flag.Parse()
	if *out == "" {
		return fmt.Errorf("--out is required")
	}

	fix := windowFixture{Schema: windowFixtureSchema}
	for _, mp := range modePlans {
		for _, stride := range mp.strides {
			for _, cn := range countNPairs {
				count, n := cn[0], cn[1]
				offsets, err := window.Windows(mp.mode, count, n, stride)
				if err != nil {
					return fmt.Errorf("Windows(%s, %d, %d, %d): %w", mp.mode, count, n, stride, err)
				}
				fix.Cases = append(fix.Cases, windowCase{
					Mode:       string(mp.mode),
					Count:      count,
					N:          n,
					Stride:     stride,
					NumWindows: len(offsets),
				})
			}
		}
	}
	for _, mode := range overlapModes {
		for _, cn := range overlapCountNPairs {
			count, n := cn[0], cn[1]
			offsets, err := window.Windows(mode, count, n, 0)
			if err != nil {
				return fmt.Errorf("Windows(%s, %d, %d, 0): %w", mode, count, n, err)
			}
			fix.Cases = append(fix.Cases, windowCase{
				Mode:       string(mode),
				Count:      count,
				N:          n,
				Stride:     0,
				NumWindows: len(offsets),
			})
		}
	}
	return writeFixture(*out, fix)
}

func writeFixture(out string, fix windowFixture) (err error) {
	f, err := os.Create(out)
	if err != nil {
		return fmt.Errorf("create %s: %w", out, err)
	}
	defer func() {
		if cerr := f.Close(); cerr != nil && err == nil {
			err = fmt.Errorf("close %s: %w", out, cerr)
		}
	}()
	enc := json.NewEncoder(f)
	enc.SetIndent("", "  ")
	if err := enc.Encode(&fix); err != nil {
		return fmt.Errorf("encode fixture: %w", err)
	}
	return nil
}
