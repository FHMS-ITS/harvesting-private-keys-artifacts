package params

import (
	"context"
	"testing"
	"time"
)

var (
	tOld = time.Date(2026, 1, 1, 0, 0, 0, 0, time.UTC)
	tNew = time.Date(2026, 2, 1, 0, 0, 0, 0, time.UTC)
)

func TestDeactivate_flipsMatchingActiveRows(t *testing.T) {
	truncate(t)
	hit1 := insertParam(t, paramRow{biasType: 2, biasPos: 1064, biasSize: 16, active: true})
	hit2 := insertParam(t, paramRow{biasType: 2, biasPos: 1064, biasSize: 30, active: true})
	missBias := insertParam(t, paramRow{biasType: 2, biasPos: 1064, biasSize: 40, active: true})
	missType := insertParam(t, paramRow{biasType: 1, biasPos: 1064, biasSize: 16, active: true})
	already := insertParam(t, paramRow{biasType: 2, biasPos: 1064, biasSize: 20, active: false})

	f := mustParse(t, RawFilter{Type: "common", Position: "offset", Bias: "16..32"})
	n, err := Deactivate(context.Background(), pool, f, false)
	if err != nil {
		t.Fatalf("Deactivate: %v", err)
	}
	if n != 2 {
		t.Errorf("Deactivate count = %d, want 2", n)
	}
	if isActive(t, hit1) || isActive(t, hit2) {
		t.Error("matched rows still active after deactivate")
	}
	if !isActive(t, missBias) || !isActive(t, missType) {
		t.Error("non-matching active rows were wrongly deactivated")
	}
	if isActive(t, already) {
		t.Error("an already-inactive row became active")
	}
}

func TestDeactivate_dryRunChangesNothing(t *testing.T) {
	truncate(t)
	id := insertParam(t, paramRow{biasType: 2, biasPos: 1064, biasSize: 16, active: true})

	f := mustParse(t, RawFilter{Type: "common", Position: "offset"})
	n, err := Deactivate(context.Background(), pool, f, true)
	if err != nil {
		t.Fatalf("Deactivate dry-run: %v", err)
	}
	if n != 1 {
		t.Errorf("dry-run count = %d, want 1", n)
	}
	if !isActive(t, id) {
		t.Error("dry-run deactivated a row; it must change nothing")
	}
}

func TestActivate_newestPerCell(t *testing.T) {
	truncate(t)
	oldRow := insertParam(t, paramRow{biasType: 2, biasPos: 1064, biasSize: 16, active: false, createdAt: &tOld})
	newRow := insertParam(t, paramRow{biasType: 2, biasPos: 1064, biasSize: 16, active: false, createdAt: &tNew})

	f := mustParse(t, RawFilter{Type: "common", Position: "offset", Bias: "16"})
	res, err := Activate(context.Background(), pool, f, false, false)
	if err != nil {
		t.Fatalf("Activate: %v", err)
	}
	if res.Activated != 1 {
		t.Errorf("Activated = %d, want 1", res.Activated)
	}
	if !isActive(t, newRow) {
		t.Error("newest row was not activated")
	}
	if isActive(t, oldRow) {
		t.Error("older historical row was wrongly activated")
	}
}

func TestActivate_collisionRefusedWithoutSupersede(t *testing.T) {
	truncate(t)
	activeOld := insertParam(t, paramRow{biasType: 2, biasPos: 1064, biasSize: 16, active: true, createdAt: &tOld})
	inactiveNew := insertParam(t, paramRow{biasType: 2, biasPos: 1064, biasSize: 16, active: false, createdAt: &tNew})

	f := mustParse(t, RawFilter{Type: "common", Position: "offset", Bias: "16"})
	if _, err := Activate(context.Background(), pool, f, false, false); err == nil {
		t.Fatal("Activate returned nil error on a collision; want a refusal")
	}
	if !isActive(t, activeOld) {
		t.Error("colliding active row was changed despite the refusal")
	}
	if isActive(t, inactiveNew) {
		t.Error("target row was activated despite the refusal")
	}
}

func TestActivate_supersedeFlipsColliding(t *testing.T) {
	truncate(t)
	activeOld := insertParam(t, paramRow{biasType: 2, biasPos: 1064, biasSize: 16, active: true, createdAt: &tOld})
	inactiveNew := insertParam(t, paramRow{biasType: 2, biasPos: 1064, biasSize: 16, active: false, createdAt: &tNew})

	f := mustParse(t, RawFilter{Type: "common", Position: "offset", Bias: "16"})
	res, err := Activate(context.Background(), pool, f, true, false)
	if err != nil {
		t.Fatalf("Activate --supersede: %v", err)
	}
	if res.Activated != 1 || res.Superseded != 1 {
		t.Errorf("result = %+v, want {Activated:1, Superseded:1}", res)
	}
	if isActive(t, activeOld) {
		t.Error("colliding row was not superseded")
	}
	if !isActive(t, inactiveNew) {
		t.Error("target row was not activated")
	}
}

func TestActivate_dryRunChangesNothing(t *testing.T) {
	truncate(t)
	newRow := insertParam(t, paramRow{biasType: 2, biasPos: 1064, biasSize: 16, active: false, createdAt: &tNew})

	f := mustParse(t, RawFilter{Type: "common", Position: "offset", Bias: "16"})
	res, err := Activate(context.Background(), pool, f, false, true)
	if err != nil {
		t.Fatalf("Activate dry-run: %v", err)
	}
	if res.Activated != 1 {
		t.Errorf("dry-run Activated = %d, want 1", res.Activated)
	}
	if isActive(t, newRow) {
		t.Error("dry-run activated a row; it must change nothing")
	}
}

func TestList_decodesAndShowsBoth(t *testing.T) {
	truncate(t)
	active := insertParam(t, paramRow{biasType: 2, biasPos: 1064, biasSize: 16, active: true, createdAt: &tNew})
	insertParam(t, paramRow{biasType: 2, biasPos: 1064, biasSize: 16, active: false, createdAt: &tOld})
	insertParam(t, paramRow{biasType: 1, biasPos: 1, biasSize: 200, active: true})

	rows, err := List(context.Background(), pool, mustParse(t, RawFilter{Type: "common", Position: "offset"}))
	if err != nil {
		t.Fatalf("List: %v", err)
	}
	if len(rows) != 2 {
		t.Fatalf("List returned %d rows, want 2 (active + inactive history)", len(rows))
	}
	var got *Row
	for i := range rows {
		if rows[i].ID == active {
			got = &rows[i]
		}
	}
	if got == nil {
		t.Fatal("active row missing from List output")
	}
	if got.Curve != "SECP256K1" || got.Algo != "ECDSA" || got.BiasType != "common" ||
		got.BiasPosition != "offset:64" || got.BiasSize != 16 || !got.Active {
		t.Errorf("decoded row = %+v, want secp256k1/ecdsa common offset:64 bias16 active", *got)
	}
}

func TestList_triStateActive(t *testing.T) {
	truncate(t)
	insertParam(t, paramRow{biasType: 2, biasPos: 1064, biasSize: 16, active: true, createdAt: &tNew})
	insertParam(t, paramRow{biasType: 2, biasPos: 1064, biasSize: 16, active: false, createdAt: &tOld})

	yes := true
	rows, err := List(context.Background(), pool, mustParse(t, RawFilter{Type: "common", Position: "offset", Active: &yes}))
	if err != nil {
		t.Fatalf("List: %v", err)
	}
	if len(rows) != 1 || !rows[0].Active {
		t.Fatalf("List(active=true) = %d rows, want exactly 1 active", len(rows))
	}
}

func TestActivate_byIDBypassesNewest(t *testing.T) {
	truncate(t)
	oldRow := insertParam(t, paramRow{biasType: 2, biasPos: 1064, biasSize: 16, active: false, createdAt: &tOld})
	newRow := insertParam(t, paramRow{biasType: 2, biasPos: 1064, biasSize: 16, active: false, createdAt: &tNew})

	res, err := Activate(context.Background(), pool, mustParse(t, RawFilter{ID: oldRow.String()}), false, false)
	if err != nil {
		t.Fatalf("Activate by id: %v", err)
	}
	if res.Activated != 1 {
		t.Errorf("Activated = %d, want 1", res.Activated)
	}
	if !isActive(t, oldRow) {
		t.Error("the specified (older) row was not activated")
	}
	if isActive(t, newRow) {
		t.Error("a different (newer) row was wrongly activated")
	}
}

func TestDeactivate_byID(t *testing.T) {
	truncate(t)
	a := insertParam(t, paramRow{biasSize: 16, active: true})
	b := insertParam(t, paramRow{biasSize: 99, active: true})

	n, err := Deactivate(context.Background(), pool, mustParse(t, RawFilter{ID: a.String()}), false)
	if err != nil {
		t.Fatalf("Deactivate by id: %v", err)
	}
	if n != 1 || isActive(t, a) || !isActive(t, b) {
		t.Errorf("by-id deactivate hit the wrong rows (n=%d)", n)
	}
}
