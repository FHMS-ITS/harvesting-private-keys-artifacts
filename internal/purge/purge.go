package purge

import (
	"context"
	"errors"
	"fmt"
	"regexp"
	"sort"
	"strings"

	"github.com/jackc/pgx/v5/pgxpool"
	amqp "github.com/rabbitmq/amqp091-go"

	nonceregistry "bn/internal/registry"
)

type Surface string

const (
	Keys           Surface = "keys"
	SourceStats    Surface = "source_stats"
	AttackParams   Surface = "attack_params"
	Sources        Surface = "sources"
	Pubkeys        Surface = "pubkeys"
	Signatures     Surface = "signatures"
	AttemptsLedger Surface = "attempts_ledger"

	AttackTargeting    Surface = "attack_targeting"
	AttackTargetingLog Surface = "attack_targeting_log"
	ScheduleCursor     Surface = "schedule_cursor"
	ScheduleCoverage   Surface = "schedule_coverage"
	PendingSchedule    Surface = "pending_schedule"

	KeyBreakClass Surface = "key_break_class"

	Experiments    Surface = "experiments"
	ExperimentJobs Surface = "experiment_jobs"

	NonceRegistry     Surface = "nonce_registry"
	RegistryState     Surface = "registry_state"
	NonceReuse        Surface = "nonce_reuse"
	NonceReuseMembers Surface = "nonce_reuse_members"
	PendingReuse      Surface = "pending_reuse"
	CrossKeyMember    Surface = "cross_key_member"
	ReuseSolverState  Surface = "reuse_solver_state"

	SigIngest       Surface = "sig.ingest"
	AttackScheduled Surface = "attack.scheduled"
	AttackResult    Surface = "attack.result"
)

const (
	GroupPG     = "pg"
	GroupQueues = "queues"
)

type surfaceKind int

const (
	kindPGTruncate surfaceKind = iota
	kindPGSourcesDelete
	kindPGRegistryStateReset
	kindNonceRegistryClear
	kindAMQPQueue
	kindCHTruncate
)

type surfaceDef struct {
	token Surface
	label string
	kind  surfaceKind
	name  string
	where string
}

var registry = []surfaceDef{
	{Keys, "PG  bn.keys", kindPGTruncate, "bn.keys", ""},
	{SourceStats, "PG  bn.source_stats", kindPGTruncate, "bn.source_stats", ""},
	{AttackParams, "PG  bn.attack_params", kindPGTruncate, "bn.attack_params", ""},
	{Sources, "PG  bn.sources", kindPGSourcesDelete, "bn.sources", "WHERE source NOT LIKE '@%'"},
	{Pubkeys, "PG  bn.pubkeys", kindPGTruncate, "bn.pubkeys", ""},
	{Signatures, "PG  bn.signatures", kindPGTruncate, "bn.signatures", ""},
	{AttemptsLedger, "CH  bn.attempts_ledger", kindCHTruncate, "bn.attempts_ledger", ""},

	{AttackTargeting, "PG  bn.attack_targeting", kindPGTruncate, "bn.attack_targeting", ""},
	{AttackTargetingLog, "PG  bn.attack_targeting_log", kindPGTruncate, "bn.attack_targeting_log", ""},
	{ScheduleCursor, "PG  bn.schedule_cursor", kindPGTruncate, "bn.schedule_cursor", ""},
	{ScheduleCoverage, "PG  bn.schedule_coverage", kindPGTruncate, "bn.schedule_coverage", ""},
	{PendingSchedule, "PG  bn.pending_schedule", kindPGTruncate, "bn.pending_schedule", ""},

	{KeyBreakClass, "PG  bn.key_break_class", kindPGTruncate, "bn.key_break_class", ""},

	{Experiments, "PG  bn.experiments", kindPGTruncate, "bn.experiments", ""},
	{ExperimentJobs, "PG  bn.experiment_jobs", kindPGTruncate, "bn.experiment_jobs", ""},

	{NonceRegistry, "REG (curve,r) nonce registry (est.)", kindNonceRegistryClear, "nonce registry", ""},
	{RegistryState, "PG  bn.registry_state", kindPGRegistryStateReset, "bn.registry_state",
		"WHERE NOT needs_rebuild OR running OR host_boot_id <> ''"},
	{NonceReuse, "PG  bn.nonce_reuse", kindPGTruncate, "bn.nonce_reuse", ""},
	{NonceReuseMembers, "PG  bn.nonce_reuse_members", kindPGTruncate, "bn.nonce_reuse_members", ""},
	{PendingReuse, "PG  bn.pending_reuse", kindPGTruncate, "bn.pending_reuse", ""},
	{CrossKeyMember, "PG  bn.cross_key_member", kindPGTruncate, "bn.cross_key_member", ""},
	{ReuseSolverState, "PG  bn.reuse_solver_state", kindPGTruncate, "bn.reuse_solver_state", ""},

	{SigIngest, "AMQP sig.ingest", kindAMQPQueue, "sig.ingest", ""},
	{AttackScheduled, "AMQP attack.scheduled", kindAMQPQueue, "attack.scheduled", ""},
	{AttackResult, "AMQP attack.result", kindAMQPQueue, "attack.result", ""},
}

func lookup(s Surface) (surfaceDef, bool) {
	for _, d := range registry {
		if d.token == s {
			return d, true
		}
	}
	return surfaceDef{}, false
}

func Surfaces() []Surface {
	out := make([]Surface, len(registry))
	for i, d := range registry {
		out[i] = d.token
	}
	return out
}

func PGTableNames() []string {
	var out []string
	for _, d := range registry {
		if d.kind != kindAMQPQueue && d.kind != kindCHTruncate && d.kind != kindNonceRegistryClear {
			out = append(out, d.name)
		}
	}
	return out
}

func (s Surface) Label() string {
	if d, ok := lookup(s); ok {
		return d.label
	}
	return string(s)
}

type Counts struct {
	bySurface map[Surface]int64
}

func (c Counts) For(s Surface) int64 { return c.bySurface[s] }

func (c Counts) Total() int64 {
	var n int64
	for _, v := range c.bySurface {
		n += v
	}
	return n
}

func (c Counts) SelectedTotal(sel Selection) int64 {
	var n int64
	for s, v := range c.bySurface {
		if sel.Has(s) {
			n += v
		}
	}
	return n
}

type Selection struct {
	members map[Surface]bool
}

func All() Selection {
	m := make(map[Surface]bool, len(registry))
	for _, d := range registry {
		m[d.token] = true
	}
	return Selection{members: m}
}

func (sel Selection) Has(s Surface) bool { return sel.members[s] }

func ParseSelection(only, except []string) (Selection, error) {
	if len(only) > 0 && len(except) > 0 {
		return Selection{}, errors.New("--only and --except are mutually exclusive")
	}
	if len(only) == 0 && len(except) == 0 {
		return All(), nil
	}
	if len(only) > 0 {
		set, err := expandTokens(only)
		if err != nil {
			return Selection{}, err
		}
		return Selection{members: set}, nil
	}
	remove, err := expandTokens(except)
	if err != nil {
		return Selection{}, err
	}
	sel := All()
	for s := range remove {
		delete(sel.members, s)
	}
	return sel, nil
}

func expandTokens(tokens []string) (map[Surface]bool, error) {
	out := make(map[Surface]bool)
	for _, raw := range tokens {
		tok := strings.TrimSpace(raw)
		if tok == "" {
			return nil, errors.New("empty purge target token")
		}
		if members, ok := groupMembers(tok); ok {
			for _, s := range members {
				out[s] = true
			}
			continue
		}
		if _, ok := lookup(Surface(tok)); ok {
			out[Surface(tok)] = true
			continue
		}
		return nil, fmt.Errorf("unknown purge target %q (valid: %s)", tok, strings.Join(validTokens(), ", "))
	}
	return out, nil
}

func groupMembers(token string) ([]Surface, bool) {
	switch token {
	case GroupPG:
		var out []Surface
		for _, d := range registry {
			if d.kind != kindAMQPQueue && d.kind != kindCHTruncate {
				out = append(out, d.token)
			}
		}
		return out, true
	case GroupQueues:
		var out []Surface
		for _, d := range registry {
			if d.kind == kindAMQPQueue {
				out = append(out, d.token)
			}
		}
		return out, true
	default:
		return nil, false
	}
}

func validTokens() []string {
	out := make([]string, 0, len(registry)+2)
	for _, d := range registry {
		out = append(out, string(d.token))
	}
	return append(out, GroupPG, GroupQueues)
}

type CHLedger interface {
	CountAttempts(ctx context.Context) (int64, error)
	TruncateAttempts(ctx context.Context) error
}

type Conns struct {
	PG           *pgxpool.Pool
	Registry     *nonceregistry.Registry
	AMQP         *amqp.Channel
	CH           CHLedger
	BrokerQueues []string
}

func shardQueuesFor(base string, brokerQueues []string) []string {
	re := regexp.MustCompile("^" + regexp.QuoteMeta(base) + `(\.\d+)?$`)
	var out []string
	for _, q := range brokerQueues {
		if re.MatchString(q) {
			out = append(out, q)
		}
	}
	sort.Strings(out)
	return out
}

func amqpQueuesFor(d surfaceDef, brokerQueues []string) []string {
	if d.token == AttackScheduled || d.token == AttackResult || d.token == SigIngest {
		return shardQueuesFor(d.name, brokerQueues)
	}
	return []string{d.name}
}

func Count(ctx context.Context, c Conns) (Counts, error) {
	if err := validateConns(c); err != nil {
		return Counts{}, err
	}
	out := Counts{bySurface: make(map[Surface]int64, len(registry))}
	for _, d := range registry {
		switch d.kind {
		case kindPGTruncate, kindPGSourcesDelete, kindPGRegistryStateReset:
			stmt := fmt.Sprintf("SELECT count(*) FROM %s %s", d.name, d.where)
			var n int64
			if err := c.PG.QueryRow(ctx, stmt).Scan(&n); err != nil {
				return Counts{}, fmt.Errorf("count %s: %w", d.name, err)
			}
			out.bySurface[d.token] = n
		case kindNonceRegistryClear:
			if err := c.Registry.Flush(); err != nil {
				return Counts{}, fmt.Errorf("count nonce registry: %w", err)
			}
			n, err := c.Registry.EstimateKeys()
			if err != nil {
				return Counts{}, fmt.Errorf("count nonce registry: %w", err)
			}
			out.bySurface[d.token] = n
		case kindAMQPQueue:
			var total int64
			for _, q := range amqpQueuesFor(d, c.BrokerQueues) {
				info, err := c.AMQP.QueueInspect(q)
				if err != nil {
					return Counts{}, fmt.Errorf("inspect %s: %w", q, err)
				}
				total += int64(info.Messages)
			}
			out.bySurface[d.token] = total
		case kindCHTruncate:
			n, err := c.CH.CountAttempts(ctx)
			if err != nil {
				return Counts{}, fmt.Errorf("count %s: %w", d.name, err)
			}
			out.bySurface[d.token] = n
		}
	}
	return out, nil
}

func Apply(ctx context.Context, c Conns, sel Selection) error {
	if err := validateConns(c); err != nil {
		return err
	}

	var truncate []string
	sourcesDelete := false
	registryStateReset := false
	truncateCH := false
	clearNonceRegistry := false
	for _, d := range registry {
		if !sel.Has(d.token) {
			continue
		}
		switch d.kind {
		case kindPGTruncate:
			truncate = append(truncate, d.name)
		case kindPGSourcesDelete:
			sourcesDelete = true
		case kindPGRegistryStateReset:
			registryStateReset = true
		case kindCHTruncate:
			truncateCH = true
		case kindNonceRegistryClear:
			clearNonceRegistry = true
		}
	}
	if clearNonceRegistry {
		registryStateReset = true
	}
	if err := purgePG(ctx, c.PG, truncate, sourcesDelete, registryStateReset); err != nil {
		return err
	}

	if clearNonceRegistry {
		if err := c.Registry.DeleteAll(); err != nil {
			return fmt.Errorf("clear nonce registry: %w", err)
		}
	}

	if truncateCH {
		if err := c.CH.TruncateAttempts(ctx); err != nil {
			return fmt.Errorf("truncate clickhouse attempts ledger: %w", err)
		}
	}

	for _, d := range registry {
		if d.kind == kindAMQPQueue && sel.Has(d.token) {
			for _, q := range amqpQueuesFor(d, c.BrokerQueues) {
				if _, err := c.AMQP.QueuePurge(q, false); err != nil {
					return fmt.Errorf("purge queue %s: %w", q, err)
				}
			}
		}
	}
	return nil
}

func purgePG(ctx context.Context, pg *pgxpool.Pool, truncate []string,
	sourcesDelete, registryStateReset bool) error {
	var stmts []string
	if len(truncate) > 0 {
		stmts = append(stmts,
			fmt.Sprintf("TRUNCATE TABLE %s RESTART IDENTITY CASCADE;", strings.Join(truncate, ", ")))
	}
	if sourcesDelete {
		stmts = append(stmts, "DELETE FROM bn.sources WHERE source NOT LIKE '@%';")
	}
	if registryStateReset {
		stmts = append(stmts,
			"UPDATE bn.registry_state SET needs_rebuild = TRUE, running = FALSE, "+
				"host_boot_id = '' WHERE singleton;")
	}
	if len(stmts) == 0 {
		return nil
	}
	if _, err := pg.Exec(ctx, strings.Join(stmts, "\n")); err != nil {
		return fmt.Errorf("truncate pg bn.*: %w", err)
	}
	return nil
}

func validateConns(c Conns) error {
	if c.PG == nil {
		return errors.New("Conns.PG is nil")
	}
	if c.AMQP == nil {
		return errors.New("Conns.AMQP is nil")
	}
	if c.BrokerQueues == nil {
		return errors.New("Conns.BrokerQueues is nil (run brokerpolicy.ListQueues to discover the sharded attack queues — a nil list would silently skip them)")
	}
	if c.CH == nil {
		return errors.New("Conns.CH is nil")
	}
	if c.Registry == nil {
		return errors.New("Conns.Registry is nil (the (curve, r) nonce registry is an embedded store; purging without it would leave every observed nonce point behind)")
	}
	return nil
}
