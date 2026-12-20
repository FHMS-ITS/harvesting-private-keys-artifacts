package purge

import (
	"reflect"
	"testing"
)

func TestShardQueuesFor(t *testing.T) {
	all := []string{
		"sig.ingest", "sig.ingest.1", "attack.scheduled", "attack.result",
		"attack.scheduled.1", "attack.scheduled.10", "attack.result.2",
		"attack.scheduledX", "attack.scheduled.x", "other",
	}
	if got, want := shardQueuesFor("attack.scheduled", all),
		[]string{"attack.scheduled", "attack.scheduled.1", "attack.scheduled.10"}; !reflect.DeepEqual(got, want) {
		t.Errorf("shardQueuesFor(scheduled) = %v, want %v", got, want)
	}
	if got, want := shardQueuesFor("attack.result", all),
		[]string{"attack.result", "attack.result.2"}; !reflect.DeepEqual(got, want) {
		t.Errorf("shardQueuesFor(result) = %v, want %v", got, want)
	}
	if got, want := shardQueuesFor("sig.ingest", all),
		[]string{"sig.ingest", "sig.ingest.1"}; !reflect.DeepEqual(got, want) {
		t.Errorf("shardQueuesFor(sig.ingest) = %v, want %v", got, want)
	}
	if got := shardQueuesFor("attack.scheduled", []string{"sig.ingest", "other"}); got != nil {
		t.Errorf("shardQueuesFor over no matches = %v, want nil", got)
	}
}

func TestAmqpQueuesForAllFamiliesSharded(t *testing.T) {
	all := []string{"sig.ingest", "sig.ingest.1", "attack.scheduled", "attack.scheduled.1", "attack.result"}
	sig, _ := lookup(SigIngest)
	if got := amqpQueuesFor(sig, all); !reflect.DeepEqual(got, []string{"sig.ingest", "sig.ingest.1"}) {
		t.Errorf("sig.ingest queues = %v, want its two discovered shards", got)
	}
	sched, _ := lookup(AttackScheduled)
	if got := amqpQueuesFor(sched, all); !reflect.DeepEqual(got, []string{"attack.scheduled", "attack.scheduled.1"}) {
		t.Errorf("attack.scheduled queues = %v, want the two shards", got)
	}
}
