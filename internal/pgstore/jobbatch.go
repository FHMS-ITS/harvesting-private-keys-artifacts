package pgstore

import (
	"fmt"

	"google.golang.org/protobuf/proto"

	v1 "bn/schemas/gen/go/biased_nonces/v1"
)

const jobEnvelopeFramingBytes = 6

func estimateJobUs(job *v1.AttackJob) int64 {
	var total int64
	for _, p := range job.GetParams() {
		total += costUs(int(p.GetSignatureCount())) * int64(len(p.GetWindowOffsets()))
	}
	return total
}

func PackJobs(jobs []*v1.AttackJob, maxJobs int, maxBudgetUs int64, maxBytes int) ([][]byte, error) {
	if len(jobs) == 0 {
		return nil, nil
	}
	var out [][]byte
	var cur []*v1.AttackJob
	var curUs int64
	var curBytes int
	flush := func() error {
		if len(cur) == 0 {
			return nil
		}
		body, err := proto.Marshal(&v1.AttackJobBatch{Jobs: cur})
		if err != nil {
			return fmt.Errorf("marshal AttackJobBatch (%d jobs): %w", len(cur), err)
		}
		out = append(out, body)
		cur, curUs, curBytes = nil, 0, 0
		return nil
	}
	for _, j := range jobs {
		jUs := estimateJobUs(j)
		jBytes := proto.Size(j) + jobEnvelopeFramingBytes
		if len(cur) > 0 && (len(cur) >= maxJobs || curUs+jUs > maxBudgetUs || curBytes+jBytes > maxBytes) {
			if err := flush(); err != nil {
				return nil, err
			}
		}
		cur = append(cur, j)
		curUs += jUs
		curBytes += jBytes
	}
	if err := flush(); err != nil {
		return nil, err
	}
	return out, nil
}
