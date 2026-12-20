package attemptrow

import "github.com/google/uuid"

type Row struct {
	Pubkey         []byte
	Source         string
	BiasType       int16
	BiasPosition   int16
	BiasSize       int
	SignatureCount int
	Normalized     bool
	JobID          uuid.UUID
	Curve          int16
	Algo           int16
	Outcome        int16
	WallTimeUs     int64
	Reductions     int64
	CompletedAt    int64
	ErrMsg         *string
}
