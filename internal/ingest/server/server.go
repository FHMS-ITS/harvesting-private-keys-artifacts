package server

import (
	"context"
	"errors"
	"io"

	"google.golang.org/grpc"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/status"
	"google.golang.org/protobuf/proto"

	"bn/internal/amqp"
	"bn/internal/cache"
	"bn/internal/schedqueue"
	"bn/internal/validate"
	v1 "bn/schemas/gen/go/biased_nonces/v1"
)

type Publisher interface {
	PublishDeferred(ctx context.Context, queue string, body []byte) (amqp.Confirmation, error)
}

type Server struct {
	v1.UnimplementedIngestServiceServer
	pub     Publisher
	base    string
	nShards int
	sources *cache.Sources
	metrics *Metrics
}

func New(pub Publisher, base string, nShards int, sources *cache.Sources, metrics *Metrics) *Server {
	return &Server{pub: pub, base: base, nShards: nShards, sources: sources, metrics: metrics}
}

func (s *Server) SubmitBatch(ctx context.Context, req *v1.SubmitRequest) (*v1.SubmitResponse, error) {
	resp := &v1.SubmitResponse{}
	if err := s.handle(ctx, req, resp); err != nil {
		return nil, err
	}
	return resp, nil
}

func (s *Server) SubmitStream(stream grpc.ClientStreamingServer[v1.SubmitRequest, v1.SubmitResponse]) error {
	resp := &v1.SubmitResponse{}
	var confs []amqp.Confirmation
	for {
		req, err := stream.Recv()
		if errors.Is(err, io.EOF) {
			if err := s.waitConfirms(stream.Context(), confs); err != nil {
				return err
			}
			return stream.SendAndClose(resp)
		}
		if err != nil {
			return err
		}
		conf, err := s.validateAndPublish(stream.Context(), req, resp)
		if err != nil {
			return err
		}
		if conf != nil {
			confs = append(confs, conf)
		}
		if resp.RejectedCount >= errorCap && resp.AcceptedCount == 0 {
			return status.Errorf(codes.FailedPrecondition,
				"aborting stream: first %d bundles all rejected with zero accepts "+
					"(likely a wrong source/curve or schema drift)", errorCap)
		}
	}
}

func (s *Server) waitConfirms(ctx context.Context, confs []amqp.Confirmation) error {
	for i, conf := range confs {
		ok, err := conf.WaitContext(ctx)
		if err != nil {
			return status.Errorf(codes.Unavailable, "publish confirm to %s (bundle %d of %d): %v",
				s.base, i+1, len(confs), err)
		}
		if !ok {
			return status.Errorf(codes.Unavailable, "publish to %s (bundle %d of %d) was nacked by the broker",
				s.base, i+1, len(confs))
		}
	}
	return nil
}

func (s *Server) handle(ctx context.Context, req *v1.SubmitRequest, resp *v1.SubmitResponse) error {
	conf, err := s.validateAndPublish(ctx, req, resp)
	if err != nil {
		return err
	}
	if conf == nil {
		return nil
	}
	return s.waitConfirms(ctx, []amqp.Confirmation{conf})
}

func (s *Server) validateAndPublish(ctx context.Context, req *v1.SubmitRequest, resp *v1.SubmitResponse) (amqp.Confirmation, error) {
	if req.Bundle == nil {
		s.reject(resp, "no_bundle", "request has no bundle")
		return nil, nil
	}
	_, known := s.sources.NormalizedOrRefresh(ctx, req.Bundle.Source)
	if err := validate.Full(req.Bundle, known); err != nil {
		s.reject(resp, "validate", err.Error())
		return nil, nil
	}
	body, err := proto.Marshal(req)
	if err != nil {
		return nil, status.Errorf(codes.Internal, "marshal submission: %v", err)
	}
	queue := schedqueue.ShardQueue(s.base, schedqueue.ShardForPubkey(req.Bundle.Pubkey, s.nShards))
	conf, err := s.pub.PublishDeferred(ctx, queue, body)
	if err != nil {
		return nil, status.Errorf(codes.Unavailable, "publish to %s: %v", queue, err)
	}
	resp.AcceptedCount++
	return conf, nil
}

const errorCap = 100

func (s *Server) reject(resp *v1.SubmitResponse, reason, msg string) {
	resp.RejectedCount++
	switch {
	case resp.RejectedCount <= errorCap:
		if resp.ErrorMessage != "" {
			resp.ErrorMessage += "; "
		}
		resp.ErrorMessage += msg
	case resp.RejectedCount == errorCap+1:
		resp.ErrorMessage += "; ... (further rejects omitted)"
	}
	if s.metrics != nil {
		s.metrics.ValidatorReject.WithLabelValues(reason).Inc()
	}
}
