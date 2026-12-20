package main

import "context"

type noopPublisher struct{}

func (noopPublisher) PublishBatch(context.Context, [][]byte) error { return nil }
