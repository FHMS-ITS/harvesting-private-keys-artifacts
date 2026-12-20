package amqp

import (
	"context"
	"errors"
	"fmt"
	"log/slog"
	"math/rand/v2"
	"sync"
	"sync/atomic"
	"time"

	amqp "github.com/rabbitmq/amqp091-go"
)

var ErrNacked = errors.New("publish nacked by the broker")

var ErrClosed = errors.New("amqp: connection closed")

var ErrBlocked = errors.New("amqp: broker is blocking publishers (resource alarm)")

var ErrNotConnected = errors.New("amqp: not connected to broker")

const (
	initialBackoff = 100 * time.Millisecond
	maxBackoff     = 5 * time.Second
)

var terminalCodes = map[int]bool{
	amqp.AccessRefused:      true,
	amqp.PreconditionFailed: true,
	amqp.NotAllowed:         true,
}

func isTerminal(err error) bool {
	var ae *amqp.Error
	if errors.As(err, &ae) {
		return terminalCodes[ae.Code]
	}
	return false
}

type consumerReg struct {
	queues []string
	out    chan Delivery
}

type Conn struct {
	url     string
	confirm bool
	log     *slog.Logger

	intentMu  sync.Mutex
	declares  []string
	prefetch  *int
	consumers []*consumerReg

	stateMu sync.RWMutex
	conn    *amqp.Connection
	ch      *amqp.Channel
	ready   bool
	readyCh chan struct{}

	pubMu sync.Mutex

	closed    chan struct{}
	closeOnce sync.Once
	closeErr  error
	wg        sync.WaitGroup

	startMu sync.Mutex
	closing bool

	fatalOnce   sync.Once
	fatalDone   chan struct{}
	fatalCh     chan error
	fatalErrVal error

	connected  atomic.Bool
	reconnects atomic.Uint64

	blocked atomic.Bool
	blkMu   sync.Mutex
	blkGen  uint64
}

func Dial(url string) (*Conn, error) {
	return dial(url, true)
}

func DialNoConfirm(url string) (*Conn, error) {
	return dial(url, false)
}

func dial(url string, confirm bool) (*Conn, error) {
	if url == "" {
		return nil, fmt.Errorf("amqp: empty connection url")
	}
	conn, ch, err := connect(url, confirm)
	if err != nil {
		return nil, err
	}
	readyCh := make(chan struct{})
	close(readyCh)
	c := &Conn{
		url:       url,
		confirm:   confirm,
		log:       slog.Default(),
		conn:      conn,
		ch:        ch,
		ready:     true,
		readyCh:   readyCh,
		closed:    make(chan struct{}),
		fatalDone: make(chan struct{}),
		fatalCh:   make(chan error, 1),
	}
	c.connected.Store(true)
	c.startBlockedWatcher(conn)
	c.wg.Add(1)
	go c.supervise(conn, ch)
	return c, nil
}

func connect(url string, confirm bool) (*amqp.Connection, *amqp.Channel, error) {
	conn, err := amqp.Dial(url)
	if err != nil {
		return nil, nil, fmt.Errorf("amqp dial: %w", err)
	}
	ch, err := conn.Channel()
	if err != nil {
		return nil, nil, errors.Join(fmt.Errorf("amqp channel: %w", err), conn.Close())
	}
	if confirm {
		if err := ch.Confirm(false); err != nil {
			return nil, nil, errors.Join(fmt.Errorf("amqp confirm mode: %w", err), ch.Close(), conn.Close())
		}
	}
	return conn, ch, nil
}

func (c *Conn) supervise(conn *amqp.Connection, ch *amqp.Channel) {
	defer c.wg.Done()
	for {
		connClose := conn.NotifyClose(make(chan *amqp.Error, 1))
		chClose := ch.NotifyClose(make(chan *amqp.Error, 1))
		select {
		case <-c.closed:
			return
		case <-connClose:
		case <-chClose:
		}
		c.markNotReady()
		newConn, newCh, ok := c.reconnect()
		if !ok {
			return
		}
		conn, ch = newConn, newCh
	}
}

func (c *Conn) startBlockedWatcher(conn *amqp.Connection) {
	c.startMu.Lock()
	defer c.startMu.Unlock()
	if c.closing {
		return
	}
	blk := conn.NotifyBlocked(make(chan amqp.Blocking, 1))
	c.blkMu.Lock()
	c.blkGen++
	gen := c.blkGen
	c.blocked.Store(false)
	c.blkMu.Unlock()
	c.wg.Add(1)
	go c.consumeBlocking(blk, gen)
}

func (c *Conn) consumeBlocking(blk <-chan amqp.Blocking, gen uint64) {
	defer c.wg.Done()
	for {
		select {
		case <-c.closed:
			return
		case b, ok := <-blk:
			if !ok {
				return
			}
			c.blkMu.Lock()
			if c.blkGen == gen {
				c.blocked.Store(b.Active)
			}
			c.blkMu.Unlock()
		}
	}
}

func (c *Conn) reconnect() (*amqp.Connection, *amqp.Channel, bool) {
	backoff := initialBackoff
	for {
		select {
		case <-c.closed:
			return nil, nil, false
		case <-time.After(backoff):
		}
		conn, ch, err := connect(c.url, c.confirm)
		if err == nil {
			err = c.reinit(ch)
			if err != nil {
				_ = errors.Join(ch.Close(), conn.Close())
			}
		}
		if err == nil {
			c.startBlockedWatcher(conn)
			c.markReady(conn, ch)
			c.reconnects.Add(1)
			c.log.Info("amqp reconnected", "url_scheme", "amqp", "reconnects", c.reconnects.Load())
			return conn, ch, true
		}
		if isTerminal(err) {
			c.log.Error("amqp reconnect: terminal broker error, giving up", "err", err)
			c.fail(err)
			return nil, nil, false
		}
		c.log.Warn("amqp reconnect attempt failed; retrying", "err", err, "backoff", backoff.String())
		backoff += backoff/2 + time.Duration(rand.Int64N(int64(backoff/2)+1))
		if backoff > maxBackoff {
			backoff = maxBackoff
		}
	}
}

func (c *Conn) reinit(ch *amqp.Channel) error {
	c.intentMu.Lock()
	declares := append([]string(nil), c.declares...)
	var prefetch *int
	if c.prefetch != nil {
		p := *c.prefetch
		prefetch = &p
	}
	consumers := append([]*consumerReg(nil), c.consumers...)
	c.intentMu.Unlock()

	for _, q := range declares {
		if _, err := ch.QueueDeclare(q, true, false, false, false, nil); err != nil {
			return fmt.Errorf("reinit declare %q: %w", q, err)
		}
	}
	if prefetch != nil {
		if err := ch.Qos(*prefetch, 0, false); err != nil {
			return fmt.Errorf("reinit qos prefetch=%d: %w", *prefetch, err)
		}
	}
	for _, cr := range consumers {
		if err := c.startConsumer(ch, cr); err != nil {
			return fmt.Errorf("reinit consume: %w", err)
		}
	}
	return nil
}

func (c *Conn) markReady(conn *amqp.Connection, ch *amqp.Channel) {
	c.stateMu.Lock()
	c.conn = conn
	c.ch = ch
	c.ready = true
	close(c.readyCh)
	c.stateMu.Unlock()
	c.connected.Store(true)
}

func (c *Conn) markNotReady() {
	c.stateMu.Lock()
	if c.ready {
		c.ready = false
		c.readyCh = make(chan struct{})
	}
	c.stateMu.Unlock()
	c.connected.Store(false)
}

func (c *Conn) fail(err error) {
	c.fatalOnce.Do(func() {
		c.fatalErrVal = err
		close(c.fatalDone)
		c.fatalCh <- err
	})
}

func (c *Conn) Fatal() <-chan error { return c.fatalCh }

func WatchFatal(ctx context.Context, conns ...*Conn) (context.Context, context.CancelFunc, func() error) {
	cctx, cancel := context.WithCancel(ctx)
	var mu sync.Mutex
	var ferr error
	for _, conn := range conns {
		go func(conn *Conn) {
			select {
			case <-cctx.Done():
			case err := <-conn.Fatal():
				mu.Lock()
				if ferr == nil {
					ferr = err
				}
				mu.Unlock()
				cancel()
			}
		}(conn)
	}
	return cctx, cancel, func() error {
		mu.Lock()
		defer mu.Unlock()
		return ferr
	}
}

func (c *Conn) Connected() bool { return c.connected.Load() }

func (c *Conn) Reconnects() uint64 { return c.reconnects.Load() }

func (c *Conn) awaitReady(ctx context.Context) (*amqp.Channel, error) {
	for {
		c.stateMu.RLock()
		ch, ready, readyCh := c.ch, c.ready, c.readyCh
		c.stateMu.RUnlock()
		if ready {
			return ch, nil
		}
		select {
		case <-readyCh:
		case <-ctx.Done():
			return nil, ctx.Err()
		case <-c.fatalDone:
			return nil, c.fatalErrVal
		case <-c.closed:
			return nil, ErrClosed
		}
	}
}

func (c *Conn) currentChannel() (*amqp.Channel, error) {
	c.stateMu.RLock()
	ch, ready := c.ch, c.ready
	c.stateMu.RUnlock()
	if !ready {
		return nil, ErrNotConnected
	}
	return ch, nil
}

func (c *Conn) DeclareQueue(name string) error {
	c.intentMu.Lock()
	if !contains(c.declares, name) {
		c.declares = append(c.declares, name)
	}
	c.intentMu.Unlock()
	ch, err := c.currentChannel()
	if err != nil {
		return err
	}
	if _, err := ch.QueueDeclare(name, true, false, false, false, nil); err != nil {
		return fmt.Errorf("declare queue %q: %w", name, err)
	}
	return nil
}

func (c *Conn) QueueDepth(name string) (int, error) {
	ch, err := c.currentChannel()
	if err != nil {
		return 0, err
	}
	q, err := ch.QueueDeclare(name, true, false, false, false, nil)
	if err != nil {
		return 0, fmt.Errorf("inspect queue %q depth: %w", name, err)
	}
	return q.Messages, nil
}

func (c *Conn) Qos(prefetch int) error {
	c.intentMu.Lock()
	p := prefetch
	c.prefetch = &p
	c.intentMu.Unlock()
	ch, err := c.currentChannel()
	if err != nil {
		return err
	}
	if err := ch.Qos(prefetch, 0, false); err != nil {
		return fmt.Errorf("set qos prefetch=%d: %w", prefetch, err)
	}
	return nil
}

type Confirmation interface {
	WaitContext(ctx context.Context) (ok bool, err error)
}

func (c *Conn) PublishDeferred(ctx context.Context, queue string, body []byte) (Confirmation, error) {
	if c.blocked.Load() {
		return nil, ErrBlocked
	}
	ch, err := c.awaitReady(ctx)
	if err != nil {
		return nil, err
	}
	c.pubMu.Lock()
	conf, err := ch.PublishWithDeferredConfirmWithContext(ctx, "", queue, false, false,
		amqp.Publishing{DeliveryMode: amqp.Persistent, Body: body})
	c.pubMu.Unlock()
	if err != nil {
		return nil, fmt.Errorf("publish to %q: %w", queue, err)
	}
	return conf, nil
}

func (c *Conn) Publish(ctx context.Context, queue string, body []byte) error {
	conf, err := c.PublishDeferred(ctx, queue, body)
	if err != nil {
		return err
	}
	ok, err := conf.WaitContext(ctx)
	if err != nil {
		return fmt.Errorf("publish confirm to %q: %w", queue, err)
	}
	if !ok {
		return fmt.Errorf("publish to %q was nacked by the broker: %w", queue, ErrNacked)
	}
	return nil
}

func (c *Conn) PublishBatchReportNacked(ctx context.Context, queue string, bodies [][]byte) ([][]byte, error) {
	if len(bodies) == 0 {
		return nil, nil
	}
	ch, err := c.awaitReady(ctx)
	if err != nil {
		return nil, err
	}
	if !c.confirm {
		c.pubMu.Lock()
		defer c.pubMu.Unlock()
		for i, body := range bodies {
			if err := ch.PublishWithContext(ctx, "", queue, false, false,
				amqp.Publishing{DeliveryMode: amqp.Transient, Body: body}); err != nil {
				return nil, fmt.Errorf("publish to %q (message %d of %d): %w", queue, i+1, len(bodies), err)
			}
		}
		return nil, nil
	}
	confs := make([]*amqp.DeferredConfirmation, len(bodies))
	c.pubMu.Lock()
	for i, body := range bodies {
		conf, err := ch.PublishWithDeferredConfirmWithContext(ctx, "", queue, false, false,
			amqp.Publishing{DeliveryMode: amqp.Transient, Body: body})
		if err != nil {
			c.pubMu.Unlock()
			return nil, fmt.Errorf("publish to %q (message %d of %d): %w", queue, i+1, len(bodies), err)
		}
		confs[i] = conf
	}
	c.pubMu.Unlock()
	var nacked [][]byte
	for i, conf := range confs {
		ok, err := conf.WaitContext(ctx)
		if err != nil {
			return nil, fmt.Errorf("publish confirm to %q (message %d of %d): %w", queue, i+1, len(bodies), err)
		}
		if !ok {
			nacked = append(nacked, bodies[i])
		}
	}
	return nacked, nil
}

func (c *Conn) PublishBatch(ctx context.Context, queue string, bodies [][]byte) error {
	nacked, err := c.PublishBatchReportNacked(ctx, queue, bodies)
	if err != nil {
		return err
	}
	if len(nacked) > 0 {
		return fmt.Errorf("publish to %q: %d of %d message(s) nacked by the broker: %w",
			queue, len(nacked), len(bodies), ErrNacked)
	}
	return nil
}

type Delivery struct {
	d amqp.Delivery
}

func (d Delivery) Body() []byte { return d.d.Body }

func (d Delivery) Ack() error { return d.d.Ack(false) }

func (d Delivery) Nack(requeue bool) error { return d.d.Nack(false, requeue) }

func (c *Conn) Consume(queue string) (<-chan Delivery, error) {
	return c.consume([]string{queue})
}

func (c *Conn) ConsumeShards(queues []string) (<-chan Delivery, error) {
	if len(queues) == 0 {
		return nil, fmt.Errorf("consume shards: no queues given")
	}
	return c.consume(queues)
}

func (c *Conn) consume(queues []string) (<-chan Delivery, error) {
	cr := &consumerReg{queues: append([]string(nil), queues...), out: make(chan Delivery)}
	c.intentMu.Lock()
	c.consumers = append(c.consumers, cr)
	c.intentMu.Unlock()
	ch, err := c.currentChannel()
	if err == nil {
		err = c.startConsumer(ch, cr)
	}
	if err != nil {
		c.removeConsumer(cr)
		return nil, err
	}
	return cr.out, nil
}

func (c *Conn) removeConsumer(cr *consumerReg) {
	c.intentMu.Lock()
	defer c.intentMu.Unlock()
	for i, v := range c.consumers {
		if v == cr {
			c.consumers = append(c.consumers[:i], c.consumers[i+1:]...)
			return
		}
	}
}

func (c *Conn) startConsumer(ch *amqp.Channel, cr *consumerReg) error {
	raws := make([]<-chan amqp.Delivery, 0, len(cr.queues))
	for _, q := range cr.queues {
		raw, err := ch.Consume(q, "", false, false, false, false, nil)
		if err != nil {
			return fmt.Errorf("consume %q: %w", q, err)
		}
		raws = append(raws, raw)
	}
	c.startMu.Lock()
	defer c.startMu.Unlock()
	if c.closing {
		return nil
	}
	for _, raw := range raws {
		c.wg.Add(1)
		go c.pump(raw, cr.out)
	}
	return nil
}

func (c *Conn) pump(raw <-chan amqp.Delivery, out chan Delivery) {
	defer c.wg.Done()
	for {
		select {
		case <-c.closed:
			return
		case d, ok := <-raw:
			if !ok {
				return
			}
			select {
			case out <- Delivery{d: d}:
			case <-c.closed:
				return
			}
		}
	}
}

func (c *Conn) Close() error {
	c.closeOnce.Do(func() {
		c.startMu.Lock()
		c.closing = true
		c.startMu.Unlock()
		close(c.closed)
		c.wg.Wait()

		c.intentMu.Lock()
		for _, cr := range c.consumers {
			close(cr.out)
		}
		c.intentMu.Unlock()

		c.stateMu.Lock()
		ch, conn := c.ch, c.conn
		c.stateMu.Unlock()
		var err error
		if ch != nil {
			err = ch.Close()
		}
		if conn != nil {
			err = errors.Join(err, conn.Close())
		}
		c.closeErr = err
	})
	return c.closeErr
}

func contains(ss []string, s string) bool {
	for _, v := range ss {
		if v == s {
			return true
		}
	}
	return false
}
