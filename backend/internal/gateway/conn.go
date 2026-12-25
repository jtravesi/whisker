package gateway

import (
	"bufio"
	"context"
	"io"
	"net"
	"sync"
	"sync/atomic"

	"github.com/jtravesi/whisker/backend/internal/scope"
)

// conn is a connection from the tool of a scan, or the HTTPS inside one.
type conn struct {
	net.Conn
	// tunnel is the host of a CONNECT, for the HTTPS inside it.
	tunnel *scope.Host
	// busy is set while the proxy has a request of this connection.
	busy atomic.Bool
	// unread is called once if the server answers on its own, which it does
	// when it cannot read a request.
	unread   func()
	answered bool

	once    sync.Once
	release func()

	// own is the way to the target of this connection alone, for scans with
	// OwnConnections.
	mu     sync.Mutex
	own    *ownConn
	closed bool
}

const unreadAnswer = "HTTP/1.1 400 Bad Request\r\n" + Header + ": " + string(ReasonMalformed) +
	"\r\nContent-Length: 0\r\nConnection: close\r\n\r\n"

// Write replaces the server's own answers with one that says who it is from.
// The server closes the connection after them.
func (c *conn) Write(b []byte) (int, error) {
	if c.busy.Load() {
		return c.Conn.Write(b)
	}
	if !c.answered {
		c.answered = true
		c.unread()
		if _, err := io.WriteString(c.Conn, unreadAnswer); err != nil {
			return 0, err
		}
	}
	return len(b), nil
}

func (c *conn) Close() error {
	c.once.Do(func() {
		if c.release != nil {
			c.release()
		}
		c.mu.Lock()
		own := c.own
		c.closed = true
		c.mu.Unlock()
		if own != nil {
			own.transport.CloseIdleConnections()
		}
	})
	return c.Conn.Close()
}

// buffered reads first what the server had already read of a connection.
type buffered struct {
	net.Conn
	r *bufio.Reader
}

func (b *buffered) Read(p []byte) (int, error) { return b.r.Read(p) }

// limited accepts at most as many connections at once as it has slots.
type limited struct {
	net.Listener
	done   <-chan struct{}
	slots  chan struct{}
	unread func()
}

func limit(ctx context.Context, l net.Listener, n int, unread func()) *limited {
	return &limited{Listener: l, done: ctx.Done(), slots: make(chan struct{}, n), unread: unread}
}

func (l *limited) Accept() (net.Conn, error) {
	select {
	case l.slots <- struct{}{}:
	case <-l.done:
		return nil, net.ErrClosed
	}
	release := func() { <-l.slots }
	c, err := l.Listener.Accept()
	if err != nil {
		release()
		return nil, err
	}
	return &conn{Conn: c, release: release, unread: l.unread}, nil
}

// queue is a listener of the HTTPS connections that the proxy opens, so that
// the same server reads what is inside.
type queue struct {
	done  <-chan struct{}
	conns chan net.Conn
	addr  net.Addr
}

func (q *queue) push(c net.Conn) bool {
	select {
	case q.conns <- c:
		return true
	case <-q.done:
		return false
	}
}

func (q *queue) Accept() (net.Conn, error) {
	select {
	case c := <-q.conns:
		return c, nil
	case <-q.done:
		return nil, net.ErrClosed
	}
}

func (q *queue) Close() error   { return nil }
func (q *queue) Addr() net.Addr { return q.addr }
