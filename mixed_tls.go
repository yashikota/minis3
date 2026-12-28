package minis3

import (
	"bufio"
	"crypto/tls"
	"net"
	"net/http"
	"strconv"
	"time"

	"github.com/yashikota/minis3/internal/backend"
)

// RunLocalDualProtocol serves HTTPS and HTTP on one loopback port, so local
// clients can exercise SecureTransport policies against the same bucket.
// Use RunAddrTLS for an endpoint that must reject all cleartext traffic.
func RunLocalDualProtocol(port int, certFile, keyFile string) (*Minis3, error) {
	m := New()
	if err := m.startTLS(
		net.JoinHostPort("127.0.0.1", strconv.Itoa(port)),
		certFile,
		keyFile,
		true,
	); err != nil {
		return nil, err
	}
	return m, nil
}

// A TLS handshake starts with record type 22. Dispatch each connection
// independently so an idle client cannot delay other handshakes.
type mixedListener struct {
	net.Listener
	config *tls.Config
	ready  chan net.Conn
	done   chan struct{}
	err    error
}

type bufferedConn struct {
	net.Conn
	reader *bufio.Reader
}

func (c *bufferedConn) Read(p []byte) (int, error) { return c.reader.Read(p) }

func newMixedListener(l net.Listener, config *tls.Config) net.Listener {
	m := &mixedListener{
		Listener: l,
		config:   config,
		ready:    make(chan net.Conn),
		done:     make(chan struct{}),
	}
	go m.dispatch()
	return m
}

func (m *mixedListener) dispatch() {
	for {
		c, err := m.Listener.Accept()
		if err != nil {
			m.err = err
			close(m.done)
			return
		}
		go m.classify(c)
	}
}

func (m *mixedListener) classify(c net.Conn) {
	reader := bufio.NewReader(c)
	_ = c.SetReadDeadline(time.Now().Add(5 * time.Second))
	b, err := reader.Peek(1)
	if err != nil {
		_ = c.Close()
		return
	}
	_ = c.SetReadDeadline(time.Time{})
	c = &bufferedConn{Conn: c, reader: reader}
	if b[0] == 22 {
		c = tls.Server(c, m.config)
	}
	select {
	case m.ready <- c:
	case <-m.done:
		_ = c.Close()
	}
}

func (m *mixedListener) Accept() (net.Conn, error) {
	select {
	case c := <-m.ready:
		return c, nil
	case <-m.done:
		return nil, m.err
	}
}

func rejectInsecureKeys(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.TLS == nil &&
			(r.Header.Get("x-amz-server-side-encryption-customer-key") != "" || r.Header.Get("x-amz-copy-source-server-side-encryption-customer-key") != "") {
			backend.WriteInvalidArgument(
				w,
				"x-amz-server-side-encryption",
				nil,
				"Requests specifying Server Side Encryption with Customer provided keys must be made over a secure connection.",
			)
			return
		}
		next.ServeHTTP(w, r)
	})
}
