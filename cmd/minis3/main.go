package main

import (
	"flag"
	"fmt"
	"io"
	"log"
	"os"
	"os/signal"
	"syscall"

	"github.com/yashikota/minis3"
)

const defaultPort = 9191

// deps are what run and main use from the outside world; tests replace
// them.
type deps struct {
	runAddrTLS func(addr, certFile, keyFile string) (*minis3.Minis3, error)
	runAddr    func(addr string) (*minis3.Minis3, error)
	addr       func(s *minis3.Minis3) string
	close      func(s *minis3.Minis3) error
	notify     func(c chan<- os.Signal, sig ...os.Signal)
	stop       func(c chan<- os.Signal)
	printf     func(format string, v ...any)
	fatalf     func(format string, v ...any)
}

func defaultDeps() deps {
	return deps{
		runAddrTLS: minis3.RunAddrTLS,
		runAddr:    minis3.RunAddr,
		addr:       func(s *minis3.Minis3) string { return s.Addr() },
		close:      func(s *minis3.Minis3) error { return s.Close() },
		notify:     signal.Notify,
		stop:       signal.Stop,
		printf:     log.Printf,
		fatalf:     log.Fatalf,
	}
}

func run(d deps, args []string, sigCh chan os.Signal) error {
	fs := flag.NewFlagSet("minis3", flag.ContinueOnError)
	fs.SetOutput(io.Discard)
	port := fs.Int("port", defaultPort, "listen port")
	mixed := fs.Bool("tls-allow-http", false, "serve HTTP alongside HTTPS on loopback only")
	certFile := fs.String("tls-cert", "", "PEM certificate chain for HTTPS")
	keyFile := fs.String("tls-key", "", "PEM private key for HTTPS")
	if err := fs.Parse(args); err != nil {
		return err
	}

	if (*certFile == "") != (*keyFile == "") {
		return fmt.Errorf("specify both -tls-cert and -tls-key for HTTPS")
	}
	addr := fmt.Sprintf(":%d", *port)
	var server *minis3.Minis3
	var err error
	if *mixed && *certFile == "" {
		return fmt.Errorf("-tls-allow-http requires -tls-cert and -tls-key")
	}
	if *mixed {
		server, err = minis3.RunLocalDualProtocol(*port, *certFile, *keyFile)
	} else if *certFile != "" {
		server, err = d.runAddrTLS(addr, *certFile, *keyFile)
	} else {
		server, err = d.runAddr(addr)
	}
	if err != nil {
		return fmt.Errorf("failed to start minis3: %w", err)
	}
	d.printf("minis3 listening on %s", d.addr(server))

	if sigCh == nil {
		sigCh = make(chan os.Signal, 1)
	}
	d.notify(sigCh, os.Interrupt, syscall.SIGTERM)
	<-sigCh
	d.stop(sigCh)

	if err := d.close(server); err != nil {
		return fmt.Errorf("failed to stop minis3: %w", err)
	}
	return nil
}

// mainDeps is main's only seam, so a test can run main itself.
var mainDeps = defaultDeps

func main() {
	mainWith(mainDeps(), os.Args[1:])
}

func mainWith(d deps, args []string) {
	if err := run(d, args, nil); err != nil {
		d.fatalf("%v", err)
	}
}
