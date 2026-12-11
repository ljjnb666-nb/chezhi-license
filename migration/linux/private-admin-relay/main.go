// Cloud-only engineering candidate. One stdio stream to the fixed admin
// gateway TLS endpoint. No listener, HTTP parsing, credentials or routing.
package main

import (
	"fmt"
	"io"
	"net"
	"os"
	"time"
)

const adminEndpoint = "127.0.0.1:18447"
const sessionLimit = 60 * time.Second

func relay(conn *net.TCPConn, in io.Reader, out io.Writer) error {
	defer conn.Close()
	if err := conn.SetDeadline(time.Now().Add(sessionLimit)); err != nil {
		return err
	}
	// EOF on the input must not discard a pending response. An input error
	// closes the socket to unblock the other direction. The process exits
	// when the peer closes; blocked stdin never delays process termination.
	go func() {
		if _, err := io.Copy(conn, in); err != nil {
			_ = conn.Close()
			return
		}
		_ = conn.CloseWrite()
	}()
	_, err := io.Copy(out, conn)
	return err
}

func run(args []string, in io.Reader, out io.Writer) int {
	if len(args) != 0 {
		return 2
	}
	conn, err := net.DialTimeout("tcp4", adminEndpoint, 3*time.Second)
	if err != nil {
		return 1
	}
	if err := relay(conn.(*net.TCPConn), in, out); err != nil {
		return 1
	}
	return 0
}

func main() {
	code := run(os.Args[1:], os.Stdin, os.Stdout)
	if code != 0 {
		// Never emit transport bytes, destination configuration or errors.
		fmt.Fprintln(os.Stderr, "private admin relay unavailable")
	}
	os.Exit(code)
}
