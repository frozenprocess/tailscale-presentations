// Package pipe joins two connections.
package pipe

import (
	"io"
	"net"
)

// Join copies data between a and b in both directions until both
// directions are done. When one side finishes sending, Join half-closes
// the other side's write direction if its type supports it, and closes
// it otherwise. The caller still owns a and b and must close them.
func Join(a, b net.Conn) {
	done := make(chan struct{})
	go func() {
		defer close(done)
		io.Copy(b, a)
		closeWrite(b)
	}()
	io.Copy(a, b)
	closeWrite(a)
	<-done
}

func closeWrite(c net.Conn) {
	if cw, ok := c.(interface{ CloseWrite() error }); ok {
		cw.CloseWrite()
		return
	}
	c.Close()
}
