// listener_test.go verifies the accept-side connection bound.
package netlimit

import (
	"net"
	"testing"
	"time"
)

func TestListener_BlocksUntilConnectionCloses(t *testing.T) {
	base, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	listener := NewListener(base, 1, Options{})
	t.Cleanup(func() { _ = listener.Close() })
	accepted := make(chan net.Conn, 2)
	accept := func() {
		connection, acceptErr := listener.Accept()
		if acceptErr == nil {
			accepted <- connection
		}
	}
	go accept()
	clientOne, err := net.Dial("tcp", base.Addr().String())
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = clientOne.Close() })
	serverOne := <-accepted
	t.Cleanup(func() { _ = serverOne.Close() })

	go accept()
	clientTwo, err := net.Dial("tcp", base.Addr().String())
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = clientTwo.Close() })
	select {
	case connection := <-accepted:
		_ = connection.Close()
		t.Fatal("second connection was accepted before the first closed")
	case <-time.After(50 * time.Millisecond):
	}
	if err := serverOne.Close(); err != nil {
		t.Fatal(err)
	}
	select {
	case serverTwo := <-accepted:
		_ = serverTwo.Close()
	case <-time.After(time.Second):
		t.Fatal("second connection was not accepted after permit release")
	}
}

func TestListener_CloseUnblocksAccept(t *testing.T) {
	base, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	listener := NewListener(base, 1, Options{})
	client, err := net.Dial("tcp", base.Addr().String())
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = client.Close() })
	held, err := listener.Accept()
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = held.Close() })

	result := make(chan error, 1)
	go func() {
		_, acceptErr := listener.Accept()
		result <- acceptErr
	}()
	_ = listener.Close()
	select {
	case acceptErr := <-result:
		if acceptErr == nil {
			t.Fatal("Accept succeeded after Close")
		}
	case <-time.After(time.Second):
		t.Fatal("Accept waiting for a permit was not released by Close")
	}
}
