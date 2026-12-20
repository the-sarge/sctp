# Run the SCTP ping-pong example

Use Go 1.27 or later. Open two terminals at the root of this checkout and make sure UDP port 9899 is available on `127.0.0.1`.

In the first terminal, start the listener.

```sh
go run ./examples/ping-pong/pong
```

Wait for `created a udp listener`. In the second terminal, start the client.

```sh
go run ./examples/ping-pong/ping
```

The client sends a numbered message every second. The listener replies with the same number. Look for `sent: ping 0` and `received: pong 0` in the client terminal, followed by increasing numbers.

Press Ctrl+C in each terminal to stop both processes.
