# stun_client
A modern c++ STUN (rfc3489) client implementation

## Go command

Install `pubip` with Go 1.22 or later. Make sure your Go binary directory
(usually `$(go env GOPATH)/bin`) is on your `PATH`.

```sh
go install ./cmd/pubip
MY_PUBLIC_IP=$(pubip)
```

By default, `pubip` queries `stun1.l.google.com` over UDP on port 19302.
It writes the mapped IP address to stdout and sends diagnostics to stderr.
To select a STUN endpoint explicitly, use `--server` and `--port`.

```sh
pubip --server stun1.l.google.com --port 19302
```
