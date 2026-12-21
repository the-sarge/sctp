<h1 align="center">
  <br>
  Pion SCTP
  <br>
</h1>
<h4 align="center">A Go implementation of SCTP</h4>
<p align="center">
  <a href="https://pion.ly"><img src="https://img.shields.io/badge/pion-sctp-gray.svg?longCache=true&colorB=brightgreen" alt="Pion SCTP"></a>
  <a href="https://discord.gg/PngbdqpFbt"><img src="https://img.shields.io/badge/join-us%20on%20discord-gray.svg?longCache=true&logo=discord&colorB=brightblue" alt="join us on Discord"></a> <a href="https://bsky.app/profile/pion.ly"><img src="https://img.shields.io/badge/follow-us%20on%20bluesky-gray.svg?longCache=true&logo=bluesky&colorB=brightblue" alt="Follow us on Bluesky"></a>
  <br>
  <img alt="GitHub Workflow Status" src="https://img.shields.io/github/actions/workflow/status/pion/sctp/test.yaml">
  <a href="https://pkg.go.dev/github.com/pion/sctp"><img src="https://pkg.go.dev/badge/github.com/pion/sctp.svg" alt="Go Reference"></a>
  <a href="https://codecov.io/gh/pion/sctp"><img src="https://codecov.io/gh/pion/sctp/branch/master/graph/badge.svg" alt="Coverage Status"></a>
  <a href="https://goreportcard.com/report/github.com/pion/sctp"><img src="https://goreportcard.com/badge/github.com/pion/sctp" alt="Go Report Card"></a>
  <a href="LICENSE"><img src="https://img.shields.io/badge/License-MIT-yellow.svg" alt="License: MIT"></a>
</p>
<br>

### Using this fork
This is [the-sarge/sctp](https://github.com/the-sarge/sctp), a permanent fork of [pion/sctp](https://github.com/pion/sctp). It keeps the module path `github.com/pion/sctp` so that `pion/webrtc` and other importers compile unchanged. Select a published [fork release](https://github.com/the-sarge/sctp/releases) with a replace directive. The example below requires v1.13.2 to be published.

```text
replace github.com/pion/sctp => github.com/the-sarge/sctp v1.13.2
```

Releases and their compatibility notes are listed in the [CHANGELOG](CHANGELOG.md).

Blocking writes are disabled by default. Pass `sctp.WithBlockWrite(true)` to `sctp.ClientWithOptions` or `sctp.ServerWithOptions` to make subsequent nonempty writes wait for the association's send backlog to drain. Place the option after any `sctp.Config`, which overwrites the blocking-write setting.

When RFC 8260 user message interleaving (`I-DATA`) is negotiated, see [Incoming I-DATA progress](docs/interleaving-incoming-progress.md) for the peer message-overlap rule, receive-credit admission behavior, and mixed-version limits.

### Implemented
- [RFC 6525](https://www.rfc-editor.org/rfc/rfc6525.html) — Stream Control Transmission Protocol (SCTP) Stream Reconfiguration
- [RFC 3758](https://www.rfc-editor.org/rfc/rfc3758.html) — Stream Control Transmission Protocol (SCTP) Partial Reliability Extension
- [RFC 8260](https://www.rfc-editor.org/rfc/rfc8260.html) — Stream Schedulers and User Message Interleaving for the Stream Control Transmission Protocol (SCTP)
- [RFC 1982](https://www.rfc-editor.org/rfc/rfc1982.html) — Serial Number Arithmetic
- [RFC 9653](https://www.rfc-editor.org/rfc/rfc9653.html) — Zero Checksum for the Stream Control Transmission Protocol

### Non-RFC / Draft RFC Implemented
- [RACK (Tail Loss Probing)](https://duepublico2.uni-due.de/servlets/MCRFileNodeServlet/duepublico_derivate_00073893/Diss_Weinrank.pdf#page=97)
- [Adaptive Burst Mitigation](https://duepublico2.uni-due.de/servlets/MCRFileNodeServlet/duepublico_derivate_00073893/Diss_Weinrank.pdf#page=115)
- [SNAP](https://www.ietf.org/archive/id/draft-hancke-tsvwg-snap-00.html)

### Partial implementations
This fork implements the WebRTC subset of [RFC 4960](https://www.rfc-editor.org/rfc/rfc4960.html), which superseded [RFC 2960](https://www.rfc-editor.org/rfc/rfc2960.html). [RFC 9260](https://www.rfc-editor.org/rfc/rfc9260) supersedes RFC 4960.

- [RFC 5061](https://www.rfc-editor.org/rfc/rfc5061.html) — The fork exchanges the Supported Extensions parameter. It does not support dynamic address reconfiguration (ASCONF and ASCONF-ACK).
- [RFC 4895](https://www.rfc-editor.org/rfc/rfc4895.html) — The fork parses the Random, Chunk List and Requested HMAC Algorithm parameters. It does not send or accept AUTH chunks.

### Upstream roadmap

Pion tracks its [SCTP v2 proposal (#314)](https://github.com/pion/sctp/issues/314) and [WebRTC roadmap (#9)](https://github.com/pion/webrtc/issues/9) upstream. Related discussions cover the [RFC 9260 update (#402)](https://github.com/pion/sctp/issues/402), an association listener ([#74](https://github.com/pion/sctp/issues/74), [#173](https://github.com/pion/sctp/issues/173)) and [RFC 9438](https://datatracker.ietf.org/doc/rfc9438/) for [fast, long-distance networks (#218)](https://github.com/pion/sctp/issues/218#issuecomment-3329690797).

### Community
Pion has an active community on the [Discord](https://discord.gg/PngbdqpFbt).

Follow the [Pion Bluesky](https://bsky.app/profile/pion.ly) or [Pion Twitter](https://twitter.com/_pion) for project updates and important WebRTC news.

We are always looking to support **your projects**. Please reach out if you have something to build!
If you need commercial support or don't want to use public methods you can contact us at [team@pion.ly](mailto:team@pion.ly)

### Contributing
Check out the [contributing wiki](https://github.com/pion/webrtc/wiki/Contributing) to join the group of amazing people making this project possible

### License
MIT License - see [LICENSE](LICENSE) for full text
