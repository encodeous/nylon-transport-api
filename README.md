# nylon-transport-api

Interface between [nylon](https://github.com/encodeous/nylon) and the protocols that encrypt its packets.

- `Transport`: handshakes, timers and session management
- `Session`: encryption and decryption in place, from any number of threads

The requirements are documented in `src/lib.rs`. To add a protocol, implement both traits and run
`conformance::all` in its tests, with the feature `conformance` as a dev-dependency.

License: [Apache-2.0](LICENSE)
