# Contributing

- Server: in `server/`, run `go vet ./...` and `go test -race ./...`.
- Dart core: in `packages/pramaan_core`, run `dart pub get`, `dart analyze` and `dart test`.
- Flutter plugin: in `packages/pramaan_flutter`, run `flutter pub get` and `flutter test`.
- Changes to the transaction format or attestation hashing must keep `testdata/vectors` in sync across the server and Dart packages; CI checks this.
- Report security issues privately; see SECURITY.md.
