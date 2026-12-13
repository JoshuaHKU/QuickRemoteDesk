// Doc 29d [20]: what closing the connection-manager window does, as a pure
// function so the "prompt window cannot be closed" rule is under test.

/// What a close request on the server / CM window turns into.
enum QrdCmCloseAction {
  /// Shrink the prompt window into its bar; the window stays.
  collapse,

  /// Close all clients and quit the process.
  quit,
}

/// The prompt window ([isCm]) cannot be closed while a connection is live:
/// a close request collapses it instead. With no live connection, and for
/// any other window, closing quits as before.
QrdCmCloseAction qrdCmCloseAction(
        {required bool isCm, required bool hasActiveConnections}) =>
    isCm && hasActiveConnections
        ? QrdCmCloseAction.collapse
        : QrdCmCloseAction.quit;

/// A connection is live while its client is not marked disconnected.
bool qrdAnyActive(Iterable<bool> disconnected) => disconnected.any((d) => !d);
