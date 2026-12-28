/// What "Connect" does when a tab for that device is already open.
enum QrdConnectAgain {
  /// Bring the window to the front, nothing else.
  raise,

  /// The session is over: connect again in the same tab.
  reconnect,
}

/// [connState] is `connecting`, `connected` or `disconnected`, or null when
/// the core does not know the session (then there is nothing to reconnect).
/// [retryPending]: the tab will connect again by itself in a moment.
/// [unlocking]: the user is unlocking the device's disk in this tab, which ends
/// in a reconnect of its own (doc 54); the dialog must not be taken away.
QrdConnectAgain qrdConnectAgain({
  required String? connState,
  required bool retryPending,
  required bool unlocking,
}) =>
    connState == 'disconnected' && !retryPending && !unlocking
        ? QrdConnectAgain.reconnect
        : QrdConnectAgain.raise;

/// The part of a connect request that a reconnect must carry along; see
/// `ConnRequest` in client.rs.
Map<String, dynamic> qrdLoginOfRequest(Map<String, dynamic> request) => {
      for (final k in const [
        'password',
        'isSharedPassword',
        'connToken',
        'switch_uuid',
        'viewOnly'
      ])
        if (request[k] != null) k: request[k]
    };
