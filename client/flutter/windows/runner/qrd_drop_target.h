#ifndef RUNNER_QRD_DROP_TARGET_H_
#define RUNNER_QRD_DROP_TARGET_H_

#include <flutter/flutter_view_controller.h>

// Takes files that are dropped on a session window, and tells the Dart side of
// `desktop_drop` with that plugin's own channel and messages. The plugin itself
// serves the main window only, see qrd_drop_target.cpp.
void QrdRegisterDropTarget(flutter::FlutterViewController* controller);

#endif  // RUNNER_QRD_DROP_TARGET_H_
