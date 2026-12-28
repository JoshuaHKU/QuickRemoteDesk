import Cocoa
import FlutterMacOS

/// Files dragged onto a session window. `desktop_drop` always puts its view on
/// the main window, whichever window asks. The channel and its messages are the
/// same, so the Dart side of that plugin serves both.
class QrdDropPlugin: NSObject {
    static func attach(to controller: FlutterViewController) {
        let channel = FlutterMethodChannel(
            name: "desktop_drop", binaryMessenger: controller.engine.binaryMessenger)
        let target = QrdDropView(frame: controller.view.bounds, channel: channel)
        target.autoresizingMask = [.width, .height]
        // Promised files (out of Photos or Mail) are not taken, as they do not exist
        // yet, but the user is told so.
        target.registerForDraggedTypes(
            [.fileURL] + NSFilePromiseReceiver.readableDraggedTypes.map { NSPasteboard.PasteboardType($0) })
        controller.view.addSubview(target)
    }
}

private class QrdDropView: NSView {
    private let channel: FlutterMethodChannel

    init(frame: NSRect, channel: FlutterMethodChannel) {
        self.channel = channel
        super.init(frame: frame)
    }

    required init?(coder: NSCoder) {
        fatalError("init(coder:) has not been implemented")
    }

    /// This view lies on top of the picture. Without this the first click into a
    /// window in the background would only bring it to the front.
    override func acceptsFirstMouse(for event: NSEvent?) -> Bool {
        return true
    }

    /// Only the Flutter view below handles this, and it keeps the cursor of the
    /// remote picture. What AppKit does here by itself is to set the arrow.
    override func cursorUpdate(with event: NSEvent) {}

    /// As for the Flutter view: a drag in the picture is for the other side.
    override var mouseDownCanMoveWindow: Bool {
        return false
    }

    override func draggingEntered(_ sender: NSDraggingInfo) -> NSDragOperation {
        channel.invokeMethod("entered", arguments: place(sender))
        return .copy
    }

    override func draggingUpdated(_ sender: NSDraggingInfo) -> NSDragOperation {
        channel.invokeMethod("updated", arguments: place(sender))
        return .copy
    }

    override func draggingExited(_ sender: NSDraggingInfo?) {
        channel.invokeMethod("exited", arguments: nil)
    }

    override func performDragOperation(_ sender: NSDraggingInfo) -> Bool {
        let found = sender.draggingPasteboard.readObjects(
            forClasses: [NSURL.self], options: [.urlReadingFileURLsOnly: true])
        let paths = (found as? [URL] ?? []).map { $0.path }
        channel.invokeMethod("performOperation", arguments: paths)
        return !paths.isEmpty
    }

    /// Counted from the top left corner, as Flutter does.
    private func place(_ sender: NSDraggingInfo) -> [CGFloat] {
        let p = convert(sender.draggingLocation, from: nil)
        return [p.x, bounds.height - p.y]
    }
}
