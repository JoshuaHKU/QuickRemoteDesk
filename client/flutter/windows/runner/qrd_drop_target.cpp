#include "qrd_drop_target.h"

#include <windows.h>

#include <commctrl.h>
#include <ole2.h>
#include <shellapi.h>

#include <flutter/encodable_value.h>
#include <flutter/method_channel.h>
#include <flutter/standard_method_codec.h>

#include <iostream>
#include <memory>
#include <string>
#include <utility>

#pragma comment(lib, "comctl32.lib")
#pragma comment(lib, "ole32.lib")
#pragma comment(lib, "shell32.lib")

namespace {

using Channel = flutter::MethodChannel<flutter::EncodableValue>;

constexpr UINT_PTR kSubclassId = 0x51524454;  // "QRDT"

std::string ToUtf8(const std::wstring& wide) {
  if (wide.empty()) {
    return {};
  }
  const int length = static_cast<int>(wide.size());
  const int size =
      WideCharToMultiByte(CP_UTF8, 0, wide.data(), length, nullptr, 0, nullptr, nullptr);
  std::string text(size, '\0');
  WideCharToMultiByte(CP_UTF8, 0, wide.data(), length, text.data(), size, nullptr, nullptr);
  return text;
}

FORMATETC FileListFormat() {
  return {CF_HDROP, nullptr, DVASPECT_CONTENT, -1, TYMED_HGLOBAL};
}

// Unlike the plugin's target it answers "copy" and nothing else: a source that is
// told nothing may take the drop for a move and delete the file. And a path may
// be longer than MAX_PATH.
class QrdDropTarget : public IDropTarget {
 public:
  QrdDropTarget(std::unique_ptr<Channel> channel, HWND window)
      : channel_(std::move(channel)), window_(window) {}
  virtual ~QrdDropTarget() = default;

  HRESULT STDMETHODCALLTYPE QueryInterface(REFIID iid, void** object) override {
    if (!object) {
      return E_POINTER;
    }
    if (iid == IID_IUnknown || iid == IID_IDropTarget) {
      AddRef();
      *object = static_cast<IDropTarget*>(this);
      return S_OK;
    }
    *object = nullptr;
    return E_NOINTERFACE;
  }

  ULONG STDMETHODCALLTYPE AddRef() override { return InterlockedIncrement(&references_); }

  ULONG STDMETHODCALLTYPE Release() override {
    const LONG left = InterlockedDecrement(&references_);
    if (left == 0) {
      delete this;
    }
    return left;
  }

  HRESULT STDMETHODCALLTYPE DragEnter(IDataObject* data, DWORD, POINTL at,
                                      DWORD* effect) override {
    FORMATETC format = FileListFormat();
    accepts_ = data && (*effect & DROPEFFECT_COPY) && data->QueryGetData(&format) == S_OK;
    if (accepts_) {
      TellPlace("entered", at);
    }
    Answer(effect);
    return S_OK;
  }

  HRESULT STDMETHODCALLTYPE DragOver(DWORD, POINTL at, DWORD* effect) override {
    if (accepts_) {
      TellPlace("updated", at);
    }
    Answer(effect);
    return S_OK;
  }

  HRESULT STDMETHODCALLTYPE DragLeave() override {
    if (accepts_) {
      channel_->InvokeMethod("exited", std::make_unique<flutter::EncodableValue>());
    }
    accepts_ = false;
    return S_OK;
  }

  HRESULT STDMETHODCALLTYPE Drop(IDataObject* data, DWORD, POINTL at, DWORD* effect) override {
    Answer(effect);
    if (accepts_) {
      TellPlace("updated", at);
      channel_->InvokeMethod("performOperation",
                             std::make_unique<flutter::EncodableValue>(ReadPaths(data)));
    }
    accepts_ = false;
    return S_OK;
  }

 private:
  void Answer(DWORD* effect) const { *effect = accepts_ ? DROPEFFECT_COPY : DROPEFFECT_NONE; }

  void TellPlace(const char* method, POINTL at) {
    POINT point = {at.x, at.y};
    ScreenToClient(window_, &point);
    channel_->InvokeMethod(method, std::make_unique<flutter::EncodableValue>(flutter::EncodableList{
                                       flutter::EncodableValue(static_cast<double>(point.x)),
                                       flutter::EncodableValue(static_cast<double>(point.y))}));
  }

  static flutter::EncodableList ReadPaths(IDataObject* data) {
    flutter::EncodableList paths;
    FORMATETC format = FileListFormat();
    STGMEDIUM medium = {};
    if (!data || data->GetData(&format, &medium) != S_OK) {
      return paths;
    }
    const HDROP drop = static_cast<HDROP>(GlobalLock(medium.hGlobal));
    if (drop) {
      const UINT count = DragQueryFileW(drop, 0xFFFFFFFF, nullptr, 0);
      for (UINT i = 0; i < count; ++i) {
        // Without the final zero.
        const UINT length = DragQueryFileW(drop, i, nullptr, 0);
        std::wstring path(length + 1, L'\0');
        path.resize(DragQueryFileW(drop, i, path.data(), length + 1));
        if (!path.empty()) {
          paths.push_back(flutter::EncodableValue(ToUtf8(path)));
        }
      }
      GlobalUnlock(medium.hGlobal);
    }
    ReleaseStgMedium(&medium);
    return paths;
  }

  std::unique_ptr<Channel> channel_;
  HWND window_;
  LONG references_ = 1;
  bool accepts_ = false;
};

// The registration has to go before the window does.
LRESULT CALLBACK DropWindowProc(HWND window, UINT message, WPARAM wparam, LPARAM lparam, UINT_PTR id,
                                DWORD_PTR) {
  if (message == WM_DESTROY) {
    RevokeDragDrop(window);
    RemoveWindowSubclass(window, DropWindowProc, id);
  }
  return DefSubclassProc(window, message, wparam, lparam);
}

}  // namespace

void QrdRegisterDropTarget(flutter::FlutterViewController* controller) {
  if (!controller || !controller->engine() || !controller->view()) {
    return;
  }
  const HWND window = controller->view()->GetNativeWindow();
  if (!window) {
    return;
  }
  auto channel = std::make_unique<Channel>(controller->engine()->messenger(), "desktop_drop",
                                           &flutter::StandardMethodCodec::GetInstance());
  auto* target = new QrdDropTarget(std::move(channel), window);
  HRESULT result = RegisterDragDrop(window, target);
  if (result == E_OUTOFMEMORY) {
    // OLE has not been started on this thread. It stays until the program ends.
    OleInitialize(nullptr);
    result = RegisterDragDrop(window, target);
  }
  // The registration holds a reference of its own.
  target->Release();
  if (FAILED(result)) {
    std::cerr << "RegisterDragDrop failed: " << result << std::endl;
    return;
  }
  SetWindowSubclass(window, DropWindowProc, kSubclassId, 0);
}
